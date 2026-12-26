package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/AoiTrace/subseek-agent/internal/config"
	"github.com/AoiTrace/subseek-agent/internal/control"
	"github.com/AoiTrace/subseek-agent/internal/protocol"
	"github.com/AoiTrace/subseek-agent/internal/xray"
	statscmd "github.com/xtls/xray-core/app/stats/command"
	"google.golang.org/grpc"
)

type bracketEpochStatsServer struct {
	statscmd.UnimplementedStatsServiceServer
	mu      sync.Mutex
	userUp  int64
	onQuery func()
}

func (s *bracketEpochStatsServer) QueryStats(_ context.Context, req *statscmd.QueryStatsRequest) (*statscmd.QueryStatsResponse, error) {
	s.mu.Lock()
	val := s.userUp
	hook := s.onQuery
	s.mu.Unlock()
	if strings.HasPrefix(req.Pattern, "user>>>") {
		if hook != nil {
			hook()
		}
		return &statscmd.QueryStatsResponse{
			Stat: []*statscmd.Stat{{Name: "user>>>alice@subseek>>>traffic>>>uplink", Value: val}},
		}, nil
	}
	return &statscmd.QueryStatsResponse{}, nil
}

// C4-02: If external Xray InstanceEpoch changes between before/after sampling,
// the mixed-generation sample must be skipped without advancing baseline.
func TestExternalSamplingMidSampleEpochChangeSkipsDirtyRead(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	var (
		mu    sync.Mutex
		epoch = "111:10"
		flip  bool
	)
	mock := &bracketEpochStatsServer{userUp: 1000}
	mock.onQuery = func() {
		mu.Lock()
		if flip {
			epoch = "222:99"
			flip = false
		}
		mu.Unlock()
	}
	srv := grpc.NewServer()
	statscmd.RegisterStatsServiceServer(srv, mock)
	go func() { _ = srv.Serve(ln) }()
	defer srv.Stop()

	qPath := filepath.Join(t.TempDir(), "checkpoint.json")
	cfg := config.DefaultConfig()
	cfg.Role = protocol.RoleFull
	cfg.XrayMode = xray.ModeExternal
	cfg.XrayAPIAddr = ln.Addr().String()
	cfg.StatsQueuePath = qPath
	cfg.StatsBaselinePath = ""
	rt := newAgentRuntime(cfg)
	defer rt.close()
	rt.xrayCtrl.External().InstanceEpochFn = func(context.Context) string {
		mu.Lock()
		defer mu.Unlock()
		return epoch
	}

	cli, err := control.NewClient(control.ClientConfig{
		ServerID:       1,
		Token:          "t",
		Secret:         "s",
		Mode:           "ws",
		MasterURL:      "http://127.0.0.1:1",
		StatsQueuePath: qPath,
	})
	if err != nil {
		t.Fatal(err)
	}
	rt.client = cli

	// Step 1: Clean baseline sample at epoch "111:10", counter 1000.
	if err := rt.collectAndEnqueueStatsWithClient(cli); err != nil {
		t.Fatalf("step 1 failed: %v", err)
	}

	// Step 2: Simulate process restart happening DURING gRPC counter sampling.
	mu.Lock()
	flip = true
	mu.Unlock()
	mock.mu.Lock()
	mock.userUp = 1500
	mock.mu.Unlock()
	if err := rt.collectAndEnqueueStatsWithClient(cli); err != nil {
		t.Fatalf("step 2 failed: %v", err)
	}
	if base := rt.extBaseline.Snapshot(); base.InstanceEpoch != "111:10" || base.Users["alice@subseek"][0] != 1000 {
		t.Fatalf("C4-02 FAILED: mid-sample epoch change polluted baseline: %+v", base)
	}

	// Step 3: Next clean sample at epoch "222:99", counter 1600 -> exact restart delta 1600.
	mock.mu.Lock()
	mock.userUp = 1600
	mock.mu.Unlock()
	if err := rt.collectAndEnqueueStatsWithClient(cli); err != nil {
		t.Fatalf("step 3 failed: %v", err)
	}

	raw, err := os.ReadFile(qPath)
	if err != nil {
		t.Fatal(err)
	}
	var ck control.TelemetryCheckpoint
	if err := json.Unmarshal(raw, &ck); err != nil {
		t.Fatal(err)
	}
	var total int64
	for _, it := range ck.Items {
		for _, u := range it.Report.UserDeltas {
			if u.Email == "alice@subseek" {
				total += u.UpBytes
			}
		}
	}
	if total != 2600 {
		t.Fatalf("C4-02 FAILED: expected total 1000 + 1600 = 2600, got %d", total)
	}
}

func startLoopbackEcho(t *testing.T) (int, func()) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		for {
			c, aerr := ln.Accept()
			if aerr != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()
	return ln.Addr().(*net.TCPAddr).Port, func() { _ = ln.Close() }
}

func pickFreePort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	p := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()
	return p
}

// C4-04: Downgrading role from full -> monitor_only + disabled via applyDynamicAck
// must immediately close active relay and tunnel listeners, preserve unsampled relay
// billing bytes, and allow future re-promotion back to full.
func TestDynamicAckDowngradeToMonitorOnlyStopsRelayAndTunnelAndPreservesBytes(t *testing.T) {
	echoPort, stopEcho := startLoopbackEcho(t)
	defer stopEcho()
	relayPort := pickFreePort(t)
	tunnelPort := pickFreePort(t)

	qPath := filepath.Join(t.TempDir(), "checkpoint.json")
	cfg := config.DefaultConfig()
	cfg.ServerID = 1
	cfg.Role = protocol.RoleFull
	cfg.XrayMode = xray.ModeDisabled
	cfg.ForwardEngine = "relay"
	cfg.StatsQueuePath = qPath
	rt := newAgentRuntime(cfg)
	defer rt.close()

	cli, err := control.NewClient(control.ClientConfig{
		ServerID:       1,
		Token:          "t",
		Secret:         "s",
		Mode:           "ws",
		MasterURL:      "http://127.0.0.1:1",
		StatsQueuePath: qPath,
	})
	if err != nil {
		t.Fatal(err)
	}
	rt.client = cli

	// Start relay listener with billing metadata.
	fRes := rt.fwdMgr.Sync(context.Background(), protocol.ForwardSyncPayload{
		Version:         1,
		PreferredEngine: "relay",
		Rules: []protocol.ForwardRule{{
			ID:            "downgrade-relay",
			Revision:      2,
			UserPackageID: 91,
			Protocol:      "tcp",
			ListenAddr:    "127.0.0.1",
			ListenPort:    relayPort,
			TargetHost:    "127.0.0.1",
			TargetPort:    echoPort,
			Enabled:       true,
		}},
	})
	if !fRes.OK {
		t.Fatalf("forward sync failed: %+v", fRes)
	}

	// Start tunnel server listener.
	tRes := rt.tunnelMgr.Sync(context.Background(), protocol.TunnelSyncPayload{
		Version: 1,
		Servers: []protocol.TunnelServerSpec{{
			TunnelID:   "tun-down-1",
			ListenAddr: fmt.Sprintf("127.0.0.1:%d", tunnelPort),
			TokenHash:  strings.Repeat("a", 64),
			Enabled:    true,
		}},
	})
	if !tRes.OK {
		t.Fatalf("tunnel sync failed: %+v", tRes)
	}

	// Push real traffic through relay before downgrade.
	const payload = "pre-downgrade-relay-bytes"
	c, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", relayPort), time.Second)
	if err != nil {
		t.Fatalf("dial relay: %v", err)
	}
	if _, err := c.Write([]byte(payload)); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, len(payload))
	if _, err := io.ReadFull(c, buf); err != nil {
		t.Fatal(err)
	}
	_ = c.Close()

	// Wait until relay recorded traffic and closed the conn.
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		st := rt.fwdMgr.Status()
		if len(st.Rules) == 1 && st.Rules[0].BytesUp == int64(len(payload)) && st.Rules[0].BytesDown == int64(len(payload)) && st.Rules[0].ActiveConns == 0 {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}

	// Downgrade to monitor_only + disabled via dynamic Ack.
	rt.applyDynamicAck(context.Background(), control.RegisterAckInfo{
		Role:     protocol.RoleMonitorOnly,
		XrayMode: xray.ModeDisabled,
	})

	if conn, derr := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", relayPort), 200*time.Millisecond); derr == nil {
		_ = conn.Close()
		t.Fatalf("C4-04 FAILED: relay port %d remained reachable after downgrade to monitor_only", relayPort)
	}
	if conn, derr := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", tunnelPort), 200*time.Millisecond); derr == nil {
		_ = conn.Close()
		t.Fatalf("C4-04 FAILED: tunnel port %d remained reachable after downgrade to monitor_only", tunnelPort)
	}

	// Verify unsampled relay billing bytes were preserved in checkpoint.
	raw, err := os.ReadFile(qPath)
	if err != nil {
		t.Fatalf("C4-04 FAILED: expected checkpoint containing drained relay bytes, read err=%v", err)
	}
	var ck control.TelemetryCheckpoint
	if err := json.Unmarshal(raw, &ck); err != nil {
		t.Fatal(err)
	}
	var gotUp, gotDown int64
	for _, it := range ck.Items {
		for _, fd := range it.Report.ForwardDeltas {
			if fd.RuleID == "downgrade-relay" && fd.Revision == 2 && fd.UserPackageID == 91 {
				gotUp += fd.UpBytes
				gotDown += fd.DownBytes
			}
		}
	}
	if ck.StagedReport != nil {
		for _, fd := range ck.StagedReport.ForwardDeltas {
			if fd.RuleID == "downgrade-relay" && fd.Revision == 2 && fd.UserPackageID == 91 {
				gotUp += fd.UpBytes
				gotDown += fd.DownBytes
			}
		}
	}
	if gotUp != int64(len(payload)) || gotDown != int64(len(payload)) {
		t.Fatalf("C4-04 FAILED: expected pre-downgrade relay bytes %d/%d preserved, got %d/%d", len(payload), len(payload), gotUp, gotDown)
	}

	// Re-promote back to full and confirm relay + tunnel can start listening again.
	rt.applyDynamicAck(context.Background(), control.RegisterAckInfo{
		Role:     protocol.RoleFull,
		XrayMode: xray.ModeDisabled,
	})
	if res := rt.fwdMgr.Sync(context.Background(), protocol.ForwardSyncPayload{
		Version:         2,
		PreferredEngine: "relay",
		Rules: []protocol.ForwardRule{{
			ID:         "downgrade-relay",
			Revision:   3,
			Protocol:   "tcp",
			ListenAddr: "127.0.0.1",
			ListenPort: relayPort,
			TargetHost: "127.0.0.1",
			TargetPort: echoPort,
			Enabled:    true,
		}},
	}); !res.OK {
		t.Fatalf("expected relay re-sync after re-promotion to succeed, got %+v", res)
	}
	if res := rt.tunnelMgr.Sync(context.Background(), protocol.TunnelSyncPayload{
		Version: 2,
		Servers: []protocol.TunnelServerSpec{{
			TunnelID:   "tun-down-1",
			ListenAddr: fmt.Sprintf("127.0.0.1:%d", tunnelPort),
			TokenHash:  strings.Repeat("a", 64),
			Enabled:    true,
		}},
	}); !res.OK {
		t.Fatalf("expected tunnel re-sync after re-promotion to succeed, got %+v", res)
	}
	if conn, derr := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", relayPort), time.Second); derr != nil {
		t.Fatalf("expected relay port reachable after re-promotion: %v", derr)
	} else {
		_ = conn.Close()
	}
	if conn, derr := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", tunnelPort), time.Second); derr != nil {
		t.Fatalf("expected tunnel port reachable after re-promotion: %v", derr)
	} else {
		_ = conn.Close()
	}
}

// R4-04: applyDynamicAck must converge embedded <-> external mode transitions,
// stopping the old runtime, switching Mode(), and resetting ConfigVersion to 0.
func TestDynamicAckSwitchesEmbeddedAndExternalModes(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.ServerID = 1
	cfg.Role = protocol.RoleFull
	cfg.XrayMode = xray.ModeEmbedded
	cfg.StatsQueuePath = filepath.Join(t.TempDir(), "checkpoint.json")
	rt := newAgentRuntime(cfg)
	defer rt.close()

	var (
		mu         sync.Mutex
		extRunning bool
		extStops   int
	)
	rt.xrayCtrl.External().RunCmd = func(_ context.Context, name string, args ...string) ([]byte, error) {
		mu.Lock()
		defer mu.Unlock()
		if name == "systemctl" && len(args) >= 1 {
			switch args[0] {
			case "is-active":
				if extRunning {
					return []byte("active\n"), nil
				}
				return []byte("inactive\n"), fmt.Errorf("inactive")
			case "stop":
				extRunning = false
				extStops++
				return []byte("ok"), nil
			}
		}
		return []byte("ok"), nil
	}

	cli, err := control.NewClient(control.ClientConfig{
		ServerID:        1,
		Token:           "t",
		Secret:          "s",
		Mode:            "ws",
		MasterURL:       "http://127.0.0.1:1",
		StatsQueuePath:  cfg.StatsQueuePath,
		ConfigVersionFn: rt.xrayCtrl.ConfigVersion,
	})
	if err != nil {
		t.Fatal(err)
	}
	rt.client = cli

	p := pickFreePort(t)
	embCfg := fmt.Sprintf(`{"log":{"loglevel":"none"},"inbounds":[{"tag":"vless-in","listen":"127.0.0.1","port":%d,"protocol":"vless","settings":{"decryption":"none","clients":[{"id":"11111111-1111-1111-1111-111111111111","email":"u@subseek"}]}}],"outbounds":[{"tag":"direct","protocol":"freedom"}]}`, p)
	if res := rt.xrayCtrl.SyncConfig(context.Background(), protocol.XrayConfigSyncPayload{
		Mode: "full", Version: 7, ConfigHash: "h7", FullConfig: json.RawMessage(embCfg),
	}); !res.OK || !rt.xrayCtrl.Embedded().IsRunning() {
		t.Fatalf("initial embedded sync failed: %+v", res)
	}
	cli.SetConfigVersion(7)

	// Switch embedded -> external via dynamic Ack.
	rt.applyDynamicAck(context.Background(), control.RegisterAckInfo{
		Role:     protocol.RoleFull,
		XrayMode: xray.ModeExternal,
	})
	if got := rt.xrayCtrl.Mode(); got != xray.ModeExternal {
		t.Fatalf("R4-04 FAILED: expected Mode()=external after dynamic Ack, got %q", got)
	}
	if rt.xrayCtrl.Embedded().IsRunning() {
		t.Fatalf("R4-04 FAILED: expected embedded runtime stopped after switch to external")
	}
	if rt.xrayCtrl.ConfigVersion() != 0 || cli.ConfigVersion() != 0 {
		t.Fatalf("R4-04 FAILED: expected ConfigVersion reset to 0 after switch, got ctrl=%d cli=%d", rt.xrayCtrl.ConfigVersion(), cli.ConfigVersion())
	}

	// Simulate external running at v9, then switch external -> embedded via dynamic Ack.
	mu.Lock()
	extRunning = true
	mu.Unlock()
	rt.xrayCtrl.SyncConfig(context.Background(), protocol.XrayConfigSyncPayload{
		Mode: "full", Version: 9, ConfigHash: "h9", FullConfig: json.RawMessage(embCfg),
	})
	rt.applyDynamicAck(context.Background(), control.RegisterAckInfo{
		Role:     protocol.RoleFull,
		XrayMode: xray.ModeEmbedded,
	})
	if got := rt.xrayCtrl.Mode(); got != xray.ModeEmbedded {
		t.Fatalf("R4-04 FAILED: expected Mode()=embedded after dynamic Ack, got %q", got)
	}
	mu.Lock()
	stops := extStops
	stillRun := extRunning
	mu.Unlock()
	if stops == 0 || stillRun {
		t.Fatalf("R4-04 FAILED: expected external runtime stopped on switch to embedded, stops=%d stillRun=%v", stops, stillRun)
	}
	if rt.xrayCtrl.ConfigVersion() != 0 {
		t.Fatalf("R4-04 FAILED: expected ConfigVersion reset to 0 after external->embedded, got %d", rt.xrayCtrl.ConfigVersion())
	}
}

// R4-02: Unified checkpoint byte budget (pendingItems + stagedReport + JSON overhead)
// must keep stats_queue.json strictly <= MaxPendingStatsBytes (4096) even when 120
// distinct email users are injected, and conserve 100% of bytes across ACK drain cycles.
func TestUnifiedCheckpointStrict4096BudgetWith120UsersAndConservation(t *testing.T) {
	dir := t.TempDir()
	qPath := filepath.Join(dir, "stats_queue.json")
	cfg := config.DefaultConfig()
	cfg.Role = protocol.RoleFull
	cfg.XrayMode = xray.ModeDisabled
	cfg.StatsQueuePath = qPath
	rt := newAgentRuntime(cfg)
	defer rt.close()

	newCli := func() *control.Client {
		c, err := control.NewClient(control.ClientConfig{
			ServerID:             1,
			Token:                "t",
			Secret:               "s",
			Mode:                 "ws",
			MasterURL:            "http://127.0.0.1:1",
			StatsQueuePath:       qPath,
			MaxPendingStats:      128,
			MaxPendingStatsBytes: 4096,
			MaxSingleReportBytes: 512,
		})
		if err != nil {
			t.Fatal(err)
		}
		return c
	}

	cli := newCli()
	rt.client = cli

	const userCount = 120
	for i := 0; i < userCount; i++ {
		rt.registry.AddUpForInbound(fmt.Sprintf("user-%03d@subseek.example", i), "vless-1x", 1)
	}
	_ = rt.collectAndEnqueueStatsWithClient(cli)

	raw, err := os.ReadFile(qPath)
	if err != nil {
		t.Fatalf("read checkpoint: %v", err)
	}
	if len(raw) > 4096 {
		t.Fatalf("R4-02 FAILED: stats_queue.json size=%d exceeded unified budget 4096", len(raw))
	}

	var sum int64
	seenUsers := make(map[string]int64)
	for round := 0; round < 40; round++ {
		curRaw, rerr := os.ReadFile(qPath)
		if rerr != nil {
			t.Fatal(rerr)
		}
		if len(curRaw) > 4096 {
			t.Fatalf("R4-02 FAILED: round %d stats_queue.json size=%d exceeded budget 4096", round, len(curRaw))
		}
		var ck control.TelemetryCheckpoint
		if err := json.Unmarshal(curRaw, &ck); err != nil {
			t.Fatal(err)
		}
		if len(ck.Items) == 0 && ck.StagedReport == nil {
			break
		}
		for _, it := range ck.Items {
			for _, u := range it.Report.UserDeltas {
				sum += u.UpBytes
				seenUsers[u.Email] += u.UpBytes
			}
		}
		ck.Items = nil
		nextRaw, _ := json.Marshal(ck)
		if err := os.WriteFile(qPath, nextRaw, 0o600); err != nil {
			t.Fatal(err)
		}
		cli = newCli()
		rt.client = cli
		_ = rt.collectAndEnqueueStatsWithClient(cli)
	}

	if sum != userCount || len(seenUsers) != userCount {
		t.Fatalf("R4-02 FAILED: byte conservation violated: sum=%d (want %d), uniqueUsers=%d (want %d)",
			sum, userCount, len(seenUsers), userCount)
	}
}
