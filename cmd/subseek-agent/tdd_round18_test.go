package main

import (
	"context"
	"encoding/binary"
	"encoding/hex"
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
	"github.com/AoiTrace/subseek-agent/internal/forward"
	"github.com/AoiTrace/subseek-agent/internal/protocol"
	"github.com/AoiTrace/subseek-agent/internal/xray"
)

func sendRawVLESSv0Bytes(t *testing.T, vlessAddr, userUUID string, targetPort int, payload []byte) {
	t.Helper()
	uuidHex := strings.ReplaceAll(userUUID, "-", "")
	uid, err := hex.DecodeString(uuidHex)
	if err != nil || len(uid) != 16 {
		t.Fatalf("invalid uuid %q: %v", userUUID, err)
	}
	conn, err := net.DialTimeout("tcp", vlessAddr, 3*time.Second)
	if err != nil {
		t.Fatalf("dial vless %s: %v", vlessAddr, err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))

	hdr := make([]byte, 0, 26+len(payload))
	hdr = append(hdr, 0x00) // VLESS version 0
	hdr = append(hdr, uid...)
	hdr = append(hdr, 0x00) // addons length
	hdr = append(hdr, 0x01) // TCP
	var portBuf [2]byte
	binary.BigEndian.PutUint16(portBuf[:], uint16(targetPort))
	hdr = append(hdr, portBuf[:]...)
	hdr = append(hdr, 0x01, 127, 0, 0, 1) // IPv4 127.0.0.1
	hdr = append(hdr, payload...)

	if _, err := conn.Write(hdr); err != nil {
		t.Fatalf("write vless frame: %v", err)
	}
	var ack [1]byte
	if _, err := io.ReadFull(conn, ack[:]); err != nil {
		t.Fatalf("read sink ack: %v", err)
	}
}

// T5-01: With a REAL running embedded Xray instance (emb.IsRunning()==true),
// 120 active users, MaxPendingStatsBytes=4096, and MaxSingleReportBytes=512,
// the very first sample into an empty queue MUST immediately enqueue batched
// reports (PendingStatsCount() > 0, stats_queue.json <= 4096 B) and conserve
// 100% of bytes across ACK drain cycles without CanCommitAll livelock.
func TestT501_RealEmbeddedRunning4096Budget120UsersAdvancesInBatches(t *testing.T) {
	sinkLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer sinkLn.Close()
	sinkPort := sinkLn.Addr().(*net.TCPAddr).Port

	const payloadSize = 16
	go func() {
		for {
			c, aerr := sinkLn.Accept()
			if aerr != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				buf := make([]byte, payloadSize)
				if _, rerr := io.ReadFull(conn, buf); rerr != nil {
					return
				}
				_, _ = conn.Write([]byte{0x42})
			}(c)
		}
	}()

	const userCount = 120
	clients := make([]string, 0, userCount)
	uuids := make([]string, userCount)
	emails := make([]string, userCount)
	for i := 0; i < userCount; i++ {
		uuids[i] = fmt.Sprintf("11111111-1111-1111-1111-%012d", i+1)
		emails[i] = fmt.Sprintf("user-%03d@subseek.example", i)
		clients = append(clients, fmt.Sprintf(`{"id":"%s","email":"%s","level":0}`, uuids[i], emails[i]))
	}

	vlessPort := pickFreePort(t)
	serverCfg := fmt.Sprintf(`{
		"log": {"loglevel": "none"},
		"stats": {},
		"policy": {
			"levels": {
				"0": {
					"statsUserUplink": true,
					"statsUserDownlink": true,
					"statsUserOnline": false
				}
			},
			"system": {
				"statsInboundUplink": true,
				"statsInboundDownlink": true
			}
		},
		"inbounds": [{
			"tag": "vless-in",
			"listen": "127.0.0.1",
			"port": %d,
			"protocol": "vless",
			"settings": {
				"decryption": "none",
				"clients": [%s]
			}
		}],
		"outbounds": [{
			"tag": "direct",
			"protocol": "freedom",
			"settings": {"finalRules": [{"action": "allow", "ip": ["127.0.0.1/32"]}]}
		}]
	}`, vlessPort, strings.Join(clients, ","))

	qPath := filepath.Join(t.TempDir(), "stats_queue.json")
	cfg := config.DefaultConfig()
	cfg.Role = protocol.RoleFull
	cfg.XrayMode = xray.ModeEmbedded
	cfg.StatsQueuePath = qPath
	cfg.StatsBaselinePath = ""
	rt := newAgentRuntime(cfg)
	defer rt.close()

	newCli := func() *control.Client {
		c, cerr := control.NewClient(control.ClientConfig{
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
		if cerr != nil {
			t.Fatal(cerr)
		}
		return c
	}

	res := rt.xrayCtrl.SyncConfig(context.Background(), protocol.XrayConfigSyncPayload{
		Mode:       "full",
		Version:    1,
		ConfigHash: "h-t501",
		FullConfig: json.RawMessage(serverCfg),
	})
	if !res.OK || !rt.xrayCtrl.Embedded().IsRunning() {
		t.Fatalf("start real embedded xray failed: %+v", res)
	}

	vlessAddr := fmt.Sprintf("127.0.0.1:%d", vlessPort)
	payload := []byte(strings.Repeat("B", payloadSize))
	for i := 0; i < userCount; i++ {
		sendRawVLESSv0Bytes(t, vlessAddr, uuids[i], sinkPort, payload)
	}

	// Wait until real embedded stats.Manager reflects all 120 users.
	deadline := time.Now().Add(5 * time.Second)
	var wantTotal int64
	wantByUser := make(map[string]int64, userCount)
	for time.Now().Before(deadline) {
		uStats, _, _ := rt.xrayCtrl.Embedded().ReadAllStats(false)
		ready := true
		var total int64
		for _, em := range emails {
			v := uStats[em][0]
			if v < payloadSize {
				ready = false
				break
			}
			total += v
		}
		if ready {
			wantTotal = total
			for _, em := range emails {
				wantByUser[em] = uStats[em][0]
			}
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if wantTotal < userCount*payloadSize {
		t.Fatalf("embedded xray stats did not observe all 120 users: wantTotal=%d", wantTotal)
	}

	cli := newCli()
	rt.client = cli
	// Prime collector so NIC delta doesn't dominate test budget.
	rt.collector.Collect()

	// Round 1 MUST immediately enqueue into the empty queue (no CanCommitAll livelock!).
	_ = rt.collectAndEnqueueStatsWithClient(cli)
	if cli.PendingStatsCount() == 0 {
		t.Fatalf("T5-01 FAILED: round 1 left empty queue with PendingStatsCount()==0 (CanCommitAll livelock)")
	}
	raw, err := os.ReadFile(qPath)
	if err != nil {
		t.Fatalf("T5-01 FAILED: stats_queue.json not written on round 1: %v", err)
	}
	if len(raw) > 4096 {
		t.Fatalf("T5-01 FAILED: round 1 stats_queue.json size=%d exceeded 4096", len(raw))
	}

	gotByUser := make(map[string]int64, userCount)
	var gotTotal int64
	for round := 0; round < 60; round++ {
		curRaw, rerr := os.ReadFile(qPath)
		if rerr != nil {
			t.Fatal(rerr)
		}
		if len(curRaw) > 4096 {
			t.Fatalf("T5-01 FAILED: round %d stats_queue.json size=%d exceeded 4096", round, len(curRaw))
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
				gotByUser[u.Email] += u.UpBytes
				gotTotal += u.UpBytes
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

	if gotTotal != wantTotal || len(gotByUser) != userCount {
		t.Fatalf("T5-01 FAILED: byte conservation mismatch: gotTotal=%d wantTotal=%d uniqueUsers=%d/%d",
			gotTotal, wantTotal, len(gotByUser), userCount)
	}
	for em, want := range wantByUser {
		if gotByUser[em] != want {
			t.Fatalf("T5-01 FAILED: user %s mismatch: got=%d want=%d", em, gotByUser[em], want)
		}
	}
}

// T5-01 (oversized entry): When queue is empty and a single user record cannot
// fit inside MaxPendingStatsBytes even after IP slimming, collectAndEnqueueStatsWithClient
// MUST return a non-nil error rather than swallowing it silently.
func TestT501_OversizedSingleEntryOnEmptyQueueReturnsError(t *testing.T) {
	qPath := filepath.Join(t.TempDir(), "stats_queue.json")
	cfg := config.DefaultConfig()
	cfg.Role = protocol.RoleFull
	cfg.XrayMode = xray.ModeDisabled
	cfg.StatsQueuePath = qPath
	rt := newAgentRuntime(cfg)
	defer rt.close()

	cli, err := control.NewClient(control.ClientConfig{
		ServerID:             1,
		Token:                "t",
		Secret:               "s",
		Mode:                 "ws",
		MasterURL:            "http://127.0.0.1:1",
		StatsQueuePath:       qPath,
		MaxPendingStats:      8,
		MaxPendingStatsBytes: 128,
		MaxSingleReportBytes: 128,
	})
	if err != nil {
		t.Fatal(err)
	}
	rt.client = cli
	rt.registry.AddUpForInbound(strings.Repeat("long-user-", 20)+"@subseek.example", "vless-in", 500)

	if err := rt.collectAndEnqueueStatsWithClient(cli); err == nil {
		t.Fatalf("T5-01 FAILED: expected non-nil error for oversized single entry on empty queue, got nil")
	}
}

// T5-05: When demotion to monitor_only/disabled fails to stop a running external
// Xray process, Controller MUST keep Mode()=external (not falsely report disabled),
// new Xray commands MUST be blocked by role guard, subsequent demotions MUST retry
// Stop(), and recovery MUST converge to disabled.
func TestT505_DemotionExternalStopFailureRetainsResponsibilityAndRetries(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.ServerID = 1
	cfg.Role = protocol.RoleFull
	cfg.XrayMode = xray.ModeExternal
	cfg.XrayBinary = "/usr/local/bin/xray"
	cfg.StatsQueuePath = filepath.Join(t.TempDir(), "stats_queue.json")
	rt := newAgentRuntime(cfg)
	defer rt.close()

	var (
		mu            sync.Mutex
		extRunning    = true
		failStop      = true
		stopAttempts  int
		pkillAttempts int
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
				stopAttempts++
				if failStop {
					return []byte("Failed to stop xray.service: Access denied"), fmt.Errorf("exit status 1")
				}
				extRunning = false
				return []byte("ok"), nil
			}
		}
		if name == "pkill" {
			pkillAttempts++
			if failStop {
				return []byte("pkill: Operation not permitted"), fmt.Errorf("exit status 1")
			}
			extRunning = false
			return []byte("ok"), nil
		}
		return []byte("ok"), nil
	}

	cli, err := control.NewClient(control.ClientConfig{
		ServerID:       1,
		Token:          "t",
		Secret:         "s",
		Mode:           "ws",
		MasterURL:      "http://127.0.0.1:1",
		StatsQueuePath: cfg.StatsQueuePath,
	})
	if err != nil {
		t.Fatal(err)
	}
	cli.SetConfigVersion(77)
	rt.client = cli

	// 1st demotion: stop fails -> MUST stay external, report running=true, and keep ConfigVersion==77.
	rt.applyDynamicAck(context.Background(), control.RegisterAckInfo{
		Role:     protocol.RoleMonitorOnly,
		XrayMode: xray.ModeDisabled,
	})
	if got := cli.ConfigVersion(); got != 77 {
		t.Fatalf("R20-01/M24 FAILED: 1st failed demotion cleared ConfigVersion to %d, want 77", got)
	}
	if got := rt.xrayCtrl.Mode(); got != xray.ModeExternal {
		t.Fatalf("T5-05 FAILED: 1st demotion falsely changed Mode() to %q while external xray still running", got)
	}
	if mode, running, _, _ := rt.xrayCtrl.Status(context.Background()); mode != xray.ModeExternal || !running {
		t.Fatalf("T5-05 FAILED: expected honest status (external, true), got (%q, %v)", mode, running)
	}
	mu.Lock()
	s1, p1 := stopAttempts, pkillAttempts
	mu.Unlock()
	if s1 != 1 || p1 != 1 {
		t.Fatalf("T5-05 FAILED: expected stopAttempts=1 pkillAttempts=1, got %d/%d", s1, p1)
	}

	// Role guard MUST still block new xray.config.sync while demotion cleanup is pending.
	syncEnv, _ := protocol.NewEnvelope("sync-denied", protocol.TypeXrayConfigSync, 1, 1, "", protocol.XrayConfigSyncPayload{
		Mode: "full", Version: 1, FullConfig: json.RawMessage(`{}`),
	})
	rep, err := rt.handleCommand(context.Background(), syncEnv)
	if err != nil || rep == nil {
		t.Fatalf("handleCommand failed: err=%v rep=%+v", err, rep)
	}
	syncRes, _ := protocol.DecodePayload[protocol.XrayConfigSyncResultPayload](*rep)
	if syncRes.OK || syncRes.Error == "" {
		t.Fatalf("T5-05 FAILED: expected xray.config.sync denied by role guard during pending cleanup, got %+v", syncRes)
	}

	// 2nd demotion: MUST retry Stop() because Mode() remained external.
	rt.applyDynamicAck(context.Background(), control.RegisterAckInfo{
		Role:     protocol.RoleMonitorOnly,
		XrayMode: xray.ModeDisabled,
	})
	mu.Lock()
	s2, p2 := stopAttempts, pkillAttempts
	mu.Unlock()
	if s2 != 2 || p2 != 2 || rt.xrayCtrl.Mode() != xray.ModeExternal {
		t.Fatalf("T5-05 FAILED: expected retry on 2nd demotion (stop=2 pkill=2 mode=external), got stop=%d pkill=%d mode=%s",
			s2, p2, rt.xrayCtrl.Mode())
	}
	if got := cli.ConfigVersion(); got != 77 {
		t.Fatalf("R20-01/M24 FAILED: 2nd failed demotion cleared ConfigVersion to %d, want 77", got)
	}

	// Lift fault and trigger 3rd demotion -> MUST stop, converge to disabled, and clear ConfigVersion to 0.
	mu.Lock()
	failStop = false
	mu.Unlock()
	rt.applyDynamicAck(context.Background(), control.RegisterAckInfo{
		Role:     protocol.RoleMonitorOnly,
		XrayMode: xray.ModeDisabled,
	})
	if got := rt.xrayCtrl.Mode(); got != xray.ModeDisabled {
		t.Fatalf("T5-05 FAILED: expected Mode()=disabled after fault cleared, got %q", got)
	}
	if mode, running, _, _ := rt.xrayCtrl.Status(context.Background()); mode != xray.ModeDisabled || running {
		t.Fatalf("T5-05 FAILED: expected status (disabled, false) after recovery, got (%q, %v)", mode, running)
	}
	if got := cli.ConfigVersion(); got != 0 {
		t.Fatalf("T5-05 FAILED: expected ConfigVersion cleared to 0 after successful disable, got %d", got)
	}
}

// M21 regression: When demotion cleanup fails for both external Xray and nftables
// forwarding, the next stats collection tick MUST automatically retry and complete
// cleanup without requiring another applyDynamicAck call.
func TestR22_StatsTickRetriesPendingDemotionCleanup(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.ServerID = 1
	cfg.Role = protocol.RoleFull
	cfg.XrayMode = xray.ModeExternal
	cfg.XrayBinary = "/usr/local/bin/xray"
	cfg.StatsQueuePath = filepath.Join(t.TempDir(), "stats_queue.json")
	rt := newAgentRuntime(cfg)
	defer rt.close()

	var (
		mu            sync.Mutex
		extRunning    = true
		failStop      = true
		failNFTDelete = true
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
				if failStop {
					return []byte("stop denied"), fmt.Errorf("exit status 1")
				}
				extRunning = false
				return []byte("ok"), nil
			}
		}
		if name == "pkill" {
			if failStop {
				return []byte("pkill denied"), fmt.Errorf("exit status 1")
			}
			extRunning = false
			return []byte("ok"), nil
		}
		return []byte("ok"), nil
	}
	rt.fwdMgr.NFT.RunCmd = func(_ context.Context, _ []byte, name string, args ...string) ([]byte, error) {
		mu.Lock()
		defer mu.Unlock()
		if name == "nft" && len(args) >= 1 && args[0] == "delete" && failNFTDelete {
			return []byte("delete denied"), fmt.Errorf("exit status 1")
		}
		return []byte("ok"), nil
	}
	syncRes := rt.fwdMgr.Sync(context.Background(), protocol.ForwardSyncPayload{
		Engine: forward.EngineNFTables,
		Rules: []protocol.ForwardRule{{
			ID:         "r1",
			Enabled:    true,
			Protocol:   "tcp",
			ListenPort: 10000,
			TargetHost: "127.0.0.1",
			TargetPort: 20000,
		}},
	})
	if !syncRes.OK || rt.fwdMgr.ActiveEngine() != forward.EngineNFTables {
		t.Fatalf("setup nftables sync failed: %+v active=%q", syncRes, rt.fwdMgr.ActiveEngine())
	}

	cli, err := control.NewClient(control.ClientConfig{
		ServerID:       1,
		Token:          "t",
		Secret:         "s",
		Mode:           "ws",
		MasterURL:      "http://127.0.0.1:1",
		StatsQueuePath: cfg.StatsQueuePath,
	})
	if err != nil {
		t.Fatal(err)
	}
	cli.SetConfigVersion(77)
	rt.client = cli

	// Demotion fails for both external xray and nftables.
	rt.applyDynamicAck(context.Background(), control.RegisterAckInfo{
		Role:     protocol.RoleMonitorOnly,
		XrayMode: xray.ModeDisabled,
	})
	if rt.xrayCtrl.Mode() != xray.ModeExternal || rt.fwdMgr.ActiveEngine() != forward.EngineNFTables || cli.ConfigVersion() != 77 {
		t.Fatalf("expected failed demotion to retain state, got mode=%q fwd=%q cfgVer=%d",
			rt.xrayCtrl.Mode(), rt.fwdMgr.ActiveEngine(), cli.ConfigVersion())
	}

	// Lift faults and run stats tick directly (no second applyDynamicAck).
	mu.Lock()
	failStop = false
	failNFTDelete = false
	mu.Unlock()
	_ = rt.collectAndEnqueueStatsWithClient(cli)

	if rt.xrayCtrl.Mode() != xray.ModeDisabled || rt.fwdMgr.ActiveEngine() != "" || cli.ConfigVersion() != 0 {
		t.Fatalf("M21 FAILED: stats tick did not retry pending demotion cleanup: mode=%q fwd=%q cfgVer=%d",
			rt.xrayCtrl.Mode(), rt.fwdMgr.ActiveEngine(), cli.ConfigVersion())
	}
}
