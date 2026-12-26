package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"testing"

	"github.com/AoiTrace/subseek-agent/internal/config"
	"github.com/AoiTrace/subseek-agent/internal/control"
	"github.com/AoiTrace/subseek-agent/internal/protocol"
	"github.com/AoiTrace/subseek-agent/internal/xray"
	statscmd "github.com/xtls/xray-core/app/stats/command"
	"google.golang.org/grpc"
)

type round19ExtMultiUserStatsServer struct {
	statscmd.UnimplementedStatsServiceServer
	mu    sync.Mutex
	users map[string]int64
	inbs  map[string]int64
}

func (s *round19ExtMultiUserStatsServer) QueryStats(_ context.Context, req *statscmd.QueryStatsRequest) (*statscmd.QueryStatsResponse, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var stats []*statscmd.Stat
	if strings.HasPrefix(req.Pattern, "user>>>") {
		keys := make([]string, 0, len(s.users))
		for k := range s.users {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			if v := s.users[k]; v > 0 {
				stats = append(stats, &statscmd.Stat{
					Name:  "user>>>" + k + ">>>traffic>>>uplink",
					Value: v,
				})
			}
		}
	} else if strings.HasPrefix(req.Pattern, "inbound>>>") {
		keys := make([]string, 0, len(s.inbs))
		for k := range s.inbs {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			if v := s.inbs[k]; v > 0 {
				stats = append(stats, &statscmd.Stat{
					Name:  "inbound>>>" + k + ">>>traffic>>>uplink",
					Value: v,
				})
			}
		}
	}
	return &statscmd.QueryStatsResponse{Stat: stats}, nil
}

func newRound19ExtEnv(t *testing.T, qPath string, mock *round19ExtMultiUserStatsServer, getEpoch func() string) (*agentRuntime, *control.Client, string, func() *control.Client) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })

	srv := grpc.NewServer()
	statscmd.RegisterStatsServiceServer(srv, mock)
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(srv.Stop)

	return newRound19ExtEnvWithAddr(t, qPath, ln.Addr().String(), getEpoch)
}

func newRound19ExtEnvWithAddr(t *testing.T, qPath, apiAddr string, getEpoch func() string) (*agentRuntime, *control.Client, string, func() *control.Client) {
	t.Helper()
	cfg := config.DefaultConfig()
	cfg.Role = protocol.RoleFull
	cfg.XrayMode = xray.ModeExternal
	cfg.XrayAPIAddr = apiAddr
	cfg.StatsQueuePath = qPath
	cfg.StatsBaselinePath = ""
	rt := newAgentRuntime(cfg)
	t.Cleanup(rt.close)
	rt.xrayCtrl.External().InstanceEpochFn = func(context.Context) string {
		return getEpoch()
	}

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
	cli := newCli()
	rt.client = cli
	// Prime collector so NIC delta stays zero during deterministic assertions.
	rt.collector.Collect()
	return rt, cli, apiAddr, newCli
}

func readCheckpoint(t *testing.T, qPath string) (control.TelemetryCheckpoint, int) {
	t.Helper()
	raw, err := os.ReadFile(qPath)
	if err != nil {
		if os.IsNotExist(err) {
			return control.TelemetryCheckpoint{}, 0
		}
		t.Fatal(err)
	}
	var ck control.TelemetryCheckpoint
	if err := json.Unmarshal(raw, &ck); err != nil {
		t.Fatal(err)
	}
	return ck, len(raw)
}

func sumCheckpointUsers(ck control.TelemetryCheckpoint) int64 {
	var total int64
	for _, it := range ck.Items {
		if it.Report == nil {
			continue
		}
		for _, u := range it.Report.UserDeltas {
			total += u.UpBytes
		}
	}
	return total
}

func TestC1801_ExternalMultiBatchCrashRecoveryAndRestartNoDoubleBill(t *testing.T) {
	t.Run("A1c_and_A1b", func(t *testing.T) {
		const userCount = 120
		const perUser = int64(10)
		const wantTotal = int64(userCount) * perUser

		mock := &round19ExtMultiUserStatsServer{
			users: make(map[string]int64, userCount),
		}
		for i := 0; i < userCount; i++ {
			mock.users[fmt.Sprintf("user-%03d@subseek.example", i)] = perUser
		}
		qPath := filepath.Join(t.TempDir(), "stats_queue.json")
		rt, cli, apiAddr, newCli := newRound19ExtEnv(t, qPath, mock, func() string { return "111:10" })

		// Round 1 on empty queue MUST admit > 0 items (no A1c livelock with 120 standard emails @ 4096 B).
		_ = rt.collectAndEnqueueStatsWithClient(cli)
		if cli.PendingStatsCount() == 0 {
			t.Fatalf("C18-01(A1c) FAILED: round 1 left empty queue with PendingStatsCount()==0")
		}

		// Drain all batches with uDelta == 0 between rounds by ACKing items from stats_queue.json.
		var totalAcked int64
		gotByUser := make(map[string]int64, userCount)
		for round := 0; round < 120; round++ {
			ck, rawLen := readCheckpoint(t, qPath)
			// Before ExternalBaseline nears the anti-starvation threshold (4096 - 512 - 89 = 3495), disk checkpoint must stay <= 4096 B.
			if len(ck.ExternalBaseline) < 3495 && rawLen > 4096 {
				t.Fatalf("R19-01 FAILED: round %d checkpoint exceeded 4096 B (%d B, extBase=%d B)",
					round, rawLen, len(ck.ExternalBaseline))
			}
			if len(ck.Items) == 0 && ck.StagedReport == nil {
				break
			}
			for _, it := range ck.Items {
				if it.Report == nil {
					continue
				}
				for _, u := range it.Report.UserDeltas {
					gotByUser[u.Email] += u.UpBytes
					totalAcked += u.UpBytes
				}
			}
			ck.Items = nil
			nextRaw, err := json.Marshal(ck)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(qPath, nextRaw, 0o600); err != nil {
				t.Fatal(err)
			}
			cli = newCli()
			rt.client = cli
			_ = rt.collectAndEnqueueStatsWithClient(cli)
		}

		if totalAcked != wantTotal || len(gotByUser) != userCount {
			t.Fatalf("C18-01(A1c/A1b) FAILED: drain mismatch gotTotal=%d wantTotal=%d users=%d/%d",
				totalAcked, wantTotal, len(gotByUser), userCount)
		}

		// Ensure the last drain committed the complete disk external baseline, then simulate restart.
		rt2, cli2, _, _ := newRound19ExtEnvWithAddr(t, qPath, apiAddr, func() string { return "111:10" })
		if err := rt2.collectAndEnqueueStatsWithClient(cli2); err != nil {
			t.Fatalf("restart sample failed: %v", err)
		}
		ckAfter, _ := readCheckpoint(t, qPath)
		rebilled := sumCheckpointUsers(ckAfter)
		if ckAfter.StagedReport != nil {
			for _, u := range ckAfter.StagedReport.UserDeltas {
				rebilled += u.UpBytes
			}
		}
		if rebilled != 0 {
			t.Fatalf("C18-01(A1b) FAILED: restart double-billed %d B (total=%d, want=%d)",
				rebilled, totalAcked+rebilled, wantTotal)
		}

		// C19-01: After full 120-user drain and restart, +15 B new traffic MUST enqueue immediately.
		mock.mu.Lock()
		mock.users["user-000@subseek.example"] = perUser + 15
		mock.mu.Unlock()
		if err := rt2.collectAndEnqueueStatsWithClient(cli2); err != nil {
			t.Fatalf("post-drain +15B sample failed: %v", err)
		}
		ckNew, _ := readCheckpoint(t, qPath)
		if gotNew := sumCheckpointUsers(ckNew); gotNew != 15 {
			t.Fatalf("C19-01 FAILED: expected +15 B enqueued after 120-user drain, got %d B", gotNew)
		}
	})

	t.Run("A1a3_mid_drain_crash", func(t *testing.T) {
		const userCount = 120
		const perUser = int64(10)
		const wantTotal = int64(userCount)*perUser + 1

		mock := &round19ExtMultiUserStatsServer{
			users: make(map[string]int64, userCount),
		}
		for i := 0; i < userCount; i++ {
			mock.users[fmt.Sprintf("user-%03d@subseek.example", i)] = perUser
		}
		qPath := filepath.Join(t.TempDir(), "stats_queue.json")
		rt, cli, apiAddr, newCli := newRound19ExtEnv(t, qPath, mock, func() string { return "111:10" })

		// Round 1: partial enqueue under 4096 B budget.
		_ = rt.collectAndEnqueueStatsWithClient(cli)
		ck1, _ := readCheckpoint(t, qPath)
		if len(ck1.Items) == 0 {
			t.Fatalf("C18-01(A1a3) FAILED: round 1 admitted 0 items")
		}

		// ACK ONLY the first item, record its bytes, and bump user-000 by +1 B.
		var ackedBeforeCrash int64
		if ck1.Items[0].Report != nil {
			for _, u := range ck1.Items[0].Report.UserDeltas {
				ackedBeforeCrash += u.UpBytes
			}
		}
		ck1.Items = ck1.Items[1:]
		rawAfterAck1, err := json.Marshal(ck1)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(qPath, rawAfterAck1, 0o600); err != nil {
			t.Fatal(err)
		}

		mock.mu.Lock()
		mock.users["user-000@subseek.example"] = perUser + 1
		mock.mu.Unlock()

		cli = newCli()
		rt.client = cli
		_ = rt.collectAndEnqueueStatsWithClient(cli)

		// Simulate kill -9: discard in-memory rt & cli completely and restart strictly from disk qPath.
		rt.close()
		rt2, cli2, _, newCli2 := newRound19ExtEnvWithAddr(t, qPath, apiAddr, func() string { return "111:10" })

		var drainedAfterCrash int64
		for round := 0; round < 120; round++ {
			if round > 0 || (cli2.PendingStatsCount() == 0) {
				_ = rt2.collectAndEnqueueStatsWithClient(cli2)
			}
			ck, _ := readCheckpoint(t, qPath)
			if len(ck.Items) == 0 && ck.StagedReport == nil {
				break
			}
			for _, it := range ck.Items {
				if it.Report == nil {
					continue
				}
				for _, u := range it.Report.UserDeltas {
					drainedAfterCrash += u.UpBytes
				}
			}
			ck.Items = nil
			nextRaw, err := json.Marshal(ck)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(qPath, nextRaw, 0o600); err != nil {
				t.Fatal(err)
			}
			cli2 = newCli2()
			rt2.client = cli2
		}

		if got := ackedBeforeCrash + drainedAfterCrash; got != wantTotal {
			t.Fatalf("C18-01(A1a3) FAILED: crash recovery total=%d, want=%d (before=%d after=%d)",
				got, wantTotal, ackedBeforeCrash, drainedAfterCrash)
		}
	})

	t.Run("A1b_raw_key_coalesced_with_inbound_tag", func(t *testing.T) {
		prev := xray.CounterBaseline{
			Users:         map[string][2]int64{"alice@s": {100, 0}},
			InstanceEpoch: "111:10",
		}
		next := xray.CounterBaseline{
			Users: map[string][2]int64{
				"alice@s": {150, 0},
				"bob@s":   {200, 0},
			},
			InstanceEpoch: "111:10",
		}
		// rem holds alice@s with sole coalesced InboundTag "vless-in".
		rem := &protocol.StatsReportPayload{
			UserDeltas: []protocol.UserTrafficDelta{
				{Email: "alice@s", InboundTag: "vless-in", UpBytes: 50},
			},
		}
		safe := buildSafeExternalBaseline(prev, next, rem, rem, true)
		if got := safe.Users["alice@s"][0]; got != 100 {
			t.Fatalf("C18-01(A1b rawK) FAILED: expected rejected alice@s rolled back to prev=100, got %d", got)
		}
		if got := safe.Users["bob@s"][0]; got != 200 {
			t.Fatalf("expected accepted bob@s advanced to 200, got %d", got)
		}

		// Also verify unaccepted new key with no prev entry does NOT write [0,0] garbage.
		prevEmpty := xray.CounterBaseline{InstanceEpoch: "111:10"}
		safeEmpty := buildSafeExternalBaseline(prevEmpty, next, rem, rem, true)
		if v, exists := safeEmpty.Users["alice@s"]; exists {
			t.Fatalf("C18-01 FAILED: expected unaccepted new key alice@s omitted instead of writing %v", v)
		}
	})
}

func TestR1802_ExternalStopExitZeroStillActiveFailsClosed(t *testing.T) {
	cases := []struct {
		name     string
		stopErr  error
		pkillErr error
	}{
		{name: "systemctl_stop_exit0_still_active", stopErr: nil, pkillErr: nil},
		{name: "systemctl_fail_pkill_exit0_still_active", stopErr: fmt.Errorf("exit status 1"), pkillErr: nil},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := config.DefaultConfig()
			cfg.ServerID = 1
			cfg.Role = protocol.RoleFull
			cfg.XrayMode = xray.ModeExternal
			cfg.XrayBinary = "/usr/local/bin/xray"
			cfg.StatsQueuePath = filepath.Join(t.TempDir(), "stats_queue.json")
			rt := newAgentRuntime(cfg)
			defer rt.close()

			rt.xrayCtrl.External().RunCmd = func(_ context.Context, name string, args ...string) ([]byte, error) {
				if name == "systemctl" && len(args) >= 1 {
					switch args[0] {
					case "stop":
						return []byte(""), tc.stopErr
					case "is-active":
						return []byte("active\n"), nil
					}
				}
				if name == "pkill" {
					return []byte(""), tc.pkillErr
				}
				return []byte("ok"), nil
			}

			if err := rt.xrayCtrl.External().Stop(context.Background()); err == nil {
				t.Fatalf("R18-02 FAILED (%s): ExternalManager.Stop returned nil while service stayed active", tc.name)
			}
			if changed, err := rt.xrayCtrl.ConvergeMode(context.Background(), xray.ModeDisabled); err == nil || changed {
				t.Fatalf("R18-02/R20-01 FAILED (%s): ConvergeMode(disabled) returned changed=%v err=%v while service stayed active", tc.name, changed, err)
			}
			if got := rt.xrayCtrl.Mode(); got != xray.ModeExternal {
				t.Fatalf("R18-02 FAILED (%s): Controller.Mode() changed to %q while service stayed active", tc.name, got)
			}
		})
	}
}
