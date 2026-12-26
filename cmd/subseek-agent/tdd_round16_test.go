package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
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

type round16ExtStatsServer struct {
	statscmd.UnimplementedStatsServiceServer
	mu     sync.Mutex
	userUp int64
	inbUp  int64
}

func (s *round16ExtStatsServer) QueryStats(_ context.Context, req *statscmd.QueryStatsRequest) (*statscmd.QueryStatsResponse, error) {
	s.mu.Lock()
	uUp := s.userUp
	iUp := s.inbUp
	s.mu.Unlock()
	if strings.HasPrefix(req.Pattern, "user>>>") && uUp > 0 {
		return &statscmd.QueryStatsResponse{
			Stat: []*statscmd.Stat{{Name: "user>>>alice@subseek>>>traffic>>>uplink", Value: uUp}},
		}, nil
	}
	if strings.HasPrefix(req.Pattern, "inbound>>>") && iUp > 0 {
		return &statscmd.QueryStatsResponse{
			Stat: []*statscmd.Stat{{Name: "inbound>>>vless-in>>>traffic>>>uplink", Value: iUp}},
		}, nil
	}
	return &statscmd.QueryStatsResponse{}, nil
}

func (s *round16ExtStatsServer) set(userUp, inbUp int64) {
	s.mu.Lock()
	s.userUp = userUp
	s.inbUp = inbUp
	s.mu.Unlock()
}

func newRound16ExtEnv(t *testing.T) (*agentRuntime, *control.Client, *round16ExtStatsServer, func(string), string, func() *control.Client) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })

	mock := &round16ExtStatsServer{}
	srv := grpc.NewServer()
	statscmd.RegisterStatsServiceServer(srv, mock)
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(srv.Stop)

	var (
		epMu  sync.Mutex
		epoch = "111:10"
	)
	setEpoch := func(ep string) {
		epMu.Lock()
		epoch = ep
		epMu.Unlock()
	}

	qPath := filepath.Join(t.TempDir(), "stats_queue.json")
	cfg := config.DefaultConfig()
	cfg.Role = protocol.RoleFull
	cfg.XrayMode = xray.ModeExternal
	cfg.XrayAPIAddr = ln.Addr().String()
	cfg.StatsQueuePath = qPath
	cfg.StatsBaselinePath = ""
	rt := newAgentRuntime(cfg)
	t.Cleanup(rt.close)
	rt.xrayCtrl.External().InstanceEpochFn = func(context.Context) string {
		epMu.Lock()
		defer epMu.Unlock()
		return epoch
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
	return rt, cli, mock, setEpoch, qPath, newCli
}

// prefillCheckpointNearFull populates qPath with filler items so CheckpointFull()
// stays false while adding a new Xray report/baseline exceeds the 4096 B budget.
func prefillCheckpointNearFull(t *testing.T, qPath string, newCli func() *control.Client, targetBytes int, extBase xray.CounterBaseline, includeExtBase bool) *control.Client {
	t.Helper()
	var ck control.TelemetryCheckpoint
	if includeExtBase {
		ck.ExternalBaseline = xray.EncodeCounterBaseline(extBase)
	}
	for i := 0; i < 64; i++ {
		pad := strings.Repeat("x", 120)
		item := control.QueuedStatsItem{
			Report: &protocol.StatsReportPayload{
				ReportID: fmt.Sprintf("fill-%02d", i),
				UserDeltas: []protocol.UserTrafficDelta{{
					Email: fmt.Sprintf("filler-%02d-%s@subseek", i, pad[:20]),
				}},
			},
			EverSent: true,
			Frozen:   true,
		}
		ck.Items = append(ck.Items, item)
		raw, err := json.Marshal(ck)
		if err != nil {
			t.Fatal(err)
		}
		if len(raw) >= targetBytes {
			// Adjust last filler email length to hit targetBytes..4020 range cleanly.
			ck.Items = ck.Items[:len(ck.Items)-1]
			baseRaw, _ := json.Marshal(ck)
			rem := targetBytes - len(baseRaw)
			if rem > 160 {
				padLen := rem - 155
				if padLen < 1 {
					padLen = 1
				}
				ck.Items = append(ck.Items, control.QueuedStatsItem{
					Report: &protocol.StatsReportPayload{
						ReportID: "fill-tail",
						UserDeltas: []protocol.UserTrafficDelta{{
							Email: fmt.Sprintf("tail-%s@s", strings.Repeat("z", padLen)),
						}},
					},
					EverSent: true,
					Frozen:   true,
				})
			}
			break
		}
	}
	raw, err := json.Marshal(ck)
	if err != nil {
		t.Fatal(err)
	}
	if len(raw) >= 4096 {
		t.Fatalf("prefill exceeded 4096: %d", len(raw))
	}
	if err := os.WriteFile(qPath, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	cli := newCli()
	if cli.CheckpointFull() {
		t.Fatalf("expected CheckpointFull()==false after prefill size=%d", len(raw))
	}
	return cli
}

func drainFillerAndSumAlice(t *testing.T, qPath string, newCli func() *control.Client) (userUp int64, inbUp int64, cli *control.Client) {
	t.Helper()
	raw, err := os.ReadFile(qPath)
	if err != nil {
		t.Fatal(err)
	}
	var ck control.TelemetryCheckpoint
	if err := json.Unmarshal(raw, &ck); err != nil {
		t.Fatal(err)
	}
	for _, it := range ck.Items {
		for _, u := range it.Report.UserDeltas {
			if u.Email == "alice@subseek" {
				userUp += u.UpBytes
			}
		}
		for _, inb := range it.Report.InboundDeltas {
			if inb.Tag == "vless-in" {
				inbUp += inb.UpBytes
			}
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
	return userUp, inbUp, newCli()
}

// P2-A: Repeated !CanCommitAll backpressure ticks while CheckpointFull()==false must
// never push non-destructive external Xray deltas into pendingInboundDeltas or registry.
func TestRound16_BackpressureDoesNotMultiplyNonDestructiveInboundDeltas(t *testing.T) {
	rt, cli, mock, _, qPath, newCli := newRound16ExtEnv(t)
	mock.set(1000, 1000)

	// Prefill so CheckpointFull()==false (~3960/4096 B) but adding Alice+vless-in+extBase triggers !CanCommitAll.
	cli = prefillCheckpointNearFull(t, qPath, newCli, 3960, xray.CounterBaseline{}, false)
	rt.client = cli

	// Trigger 4 backpressure retries while external counter stays 1000 B.
	for i := 0; i < 4; i++ {
		if cli.CheckpointFull() {
			t.Fatalf("round %d: expected CheckpointFull()==false", i)
		}
		_ = rt.collectAndEnqueueStatsWithClient(cli)
	}

	// Drain filler items and sample once more.
	u1, i1, cli := drainFillerAndSumAlice(t, qPath, newCli)
	rt.client = cli
	if err := rt.collectAndEnqueueStatsWithClient(cli); err != nil {
		t.Fatalf("post-drain sample failed: %v", err)
	}
	u2, i2, _ := drainFillerAndSumAlice(t, qPath, newCli)

	totalUser := u1 + u2
	totalInb := i1 + i2
	if totalInb != 1000 {
		t.Fatalf("P2-A FAILED: expected InboundDeltas == 1000, got %d (pre=%d post=%d)", totalInb, i1, i2)
	}
	if totalUser != 1000 {
		t.Fatalf("P2-A FAILED: expected UserDeltas == 1000, got %d (pre=%d post=%d)", totalUser, u1, u2)
	}
}

// P2-B: Across external Xray restart ("111:10" -> "222:99") during backpressure,
// Alice bytes must be strictly conserved additively (1000 + 600 = 1600, never max=1000).
func TestRound16_BackpressureAcrossExternalEpochRestartConservesAllUserBytes(t *testing.T) {
	t.Run("out-of-band-restart-during-backpressure", func(t *testing.T) {
		rt, cli, mock, setEpoch, qPath, newCli := newRound16ExtEnv(t)

		// Establish clean baseline at epoch "111:10" with 0 B.
		setEpoch("111:10")
		mock.set(0, 0)
		if err := rt.collectAndEnqueueStatsWithClient(cli); err != nil {
			t.Fatalf("baseline sample failed: %v", err)
		}

		// Prefill checkpoint near full (~3960/4096 B) keeping epoch "111:10" baseline.
		cli = prefillCheckpointNearFull(t, qPath, newCli, 3960, rt.extBaseline.Snapshot(), true)
		rt.client = cli

		// Old generation produces 1000 B under !CanCommitAll backpressure.
		mock.set(1000, 1000)
		_ = rt.collectAndEnqueueStatsWithClient(cli)

		// External Xray restarts out-of-band to "222:99" and produces 600 B.
		setEpoch("222:99")
		mock.set(600, 600)

		// Drain queue and sample again.
		u1, i1, cli := drainFillerAndSumAlice(t, qPath, newCli)
		rt.client = cli
		if err := rt.collectAndEnqueueStatsWithClient(cli); err != nil {
			t.Fatalf("post-drain sample failed: %v", err)
		}
		u2, i2, _ := drainFillerAndSumAlice(t, qPath, newCli)

		if got := u1 + u2; got != 1600 {
			t.Fatalf("P2-B FAILED: expected Alice UserDeltas == 1600 (1000+600), got %d (pre=%d post=%d)", got, u1, u2)
		}
		if got := i1 + i2; got != 1600 {
			t.Fatalf("P2-B FAILED: expected InboundDeltas == 1600 (1000+600), got %d (pre=%d post=%d)", got, i1, i2)
		}
	})

	t.Run("drain-before-stop-under-full-budget", func(t *testing.T) {
		rt, cli, mock, setEpoch, qPath, newCli := newRound16ExtEnv(t)

		setEpoch("111:10")
		mock.set(0, 0)
		if err := rt.collectAndEnqueueStatsWithClient(cli); err != nil {
			t.Fatalf("baseline sample failed: %v", err)
		}

		// Prefill checkpoint near full so drainSources=true cannot fit 1000 B and gets remainder.
		cli = prefillCheckpointNearFull(t, qPath, newCli, 3960, rt.extBaseline.Snapshot(), true)
		rt.client = cli

		// Old generation produces 1000 B and runtime stops via drainBeforeRuntimeStop().
		mock.set(1000, 1000)
		rt.drainBeforeRuntimeStop()

		// New generation starts at "222:99" with 600 B.
		setEpoch("222:99")
		mock.set(600, 600)

		// Drain queue and sample again.
		u1, i1, cli := drainFillerAndSumAlice(t, qPath, newCli)
		rt.client = cli
		if err := rt.collectAndEnqueueStatsWithClient(cli); err != nil {
			t.Fatalf("post-drain sample failed: %v", err)
		}
		u2, i2, _ := drainFillerAndSumAlice(t, qPath, newCli)

		if got := u1 + u2; got != 1600 {
			t.Fatalf("P2-B (drainBeforeRuntimeStop) FAILED: expected Alice UserDeltas == 1600 (1000+600), got %d (pre=%d post=%d)", got, u1, u2)
		}
		if got := i1 + i2; got != 1600 {
			t.Fatalf("P2-B (drainBeforeRuntimeStop) FAILED: expected InboundDeltas == 1600 (1000+600), got %d (pre=%d post=%d)", got, i1, i2)
		}
	})
}

// Aborted !CanCommitAll ticks must not advance unknownEpochStreak or consume the
// maxUnknownEpochStreak hold window.
func TestRound16_AbortedBackpressureTickDoesNotMutateUnknownEpochStreak(t *testing.T) {
	rt, cli, mock, setEpoch, qPath, newCli := newRound16ExtEnv(t)

	// Step 1: Establish trusted epoch "111:10" with counter 1000 B.
	setEpoch("111:10")
	mock.set(1000, 0)
	if err := rt.collectAndEnqueueStatsWithClient(cli); err != nil {
		t.Fatalf("initial baseline sample failed: %v", err)
	}
	// Drain initial item so we measure only subsequent deltas cleanly.
	_, _, cli = drainFillerAndSumAlice(t, qPath, newCli)

	// Prefill checkpoint near full (~3980/4096 B) so a registry delta causes !CanCommitAll.
	cli = prefillCheckpointNearFull(t, qPath, newCli, 3980, rt.extBaseline.Snapshot(), true)
	rt.client = cli

	// Inject a registry delta so reportToCommit != nil even though external epoch is empty (held).
	rt.registry.AddUpForInbound("bob-trigger-backpressure@subseek", "vless-in", 10)

	// Step 2: Run 3 aborted ticks with empty epoch ("") and counter 1200 B.
	setEpoch("")
	mock.set(1200, 0)
	for i := 1; i <= 3; i++ {
		if cli.CheckpointFull() {
			t.Fatalf("aborted tick %d: expected CheckpointFull()==false", i)
		}
		_ = rt.collectAndEnqueueStatsWithClient(cli)
	}

	// Step 3: Drain checkpoint so ticks commit cleanly. The FIRST committed empty-epoch
	// tick MUST still hold (delta=0, epoch still "111:10") because aborted ticks did not
	// consume maxUnknownEpochStreak (3).
	uPre, _, cli := drainFillerAndSumAlice(t, qPath, newCli)
	rt.client = cli

	if err := rt.collectAndEnqueueStatsWithClient(cli); err != nil {
		t.Fatalf("first committed empty-epoch tick failed: %v", err)
	}
	if base := rt.extBaseline.Snapshot(); base.InstanceEpoch != "111:10" || base.Users["alice@subseek"][0] != 1000 {
		t.Fatalf("unknownEpochStreak was mutated by aborted ticks: baseline=%+v", base)
	}
	u1, _, cli := drainFillerAndSumAlice(t, qPath, newCli)
	rt.client = cli
	if uPre+u1 != 0 {
		t.Fatalf("expected Alice delta == 0 on 1st committed empty-epoch tick (hold), got %d", uPre+u1)
	}

	// 2nd committed empty-epoch tick -> still held.
	if err := rt.collectAndEnqueueStatsWithClient(cli); err != nil {
		t.Fatalf("second committed empty-epoch tick failed: %v", err)
	}
	if base := rt.extBaseline.Snapshot(); base.InstanceEpoch != "111:10" {
		t.Fatalf("expected hold on 2nd committed empty-epoch tick, baseline=%+v", base)
	}

	// 3rd committed empty-epoch tick -> degrades cleanly and emits 200 B.
	if err := rt.collectAndEnqueueStatsWithClient(cli); err != nil {
		t.Fatalf("third committed empty-epoch tick failed: %v", err)
	}
	u3, _, _ := drainFillerAndSumAlice(t, qPath, newCli)
	if u3 != 200 {
		t.Fatalf("expected degradation delta == 200 on 3rd committed empty-epoch tick, got %d", u3)
	}
	if base := rt.extBaseline.Snapshot(); base.InstanceEpoch != "" || base.Users["alice@subseek"][0] != 1200 {
		t.Fatalf("expected epochless baseline at 1200 after 3rd committed tick, got %+v", base)
	}
}
