package main

import (
	"context"
	"encoding/json"
	"errors"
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

func drainRound21Checkpoint(t *testing.T, qPath string) (control.TelemetryCheckpoint, *protocol.StatsReportPayload, int) {
	t.Helper()
	ck, rawLen := readCheckpoint(t, qPath)
	acc := &protocol.StatsReportPayload{}
	for _, it := range ck.Items {
		if it.Report == nil {
			continue
		}
		acc.NICDelta.Rx += it.Report.NICDelta.Rx
		acc.NICDelta.Tx += it.Report.NICDelta.Tx
		acc.UserDeltas = append(acc.UserDeltas, it.Report.UserDeltas...)
		acc.InboundDeltas = append(acc.InboundDeltas, it.Report.InboundDeltas...)
		acc.ForwardDeltas = append(acc.ForwardDeltas, it.Report.ForwardDeltas...)
	}
	return ck, acc, rawLen
}

func ackRound21Items(t *testing.T, qPath string, ck control.TelemetryCheckpoint) {
	t.Helper()
	ck.Items = nil
	raw, err := json.Marshal(ck)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(qPath, raw, 0o600); err != nil {
		t.Fatal(err)
	}
}

func sumUserEmailUp(rep *protocol.StatsReportPayload, email string) int64 {
	if rep == nil {
		return 0
	}
	var total int64
	for _, u := range rep.UserDeltas {
		if u.Email == email {
			total += u.UpBytes
		}
	}
	return total
}

func sumInboundTagUp(rep *protocol.StatsReportPayload, tag string) int64 {
	if rep == nil {
		return 0
	}
	var total int64
	for _, ib := range rep.InboundDeltas {
		if ib.Tag == tag {
			total += ib.UpBytes
		}
	}
	return total
}

func sumForwardRuleUp(rep *protocol.StatsReportPayload, ruleID string) int64 {
	if rep == nil {
		return 0
	}
	var total int64
	for _, fd := range rep.ForwardDeltas {
		if fd.RuleID == ruleID {
			total += fd.UpBytes
		}
	}
	return total
}

// C20-01: After draining 120 external users (external_baseline ~4360 B > 4096 B),
// effectiveCheckpointByteCap must preserve chunk headroom so user-000 + NICDelta
// commit without ErrStatsQueueFull, and carryOverReport must drain strictly FIFO
// so continuous user-000 (+1 B/tick) cannot starve user-050, user-120, InboundDeltas,
// ForwardDeltas, or NICDelta. Also verifies first-time 420 B baseline creation on a
// tight 512 B budget does not livelock.
func TestC2001_LargeExternalBaselinePreservesChunkHeadroomAndFIFOAntiStarvation(t *testing.T) {
	t.Run("user000_plus_nic_and_fifo_mixed_backlog_after_120_users", func(t *testing.T) {
		const userCount = 120
		const perUser = int64(10)

		mock := &round19ExtMultiUserStatsServer{
			users: make(map[string]int64, userCount),
			inbs:  make(map[string]int64),
		}
		for i := 0; i < userCount; i++ {
			mock.users[fmt.Sprintf("user-%03d@subseek.example", i)] = perUser
		}
		qPath := filepath.Join(t.TempDir(), "stats_queue.json")
		rt, cli, _, newCli := newRound19ExtEnv(t, qPath, mock, func() string { return "111:10" })

		var initialAcked int64
		_ = rt.collectAndEnqueueStatsWithClient(cli)
		for round := 0; round < 120; round++ {
			ck, acc, _ := drainRound21Checkpoint(t, qPath)
			if len(ck.Items) == 0 && ck.StagedReport == nil {
				break
			}
			for _, u := range acc.UserDeltas {
				initialAcked += u.UpBytes
			}
			ackRound21Items(t, qPath, ck)
			cli = newCli()
			rt.client = cli
			_ = rt.collectAndEnqueueStatsWithClient(cli)
		}
		if initialAcked != userCount*perUser {
			t.Fatalf("setup 120-user drain mismatch: got %d want %d", initialAcked, userCount*perUser)
		}
		ckDrained, drainedLen := readCheckpoint(t, qPath)
		if drainedLen <= 4096 || len(ckDrained.ExternalBaseline) <= 4096 {
			t.Fatalf("expected large external_baseline > 4096 B, got total=%d ext=%d", drainedLen, len(ckDrained.ExternalBaseline))
		}

		// Part A: user-000 (+15 B) + deterministic NICDelta must both commit in 1 round with nil error.
		cli = newCli()
		rt.client = cli
		rt.carryOverReport = &protocol.StatsReportPayload{
			WindowStart: 100,
			WindowEnd:   110,
			NICDelta:    protocol.NICDelta{Rx: 500, Tx: 250},
		}
		mock.mu.Lock()
		mock.users["user-000@subseek.example"] += 15
		mock.mu.Unlock()
		if err := rt.collectAndEnqueueStatsWithClient(cli); err != nil {
			t.Fatalf("C20-01 FAILED: user-000(+15B) + NICDelta after 120-user drain returned error: %v", err)
		}
		ckA, accA, _ := drainRound21Checkpoint(t, qPath)
		if gotU := sumUserEmailUp(accA, "user-000@subseek.example"); gotU != 15 {
			t.Fatalf("C20-01 FAILED: expected user-000=+15 B, got %d B", gotU)
		}
		if accA.NICDelta.Rx < 500 || accA.NICDelta.Tx < 250 {
			t.Fatalf("C20-01 FAILED: expected NICDelta >= (500,250), got %+v", accA.NICDelta)
		}
		ackRound21Items(t, qPath, ckA)

		// Part B: Pre-populate carryOverReport with user-050, user-120, InboundDelta,
		// ForwardDelta, and NICDelta while user-000 produces +1 B every single round.
		// All backlog entries MUST drain completely within 3 ACK rounds (no lexical starvation).
		rt.carryOverReport = &protocol.StatsReportPayload{
			WindowStart: 200,
			WindowEnd:   210,
			UserDeltas: []protocol.UserTrafficDelta{
				{Email: "user-050@subseek.example", InboundTag: "vless-in", UpBytes: 50},
				{Email: "user-120@subseek.example", InboundTag: "vless-in", UpBytes: 120},
			},
			InboundDeltas: []protocol.InboundTrafficDelta{
				{Tag: "vless-in", UpBytes: 200},
			},
			ForwardDeltas: []protocol.ForwardTrafficDelta{
				{RuleID: "r1", Revision: 1, UpBytes: 300},
			},
			NICDelta: protocol.NICDelta{Rx: 700, Tx: 350},
		}

		var gotU000, gotU050, gotU120, gotInb, gotFwd, gotRx, gotTx int64
		for round := 1; round <= 3; round++ {
			mock.mu.Lock()
			mock.users["user-000@subseek.example"]++
			mock.mu.Unlock()
			cli = newCli()
			rt.client = cli
			_ = rt.collectAndEnqueueStatsWithClient(cli)

			ck, acc, _ := drainRound21Checkpoint(t, qPath)
			gotU000 += sumUserEmailUp(acc, "user-000@subseek.example")
			gotU050 += sumUserEmailUp(acc, "user-050@subseek.example")
			gotU120 += sumUserEmailUp(acc, "user-120@subseek.example")
			gotInb += sumInboundTagUp(acc, "vless-in")
			gotFwd += sumForwardRuleUp(acc, "r1")
			gotRx += acc.NICDelta.Rx
			gotTx += acc.NICDelta.Tx
			ackRound21Items(t, qPath, ck)
		}
		if gotU050 != 50 || gotU120 != 120 || gotInb != 200 || gotFwd != 300 || gotRx < 700 || gotTx < 350 {
			t.Fatalf("C20-01 FAILED (FIFO starvation): after 3 ACK rounds got u000=%d u050=%d u120=%d inb=%d fwd=%d nic=(%d,%d)",
				gotU000, gotU050, gotU120, gotInb, gotFwd, gotRx, gotTx)
		}
		if gotU000 != 3 {
			t.Fatalf("C20-01 FAILED: expected user-000 total 3 B over 3 rounds, got %d B", gotU000)
		}
	})

	t.Run("first_420B_baseline_on_tight_512B_budget_no_livelock", func(t *testing.T) {
		mock := &round19ExtMultiUserStatsServer{
			users: make(map[string]int64, 12),
		}
		for i := 0; i < 12; i++ {
			mock.users[fmt.Sprintf("seed-%02d@subseek.example", i)] = 10
		}
		qPath := filepath.Join(t.TempDir(), "stats_queue.json")
		rt, _, apiAddr, _ := newRound19ExtEnv(t, qPath, mock, func() string { return "111:10" })
		tightNewCli := func() *control.Client {
			c, err := control.NewClient(control.ClientConfig{
				ServerID:             1,
				Token:                "t",
				Secret:               "s",
				Mode:                 "ws",
				MasterURL:            "http://127.0.0.1:1",
				StatsQueuePath:       qPath,
				MaxPendingStats:      16,
				MaxPendingStatsBytes: 512,
				MaxSingleReportBytes: 256,
			})
			if err != nil {
				t.Fatal(err)
			}
			return c
		}
		cli := tightNewCli()
		rt.client = cli

		// Round 1 starts with empty ExternalBaseline and grows to ~420 B > (512 - wrapper - chunk).
		_ = rt.collectAndEnqueueStatsWithClient(cli)
		if cli.PendingStatsCount() == 0 {
			t.Fatalf("C20-01 FAILED: initial tight-budget baseline left PendingStatsCount()==0")
		}

		var total int64
		for round := 0; round < 30; round++ {
			ck, acc, _ := drainRound21Checkpoint(t, qPath)
			if len(ck.Items) == 0 && ck.StagedReport == nil {
				break
			}
			for _, u := range acc.UserDeltas {
				total += u.UpBytes
			}
			ackRound21Items(t, qPath, ck)
			cli = tightNewCli()
			rt.client = cli
			_ = rt.collectAndEnqueueStatsWithClient(cli)
		}
		if total != 120 {
			t.Fatalf("C20-01 FAILED (first tight baseline): got %d want 120", total)
		}

		// Restart check: zero double-billing.
		rt.close()
		rt2, _, _, _ := newRound19ExtEnvWithAddr(t, qPath, apiAddr, func() string { return "111:10" })
		cli2 := tightNewCli()
		rt2.client = cli2
		_ = rt2.collectAndEnqueueStatsWithClient(cli2)
		_, accAfter, _ := drainRound21Checkpoint(t, qPath)
		if rebilled := sumCheckpointUsers(func() control.TelemetryCheckpoint {
			ck, _ := readCheckpoint(t, qPath)
			return ck
		}()); rebilled != 0 || len(accAfter.UserDeltas) != 0 {
			t.Fatalf("C20-01 FAILED (first tight baseline restart): double-billed %d B (%+v)", rebilled, accAfter.UserDeltas)
		}
	})

	t.Run("cross_field_inbound_forward_never_starved_by_heavy_user_window", func(t *testing.T) {
		const userCount = 120
		const perUser = int64(10)

		mock := &round19ExtMultiUserStatsServer{
			users: make(map[string]int64, userCount),
			inbs:  make(map[string]int64),
		}
		for i := 0; i < userCount; i++ {
			mock.users[fmt.Sprintf("user-%03d@subseek.example", i)] = perUser
		}
		qPath := filepath.Join(t.TempDir(), "stats_queue.json")
		rt, cli, _, newCli := newRound19ExtEnv(t, qPath, mock, func() string { return "111:10" })

		_ = rt.collectAndEnqueueStatsWithClient(cli)
		for round := 0; round < 120; round++ {
			ck, _, _ := drainRound21Checkpoint(t, qPath)
			if len(ck.Items) == 0 && ck.StagedReport == nil {
				break
			}
			ackRound21Items(t, qPath, ck)
			cli = newCli()
			rt.client = cli
			_ = rt.collectAndEnqueueStatsWithClient(cli)
		}
		ckDrained, drainedLen := readCheckpoint(t, qPath)
		if drainedLen <= 4096 || len(ckDrained.ExternalBaseline) <= 4096 {
			t.Fatalf("expected large external_baseline > 4096 B, got total=%d ext=%d", drainedLen, len(ckDrained.ExternalBaseline))
		}

		// Carry backlog contains InboundDeltas and ForwardDeltas; each round 7 external users
		// grow by +1 B (their serialized UserDeltas exceed 512 B, filling a whole chunk).
		rt.carryOverReport = &protocol.StatsReportPayload{
			WindowStart: 300,
			WindowEnd:   310,
			InboundDeltas: []protocol.InboundTrafficDelta{
				{Tag: "vless-in", UpBytes: 200},
			},
			ForwardDeltas: []protocol.ForwardTrafficDelta{
				{RuleID: "r1", Revision: 1, UpBytes: 300},
			},
		}

		for round := 1; round <= 3; round++ {
			mock.mu.Lock()
			for i := 0; i < 7; i++ {
				mock.users[fmt.Sprintf("user-%03d@subseek.example", i)]++
			}
			mock.mu.Unlock()
			cli = newCli()
			rt.client = cli
			_ = rt.collectAndEnqueueStatsWithClient(cli)

			ck, acc, _ := drainRound21Checkpoint(t, qPath)
			if round == 1 {
				gotInb := sumInboundTagUp(acc, "vless-in")
				gotFwd := sumForwardRuleUp(acc, "r1")
				if gotInb != 200 || gotFwd != 300 {
					t.Fatalf("M07 FAILED: round 1 starved carry cross-field deltas: got inb=%d (want 200) fwd=%d (want 300)", gotInb, gotFwd)
				}
			}
			ackRound21Items(t, qPath, ck)
		}
	})
}

// C20-02 (Probe P2b): When the same email simultaneously has >=2 non-empty InboundTags
// ("trojan-2x"=200, "vless-1x"=100) and an untagged external entry (""=50), splitting
// ("", 50) + ("trojan-2x", 200) into the checkpoint while ("vless-1x", 100) remains
// unaccepted MUST NOT roll back the accepted untagged rawK="alice" baseline.
// Crash & restart must bill strictly 350 B, never 400 B.
func TestC2002_MultiTagPlusTaglessExternalSplitCrashNoDoubleBill(t *testing.T) {
	const email = "alice@subseek.example"
	mock := &round19ExtMultiUserStatsServer{
		users: map[string]int64{
			email:                   50,
			"trojan-2x::" + email:   200,
			"vless-1x::" + email:    100,
		},
	}
	qPath := filepath.Join(t.TempDir(), "stats_queue.json")
	rt, _, apiAddr, _ := newRound19ExtEnv(t, qPath, mock, func() string { return "111:10" })

	// Budget sized so ("", 50) and ("trojan-2x", 200) fit in round 1 while ("vless-1x", 100) splits out.
	makeCli := func(maxBytes int) *control.Client {
		c, err := control.NewClient(control.ClientConfig{
			ServerID:             1,
			Token:                "t",
			Secret:               "s",
			Mode:                 "ws",
			MasterURL:            "http://127.0.0.1:1",
			StatsQueuePath:       qPath,
			MaxPendingStats:      16,
			MaxPendingStatsBytes: maxBytes,
			MaxSingleReportBytes: 256,
		})
		if err != nil {
			t.Fatal(err)
		}
		return c
	}

	// Probe exact split budget from 320..900 bytes on a fresh temp checkpoint to keep the test
	// deterministic against minor JSON length shifts.
	var splitBudget int
	var lastSeen string
	for b := 320; b <= 900; b += 4 {
		probeDir := t.TempDir()
		probePath := filepath.Join(probeDir, "stats_queue.json")
		pRT, _, _, _ := newRound19ExtEnvWithAddr(t, probePath, apiAddr, func() string { return "111:10" })
		pCli, err := control.NewClient(control.ClientConfig{
			ServerID:             1,
			Token:                "t",
			Secret:               "s",
			Mode:                 "ws",
			MasterURL:            "http://127.0.0.1:1",
			StatsQueuePath:       probePath,
			MaxPendingStats:      16,
			MaxPendingStatsBytes: b,
			MaxSingleReportBytes: 256,
		})
		if err != nil {
			t.Fatal(err)
		}
		pRT.client = pCli
		_ = pRT.collectAndEnqueueStatsWithClient(pCli)
		_, acc, _ := drainRound21Checkpoint(t, probePath)
		pRT.close()
		hasEmpty, hasTrojan, hasVless := false, false, false
		for _, u := range acc.UserDeltas {
			if u.Email != email {
				continue
			}
			switch u.InboundTag {
			case "":
				hasEmpty = true
			case "trojan-2x":
				hasTrojan = true
			case "vless-1x":
				hasVless = true
			}
		}
		lastSeen = fmt.Sprintf("b=%d empty=%v trojan=%v vless=%v deltas=%+v", b, hasEmpty, hasTrojan, hasVless, acc.UserDeltas)
		if hasEmpty && hasTrojan && !hasVless {
			pCK, _ := readCheckpoint(t, probePath)
			if pCK.StagedReport == nil {
				splitBudget = b
				break
			}
		}
	}
	if splitBudget == 0 {
		t.Fatalf("failed to find budget reproducing Probe P2b split (empty+trojan accepted, vless rejected); last=%s", lastSeen)
	}

	cli := makeCli(splitBudget)
	rt.client = cli
	_ = rt.collectAndEnqueueStatsWithClient(cli)

	ck1, acc1, _ := drainRound21Checkpoint(t, qPath)
	ackedBeforeCrash := sumUserEmailUp(acc1, email)
	if ackedBeforeCrash != 250 {
		t.Fatalf("expected round 1 accepted 250 B (untagged 50 + trojan-2x 200), got %d B (%+v)", ackedBeforeCrash, acc1.UserDeltas)
	}
	var diskBase xray.CounterBaseline
	if err := json.Unmarshal(ck1.ExternalBaseline, &diskBase); err != nil {
		t.Fatalf("unmarshal split external baseline: %v", err)
	}
	if diskBase.Users[email][0] != 50 || diskBase.Users["trojan-2x::"+email][0] != 200 || diskBase.Users["vless-1x::"+email][0] != 0 {
		t.Fatalf("C20-02 FAILED (Probe P2b): bad split baseline=%+v (expected untagged=50, trojan-2x=200, vless-1x=0)", diskBase.Users)
	}
	ackRound21Items(t, qPath, ck1)

	// Simulate kill -9: discard rt and cli, restart purely from disk qPath.
	rt.close()
	rt2, _, _, _ := newRound19ExtEnvWithAddr(t, qPath, apiAddr, func() string { return "111:10" })
	cli2 := makeCli(4096)
	rt2.client = cli2

	var drainedAfterCrash int64
	for round := 0; round < 10; round++ {
		_ = rt2.collectAndEnqueueStatsWithClient(cli2)
		ck, acc, _ := drainRound21Checkpoint(t, qPath)
		if len(ck.Items) == 0 && ck.StagedReport == nil {
			break
		}
		drainedAfterCrash += sumUserEmailUp(acc, email)
		ackRound21Items(t, qPath, ck)
		cli2 = makeCli(4096)
		rt2.client = cli2
	}

	if total := ackedBeforeCrash + drainedAfterCrash; total != 350 {
		t.Fatalf("C20-02 FAILED (Probe P2b): alice billed %d B, want 350 B (before=%d after=%d)",
			total, ackedBeforeCrash, drainedAfterCrash)
	}
}

// C20-03 (Probe P4): When recovering from unknown-epoch degraded mode (LastVerifiedEpoch="111:10",
// DegradedEmittedUsers={alice:500, bob:500}) to a new epoch "222:99" (counter 1600 -> delta +1100),
// a budget split that accepts alice and rejects bob MUST persist bob's degraded watermark (500)
// alongside InstanceEpoch="222:99" so crash & restart bills bob 2600 B total, never 3100 B.
func TestC2003_DegradedToNewEpochSplitCrashPreservesDegradedWatermark(t *testing.T) {
	const alice = "alice@subseek.example"
	const bob = "bob@subseek.example"

	var epochMu string
	getEpoch := func() string { return epochMu }
	epochMu = "111:10"

	mock := &round19ExtMultiUserStatsServer{
		users: map[string]int64{
			alice: 1000,
			bob:   1000,
		},
	}
	qPath := filepath.Join(t.TempDir(), "stats_queue.json")
	rt, cli, apiAddr, newCli := newRound19ExtEnv(t, qPath, mock, getEpoch)

	// Step 1: Establish verified baseline "111:10" at 1000 B each.
	if err := rt.collectAndEnqueueStatsWithClient(cli); err != nil {
		t.Fatalf("step 1 failed: %v", err)
	}
	ck, acc, _ := drainRound21Checkpoint(t, qPath)
	aliceTotal := sumUserEmailUp(acc, alice)
	bobTotal := sumUserEmailUp(acc, bob)
	ackRound21Items(t, qPath, ck)
	if aliceTotal != 1000 || bobTotal != 1000 {
		t.Fatalf("step 1 mismatch: alice=%d bob=%d", aliceTotal, bobTotal)
	}

	// Step 2: 3 consecutive empty-epoch ticks at 1500 B -> enter degraded mode (+500 each).
	epochMu = ""
	mock.mu.Lock()
	mock.users[alice] = 1500
	mock.users[bob] = 1500
	mock.mu.Unlock()
	for tick := 1; tick <= 3; tick++ {
		cli = newCli()
		rt.client = cli
		if err := rt.collectAndEnqueueStatsWithClient(cli); err != nil {
			t.Fatalf("degraded tick %d failed: %v", tick, err)
		}
		ck, acc, _ = drainRound21Checkpoint(t, qPath)
		aliceTotal += sumUserEmailUp(acc, alice)
		bobTotal += sumUserEmailUp(acc, bob)
		ackRound21Items(t, qPath, ck)
	}
	if aliceTotal != 1500 || bobTotal != 1500 {
		t.Fatalf("step 2 mismatch: alice=%d bob=%d", aliceTotal, bobTotal)
	}
	degSnap := rt.extBaseline.Snapshot()
	if degSnap.InstanceEpoch != "" || degSnap.LastVerifiedEpoch != "111:10" ||
		degSnap.DegradedEmittedUsers[alice][0] != 500 || degSnap.DegradedEmittedUsers[bob][0] != 500 {
		t.Fatalf("unexpected degraded snapshot: %+v", degSnap)
	}

	// Step 3: Recover to new epoch "222:99" at 1600 B under a tight budget that accepts alice
	// while rejecting bob.
	baseRaw, err := os.ReadFile(qPath)
	if err != nil {
		t.Fatal(err)
	}
	epochMu = "222:99"
	mock.mu.Lock()
	mock.users[alice] = 1600
	mock.users[bob] = 1600
	mock.mu.Unlock()

	var splitBudget int
	for b := 320; b <= 700; b += 8 {
		probePath := filepath.Join(t.TempDir(), "stats_queue.json")
		if err := os.WriteFile(probePath, baseRaw, 0o600); err != nil {
			t.Fatal(err)
		}
		pRT, _, _, _ := newRound19ExtEnvWithAddr(t, probePath, apiAddr, getEpoch)
		pCli, cerr := control.NewClient(control.ClientConfig{
			ServerID:             1,
			Token:                "t",
			Secret:               "s",
			Mode:                 "ws",
			MasterURL:            "http://127.0.0.1:1",
			StatsQueuePath:       probePath,
			MaxPendingStats:      16,
			MaxPendingStatsBytes: b,
			MaxSingleReportBytes: 256,
		})
		if cerr != nil {
			t.Fatal(cerr)
		}
		pRT.client = pCli
		_ = pRT.collectAndEnqueueStatsWithClient(pCli)
		_, accP, _ := drainRound21Checkpoint(t, probePath)
		pRT.close()
		if sumUserEmailUp(accP, alice) == 1100 && sumUserEmailUp(accP, bob) == 0 {
			splitBudget = b
			break
		}
	}
	if splitBudget == 0 {
		t.Fatalf("failed to find budget reproducing Probe P4 split (alice=1100 accepted, bob rejected)")
	}

	tightCli, err := control.NewClient(control.ClientConfig{
		ServerID:             1,
		Token:                "t",
		Secret:               "s",
		Mode:                 "ws",
		MasterURL:            "http://127.0.0.1:1",
		StatsQueuePath:       qPath,
		MaxPendingStats:      16,
		MaxPendingStatsBytes: splitBudget,
		MaxSingleReportBytes: 256,
	})
	if err != nil {
		t.Fatal(err)
	}
	rt.client = tightCli
	_ = rt.collectAndEnqueueStatsWithClient(tightCli)

	ckSplit, accSplit, _ := drainRound21Checkpoint(t, qPath)
	aliceTotal += sumUserEmailUp(accSplit, alice)
	bobTotal += sumUserEmailUp(accSplit, bob)
	var diskBase xray.CounterBaseline
	if err := json.Unmarshal(ckSplit.ExternalBaseline, &diskBase); err != nil {
		t.Fatalf("unmarshal split external baseline: %v", err)
	}
	if diskBase.InstanceEpoch != "222:99" || diskBase.Users[bob][0] != 500 {
		t.Fatalf("C20-03 FAILED (Probe P4): expected disk epoch=222:99 and bob watermark=500, got epoch=%q bob=%v",
			diskBase.InstanceEpoch, diskBase.Users[bob])
	}
	ackRound21Items(t, qPath, ckSplit)

	// Simulate kill -9: discard rt completely and restart from qPath.
	rt.close()
	rt2, cli2, _, newCli2 := newRound19ExtEnvWithAddr(t, qPath, apiAddr, getEpoch)
	for round := 0; round < 10; round++ {
		_ = rt2.collectAndEnqueueStatsWithClient(cli2)
		ckR, accR, _ := drainRound21Checkpoint(t, qPath)
		if len(ckR.Items) == 0 && ckR.StagedReport == nil {
			break
		}
		aliceTotal += sumUserEmailUp(accR, alice)
		bobTotal += sumUserEmailUp(accR, bob)
		ackRound21Items(t, qPath, ckR)
		cli2 = newCli2()
		rt2.client = cli2
	}

	if aliceTotal != 2600 || bobTotal != 2600 {
		t.Fatalf("C20-03 FAILED (Probe P4): expected alice=2600 bob=2600, got alice=%d bob=%d", aliceTotal, bobTotal)
	}
}

type round21BidirStatsServer struct {
	statscmd.UnimplementedStatsServiceServer
	mu    sync.Mutex
	users map[string][2]int64
	inbs  map[string][2]int64
}

func (s *round21BidirStatsServer) QueryStats(_ context.Context, req *statscmd.QueryStatsRequest) (*statscmd.QueryStatsResponse, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var stats []*statscmd.Stat
	appendMap := func(prefix string, m map[string][2]int64) {
		keys := make([]string, 0, len(m))
		for k := range m {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			v := m[k]
			if v[0] > 0 {
				stats = append(stats, &statscmd.Stat{Name: prefix + k + ">>>traffic>>>uplink", Value: v[0]})
			}
			if v[1] > 0 {
				stats = append(stats, &statscmd.Stat{Name: prefix + k + ">>>traffic>>>downlink", Value: v[1]})
			}
		}
	}
	if strings.HasPrefix(req.Pattern, "user>>>") {
		appendMap("user>>>", s.users)
	} else if strings.HasPrefix(req.Pattern, "inbound>>>") {
		appendMap("inbound>>>", s.inbs)
	}
	return &statscmd.QueryStatsResponse{Stat: stats}, nil
}

func newRound21BidirExtEnv(t *testing.T, qPath string, mock *round21BidirStatsServer, getEpoch func() string) (*agentRuntime, *control.Client, string, func() *control.Client) {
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

func newTightRound21Cli(t *testing.T, qPath string, maxBytes int) *control.Client {
	t.Helper()
	c, err := control.NewClient(control.ClientConfig{
		ServerID:             1,
		Token:                "t",
		Secret:               "s",
		Mode:                 "ws",
		MasterURL:            "http://127.0.0.1:1",
		StatsQueuePath:       qPath,
		MaxPendingStats:      16,
		MaxPendingStatsBytes: maxBytes,
		MaxSingleReportBytes: 256,
	})
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func sumUserEmailBidir(rep *protocol.StatsReportPayload, email string) (int64, int64) {
	if rep == nil {
		return 0, 0
	}
	var up, down int64
	for _, u := range rep.UserDeltas {
		if u.Email == email {
			up += u.UpBytes
			down += u.DownBytes
		}
	}
	return up, down
}

func sumInboundTagBidir(rep *protocol.StatsReportPayload, tag string) (int64, int64) {
	if rep == nil {
		return 0, 0
	}
	var up, down int64
	for _, ib := range rep.InboundDeltas {
		if ib.Tag == tag {
			up += ib.UpBytes
			down += ib.DownBytes
		}
	}
	return up, down
}

// Probe R21-A: Dual-batch commit mid-crash byte conservation for both:
// (1) batch1 partially accepted (batch2 untouched), and
// (2) batch1 fully accepted + batch2 partially accepted.
func TestR21A_DualBatchMixedCommitMidCrashByteConservation(t *testing.T) {
	t.Run("batch1_partial_accept_crash", func(t *testing.T) {
		const alice = "alice@subseek.example"
		const bob = "bob@subseek.example"
		const charlie = "charlie@subseek.example"

		mock := &round19ExtMultiUserStatsServer{
			users: map[string]int64{
				alice:   100,
				bob:     100,
				charlie: 200,
			},
		}
		qPath := filepath.Join(t.TempDir(), "stats_queue.json")
		rt, _, apiAddr, _ := newRound19ExtEnv(t, qPath, mock, func() string { return "111:10" })

		setupCarry := func(target *agentRuntime) {
			target.extBaseline.SetBaseline(xray.CounterBaseline{
				Users: map[string][2]int64{
					alice: {100, 0},
					bob:   {100, 0},
				},
				InstanceEpoch: "111:10",
			})
			target.extSeeded = true
			target.carryOverReport = &protocol.StatsReportPayload{
				WindowStart: 100,
				WindowEnd:   110,
				UserDeltas: []protocol.UserTrafficDelta{
					{Email: alice, UpBytes: 100},
					{Email: bob, UpBytes: 100},
				},
			}
		}

		var splitBudget int
		for b := 240; b <= 700; b += 4 {
			probePath := filepath.Join(t.TempDir(), "stats_queue.json")
			pRT, _, _, _ := newRound19ExtEnvWithAddr(t, probePath, apiAddr, func() string { return "111:10" })
			setupCarry(pRT)
			pCli := newTightRound21Cli(t, probePath, b)
			pRT.client = pCli
			_ = pRT.collectAndEnqueueStatsWithClient(pCli)
			pCK, accP, _ := drainRound21Checkpoint(t, probePath)
			pRT.close()
			if sumUserEmailUp(accP, alice) == 100 && sumUserEmailUp(accP, bob) == 0 && sumUserEmailUp(accP, charlie) == 0 && pCK.StagedReport == nil {
				splitBudget = b
				break
			}
		}
		if splitBudget == 0 {
			t.Fatalf("failed to find budget reproducing batch1 partial accept (alice=100, bob=0, charlie=0)")
		}

		setupCarry(rt)
		rt.collector.Collect()
		cli := newTightRound21Cli(t, qPath, splitBudget)
		rt.client = cli
		_ = rt.collectAndEnqueueStatsWithClient(cli)

		ckSplit, accSplit, _ := drainRound21Checkpoint(t, qPath)
		aliceTot := sumUserEmailUp(accSplit, alice)
		bobTot := sumUserEmailUp(accSplit, bob)
		charlieTot := sumUserEmailUp(accSplit, charlie)
		var diskBase xray.CounterBaseline
		if err := json.Unmarshal(ckSplit.ExternalBaseline, &diskBase); err != nil {
			t.Fatalf("unmarshal split baseline: %v", err)
		}
		if diskBase.Users[alice][0] != 100 || diskBase.Users[bob][0] != 0 || diskBase.Users[charlie][0] != 0 {
			t.Fatalf("R21-A(batch1) FAILED: unexpected disk baseline %+v", diskBase.Users)
		}
		ackRound21Items(t, qPath, ckSplit)

		rt.close()
		rt2, cli2, _, newCli2 := newRound19ExtEnvWithAddr(t, qPath, apiAddr, func() string { return "111:10" })
		for round := 0; round < 10; round++ {
			_ = rt2.collectAndEnqueueStatsWithClient(cli2)
			ckR, accR, _ := drainRound21Checkpoint(t, qPath)
			if len(ckR.Items) == 0 && ckR.StagedReport == nil {
				break
			}
			aliceTot += sumUserEmailUp(accR, alice)
			bobTot += sumUserEmailUp(accR, bob)
			charlieTot += sumUserEmailUp(accR, charlie)
			ackRound21Items(t, qPath, ckR)
			cli2 = newCli2()
			rt2.client = cli2
		}
		if aliceTot != 100 || bobTot != 100 || charlieTot != 200 {
			t.Fatalf("R21-A(batch1) FAILED: got alice=%d bob=%d charlie=%d, want 100/100/200", aliceTot, bobTot, charlieTot)
		}
	})

	t.Run("batch1_full_accept_batch2_partial_accept_crash", func(t *testing.T) {
		const alice = "alice@subseek.example"
		const bob = "bob@subseek.example"
		const charlie = "charlie@subseek.example"

		mock := &round19ExtMultiUserStatsServer{
			users: map[string]int64{
				alice:   100,
				bob:     200,
				charlie: 200,
			},
		}
		qPath := filepath.Join(t.TempDir(), "stats_queue.json")
		rt, _, apiAddr, _ := newRound19ExtEnv(t, qPath, mock, func() string { return "111:10" })

		setupCarry := func(target *agentRuntime) {
			target.extBaseline.SetBaseline(xray.CounterBaseline{
				Users: map[string][2]int64{
					alice: {100, 0},
				},
				InstanceEpoch: "111:10",
			})
			target.extSeeded = true
			target.carryOverReport = &protocol.StatsReportPayload{
				WindowStart: 100,
				WindowEnd:   110,
				UserDeltas: []protocol.UserTrafficDelta{
					{Email: alice, UpBytes: 100},
				},
			}
		}

		var splitBudget int
		for b := 320; b <= 900; b += 4 {
			probePath := filepath.Join(t.TempDir(), "stats_queue.json")
			pRT, _, _, _ := newRound19ExtEnvWithAddr(t, probePath, apiAddr, func() string { return "111:10" })
			setupCarry(pRT)
			pCli := newTightRound21Cli(t, probePath, b)
			pRT.client = pCli
			_ = pRT.collectAndEnqueueStatsWithClient(pCli)
			pCK, accP, _ := drainRound21Checkpoint(t, probePath)
			pRT.close()
			if sumUserEmailUp(accP, alice) == 100 && sumUserEmailUp(accP, bob) == 200 && sumUserEmailUp(accP, charlie) == 0 && pCK.StagedReport == nil {
				splitBudget = b
				break
			}
		}
		if splitBudget == 0 {
			t.Fatalf("failed to find budget reproducing batch1 full + batch2 partial accept (alice=100, bob=200, charlie=0)")
		}

		setupCarry(rt)
		rt.collector.Collect()
		cli := newTightRound21Cli(t, qPath, splitBudget)
		rt.client = cli
		_ = rt.collectAndEnqueueStatsWithClient(cli)

		ckSplit, accSplit, _ := drainRound21Checkpoint(t, qPath)
		aliceTot := sumUserEmailUp(accSplit, alice)
		bobTot := sumUserEmailUp(accSplit, bob)
		charlieTot := sumUserEmailUp(accSplit, charlie)
		var diskBase xray.CounterBaseline
		if err := json.Unmarshal(ckSplit.ExternalBaseline, &diskBase); err != nil {
			t.Fatalf("unmarshal split baseline: %v", err)
		}
		if diskBase.Users[alice][0] != 100 || diskBase.Users[bob][0] != 200 || diskBase.Users[charlie][0] != 0 {
			t.Fatalf("R21-A(batch2) FAILED: splitBudget=%d accSplit=%+v staged=%+v diskBase=%+v", splitBudget, accSplit, ckSplit.StagedReport, diskBase.Users)
		}
		ackRound21Items(t, qPath, ckSplit)

		rt.close()
		rt2, cli2, _, newCli2 := newRound19ExtEnvWithAddr(t, qPath, apiAddr, func() string { return "111:10" })
		for round := 0; round < 10; round++ {
			_ = rt2.collectAndEnqueueStatsWithClient(cli2)
			ckR, accR, _ := drainRound21Checkpoint(t, qPath)
			if len(ckR.Items) == 0 && ckR.StagedReport == nil {
				break
			}
			aliceTot += sumUserEmailUp(accR, alice)
			bobTot += sumUserEmailUp(accR, bob)
			charlieTot += sumUserEmailUp(accR, charlie)
			ackRound21Items(t, qPath, ckR)
			cli2 = newCli2()
			rt2.client = cli2
		}
		if aliceTot != 100 || bobTot != 200 || charlieTot != 200 {
			t.Fatalf("R21-A(batch2) FAILED: got alice=%d bob=%d charlie=%d, want 100/200/200", aliceTot, bobTot, charlieTot)
		}
	})
}

// Probe R21-C: Asymmetric bidirectional growth (up >= prev) and wraparound (down < prev)
// across both Users and Inbounds during degraded -> new-epoch split crash, plus rejected-key
// wraparound zeroing in degraded mode.
func TestR21C_AsymmetricBidirUsersAndInboundsDegradedNewEpochSplitCrash(t *testing.T) {
	const alice = "alice@subseek.example"
	const bob = "bob@subseek.example"
	const inbA = "inb-a"
	const inbB = "inb-b"

	epoch := "111:10"
	getEpoch := func() string { return epoch }

	mock := &round21BidirStatsServer{
		users: map[string][2]int64{
			alice: {1000, 2000},
			bob:   {1000, 2000},
		},
		inbs: map[string][2]int64{
			inbA: {1000, 2000},
			inbB: {1000, 2000},
		},
	}
	qPath := filepath.Join(t.TempDir(), "stats_queue.json")
	rt, cli, apiAddr, newCli := newRound21BidirExtEnv(t, qPath, mock, getEpoch)

	// Step 1: Verified baseline "111:10" at (1000, 2000).
	if err := rt.collectAndEnqueueStatsWithClient(cli); err != nil {
		t.Fatalf("step 1 failed: %v", err)
	}
	ck, acc, _ := drainRound21Checkpoint(t, qPath)
	aUp, aDn := sumUserEmailBidir(acc, alice)
	bUp, bDn := sumUserEmailBidir(acc, bob)
	iaUp, iaDn := sumInboundTagBidir(acc, inbA)
	ibUp, ibDn := sumInboundTagBidir(acc, inbB)
	ackRound21Items(t, qPath, ck)

	// Step 2: 3 empty-epoch ticks at (1500, 2600) -> degraded emitted (500, 600).
	epoch = ""
	mock.mu.Lock()
	mock.users[alice] = [2]int64{1500, 2600}
	mock.users[bob] = [2]int64{1500, 2600}
	mock.inbs[inbA] = [2]int64{1500, 2600}
	mock.inbs[inbB] = [2]int64{1500, 2600}
	mock.mu.Unlock()
	for tick := 1; tick <= 3; tick++ {
		cli = newCli()
		rt.client = cli
		if err := rt.collectAndEnqueueStatsWithClient(cli); err != nil {
			t.Fatalf("degraded tick %d failed: %v", tick, err)
		}
		ck, acc, _ = drainRound21Checkpoint(t, qPath)
		u, d := sumUserEmailBidir(acc, alice)
		aUp += u
		aDn += d
		u, d = sumUserEmailBidir(acc, bob)
		bUp += u
		bDn += d
		u, d = sumInboundTagBidir(acc, inbA)
		iaUp += u
		iaDn += d
		u, d = sumInboundTagBidir(acc, inbB)
		ibUp += u
		ibDn += d
		ackRound21Items(t, qPath, ck)
	}
	if aUp != 1500 || aDn != 2600 || bUp != 1500 || bDn != 2600 || iaUp != 1500 || iaDn != 2600 || ibUp != 1500 || ibDn != 2600 {
		t.Fatalf("step 2 mismatch: a=(%d,%d) b=(%d,%d) ia=(%d,%d) ib=(%d,%d)", aUp, aDn, bUp, bDn, iaUp, iaDn, ibUp, ibDn)
	}

	// Step 3: Switch to new epoch "222:99" with up growth (1600 >= 1500) and down wraparound (800 < 2600).
	baseRaw, err := os.ReadFile(qPath)
	if err != nil {
		t.Fatal(err)
	}
	epoch = "222:99"
	mock.mu.Lock()
	mock.users[alice] = [2]int64{1600, 800}
	mock.users[bob] = [2]int64{1600, 800}
	mock.inbs[inbA] = [2]int64{1600, 800}
	mock.inbs[inbB] = [2]int64{1600, 800}
	mock.mu.Unlock()

	var splitBudget int
	for b := 320; b <= 960; b += 4 {
		probePath := filepath.Join(t.TempDir(), "stats_queue.json")
		if err := os.WriteFile(probePath, baseRaw, 0o600); err != nil {
			t.Fatal(err)
		}
		pRT, _, _, _ := newRound19ExtEnvWithAddr(t, probePath, apiAddr, getEpoch)
		pCli := newTightRound21Cli(t, probePath, b)
		pRT.client = pCli
		_ = pRT.collectAndEnqueueStatsWithClient(pCli)
		pCK, accP, _ := drainRound21Checkpoint(t, probePath)
		pRT.close()
		au, _ := sumUserEmailBidir(accP, alice)
		bu, bd := sumUserEmailBidir(accP, bob)
		_, ibd := sumInboundTagBidir(accP, inbB)
		ibu, _ := sumInboundTagBidir(accP, inbB)
		if au == 1100 && bu == 0 && bd == 0 && ibu == 0 && ibd == 0 && pCK.StagedReport == nil {
			splitBudget = b
			break
		}
	}
	if splitBudget == 0 {
		t.Fatalf("failed to find budget reproducing asymmetric split (alice accepted, bob & inb-b rejected)")
	}

	rt.collector.Collect()
	tightCli := newTightRound21Cli(t, qPath, splitBudget)
	rt.client = tightCli
	_ = rt.collectAndEnqueueStatsWithClient(tightCli)

	ckSplit, accSplit, _ := drainRound21Checkpoint(t, qPath)
	u, d := sumUserEmailBidir(accSplit, alice)
	aUp += u
	aDn += d
	u, d = sumUserEmailBidir(accSplit, bob)
	bUp += u
	bDn += d
	u, d = sumInboundTagBidir(accSplit, inbA)
	iaUp += u
	iaDn += d
	u, d = sumInboundTagBidir(accSplit, inbB)
	ibUp += u
	ibDn += d

	var diskBase xray.CounterBaseline
	if err := json.Unmarshal(ckSplit.ExternalBaseline, &diskBase); err != nil {
		t.Fatalf("unmarshal split baseline: %v", err)
	}
	if diskBase.InstanceEpoch != "222:99" ||
		diskBase.Users[bob] != [2]int64{500, 0} ||
		diskBase.Inbounds[inbB] != [2]int64{500, 0} ||
		len(diskBase.DegradedEmittedUsers) != 0 ||
		len(diskBase.DegradedEmittedInbounds) != 0 {
		t.Fatalf("R21-C FAILED: bad split baseline epoch=%q bob=%v inbB=%v degU=%v degI=%v",
			diskBase.InstanceEpoch, diskBase.Users[bob], diskBase.Inbounds[inbB],
			diskBase.DegradedEmittedUsers, diskBase.DegradedEmittedInbounds)
	}
	ackRound21Items(t, qPath, ckSplit)

	// Crash & restart from qPath and drain remaining bytes.
	rt.close()
	rt2, cli2, _, newCli2 := newRound19ExtEnvWithAddr(t, qPath, apiAddr, getEpoch)
	for round := 0; round < 10; round++ {
		_ = rt2.collectAndEnqueueStatsWithClient(cli2)
		ckR, accR, _ := drainRound21Checkpoint(t, qPath)
		if len(ckR.Items) == 0 && ckR.StagedReport == nil {
			break
		}
		u, d = sumUserEmailBidir(accR, alice)
		aUp += u
		aDn += d
		u, d = sumUserEmailBidir(accR, bob)
		bUp += u
		bDn += d
		u, d = sumInboundTagBidir(accR, inbA)
		iaUp += u
		iaDn += d
		u, d = sumInboundTagBidir(accR, inbB)
		ibUp += u
		ibDn += d
		ackRound21Items(t, qPath, ckR)
		cli2 = newCli2()
		rt2.client = cli2
	}
	if aUp != 2600 || aDn != 3400 || bUp != 2600 || bDn != 3400 || iaUp != 2600 || iaDn != 3400 || ibUp != 2600 || ibDn != 3400 {
		t.Fatalf("R21-C FAILED: expected all (2600,3400), got a=(%d,%d) b=(%d,%d) ia=(%d,%d) ib=(%d,%d)",
			aUp, aDn, bUp, bDn, iaUp, iaDn, ibUp, ibDn)
	}

	// Direct wraparound check for rejected key in degraded mode: both keptOut[dir] and keptDeg[dir] must be 0.
	prevDeg := xray.CounterBaseline{
		Users:                map[string][2]int64{bob: {1500, 2600}},
		DegradedEmittedUsers: map[string][2]int64{bob: {500, 600}},
		LastVerifiedEpoch:    "111:10",
	}
	nextDeg := xray.CounterBaseline{
		Users:                map[string][2]int64{bob: {1600, 800}},
		DegradedEmittedUsers: map[string][2]int64{bob: {600, 800}},
		LastVerifiedEpoch:    "111:10",
	}
	remBob := &protocol.StatsReportPayload{
		UserDeltas: []protocol.UserTrafficDelta{{Email: bob, UpBytes: 100, DownBytes: 800}},
	}
	safeDeg := buildSafeExternalBaseline(prevDeg, nextDeg, remBob, remBob, true)
	if safeDeg.Users[bob] != [2]int64{1500, 0} || safeDeg.DegradedEmittedUsers[bob] != [2]int64{500, 0} {
		t.Fatalf("R21-C degraded wraparound FAILED: got users=%v deg=%v, want [1500 0]/[500 0]",
			safeDeg.Users[bob], safeDeg.DegradedEmittedUsers[bob])
	}
}

// Probe R21-D: Recovering from degraded mode back to the SAME verified epoch ("111:10")
// under a backpressure split MUST NOT leak stale prevDeg into the verified disk baseline.
func TestR21D_DegradedToSameEpochSplitCrashDoesNotLeakStaleDegradedEmitted(t *testing.T) {
	const alice = "alice@subseek.example"
	const bob = "bob@subseek.example"

	epoch := "111:10"
	getEpoch := func() string { return epoch }

	mock := &round19ExtMultiUserStatsServer{
		users: map[string]int64{
			alice: 1000,
			bob:   1000,
		},
	}
	qPath := filepath.Join(t.TempDir(), "stats_queue.json")
	rt, cli, apiAddr, newCli := newRound19ExtEnv(t, qPath, mock, getEpoch)

	// Step 1: Verified baseline "111:10" at 1000 B each.
	if err := rt.collectAndEnqueueStatsWithClient(cli); err != nil {
		t.Fatalf("step 1 failed: %v", err)
	}
	ck, acc, _ := drainRound21Checkpoint(t, qPath)
	aliceTotal := sumUserEmailUp(acc, alice)
	bobTotal := sumUserEmailUp(acc, bob)
	ackRound21Items(t, qPath, ck)

	// Step 2: 3 empty-epoch ticks at 1500 B -> DegradedEmittedUsers={alice:500, bob:500}.
	epoch = ""
	mock.mu.Lock()
	mock.users[alice] = 1500
	mock.users[bob] = 1500
	mock.mu.Unlock()
	for tick := 1; tick <= 3; tick++ {
		cli = newCli()
		rt.client = cli
		if err := rt.collectAndEnqueueStatsWithClient(cli); err != nil {
			t.Fatalf("degraded tick %d failed: %v", tick, err)
		}
		ck, acc, _ = drainRound21Checkpoint(t, qPath)
		aliceTotal += sumUserEmailUp(acc, alice)
		bobTotal += sumUserEmailUp(acc, bob)
		ackRound21Items(t, qPath, ck)
	}
	if aliceTotal != 1500 || bobTotal != 1500 {
		t.Fatalf("step 2 mismatch: alice=%d bob=%d", aliceTotal, bobTotal)
	}

	// Step 3: Recover to SAME epoch "111:10" at 1600 B, split accepting alice (+100) and rejecting bob (+100).
	baseRaw, err := os.ReadFile(qPath)
	if err != nil {
		t.Fatal(err)
	}
	epoch = "111:10"
	mock.mu.Lock()
	mock.users[alice] = 1600
	mock.users[bob] = 1600
	mock.mu.Unlock()

	var splitBudget int
	for b := 320; b <= 760; b += 4 {
		probePath := filepath.Join(t.TempDir(), "stats_queue.json")
		if err := os.WriteFile(probePath, baseRaw, 0o600); err != nil {
			t.Fatal(err)
		}
		pRT, _, _, _ := newRound19ExtEnvWithAddr(t, probePath, apiAddr, getEpoch)
		pCli := newTightRound21Cli(t, probePath, b)
		pRT.client = pCli
		_ = pRT.collectAndEnqueueStatsWithClient(pCli)
		pCK, accP, _ := drainRound21Checkpoint(t, probePath)
		pRT.close()
		if sumUserEmailUp(accP, alice) == 100 && sumUserEmailUp(accP, bob) == 0 && pCK.StagedReport == nil {
			splitBudget = b
			break
		}
	}
	if splitBudget == 0 {
		t.Fatalf("failed to find budget reproducing Probe R21-D split (alice=100 accepted, bob rejected)")
	}

	rt.collector.Collect()
	tightCli := newTightRound21Cli(t, qPath, splitBudget)
	rt.client = tightCli
	_ = rt.collectAndEnqueueStatsWithClient(tightCli)

	ckSplit, accSplit, _ := drainRound21Checkpoint(t, qPath)
	aliceTotal += sumUserEmailUp(accSplit, alice)
	bobTotal += sumUserEmailUp(accSplit, bob)
	var diskBase xray.CounterBaseline
	if err := json.Unmarshal(ckSplit.ExternalBaseline, &diskBase); err != nil {
		t.Fatalf("unmarshal split baseline: %v", err)
	}
	if diskBase.InstanceEpoch != "111:10" || len(diskBase.DegradedEmittedUsers) != 0 {
		t.Fatalf("R21-D FAILED: expected disk epoch=111:10 and empty DegradedEmittedUsers, got epoch=%q deg=%v",
			diskBase.InstanceEpoch, diskBase.DegradedEmittedUsers)
	}
	ackRound21Items(t, qPath, ckSplit)

	// Crash & restart directly into 3 empty-epoch ticks, then restart into new epoch "333:88" with bob=1700.
	rt.close()
	epoch = ""
	rt2, cli2, _, newCli2 := newRound19ExtEnvWithAddr(t, qPath, apiAddr, getEpoch)
	for tick := 1; tick <= 3; tick++ {
		if err := rt2.collectAndEnqueueStatsWithClient(cli2); err != nil {
			t.Fatalf("post-crash degraded tick %d failed: %v", tick, err)
		}
		ckR, accR, _ := drainRound21Checkpoint(t, qPath)
		bobTotal += sumUserEmailUp(accR, bob)
		ackRound21Items(t, qPath, ckR)
		cli2 = newCli2()
		rt2.client = cli2
	}

	epoch = "333:88"
	mock.mu.Lock()
	mock.users[bob] = 1700
	mock.mu.Unlock()
	for round := 0; round < 10; round++ {
		_ = rt2.collectAndEnqueueStatsWithClient(cli2)
		ckR, accR, _ := drainRound21Checkpoint(t, qPath)
		if len(ckR.Items) == 0 && ckR.StagedReport == nil {
			break
		}
		bobTotal += sumUserEmailUp(accR, bob)
		ackRound21Items(t, qPath, ckR)
		cli2 = newCli2()
		rt2.client = cli2
	}
	if bobTotal != 3200 {
		t.Fatalf("R21-D FAILED: expected bob total 3200 B (1500+1700), got %d B", bobTotal)
	}
}

// Probe R21-E: While in unknown-epoch degraded mode, an absent user (alice disappeared
// after restart) MUST NOT be resurrected onto disk when an unrelated user (charlie) is
// rejected by backpressure split.
func TestR21E_DegradedAbsentKeyWithUnrelatedBackpressureSplitCrash(t *testing.T) {
	const alice = "alice@subseek.example"
	const bob = "bob@subseek.example"
	const charlie = "charlie@subseek.example"

	epoch := "111:10"
	getEpoch := func() string { return epoch }

	mock := &round19ExtMultiUserStatsServer{
		users: map[string]int64{
			alice: 1000,
		},
	}
	qPath := filepath.Join(t.TempDir(), "stats_queue.json")
	rt, cli, apiAddr, newCli := newRound19ExtEnv(t, qPath, mock, getEpoch)

	// Step 1: Verified baseline "111:10" at alice=1000.
	if err := rt.collectAndEnqueueStatsWithClient(cli); err != nil {
		t.Fatalf("step 1 failed: %v", err)
	}
	ck, acc, _ := drainRound21Checkpoint(t, qPath)
	aliceTotal := sumUserEmailUp(acc, alice)
	ackRound21Items(t, qPath, ck)

	// Step 2: 3 empty-epoch ticks at alice=1500 -> degraded emitted alice=500.
	epoch = ""
	mock.mu.Lock()
	mock.users[alice] = 1500
	mock.mu.Unlock()
	for tick := 1; tick <= 3; tick++ {
		cli = newCli()
		rt.client = cli
		if err := rt.collectAndEnqueueStatsWithClient(cli); err != nil {
			t.Fatalf("degraded tick %d failed: %v", tick, err)
		}
		ck, acc, _ = drainRound21Checkpoint(t, qPath)
		aliceTotal += sumUserEmailUp(acc, alice)
		ackRound21Items(t, qPath, ck)
	}
	if aliceTotal != 1500 {
		t.Fatalf("step 2 mismatch: alice=%d", aliceTotal)
	}

	// Step 3: Still empty epoch; alice absent after external restart, only bob=200 & charlie=200 appear.
	baseRaw, err := os.ReadFile(qPath)
	if err != nil {
		t.Fatal(err)
	}
	mock.mu.Lock()
	delete(mock.users, alice)
	mock.users[bob] = 200
	mock.users[charlie] = 200
	mock.mu.Unlock()

	var splitBudget int
	for b := 280; b <= 760; b += 4 {
		probePath := filepath.Join(t.TempDir(), "stats_queue.json")
		if err := os.WriteFile(probePath, baseRaw, 0o600); err != nil {
			t.Fatal(err)
		}
		pRT, _, _, _ := newRound19ExtEnvWithAddr(t, probePath, apiAddr, getEpoch)
		pCli := newTightRound21Cli(t, probePath, b)
		pRT.client = pCli
		_ = pRT.collectAndEnqueueStatsWithClient(pCli)
		pCK, accP, _ := drainRound21Checkpoint(t, probePath)
		pRT.close()
		if sumUserEmailUp(accP, bob) == 200 && sumUserEmailUp(accP, charlie) == 0 && pCK.StagedReport == nil {
			splitBudget = b
			break
		}
	}
	if splitBudget == 0 {
		t.Fatalf("failed to find budget reproducing Probe R21-E split (bob=200 accepted, charlie rejected)")
	}

	rt.collector.Collect()
	tightCli := newTightRound21Cli(t, qPath, splitBudget)
	rt.client = tightCli
	_ = rt.collectAndEnqueueStatsWithClient(tightCli)

	ckSplit, _, _ := drainRound21Checkpoint(t, qPath)
	var diskBase xray.CounterBaseline
	if err := json.Unmarshal(ckSplit.ExternalBaseline, &diskBase); err != nil {
		t.Fatalf("unmarshal split baseline: %v", err)
	}
	if diskBase.Users[alice] != [2]int64{0, 0} || diskBase.DegradedEmittedUsers[alice] != [2]int64{0, 0} {
		t.Fatalf("R21-E FAILED: absent alice resurrected on disk: users=%v deg=%v",
			diskBase.Users[alice], diskBase.DegradedEmittedUsers[alice])
	}
	ackRound21Items(t, qPath, ckSplit)

	// Crash & restart into new epoch "222:99" with alice=1600.
	rt.close()
	epoch = "222:99"
	mock.mu.Lock()
	mock.users[alice] = 1600
	mock.mu.Unlock()
	rt2, cli2, _, newCli2 := newRound19ExtEnvWithAddr(t, qPath, apiAddr, getEpoch)
	for round := 0; round < 10; round++ {
		_ = rt2.collectAndEnqueueStatsWithClient(cli2)
		ckR, accR, _ := drainRound21Checkpoint(t, qPath)
		if len(ckR.Items) == 0 && ckR.StagedReport == nil {
			break
		}
		aliceTotal += sumUserEmailUp(accR, alice)
		ackRound21Items(t, qPath, ckR)
		cli2 = newCli2()
		rt2.client = cli2
	}
	if aliceTotal != 3100 {
		t.Fatalf("R21-E FAILED: expected alice total 3100 B (1500+1600), got %d B", aliceTotal)
	}
}

// C22-01: An unslimmable oversized entry whose size without ReportID fits under
// staged_report byteCap MUST NOT enter staged_report if its standalone chunk
// cannot be admitted into an empty pendingItems queue (which would permanently
// wedge staged_report or prematurely advance disk ExternalBaseline).
func TestC2201_OversizedUnslimmableEntryNeverWedgesStagedReportOrAdvancesExternalBaseline(t *testing.T) {
	newCli512 := func(t *testing.T, qPath string) *control.Client {
		t.Helper()
		c, err := control.NewClient(control.ClientConfig{
			ServerID:             1,
			Token:                "t",
			Secret:               "s",
			Mode:                 "ws",
			MasterURL:            "http://127.0.0.1:1",
			StatsQueuePath:       qPath,
			MaxPendingStats:      16,
			MaxPendingStatsBytes: 512,
			MaxSingleReportBytes: 512,
		})
		if err != nil {
			t.Fatal(err)
		}
		return c
	}

	t.Run("mode_disabled_empty_queue_71b_wedge", func(t *testing.T) {
		qPath := filepath.Join(t.TempDir(), "stats_queue.json")
		cfg := config.DefaultConfig()
		cfg.Role = protocol.RoleFull
		cfg.XrayMode = xray.ModeDisabled
		cfg.StatsQueuePath = qPath
		cfg.StatsBaselinePath = ""
		rt := newAgentRuntime(cfg)
		t.Cleanup(rt.close)
		cli := newCli512(t, qPath)
		rt.client = cli

		longEmail := strings.Repeat("w", 230) + "@subseek.example"
		rt.carryOverReport = &protocol.StatsReportPayload{
			WindowStart: 100,
			WindowEnd:   110,
			UserDeltas: []protocol.UserTrafficDelta{{
				Email:   longEmail,
				UpBytes: 999,
			}},
		}
		rt.collector.Collect()
		err := rt.collectAndEnqueueStatsWithClient(cli)
		if !errors.Is(err, control.ErrStatsQueueFull) {
			t.Fatalf("C22-01(A) FAILED: expected ErrStatsQueueFull, got %v", err)
		}
		if cli.PendingStatsCount() != 0 {
			t.Fatalf("C22-01(A) FAILED: expected PendingStatsCount()==0, got %d", cli.PendingStatsCount())
		}
		if rt.carryOverReport == nil || sumUserEmailUp(rt.carryOverReport, longEmail) != 999 {
			t.Fatalf("C22-01(A) FAILED: expected carryOverReport preserving 999 B for %s, got %+v", longEmail, rt.carryOverReport)
		}
		ck, _ := readCheckpoint(t, qPath)
		if ck.StagedReport != nil {
			t.Fatalf("C22-01(A) FAILED: oversized entry wedged staged_report: %+v", ck.StagedReport)
		}
	})

	t.Run("mode_external_large_baseline_never_advances_unadmittable_entry", func(t *testing.T) {
		mock := &round19ExtMultiUserStatsServer{
			users: make(map[string]int64, 18),
		}
		for i := 0; i < 18; i++ {
			mock.users[fmt.Sprintf("ext-seed-user-%02d@subseek.example", i)] = 10
		}
		qPath := filepath.Join(t.TempDir(), "stats_queue.json")
		rt, cliBig, _, newCliBig := newRound19ExtEnv(t, qPath, mock, func() string { return "111:10" })

		// Seed and drain 18 ordinary external users so disk ExternalBaseline >= 800 B.
		_ = rt.collectAndEnqueueStatsWithClient(cliBig)
		for round := 0; round < 20; round++ {
			ck, _, _ := drainRound21Checkpoint(t, qPath)
			if len(ck.Items) == 0 && ck.StagedReport == nil {
				break
			}
			ackRound21Items(t, qPath, ck)
			cliBig = newCliBig()
			rt.client = cliBig
			_ = rt.collectAndEnqueueStatsWithClient(cliBig)
		}
		ckSeed, _ := readCheckpoint(t, qPath)
		if len(ckSeed.ExternalBaseline) < 800 {
			t.Fatalf("expected seeded ExternalBaseline >= 800 B, got %d B", len(ckSeed.ExternalBaseline))
		}

		longEmail := strings.Repeat("e", 270) + "@subseek.example"
		mock.mu.Lock()
		mock.users[longEmail] = 999
		mock.mu.Unlock()

		cli := newCli512(t, qPath)
		rt.client = cli
		rt.collector.Collect()
		err := rt.collectAndEnqueueStatsWithClient(cli)
		if !errors.Is(err, control.ErrStatsQueueFull) {
			t.Fatalf("C22-01(B) FAILED: expected ErrStatsQueueFull, got %v", err)
		}
		if cli.PendingStatsCount() != 0 {
			t.Fatalf("C22-01(B) FAILED: expected PendingStatsCount()==0, got %d", cli.PendingStatsCount())
		}
		ckAfter, _ := readCheckpoint(t, qPath)
		if ckAfter.StagedReport != nil {
			t.Fatalf("C22-01(B) FAILED: oversized external entry wedged staged_report: %+v", ckAfter.StagedReport)
		}
		var diskBase xray.CounterBaseline
		if err := json.Unmarshal(ckAfter.ExternalBaseline, &diskBase); err != nil {
			t.Fatalf("unmarshal disk external baseline: %v", err)
		}
		if diskBase.Users[longEmail] != [2]int64{0, 0} {
			t.Fatalf("C22-01(B) FAILED: disk ExternalBaseline prematurely advanced %s to %v", longEmail, diskBase.Users[longEmail])
		}
		if rt.carryOverReport == nil || sumUserEmailUp(rt.carryOverReport, longEmail) != 999 {
			t.Fatalf("C22-01(B) FAILED: expected carryOverReport preserving 999 B, got %+v", rt.carryOverReport)
		}
	})
}
