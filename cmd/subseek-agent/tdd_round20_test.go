package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/AoiTrace/subseek-agent/internal/control"
	"github.com/AoiTrace/subseek-agent/internal/protocol"
	"github.com/AoiTrace/subseek-agent/internal/xray"
)

func TestC1901_Post120UserExternalDrainAcceptsNewTrafficImmediately(t *testing.T) {
	const userCount = 120
	const perUser = int64(10)
	const wantInitial = int64(userCount) * perUser
	const extraBytes = int64(100)

	mock := &round19ExtMultiUserStatsServer{
		users: make(map[string]int64, userCount),
	}
	for i := 0; i < userCount; i++ {
		mock.users[fmt.Sprintf("user-%03d@subseek.example", i)] = perUser
	}
	qPath := filepath.Join(t.TempDir(), "stats_queue.json")
	rt, cli, _, newCli := newRound19ExtEnv(t, qPath, mock, func() string { return "111:10" })

	var totalAcked int64
	_ = rt.collectAndEnqueueStatsWithClient(cli)
	for round := 0; round < 120; round++ {
		ck, _ := readCheckpoint(t, qPath)
		if len(ck.Items) == 0 && ck.StagedReport == nil {
			break
		}
		totalAcked += sumCheckpointUsers(ck)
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
	if totalAcked != wantInitial {
		t.Fatalf("setup drain mismatch: got %d, want %d", totalAcked, wantInitial)
	}

	// Verify the drained checkpoint actually hits the large external_baseline condition (>= 4096 B).
	ckDrained, drainedLen := readCheckpoint(t, qPath)
	if len(ckDrained.Items) != 0 || ckDrained.StagedReport != nil {
		t.Fatalf("expected empty queue after drain, got items=%d staged=%v", len(ckDrained.Items), ckDrained.StagedReport != nil)
	}
	if drainedLen < 4096 {
		t.Fatalf("expected drained checkpoint >= 4096 B to reproduce C19-01, got %d B", drainedLen)
	}
	if cli.CheckpointFull() {
		t.Fatalf("C19-01 FAILED: empty queue with large external_baseline (%d B) reported CheckpointFull()==true", drainedLen)
	}

	// Inject +100 B on user-000@subseek.example and verify immediate enqueue on the very next sample.
	mock.mu.Lock()
	mock.users["user-000@subseek.example"] = perUser + extraBytes
	mock.mu.Unlock()

	if err := rt.collectAndEnqueueStatsWithClient(cli); err != nil {
		t.Fatalf("post-drain sample failed: %v", err)
	}
	ckAfter, _ := readCheckpoint(t, qPath)
	got := sumCheckpointUsers(ckAfter)
	if got != extraBytes {
		t.Fatalf("C19-01 FAILED: expected +%d B enqueued immediately after 120-user drain, got %d B (items=%d)",
			extraBytes, got, len(ckAfter.Items))
	}
}

func TestC1902_CrossCycleInboundTagCoalescingAndCrashSafety(t *testing.T) {
	t.Run("mergeAdditiveUserDeltas_coalesces_unique_tag_only", func(t *testing.T) {
		dst := []protocol.UserTrafficDelta{{
			Email:      "alice@subseek.example",
			InboundTag: "vless-in",
			UpBytes:    100,
			DownBytes:  10,
			PeakUpBPS:  15,
			OnlineIPs:  []string{"1.1.1.1"},
			OnlineIPDetails: []protocol.OnlineIPInfo{
				{IP: "1.1.1.1", ConnCount: 1, FirstSeenAt: 100},
			},
		}}
		src := []protocol.UserTrafficDelta{{
			Email:      "alice@subseek.example",
			InboundTag: "",
			UpBytes:    50,
			DownBytes:  20,
			PeakUpBPS:  25,
			OnlineIPs:  []string{"1.1.1.1", "2.2.2.2"},
			OnlineIPDetails: []protocol.OnlineIPInfo{
				{IP: "2.2.2.2", ConnCount: 2, FirstSeenAt: 200},
			},
		}}
		got := mergeAdditiveUserDeltas(dst, src)
		if len(got) != 1 {
			t.Fatalf("C19-02 FAILED: expected 1 coalesced entry, got %d: %+v", len(got), got)
		}
		if got[0].InboundTag != "vless-in" || got[0].UpBytes != 150 || got[0].DownBytes != 30 || got[0].PeakUpBPS != 25 {
			t.Fatalf("unexpected coalesced entry: %+v", got[0])
		}
		wantIPs := []string{"1.1.1.1", "2.2.2.2"}
		if !reflect.DeepEqual(got[0].OnlineIPs, wantIPs) {
			t.Fatalf("unexpected OnlineIPs: got %v want %v", got[0].OnlineIPs, wantIPs)
		}
		if len(got[0].OnlineIPDetails) != 2 {
			t.Fatalf("expected 2 merged OnlineIPDetails, got %+v", got[0].OnlineIPDetails)
		}

		// Reverse order: untagged in dst, unique non-empty tag in src.
		gotRev := mergeAdditiveUserDeltas(src, dst)
		if len(gotRev) != 1 || gotRev[0].InboundTag != "vless-in" || gotRev[0].UpBytes != 150 || gotRev[0].DownBytes != 30 || gotRev[0].PeakUpBPS != 25 {
			t.Fatalf("C19-02 FAILED (reverse): unexpected coalesced entry: %+v", gotRev)
		}
		if len(gotRev[0].OnlineIPDetails) != 2 {
			t.Fatalf("expected 2 merged OnlineIPDetails in reverse, got %+v", gotRev[0].OnlineIPDetails)
		}

		// Multi-tag ambiguity: 2 distinct non-empty tags must NOT coalesce with "".
		multiDst := []protocol.UserTrafficDelta{
			{Email: "alice@subseek.example", InboundTag: "vless-in", UpBytes: 100},
			{Email: "alice@subseek.example", InboundTag: "vmess-in", UpBytes: 70},
		}
		gotMulti := mergeAdditiveUserDeltas(multiDst, src)
		if len(gotMulti) != 3 {
			t.Fatalf("expected 3 separate entries with ambiguous multi-tags, got %d: %+v", len(gotMulti), gotMulti)
		}
	})

	t.Run("tagged_carry_plus_untagged_external_crash_no_double_bill", func(t *testing.T) {
		mock := &round19ExtMultiUserStatsServer{
			users: map[string]int64{
				"alice@subseek.example": 50,
				"zebra@subseek.example": 10,
			},
		}
		qPath := filepath.Join(t.TempDir(), "stats_queue.json")
		rt, cli, apiAddr, _ := newRound19ExtEnv(t, qPath, mock, func() string { return "111:10" })
		rt.carryOverReport = &protocol.StatsReportPayload{
			WindowStart: 100,
			WindowEnd:   110,
			UserDeltas: []protocol.UserTrafficDelta{{
				Email:      "alice@subseek.example",
				InboundTag: "vless-in",
				UpBytes:    100,
			}},
		}

		// Use a tight budget that allows only 1 entry in the checkpoint so a split occurs if uncoalesced.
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
				MaxSingleReportBytes: 512,
			})
			if err != nil {
				t.Fatal(err)
			}
			return c
		}
		cli = tightNewCli()
		rt.client = cli

		// Round 1 with carryOverReport ("alice", "vless-in", 100) + external untagged ("alice", "", 50).
		_ = rt.collectAndEnqueueStatsWithClient(cli)

		// Drain & crash after first ACK.
		var aliceAcked int64
		ck1, _ := readCheckpoint(t, qPath)
		for _, it := range ck1.Items {
			if it.Report == nil {
				continue
			}
			for _, u := range it.Report.UserDeltas {
				if u.Email == "alice@subseek.example" {
					aliceAcked += u.UpBytes
				}
			}
		}
		ck1.Items = nil
		raw1, err := json.Marshal(ck1)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(qPath, raw1, 0o600); err != nil {
			t.Fatal(err)
		}

		// Simulate kill -9: discard rt and restart purely from disk qPath.
		rt.close()
		rt2, cli2, _, _ := newRound19ExtEnvWithAddr(t, qPath, apiAddr, func() string { return "111:10" })
		cli2 = tightNewCli()
		rt2.client = cli2
		for round := 0; round < 20; round++ {
			_ = rt2.collectAndEnqueueStatsWithClient(cli2)
			ck, _ := readCheckpoint(t, qPath)
			if len(ck.Items) == 0 && ck.StagedReport == nil {
				break
			}
			for _, it := range ck.Items {
				if it.Report == nil {
					continue
				}
				for _, u := range it.Report.UserDeltas {
					if u.Email == "alice@subseek.example" {
						aliceAcked += u.UpBytes
					}
				}
			}
			ck.Items = nil
			b, err := json.Marshal(ck)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(qPath, b, 0o600); err != nil {
				t.Fatal(err)
			}
			cli2 = tightNewCli()
			rt2.client = cli2
		}
		if aliceAcked != 150 {
			t.Fatalf("C19-02 FAILED (tagged carry + untagged external): alice total=%d, want 150", aliceAcked)
		}
	})

	t.Run("untagged_carry_plus_resolved_tagged_baseline_rollback", func(t *testing.T) {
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
		rem := &protocol.StatsReportPayload{
			UserDeltas: []protocol.UserTrafficDelta{
				{Email: "alice@s", InboundTag: "", UpBytes: 100},
			},
		}
		safe := buildSafeExternalBaseline(prev, next, rem, rem, true)
		if got := safe.Users["alice@s"][0]; got != 100 {
			t.Fatalf("C19-02 FAILED: untagged rawK alice@s advanced to %d instead of rolling back to 100", got)
		}
		if got := safe.Users["bob@s"][0]; got != 200 {
			t.Fatalf("expected unrelated bob@s to advance to 200, got %d", got)
		}
	})
}
