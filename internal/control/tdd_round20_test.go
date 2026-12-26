package control

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/AoiTrace/subseek-agent/internal/protocol"
)

func TestR1901_InPlaceStagedMergeEnforcesByteBudgetAndSlimsOnlineIPs(t *testing.T) {
	qPath := filepath.Join(t.TempDir(), "stats_queue.json")
	now := time.Now().UTC().Unix()
	const maxBytes = 1024

	// Seed a frozen pending item + a staged user entry (~785 B total, well below 1024 B).
	ck := TelemetryCheckpoint{
		Version: telemetryCheckpointVersion,
		Items: []QueuedStatsItem{{
			Frozen:   true,
			EverSent: true,
			Report: &protocol.StatsReportPayload{
				ReportID:    "frozen-item-1",
				WindowStart: now - 10,
				WindowEnd:   now,
				UserDeltas: []protocol.UserTrafficDelta{{
					Email:      "filler-user-aaaaaaaaaaaaaaaaaaaaaa@subseek.example",
					InboundTag: "vless-in-aaaaaaaaaaaaaaaaaaaaaa",
					UpBytes:    1,
					OnlineIPs:  []string{"192.0.2.1", "192.0.2.2", "192.0.2.3", "192.0.2.4", "192.0.2.5", "192.0.2.6", "192.0.2.7", "192.0.2.8"},
				}},
			},
		}},
		StagedReport: &protocol.StatsReportPayload{
			WindowStart: now - 5,
			WindowEnd:   now,
			UserDeltas: []protocol.UserTrafficDelta{{
				Email:      "alice@subseek.example",
				InboundTag: "vless-in",
				UpBytes:    10,
			}},
		},
	}
	seedRaw, err := json.Marshal(ck)
	if err != nil {
		t.Fatal(err)
	}
	if len(seedRaw) >= maxBytes {
		t.Fatalf("seed checkpoint too large: %d >= %d", len(seedRaw), maxBytes)
	}
	if err := os.WriteFile(qPath, seedRaw, 0o600); err != nil {
		t.Fatal(err)
	}

	cli, err := NewClient(ClientConfig{
		ServerID:             1,
		Token:                "t",
		Secret:               "s",
		Mode:                 "ws",
		MasterURL:            "http://127.0.0.1:1",
		StatsQueuePath:       qPath,
		MaxPendingStats:      1,
		MaxPendingStatsBytes: maxBytes,
		MaxSingleReportBytes: 512,
	})
	if err != nil {
		t.Fatal(err)
	}

	ips := make([]string, 40)
	details := make([]protocol.OnlineIPInfo, 40)
	for i := 0; i < 40; i++ {
		ip := fmt.Sprintf("203.0.113.%d", i+1)
		ips[i] = ip
		details[i] = protocol.OnlineIPInfo{IP: ip, ConnCount: 1, FirstSeenAt: now}
	}

	rem, err := cli.StageAndCommitStatsWithRemainder(&protocol.StatsReportPayload{
		WindowStart: now,
		WindowEnd:   now + 1,
		UserDeltas: []protocol.UserTrafficDelta{{
			Email:           "alice@subseek.example",
			InboundTag:      "vless-in",
			UpBytes:         50,
			OnlineIPs:       ips,
			OnlineIPDetails: details,
		}},
	}, nil, false)
	if err != nil {
		t.Fatalf("StageAndCommitStatsWithRemainder failed: %v", err)
	}
	if rem != nil {
		t.Fatalf("expected slimmed in-place merge to succeed with nil remainder, got %+v", rem)
	}

	afterRaw, err := os.ReadFile(qPath)
	if err != nil {
		t.Fatal(err)
	}
	if len(afterRaw) > maxBytes {
		t.Fatalf("R19-01 FAILED: stats_queue.json grew to %d B > %d B budget (seed was %d B)",
			len(afterRaw), maxBytes, len(seedRaw))
	}
	var afterCK TelemetryCheckpoint
	if err := json.Unmarshal(afterRaw, &afterCK); err != nil {
		t.Fatal(err)
	}
	if afterCK.StagedReport == nil || len(afterCK.StagedReport.UserDeltas) != 1 || afterCK.StagedReport.UserDeltas[0].UpBytes != 60 {
		t.Fatalf("expected staged alice UpBytes=60 (10+50), got %+v", afterCK.StagedReport)
	}

	// Verify unslimmable overflow (pure digit growth exceeding tight budget) returns remainder
	// and does NOT pollute stagedReport.
	t.Run("unslimmable_overflow_returns_remainder_without_polluting_staged", func(t *testing.T) {
		p2 := filepath.Join(t.TempDir(), "stats_queue.json")
		baseCK := TelemetryCheckpoint{
			Version: telemetryCheckpointVersion,
			Items: []QueuedStatsItem{{
				Frozen:   true,
				EverSent: true,
				Report: &protocol.StatsReportPayload{
					ReportID:    "frozen-2",
					WindowStart: now,
					WindowEnd:   now,
					UserDeltas: []protocol.UserTrafficDelta{{
						Email:      "pad@subseek.example",
						InboundTag: "vless-in",
						UpBytes:    1,
					}},
				},
			}},
			StagedReport: &protocol.StatsReportPayload{
				WindowStart: now,
				WindowEnd:   now,
				UserDeltas: []protocol.UserTrafficDelta{{
					Email:      "alice@subseek.example",
					InboundTag: "vless-in",
					UpBytes:    1,
				}},
			},
		}
		b2, err := json.Marshal(baseCK)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p2, b2, 0o600); err != nil {
			t.Fatal(err)
		}
		tightLimit := len(b2) // Exact fit for UpBytes=1; UpBytes=1+999999999999 overflows even with zero IPs.
		c2, err := NewClient(ClientConfig{
			ServerID:             1,
			Token:                "t",
			Secret:               "s",
			Mode:                 "ws",
			MasterURL:            "http://127.0.0.1:1",
			StatsQueuePath:       p2,
			MaxPendingStats:      1,
			MaxPendingStatsBytes: tightLimit,
			MaxSingleReportBytes: 512,
		})
		if err != nil {
			t.Fatal(err)
		}
		rem2, err := c2.StageAndCommitStatsWithRemainder(&protocol.StatsReportPayload{
			WindowStart: now,
			WindowEnd:   now,
			UserDeltas: []protocol.UserTrafficDelta{{
				Email:      "alice@subseek.example",
				InboundTag: "vless-in",
				UpBytes:    999999999999,
			}},
		}, nil, false)
		if !errors.Is(err, ErrStatsQueueFull) {
			t.Fatalf("expected ErrStatsQueueFull backpressure error, got %v", err)
		}
		if rem2 == nil || len(rem2.UserDeltas) != 1 || rem2.UserDeltas[0].UpBytes != 999999999999 {
			t.Fatalf("R19-01 FAILED: expected unslimmable overflow returned in remainder, got %+v", rem2)
		}
		raw2, err := os.ReadFile(p2)
		if err != nil {
			t.Fatal(err)
		}
		if len(raw2) > tightLimit {
			t.Fatalf("R19-01 FAILED: checkpoint exceeded tightLimit %d with %d B", tightLimit, len(raw2))
		}
		var ck2 TelemetryCheckpoint
		if err := json.Unmarshal(raw2, &ck2); err != nil {
			t.Fatal(err)
		}
		if ck2.StagedReport == nil || ck2.StagedReport.UserDeltas[0].UpBytes != 1 {
			t.Fatalf("expected stagedReport unpolluted with UpBytes=1, got %+v", ck2.StagedReport)
		}
	})

	// Verify ForwardDeltas in-place merge with 40 ClientIPs also enforces byte budget and slims ClientIPs.
	t.Run("forward_delta_inplace_slims_client_ips", func(t *testing.T) {
		p3 := filepath.Join(t.TempDir(), "stats_queue.json")
		baseCK := TelemetryCheckpoint{
			Version: telemetryCheckpointVersion,
			Items: []QueuedStatsItem{{
				Frozen:   true,
				EverSent: true,
				Report: &protocol.StatsReportPayload{
					ReportID:    "frozen-fwd-1",
					WindowStart: now - 10,
					WindowEnd:   now,
					UserDeltas: []protocol.UserTrafficDelta{{
						Email:      "filler-fwd-aaaaaaaaaaaaaaaaaaaaaaa@subseek.example",
						InboundTag: "vless-in-aaaaaaaaaaaaaaaaaaaaaaa",
						UpBytes:    1,
						OnlineIPs:  []string{"192.0.2.1", "192.0.2.2", "192.0.2.3", "192.0.2.4", "192.0.2.5", "192.0.2.6"},
					}},
				},
			}},
			StagedReport: &protocol.StatsReportPayload{
				WindowStart: now - 5,
				WindowEnd:   now,
				ForwardDeltas: []protocol.ForwardTrafficDelta{{
					RuleID:    "rule-1",
					Revision:  1,
					ChainID:   "chain-1",
					HopIndex:  0,
					UpBytes:   20,
					DownBytes: 5,
				}},
			},
		}
		b3, err := json.Marshal(baseCK)
		if err != nil {
			t.Fatal(err)
		}
		if len(b3) >= maxBytes {
			t.Fatalf("seed forward checkpoint too large: %d >= %d", len(b3), maxBytes)
		}
		if err := os.WriteFile(p3, b3, 0o600); err != nil {
			t.Fatal(err)
		}
		c3, err := NewClient(ClientConfig{
			ServerID:             1,
			Token:                "t",
			Secret:               "s",
			Mode:                 "ws",
			MasterURL:            "http://127.0.0.1:1",
			StatsQueuePath:       p3,
			MaxPendingStats:      1,
			MaxPendingStatsBytes: maxBytes,
			MaxSingleReportBytes: 512,
		})
		if err != nil {
			t.Fatal(err)
		}
		rem3, err := c3.StageAndCommitStatsWithRemainder(&protocol.StatsReportPayload{
			WindowStart: now,
			WindowEnd:   now + 1,
			ForwardDeltas: []protocol.ForwardTrafficDelta{{
				RuleID:    "rule-1",
				Revision:  1,
				ChainID:   "chain-1",
				HopIndex:  0,
				UpBytes:   30,
				DownBytes: 15,
				ClientIPs: ips,
			}},
		}, nil, false)
		if err != nil {
			t.Fatal(err)
		}
		if rem3 != nil {
			t.Fatalf("expected slimmed forward merge to succeed, got remainder %+v", rem3)
		}
		raw3, err := os.ReadFile(p3)
		if err != nil {
			t.Fatal(err)
		}
		if len(raw3) > maxBytes {
			t.Fatalf("R19-01 FAILED (forward): checkpoint grew to %d B > %d B", len(raw3), maxBytes)
		}
		var ck3 TelemetryCheckpoint
		if err := json.Unmarshal(raw3, &ck3); err != nil {
			t.Fatal(err)
		}
		if ck3.StagedReport == nil || len(ck3.StagedReport.ForwardDeltas) != 1 || ck3.StagedReport.ForwardDeltas[0].UpBytes != 50 || ck3.StagedReport.ForwardDeltas[0].DownBytes != 20 {
			t.Fatalf("expected forward delta Up=50 Down=20, got %+v", ck3.StagedReport)
		}
	})
}

func TestR22_EffectiveCheckpointByteCapIncludesQueuedItemOverhead(t *testing.T) {
	now := time.Now().UTC().Unix()

	buildLargeExt := func() json.RawMessage {
		users := make(map[string][2]int64, 30)
		for i := 0; i < 30; i++ {
			users[fmt.Sprintf("ext-user-%02d@subseek.example", i)] = [2]int64{100 + int64(i), 0}
		}
		raw, err := json.Marshal(map[string]any{
			"users":          users,
			"instance_epoch": "111:10",
		})
		if err != nil {
			t.Fatal(err)
		}
		if len(raw) <= 600 {
			t.Fatalf("expected large ext baseline > 600 B, got %d", len(raw))
		}
		return raw
	}

	// Build a single-entry report whose serialized chunk (with ReportID) falls strictly
	// within [236..254] bytes (target 254), exposing the 27-byte envelope deficit
	// whenever effectiveCheckpointByteCap omits queuedItemEnvelopeOverhead.
	makeSizedReport := func(t *testing.T, cli *Client) *protocol.StatsReportPayload {
		t.Helper()
		sampleID := cli.instanceID + "-1"
		var minSz int
		for pad := 0; pad < 200; pad++ {
			tag := fmt.Sprintf("in-%s", fmt.Sprintf("%0*d", pad, 0))
			cand := &protocol.StatsReportPayload{
				ReportID:    sampleID,
				WindowStart: now,
				WindowEnd:   now,
				InboundDeltas: []protocol.InboundTrafficDelta{{
					Tag:     tag,
					UpBytes: 42,
				}},
			}
			sz := statsReportByteSize(cand)
			if pad == 0 {
				minSz = sz
			}
			if sz == 254 {
				cand.ReportID = ""
				return cand
			}
		}
		t.Fatalf("failed to build report sized at 254 bytes (minSz=%d sampleID=%q)", minSz, sampleID)
		return nil
	}

	t.Run("preexisting_large_ext_baseline", func(t *testing.T) {
		ext := buildLargeExt()
		qPath := filepath.Join(t.TempDir(), "stats_queue.json")
		seed := TelemetryCheckpoint{
			Version:          telemetryCheckpointVersion,
			Items:            []QueuedStatsItem{},
			ExternalBaseline: ext,
		}
		seedRaw, err := json.Marshal(seed)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(qPath, seedRaw, 0o600); err != nil {
			t.Fatal(err)
		}

		cli, err := NewClient(ClientConfig{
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
		if cli.CheckpointFull() {
			t.Fatalf("expected CheckpointFull()==false on empty queue with preexisting ext baseline")
		}

		rep := makeSizedReport(t, cli)
		rem, err := cli.StageAndCommitStatsWithBaseline(rep, nil, false, nil)
		if err != nil || rem != nil {
			t.Fatalf("expected direct commit with nil rem/err, got rem=%+v err=%v", rem, err)
		}
		if cli.PendingStatsCount() != 1 {
			t.Fatalf("expected PendingStatsCount()==1, got %d", cli.PendingStatsCount())
		}
		raw, err := os.ReadFile(qPath)
		if err != nil {
			t.Fatal(err)
		}
		var ck TelemetryCheckpoint
		if err := json.Unmarshal(raw, &ck); err != nil {
			t.Fatal(err)
		}
		if len(ck.Items) != 1 || ck.Items[0].Frozen {
			t.Fatalf("expected single item admitted directly with Frozen=false (no promoteOne fallback), got %+v", ck.Items)
		}

		// Fill the exact byte cap using a count=1 client after clearing items to verify
		// CheckpointFull() flips false -> true accurately with large ext baseline.
		cliCap, err := NewClient(ClientConfig{
			ServerID:             1,
			Token:                "t",
			Secret:               "s",
			Mode:                 "ws",
			MasterURL:            "http://127.0.0.1:1",
			StatsQueuePath:       qPath,
			MaxPendingStats:      1,
			MaxPendingStatsBytes: 512,
			MaxSingleReportBytes: 256,
		})
		if err != nil {
			t.Fatal(err)
		}
		if !cliCap.CheckpointFull() {
			t.Fatalf("expected CheckpointFull()==true when filled")
		}
	})

	t.Run("first_tick_nil_orig_ext_builds_large_baseline", func(t *testing.T) {
		ext := buildLargeExt()
		qPath := filepath.Join(t.TempDir(), "stats_queue.json")
		cli, err := NewClient(ClientConfig{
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
		if cli.CheckpointFull() {
			t.Fatalf("expected CheckpointFull()==false on fresh empty queue")
		}

		rep := makeSizedReport(t, cli)
		rem, err := cli.StageAndCommitStatsWithBaseline(rep, nil, false, func(rem *protocol.StatsReportPayload, acceptedAny bool) (bool, json.RawMessage) {
			if !acceptedAny || rem != nil {
				return false, nil
			}
			return true, ext
		})
		if err != nil || rem != nil {
			t.Fatalf("expected direct first-tick commit with large ext baseline, got rem=%+v err=%v", rem, err)
		}
		if cli.PendingStatsCount() != 1 || len(cli.ExternalBaseline()) <= 600 {
			t.Fatalf("expected PendingStatsCount()==1 and ext>600, got count=%d ext=%d", cli.PendingStatsCount(), len(cli.ExternalBaseline()))
		}
		raw, err := os.ReadFile(qPath)
		if err != nil {
			t.Fatal(err)
		}
		var ck TelemetryCheckpoint
		if err := json.Unmarshal(raw, &ck); err != nil {
			t.Fatal(err)
		}
		if len(ck.Items) != 1 || ck.Items[0].Frozen {
			t.Fatalf("expected first-tick item admitted directly with Frozen=false (no promoteOne fallback), got %+v", ck.Items)
		}
	})
}

func TestC2201_CanCommitStagedCandidateGuardsNewAndInPlaceMerge(t *testing.T) {
	now := time.Now().UTC().Unix()

	buildLargeExt800 := func(t *testing.T) json.RawMessage {
		t.Helper()
		users := make(map[string][2]int64, 24)
		for i := 0; i < 24; i++ {
			users[fmt.Sprintf("ext-c2201-user-%02d@subseek.example", i)] = [2]int64{10 + int64(i), 0}
		}
		raw, err := json.Marshal(map[string]any{
			"users":          users,
			"instance_epoch": "111:10",
		})
		if err != nil {
			t.Fatal(err)
		}
		if len(raw) < 800 {
			t.Fatalf("expected ext >= 800 B, got %d B", len(raw))
		}
		return raw
	}

	makeEdgeStagedUser := func(t *testing.T, cli *Client, targetWithID int) *protocol.StatsReportPayload {
		t.Helper()
		sampleID := cli.instanceID + "-1"
		for pad := 100; pad < 350; pad++ {
			email := strings.Repeat("m", pad) + "@subseek.example"
			cand := &protocol.StatsReportPayload{
				ReportID:    sampleID,
				WindowStart: now,
				WindowEnd:   now,
				UserDeltas: []protocol.UserTrafficDelta{{
					Email:      email,
					InboundTag: "vless-in",
					UpBytes:    1,
					DownBytes:  1,
				}},
			}
			if statsReportByteSize(cand) == targetWithID {
				cand.ReportID = ""
				return cand
			}
		}
		t.Fatalf("failed to construct staged user entry sized %d with ReportID", targetWithID)
		return nil
	}

	t.Run("tryStageNewEntryInto_cand2_slimmed_still_undrainable", func(t *testing.T) {
		qPath := filepath.Join(t.TempDir(), "stats_queue.json")
		cli, err := NewClient(ClientConfig{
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
		// Base payload without ReportID (~436 B) + OnlineIPs (~80 B) > 512 B so cand fails
		// byteCap and slimSingleEntry strips OnlineIPs, yielding cand2 (~436 B) which still
		// fails standalone admission once ReportID + QueuedStatsItem envelope are added.
		email := strings.Repeat("s", 230) + "@subseek.example"
		rep := &protocol.StatsReportPayload{
			WindowStart: 100,
			WindowEnd:   110,
			UserDeltas: []protocol.UserTrafficDelta{{
				Email:     email,
				UpBytes:   999,
				OnlineIPs: []string{"198.51.100.1", "198.51.100.2", "198.51.100.3", "198.51.100.4", "198.51.100.5"},
			}},
		}
		rem, err := cli.StageAndCommitStatsWithRemainder(rep, nil, false)
		if !errors.Is(err, ErrStatsQueueFull) {
			t.Fatalf("C22-01(cand2) FAILED: expected ErrStatsQueueFull, got %v", err)
		}
		if rem == nil || len(rem.UserDeltas) != 1 || rem.UserDeltas[0].Email != email {
			t.Fatalf("C22-01(cand2) FAILED: expected unslimmable entry returned in remainder, got %+v", rem)
		}
		if cli.PendingStatsCount() != 0 {
			t.Fatalf("C22-01(cand2) FAILED: expected PendingStatsCount()==0, got %d", cli.PendingStatsCount())
		}
		raw, err := os.ReadFile(qPath)
		if err == nil {
			var ck TelemetryCheckpoint
			if uerr := json.Unmarshal(raw, &ck); uerr != nil {
				t.Fatal(uerr)
			}
			if ck.StagedReport != nil {
				t.Fatalf("C22-01(cand2) FAILED: slimmed undrainable entry wedged staged_report: %+v", ck.StagedReport)
			}
		} else if !os.IsNotExist(err) {
			t.Fatal(err)
		}
	})

	cases := []struct {
		name    string
		details []protocol.OnlineIPInfo
		ips     []string
	}{
		{
			name: "tryMergeInPlace_cand_digit_growth",
		},
		{
			name:    "tryMergeInPlace_candNoDetails_digit_growth",
			details: []protocol.OnlineIPInfo{{IP: "198.51.100.1", ConnCount: 1, FirstSeenAt: now}},
		},
		{
			name:    "tryMergeInPlace_candSlim_digit_growth",
			details: []protocol.OnlineIPInfo{{IP: "198.51.100.1", ConnCount: 1, FirstSeenAt: now}},
			ips:     []string{"198.51.100.1"},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ext := buildLargeExt800(t)
			qPath := filepath.Join(t.TempDir(), "stats_queue.json")
			newCli := func() *Client {
				c, err := NewClient(ClientConfig{
					ServerID:             1,
					Token:                "t",
					Secret:               "s",
					Mode:                 "ws",
					MasterURL:            "http://127.0.0.1:1",
					StatsQueuePath:       qPath,
					MaxPendingStats:      1,
					MaxPendingStatsBytes: 512,
					MaxSingleReportBytes: 512,
				})
				if err != nil {
					t.Fatal(err)
				}
				return c
			}

			probe := newCli()
			// Target standalone ReportID chunk size 504 B (<= 512 B, legal to drain).
			// Merging two 17-digit increments adds +32 B -> 536 B (> 512 B, undrainable).
			edge := makeEdgeStagedUser(t, probe, 504)
			seedCK := TelemetryCheckpoint{
				Version: telemetryCheckpointVersion,
				Items: []QueuedStatsItem{{
					Report:   nil,
					EverSent: true,
					Frozen:   true,
				}},
				StagedReport:     edge,
				ExternalBaseline: ext,
			}
			seedRaw, err := json.Marshal(seedCK)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(qPath, seedRaw, 0o600); err != nil {
				t.Fatal(err)
			}

			cli := newCli()
			const bigInc int64 = 90000000000000000
			update := &protocol.StatsReportPayload{
				WindowStart: now,
				WindowEnd:   now,
				UserDeltas: []protocol.UserTrafficDelta{{
					Email:           edge.UserDeltas[0].Email,
					InboundTag:      edge.UserDeltas[0].InboundTag,
					UpBytes:         bigInc,
					DownBytes:       bigInc,
					OnlineIPs:       tc.ips,
					OnlineIPDetails: tc.details,
				}},
			}
			rem, err := cli.StageAndCommitStatsWithRemainder(update, nil, false)
			if !errors.Is(err, ErrStatsQueueFull) {
				t.Fatalf("C22-01(%s) FAILED: expected ErrStatsQueueFull, got %v", tc.name, err)
			}
			if rem == nil || len(rem.UserDeltas) != 1 || rem.UserDeltas[0].UpBytes != bigInc || rem.UserDeltas[0].DownBytes != bigInc {
				t.Fatalf("C22-01(%s) FAILED: expected overflow returned in remainder, got %+v", tc.name, rem)
			}

			afterRaw, err := os.ReadFile(qPath)
			if err != nil {
				t.Fatal(err)
			}
			var afterCK TelemetryCheckpoint
			if err := json.Unmarshal(afterRaw, &afterCK); err != nil {
				t.Fatal(err)
			}
			if afterCK.StagedReport == nil || len(afterCK.StagedReport.UserDeltas) != 1 ||
				afterCK.StagedReport.UserDeltas[0].UpBytes != 1 || afterCK.StagedReport.UserDeltas[0].DownBytes != 1 {
				t.Fatalf("C22-01(%s) FAILED: stagedReport mutated to %+v", tc.name, afterCK.StagedReport)
			}

			// ACK the pending slot and verify original stagedReport drains cleanly into pendingItems.
			afterCK.Items = nil
			ackedRaw, err := json.Marshal(afterCK)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(qPath, ackedRaw, 0o600); err != nil {
				t.Fatal(err)
			}
			cli2 := newCli()
			if err := cli2.StageAndCommitStats(nil, nil, false); err != nil {
				t.Fatalf("C22-01(%s) FAILED: post-ACK StageAndCommitStats failed: %v", tc.name, err)
			}
			if cli2.PendingStatsCount() != 1 {
				t.Fatalf("C22-01(%s) FAILED: expected stagedReport drained into pendingItems (count=1), got %d", tc.name, cli2.PendingStatsCount())
			}
			drainedRaw, err := os.ReadFile(qPath)
			if err != nil {
				t.Fatal(err)
			}
			var drainedCK TelemetryCheckpoint
			if err := json.Unmarshal(drainedRaw, &drainedCK); err != nil {
				t.Fatal(err)
			}
			if drainedCK.StagedReport != nil {
				t.Fatalf("C22-01(%s) FAILED: stagedReport remained wedged after ACK: %+v", tc.name, drainedCK.StagedReport)
			}
		})
	}
}
