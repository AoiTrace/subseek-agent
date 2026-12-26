package xray

import (
	"testing"
)

// T5-02: Even after 3 or more consecutive empty InstanceEpoch readings trigger
// provisional epochless diffing, the baseline MUST retain LastVerifiedEpoch and
// DegradedEmitted* counters so recovery to a new epoch ("222:99") reconciles
// exact 2600 B total (and recovery to same epoch "111:10" yields exact 1600 B).
func TestT502_ExternalRestartAcrossThreeOrMoreUnknownEpochsConserves2600Bytes(t *testing.T) {
	for _, unknownTicks := range []int{1, 3, 5} {
		t.Run("new-epoch-after-unknown-"+string(rune('0'+unknownTicks)), func(t *testing.T) {
			b, err := NewExternalStatsBaseline("")
			if err != nil {
				t.Fatal(err)
			}
			var total int64

			// Step 1: Establish trusted baseline at epoch "111:10", counter 1000.
			u1, i1, _, n1 := b.ComputeDeltasWithEpoch(
				map[string][2]int64{"u": {1000, 0}},
				map[string][2]int64{"inb": {1000, 0}},
				nil,
				"111:10",
			)
			total += u1["u"][0]
			if i1["inb"][0] != 1000 {
				t.Fatalf("initial inbound delta=%d, want 1000", i1["inb"][0])
			}
			b.SetBaseline(n1)

			// Step 2: Unknown epoch readings with counter 1500 (new process started during /proc outage).
			for i := 1; i <= unknownTicks; i++ {
				u, _, _, n := b.ComputeDeltasWithEpoch(
					map[string][2]int64{"u": {1500, 0}},
					map[string][2]int64{"inb": {1500, 0}},
					nil,
					"",
				)
				total += u["u"][0]
				if b.Changed(n) {
					b.SetBaseline(n)
				}
			}

			// Step 3: /proc recovers with new epoch "222:99" at counter 1600.
			uRec, iRec, _, nRec := b.ComputeDeltasWithEpoch(
				map[string][2]int64{"u": {1600, 0}},
				map[string][2]int64{"inb": {1600, 0}},
				nil,
				"222:99",
			)
			total += uRec["u"][0]
			b.SetBaseline(nRec)

			if total != 2600 {
				t.Fatalf("T5-02 FAILED (unknownTicks=%d): expected total 2600 (1000+1600), got %d (uRec=%v iRec=%v)",
					unknownTicks, total, uRec, iRec)
			}
			if got := b.Snapshot().InstanceEpoch; got != "222:99" {
				t.Fatalf("expected recovered epoch 222:99, got %q", got)
			}
		})

		t.Run("same-epoch-after-unknown-"+string(rune('0'+unknownTicks)), func(t *testing.T) {
			b, err := NewExternalStatsBaseline("")
			if err != nil {
				t.Fatal(err)
			}
			var total int64

			u1, _, _, n1 := b.ComputeDeltasWithEpoch(map[string][2]int64{"u": {1000, 0}}, nil, nil, "111:10")
			total += u1["u"][0]
			b.SetBaseline(n1)

			for i := 1; i <= unknownTicks; i++ {
				u, _, _, n := b.ComputeDeltasWithEpoch(map[string][2]int64{"u": {1500, 0}}, nil, nil, "")
				total += u["u"][0]
				if b.Changed(n) {
					b.SetBaseline(n)
				}
			}

			uRec, _, _, nRec := b.ComputeDeltasWithEpoch(map[string][2]int64{"u": {1600, 0}}, nil, nil, "111:10")
			total += uRec["u"][0]
			b.SetBaseline(nRec)

			if total != 1600 {
				t.Fatalf("T5-02 FAILED (same epoch, unknownTicks=%d): expected total 1600, got %d (uRec=%v)",
					unknownTicks, total, uRec)
			}
		})
	}

	t.Run("survives-json-reload-while-degraded", func(t *testing.T) {
		b1, err := NewExternalStatsBaseline("")
		if err != nil {
			t.Fatal(err)
		}
		var total int64
		u1, _, _, n1 := b1.ComputeDeltasWithEpoch(map[string][2]int64{"u": {1000, 0}}, nil, nil, "111:10")
		total += u1["u"][0]
		b1.SetBaseline(n1)

		for i := 1; i <= 3; i++ {
			u, _, _, n := b1.ComputeDeltasWithEpoch(map[string][2]int64{"u": {1500, 0}}, nil, nil, "")
			total += u["u"][0]
			b1.SetBaseline(n)
		}

		// Simulate agent process restart loading checkpoint ExternalBaseline JSON.
		raw := EncodeCounterBaseline(b1.Snapshot())
		b2, err := NewExternalStatsBaseline("")
		if err != nil {
			t.Fatal(err)
		}
		if err := b2.LoadJSON(raw); err != nil {
			t.Fatalf("LoadJSON failed: %v", err)
		}
		uRec, _, _, nRec := b2.ComputeDeltasWithEpoch(map[string][2]int64{"u": {1600, 0}}, nil, nil, "222:99")
		total += uRec["u"][0]
		b2.SetBaseline(nRec)

		if total != 2600 {
			t.Fatalf("T5-02 FAILED (JSON reload while degraded): expected total 2600, got %d (raw=%s)", total, raw)
		}
	})

	t.Run("counter-wrap-during-unknown-then-new-epoch", func(t *testing.T) {
		b, err := NewExternalStatsBaseline("")
		if err != nil {
			t.Fatal(err)
		}
		var total int64
		u1, _, _, n1 := b.ComputeDeltasWithEpoch(map[string][2]int64{"u": {1000, 0}}, nil, nil, "111:10")
		total += u1["u"][0]
		b.SetBaseline(n1)

		// Unknown period observes wrapped value 400 < 1000 -> emits 400 on tick 3.
		for i := 1; i <= 3; i++ {
			u, _, _, n := b.ComputeDeltasWithEpoch(map[string][2]int64{"u": {400, 0}}, nil, nil, "")
			total += u["u"][0]
			b.SetBaseline(n)
			if i == 3 {
				if u["u"][0] != 400 || total != 1400 {
					t.Fatalf("R20-02 FAILED (tick 3 wrap): got delta=%d total=%d, want 400/1400", u["u"][0], total)
				}
				if em := b.Snapshot().DegradedEmittedUsers["u"][0]; em != 400 {
					t.Fatalf("R20-02 FAILED (tick 3 degraded emitted): got %d, want 400", em)
				}
			}
		}
		// Tick 4 remains in unknown epoch and wraps again to 250 < 400 -> immediately emits +250.
		u4, _, _, n4 := b.ComputeDeltasWithEpoch(map[string][2]int64{"u": {250, 0}}, nil, nil, "")
		total += u4["u"][0]
		b.SetBaseline(n4)
		if u4["u"][0] != 250 || total != 1650 {
			t.Fatalf("R20-02 FAILED (tick 4 second wrap): got delta=%d total=%d, want 250/1650", u4["u"][0], total)
		}
		if em := b.Snapshot().DegradedEmittedUsers["u"][0]; em != 250 {
			t.Fatalf("R20-02 FAILED (tick 4 degraded emitted): got %d, want 250", em)
		}
		// New epoch "333:77" continues to 600 -> reconciles 600 - 250 = 350 -> total 2000.
		uRec, _, _, nRec := b.ComputeDeltasWithEpoch(map[string][2]int64{"u": {600, 0}}, nil, nil, "333:77")
		total += uRec["u"][0]
		b.SetBaseline(nRec)
		if uRec["u"][0] != 350 || total != 2000 {
			t.Fatalf("T5-02/R20-02 FAILED (wrap during unknown): got delta=%d total=%d, want 350/2000 (uRec=%v)",
				uRec["u"][0], total, uRec)
		}
	})
}
