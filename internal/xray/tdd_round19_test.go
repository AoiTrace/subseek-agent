package xray

import "testing"

// R18-01 (Probe C4): During unknown-epoch degraded mode, if a key ("alice")
// receives provisional delta (+500), then the external process restarts while
// still in unknown epoch and "alice" is absent from the snapshot (only "bob"
// is present), DegradedEmittedUsers MUST drop "alice" so recovery to a new
// epoch ("222:99") with alice=400 emits 400 (total 1900), never 0 (total 1500).
func TestR1801_UnknownEpochDegradedRestartAbsentKeyDoesNotSwallowRecoveryTraffic(t *testing.T) {
	b, err := NewExternalStatsBaseline("")
	if err != nil {
		t.Fatal(err)
	}
	var aliceTotal, bobTotal int64

	// Step 1: Verified baseline at epoch "111:10", alice=1000.
	u1, _, _, n1 := b.ComputeDeltasWithEpoch(
		map[string][2]int64{"alice": {1000, 0}},
		nil,
		nil,
		"111:10",
	)
	aliceTotal += u1["alice"][0]
	b.SetBaseline(n1)

	// Step 2: 3 empty-epoch ticks with alice=1500 -> tick 3 enters degraded mode and emits +500.
	for i := 1; i <= 3; i++ {
		u, _, _, n := b.ComputeDeltasWithEpoch(
			map[string][2]int64{"alice": {1500, 0}},
			nil,
			nil,
			"",
		)
		aliceTotal += u["alice"][0]
		b.SetBaseline(n)
	}
	if aliceTotal != 1500 {
		t.Fatalf("expected aliceTotal=1500 after degraded tick 3, got %d", aliceTotal)
	}

	// Step 3: Tick 4 (still empty epoch) observes restarted process where alice is absent, only bob=100.
	u4, _, _, n4 := b.ComputeDeltasWithEpoch(
		map[string][2]int64{"bob": {100, 0}},
		nil,
		nil,
		"",
	)
	aliceTotal += u4["alice"][0]
	bobTotal += u4["bob"][0]
	b.SetBaseline(n4)
	if _, leaked := n4.DegradedEmittedUsers["alice"]; leaked {
		t.Fatalf("R18-01 FAILED: absent key alice leaked into DegradedEmittedUsers: %+v", n4.DegradedEmittedUsers)
	}

	// Step 4: Tick 5 recovers epoch "222:99" with alice=400, bob=100.
	u5, _, _, n5 := b.ComputeDeltasWithEpoch(
		map[string][2]int64{"alice": {400, 0}, "bob": {100, 0}},
		nil,
		nil,
		"222:99",
	)
	aliceTotal += u5["alice"][0]
	bobTotal += u5["bob"][0]
	b.SetBaseline(n5)

	if aliceTotal != 1900 {
		t.Fatalf("R18-01 FAILED: expected alice total 1900 (1000+500+400), got %d (u5=%v)", aliceTotal, u5)
	}
	if bobTotal != 100 {
		t.Fatalf("expected bob total 100, got %d (u5=%v)", bobTotal, u5)
	}
}
