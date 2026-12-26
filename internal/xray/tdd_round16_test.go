package xray

import "testing"

func TestRound16_ComputeDeltasWithEpochIsPure(t *testing.T) {
	b, err := NewExternalStatsBaseline("")
	if err != nil {
		t.Fatal(err)
	}

	_, _, _, n1 := b.ComputeDeltasWithEpoch(map[string][2]int64{"u": {1000, 0}}, nil, nil, "111:10")
	b.SetBaseline(n1)

	// Repeated calls without SetBaseline MUST NOT mutate unknownEpochStreak or degrade.
	for i := 1; i <= 5; i++ {
		u, _, _, n := b.ComputeDeltasWithEpoch(map[string][2]int64{"u": {1200, 0}}, nil, nil, "")
		if u["u"][0] != 0 {
			t.Fatalf("call %d without commit emitted delta=%d, want 0", i, u["u"][0])
		}
		if n.InstanceEpoch != "111:10" || n.Users["u"][0] != 1000 {
			t.Fatalf("call %d mutated baseline payload unexpectedly: %+v", i, n)
		}
		if b.PersistedChanged(n) {
			t.Fatalf("call %d should not report persisted change during hold streak", i)
		}
		if !b.Changed(n) {
			t.Fatalf("call %d should report in-memory change (unknownEpochStreak incremented)", i)
		}
	}

	// Now commit streak 1 and streak 2 via SetBaseline -> streak 3 degrades and emits 200.
	for i := 1; i <= 2; i++ {
		u, _, _, n := b.ComputeDeltasWithEpoch(map[string][2]int64{"u": {1200, 0}}, nil, nil, "")
		if u["u"][0] != 0 || b.PersistedChanged(n) || !b.Changed(n) {
			t.Fatalf("committed hold %d unexpected: u=%v persistedChanged=%v changed=%v", i, u, b.PersistedChanged(n), b.Changed(n))
		}
		b.SetBaseline(n)
	}
	u3, _, _, n3 := b.ComputeDeltasWithEpoch(map[string][2]int64{"u": {1200, 0}}, nil, nil, "")
	if u3["u"][0] != 200 || n3.InstanceEpoch != "" || !b.PersistedChanged(n3) || !b.Changed(n3) {
		t.Fatalf("committed streak 3 expected degradation delta=200 epoch=\"\", got u=%v next=%+v", u3, n3)
	}
}
