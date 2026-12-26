package xray

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// C4-02: Once a trusted InstanceEpoch is established, a transient empty epoch reading
// MUST hold without emitting deltas or overwriting the baseline so subsequent recovery
// to either a new epoch or the same epoch conserves exact byte totals.
func TestExternalStatsUnknownEpochHoldThenNewEpoch(t *testing.T) {
	b, err := NewExternalStatsBaseline("")
	if err != nil {
		t.Fatal(err)
	}
	var total int64

	// Step 1: Establish baseline at 1000 with epoch "111:10".
	u1, _, _, n1 := b.ComputeDeltasWithEpoch(map[string][2]int64{"u": {1000, 0}}, nil, nil, "111:10")
	total += u1["u"][0]
	b.SetBaseline(n1)

	// Step 2: Transient unknown epoch reading with counter 1500 -> MUST hold (delta=0, PersistedChanged=false).
	u2, _, _, n2 := b.ComputeDeltasWithEpoch(map[string][2]int64{"u": {1500, 0}}, nil, nil, "")
	if u2["u"][0] != 0 {
		t.Fatalf("C4-02 FAILED: transient unknown epoch emitted delta=%d, want 0", u2["u"][0])
	}
	if b.PersistedChanged(n2) {
		t.Fatalf("C4-02 FAILED: transient unknown epoch must not advance persisted baseline (PersistedChanged=true, next=%+v)", n2)
	}
	total += u2["u"][0]
	if b.Changed(n2) {
		b.SetBaseline(n2)
	}

	// Step 3: Recover with new epoch "222:99" and counter 1600 -> restart detected, full 1600 emitted.
	u3, _, _, n3 := b.ComputeDeltasWithEpoch(map[string][2]int64{"u": {1600, 0}}, nil, nil, "222:99")
	total += u3["u"][0]
	b.SetBaseline(n3)

	if total != 2600 {
		t.Fatalf("C4-02 FAILED: expected total 1000 + 0 + 1600 = 2600, got %d (u3=%v)", total, u3)
	}
}

func TestExternalStatsUnknownEpochHoldThenSameEpoch(t *testing.T) {
	b, err := NewExternalStatsBaseline("")
	if err != nil {
		t.Fatal(err)
	}
	var total int64

	u1, _, _, n1 := b.ComputeDeltasWithEpoch(map[string][2]int64{"u": {1000, 0}}, nil, nil, "111:10")
	total += u1["u"][0]
	b.SetBaseline(n1)

	u2, _, _, n2 := b.ComputeDeltasWithEpoch(map[string][2]int64{"u": {1500, 0}}, nil, nil, "")
	if u2["u"][0] != 0 || b.PersistedChanged(n2) {
		t.Fatalf("C4-02 FAILED: expected hold on transient unknown epoch, got delta=%v persistedChanged=%v", u2, b.PersistedChanged(n2))
	}
	b.SetBaseline(n2)

	u3, _, _, n3 := b.ComputeDeltasWithEpoch(map[string][2]int64{"u": {1600, 0}}, nil, nil, "111:10")
	total += u3["u"][0]
	b.SetBaseline(n3)

	if total != 1600 {
		t.Fatalf("C4-02 FAILED: expected total 1000 + 0 + 600 = 1600, got %d (u3=%v)", total, u3)
	}
}

func TestExternalStatsPersistentUnknownEpochDegradesAfterThree(t *testing.T) {
	b, err := NewExternalStatsBaseline("")
	if err != nil {
		t.Fatal(err)
	}

	_, _, _, n1 := b.ComputeDeltasWithEpoch(map[string][2]int64{"u": {1000, 0}}, nil, nil, "111:10")
	b.SetBaseline(n1)

	// First two committed empty epochs hold cleanly (PersistedChanged=false, Changed=true for streak).
	for i := 1; i <= 2; i++ {
		u, _, _, n := b.ComputeDeltasWithEpoch(map[string][2]int64{"u": {1200, 0}}, nil, nil, "")
		if u["u"][0] != 0 || b.PersistedChanged(n) || !b.Changed(n) {
			t.Fatalf("streak %d: expected hold (delta=0, persistedChanged=false, changed=true), got delta=%v persistedChanged=%v changed=%v",
				i, u, b.PersistedChanged(n), b.Changed(n))
		}
		b.SetBaseline(n)
	}

	// Third consecutive empty epoch degrades cleanly to epochless mode.
	u3, _, _, n3 := b.ComputeDeltasWithEpoch(map[string][2]int64{"u": {1200, 0}}, nil, nil, "")
	if u3["u"][0] != 200 || n3.InstanceEpoch != "" || !b.PersistedChanged(n3) || !b.Changed(n3) {
		t.Fatalf("C4-02 FAILED: streak 3 must degrade to epochless mode and emit delta=200, got delta=%v next=%+v persistedChanged=%v changed=%v",
			u3, n3, b.PersistedChanged(n3), b.Changed(n3))
	}
	b.SetBaseline(n3)

	// Subsequent empty epoch continues monotonic diffing without further hold.
	u4, _, _, n4 := b.ComputeDeltasWithEpoch(map[string][2]int64{"u": {1500, 0}}, nil, nil, "")
	if u4["u"][0] != 300 || n4.InstanceEpoch != "" {
		t.Fatalf("expected post-degradation epochless diff 300, got delta=%v next=%+v", u4, n4)
	}
}

// O4-01: Files sorting lexically after zz-subseek-api.json that define top-level
// "api" or "routing" keys override the subseek-api contract and must produce an
// explicit conflict diagnostic naming the offending file.
func TestConfDirLateFileAfterOverrideReturnsConflictDiagnostic(t *testing.T) {
	base := []byte(`{"log":{"loglevel":"none"},"inbounds":[{"tag":"vless-in","listen":"127.0.0.1","port":18443,"protocol":"vless","settings":{"clients":[],"decryption":"none"}}],"outbounds":[{"tag":"direct","protocol":"freedom"}]}`)

	t.Run("late-routing-file-rejected", func(t *testing.T) {
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, "zzz-custom-routing.json"), []byte(`{"routing":{"rules":[{"type":"field","domain":["example.com"],"outboundTag":"direct"}]}}`), 0o600); err != nil {
			t.Fatal(err)
		}
		ext := NewExternalManager("xray", "", dir, "127.0.0.1:19085")
		if _, _, err := ext.EnsureExternalAPIConfigWithOverride(base); err == nil {
			t.Fatalf("O4-01 FAILED: expected conflict error for zzz-custom-routing.json sorting after %s", overrideAPIFileName)
		} else if !strings.Contains(err.Error(), "zzz-custom-routing.json") || !strings.Contains(err.Error(), overrideAPIFileName) {
			t.Fatalf("O4-01 FAILED: error must name conflicting file and %s, got: %v", overrideAPIFileName, err)
		}
	})

	t.Run("late-api-file-rejected-in-preflight", func(t *testing.T) {
		dir := t.TempDir()
		mainDoc := map[string]any{
			"api":       map[string]any{"tag": "subseek-api", "services": []string{"HandlerService", "StatsService"}},
			"stats":     map[string]any{},
			"inbounds":  []any{map[string]any{"tag": "subseek-api-in", "listen": "127.0.0.1", "port": 19085, "protocol": "dokodemo-door", "settings": map[string]any{"address": "127.0.0.1"}}},
			"outbounds": []any{map[string]any{"tag": "direct", "protocol": "freedom"}},
			"routing":   map[string]any{"rules": []any{map[string]any{"type": "field", "inboundTag": []string{"subseek-api-in"}, "outboundTag": "subseek-api"}}},
		}
		rawMain, _ := json.Marshal(mainDoc)
		if err := os.WriteFile(filepath.Join(dir, mainConfigFileName), rawMain, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "zzz-custom-api.json"), []byte(`{"api":{"tag":"other-api","services":["StatsService"]}}`), 0o600); err != nil {
			t.Fatal(err)
		}
		err := validateMergedConfDirWithAPI(dir, "127.0.0.1:19085")
		if err == nil {
			t.Fatalf("O4-01 FAILED: expected preflight conflict error for zzz-custom-api.json")
		}
		if !strings.Contains(err.Error(), "zzz-custom-api.json") || !strings.Contains(err.Error(), overrideAPIFileName) {
			t.Fatalf("O4-01 FAILED: preflight error must name zzz-custom-api.json and %s, got: %v", overrideAPIFileName, err)
		}
	})

	t.Run("late-unrelated-inbound-file-allowed", func(t *testing.T) {
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, "zzz-extra-inbound.json"), []byte(`{"inbounds":[]}`), 0o600); err != nil {
			t.Fatal(err)
		}
		ext := NewExternalManager("xray", "", dir, "127.0.0.1:19085")
		if _, _, err := ext.EnsureExternalAPIConfigWithOverride(base); err != nil {
			t.Fatalf("unrelated late file without api/routing should be allowed, got: %v", err)
		}
	})
}
