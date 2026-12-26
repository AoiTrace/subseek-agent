package limiter

import (
	"testing"

	"github.com/AoiTrace/subseek-agent/internal/protocol"
)

// R4-01: On a cold-started Registry (lastAppliedVersion == 0), receiving incremental
// v50 followed by an out-of-order stale incremental v48 MUST reject v48 and keep v50's policy.
func TestColdBootOutOfOrderIncrementalDeltaRejected(t *testing.T) {
	reg := NewRegistry()

	applied50, accepted50 := reg.ApplyPoliciesVersioned(50, false, []protocol.UserRateLimitPolicy{
		{Email: "alice@subseek", SpeedLimitBPS: 5000},
	}, nil)
	if !accepted50 || applied50 != 1 {
		t.Fatalf("expected incremental v50 accepted, got applied=%d accepted=%v", applied50, accepted50)
	}
	if got := reg.LastAppliedVersion(); got != 0 {
		t.Fatalf("expected LastAppliedVersion=0 before authoritative full snapshot, got %d", got)
	}
	if got := reg.EffectiveSpeedBPS("alice@subseek"); got != 5000 {
		t.Fatalf("expected speed=5000 from v50, got %d", got)
	}

	// Late stale incremental v48 MUST be rejected.
	applied48, accepted48 := reg.ApplyPoliciesVersioned(48, false, []protocol.UserRateLimitPolicy{
		{Email: "alice@subseek", SpeedLimitBPS: 4800},
	}, nil)
	if accepted48 || applied48 != 0 {
		t.Fatalf("R4-01 FAILED: expected stale incremental v48 rejected after v50 on cold boot, got applied=%d accepted=%v", applied48, accepted48)
	}
	if got := reg.EffectiveSpeedBPS("alice@subseek"); got != 5000 {
		t.Fatalf("R4-01 FAILED: stale incremental v48 overwrote speed to %d (want 5000)", got)
	}

	// Authoritative full snapshot v49 MUST still be accepted (R6-STR-02 compatibility).
	applied49, accepted49 := reg.ApplyPoliciesVersioned(49, true, []protocol.UserRateLimitPolicy{
		{Email: "alice@subseek", SpeedLimitBPS: 4900},
	}, nil)
	if !accepted49 || applied49 != 1 || reg.LastAppliedVersion() != 49 || reg.EffectiveSpeedBPS("alice@subseek") != 4900 {
		t.Fatalf("expected authoritative full snapshot v49 accepted, got applied=%d accepted=%v ver=%d speed=%d",
			applied49, accepted49, reg.LastAppliedVersion(), reg.EffectiveSpeedBPS("alice@subseek"))
	}
}
