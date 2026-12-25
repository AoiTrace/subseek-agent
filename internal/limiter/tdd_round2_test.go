package limiter

import (
	"testing"

	"github.com/AoiTrace/subseek-agent/internal/protocol"
)

// M5: Re-applying the exact same policy version (version == LastAppliedVersion())
// must be accepted and applied idempotently; only strictly older versions (<) are rejected.
func TestM5ApplyPoliciesVersionedSameVersionIdempotent(t *testing.T) {
	reg := NewRegistry()

	applied, accepted := reg.ApplyPoliciesVersioned(10, true, []protocol.UserRateLimitPolicy{
		{Email: "alice@subseek", SpeedLimitBPS: 2048},
	}, nil)
	if !accepted || applied != 1 || reg.LastAppliedVersion() != 10 || reg.EffectiveSpeedBPS("alice@subseek") != 2048 {
		t.Fatalf("initial v10 failed: applied=%d accepted=%v ver=%d speed=%d", applied, accepted, reg.LastAppliedVersion(), reg.EffectiveSpeedBPS("alice@subseek"))
	}

	// Same version v10 MUST be accepted (kills '<' -> '<=' mutant M5).
	appliedSame, acceptedSame := reg.ApplyPoliciesVersioned(10, true, []protocol.UserRateLimitPolicy{
		{Email: "alice@subseek", SpeedLimitBPS: 8192},
	}, nil)
	if !acceptedSame || appliedSame != 1 {
		t.Fatalf("M5 FAILED: same-version v10 must be accepted, got applied=%d accepted=%v", appliedSame, acceptedSame)
	}
	if got := reg.EffectiveSpeedBPS("alice@subseek"); got != 8192 {
		t.Fatalf("M5 FAILED: same-version v10 did not update policy, got speed=%d want=8192", got)
	}
	if reg.LastAppliedVersion() != 10 {
		t.Fatalf("expected LastAppliedVersion=10, got %d", reg.LastAppliedVersion())
	}

	// Strictly smaller version v9 MUST be rejected.
	appliedOld, acceptedOld := reg.ApplyPoliciesVersioned(9, true, []protocol.UserRateLimitPolicy{
		{Email: "alice@subseek", SpeedLimitBPS: 999999},
	}, nil)
	if acceptedOld || appliedOld != 0 || reg.EffectiveSpeedBPS("alice@subseek") != 8192 || reg.LastAppliedVersion() != 10 {
		t.Fatalf("expected stale v9 rejected, got applied=%d accepted=%v speed=%d ver=%d", appliedOld, acceptedOld, reg.EffectiveSpeedBPS("alice@subseek"), reg.LastAppliedVersion())
	}
}
