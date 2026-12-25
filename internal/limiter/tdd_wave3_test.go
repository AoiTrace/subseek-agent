package limiter

import (
	"testing"

	"github.com/AoiTrace/subseek-agent/internal/protocol"
)

// R3-06: Registry must ignore older ratelimit.push versions once a newer version has been applied.
func TestR306RegistryRejectsStaleRateLimitVersion(t *testing.T) {
	reg := NewRegistry()

	applied, accepted := reg.ApplyPoliciesVersioned(10, true, []protocol.UserRateLimitPolicy{
		{Email: "alice@subseek", SpeedLimitBPS: 2048},
	}, nil)
	if !accepted || applied != 1 || reg.LastAppliedVersion() != 10 {
		t.Fatalf("expected v10 accepted, got applied=%d accepted=%v ver=%d", applied, accepted, reg.LastAppliedVersion())
	}

	// Out-of-order stale v9 MUST be rejected!
	appliedOld, acceptedOld := reg.ApplyPoliciesVersioned(9, true, []protocol.UserRateLimitPolicy{
		{Email: "alice@subseek", SpeedLimitBPS: 999999},
	}, nil)
	if acceptedOld || appliedOld != 0 {
		t.Fatalf("R3-06 FAILED: expected stale v9 rejected, got applied=%d accepted=%v", appliedOld, acceptedOld)
	}
	if got := reg.EffectiveSpeedBPS("alice@subseek"); got != 2048 {
		t.Fatalf("R3-06 FAILED: stale v9 overwrote policy to %d (want 2048)", got)
	}
	if reg.LastAppliedVersion() != 10 {
		t.Fatalf("expected LastAppliedVersion still 10, got %d", reg.LastAppliedVersion())
	}

	// Newer v11 MUST apply and update LastAppliedVersion.
	appliedNew, acceptedNew := reg.ApplyPoliciesVersioned(11, false, []protocol.UserRateLimitPolicy{
		{Email: "alice@subseek", SpeedLimitBPS: 4096},
	}, nil)
	if !acceptedNew || appliedNew != 1 || reg.EffectiveSpeedBPS("alice@subseek") != 4096 || reg.LastAppliedVersion() != 11 {
		t.Fatalf("expected v11 applied, got applied=%d accepted=%v speed=%d ver=%d", appliedNew, acceptedNew, reg.EffectiveSpeedBPS("alice@subseek"), reg.LastAppliedVersion())
	}
}
