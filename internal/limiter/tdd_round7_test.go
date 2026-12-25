package limiter

import (
	"testing"

	"github.com/AoiTrace/subseek-agent/internal/protocol"
)

// R6-STR-02: An incremental ratelimit.push (ReplaceAll: false) with version > 1
// arriving on a fresh Registry (lastAppliedVersion == 0) must apply immediately
// without advancing lastAppliedVersion, so an in-flight authoritative full snapshot
// (ReplaceAll: true) with a slightly lower version is not rejected.
func TestPostRestartIncrementalDeltaDoesNotBlockAuthoritativeFullSnapshot(t *testing.T) {
	reg := NewRegistry()

	appliedInc, acceptedInc := reg.ApplyPoliciesVersioned(50, false, []protocol.UserRateLimitPolicy{
		{Email: "userA@subseek", SpeedLimitBPS: 1024},
	}, nil)
	if !acceptedInc || appliedInc != 1 {
		t.Fatalf("expected incremental v50 accepted, got applied=%d accepted=%v", appliedInc, acceptedInc)
	}
	if got := reg.EffectiveSpeedBPS("userA@subseek"); got != 1024 {
		t.Fatalf("expected userA speed=1024 applied immediately, got %d", got)
	}
	if got := reg.LastAppliedVersion(); got != 0 {
		t.Fatalf("R6-STR-02: incremental v50 before full baseline must leave LastAppliedVersion=0, got %d", got)
	}

	// Authoritative full snapshot compiled at v49 MUST be accepted and establish baseline.
	appliedFull, acceptedFull := reg.ApplyPoliciesVersioned(49, true, []protocol.UserRateLimitPolicy{
		{Email: "userA@subseek", SpeedLimitBPS: 2048},
		{Email: "userB@subseek", SpeedLimitBPS: 4096},
	}, nil)
	if !acceptedFull || appliedFull != 2 {
		t.Fatalf("R6-STR-02: authoritative full snapshot v49 must be accepted, got applied=%d accepted=%v", appliedFull, acceptedFull)
	}
	if got := reg.LastAppliedVersion(); got != 49 {
		t.Fatalf("expected LastAppliedVersion=49 after full snapshot, got %d", got)
	}
	if got := reg.EffectiveSpeedBPS("userA@subseek"); got != 2048 {
		t.Fatalf("expected userA speed=2048 from v49 snapshot, got %d", got)
	}
	if got := reg.EffectiveSpeedBPS("userB@subseek"); got != 4096 {
		t.Fatalf("expected userB speed=4096 from v49 snapshot, got %d", got)
	}

	// Once baseline curVer=49 is established, stale incremental v48 MUST be rejected.
	appliedStale, acceptedStale := reg.ApplyPoliciesVersioned(48, false, []protocol.UserRateLimitPolicy{
		{Email: "userB@subseek", SpeedLimitBPS: 99999},
	}, nil)
	if acceptedStale || appliedStale != 0 {
		t.Fatalf("expected stale incremental v48 rejected after baseline v49, got applied=%d accepted=%v", appliedStale, acceptedStale)
	}
	if got := reg.EffectiveSpeedBPS("userB@subseek"); got != 4096 {
		t.Fatalf("expected userB speed unchanged at 4096, got %d", got)
	}

	// Newer incremental v51 after baseline v49 MUST advance LastAppliedVersion to 51.
	appliedNext, acceptedNext := reg.ApplyPoliciesVersioned(51, false, []protocol.UserRateLimitPolicy{
		{Email: "userB@subseek", SpeedLimitBPS: 8192},
	}, nil)
	if !acceptedNext || appliedNext != 1 || reg.LastAppliedVersion() != 51 || reg.EffectiveSpeedBPS("userB@subseek") != 8192 {
		t.Fatalf("expected incremental v51 applied and version advanced, got applied=%d accepted=%v ver=%d speed=%d",
			appliedNext, acceptedNext, reg.LastAppliedVersion(), reg.EffectiveSpeedBPS("userB@subseek"))
	}

	// Version 1 incremental on a fresh Registry establishes version 1 normally.
	regV1 := NewRegistry()
	appliedV1, acceptedV1 := regV1.ApplyPoliciesVersioned(1, false, []protocol.UserRateLimitPolicy{
		{Email: "userC@subseek", SpeedLimitBPS: 512},
	}, nil)
	if !acceptedV1 || appliedV1 != 1 || regV1.LastAppliedVersion() != 1 || regV1.EffectiveSpeedBPS("userC@subseek") != 512 {
		t.Fatalf("expected initial incremental v1 to set LastAppliedVersion=1, got applied=%d accepted=%v ver=%d speed=%d",
			appliedV1, acceptedV1, regV1.LastAppliedVersion(), regV1.EffectiveSpeedBPS("userC@subseek"))
	}
}
