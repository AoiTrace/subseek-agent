package limiter

import (
	"strings"
	"time"

	"github.com/AoiTrace/subseek-agent/internal/protocol"
)

const (
	IPExceedReject     = "reject"
	IPExceedKickOldest = "kick_oldest"
)

// UserPolicy represents the normalized per-user enforcement policy.
type UserPolicy struct {
	Email             string
	SpeedLimitBPS     int64
	DeviceLimit       int
	OnlineIPLimit     int
	IPExceedAction    string
	TempUntilUnix     int64
	TempSpeedLimitBPS int64
}

// PolicyFromProtocol converts a wire policy into normalized form.
// Composite "<inboundTag>::<email>" identifiers are normalized to baseEmail so
// rate limits, device limits, and online IP caps are shared across all inbounds.
func PolicyFromProtocol(p protocol.UserRateLimitPolicy) UserPolicy {
	action := strings.ToLower(strings.TrimSpace(p.IPExceedAction))
	if action != IPExceedKickOldest {
		action = IPExceedReject
	}
	_, baseEmail := SplitCompositeEmail(p.Email)
	return UserPolicy{
		Email:             baseEmail,
		SpeedLimitBPS:     p.SpeedLimitBPS,
		DeviceLimit:       p.DeviceLimit,
		OnlineIPLimit:     p.OnlineIPLimit,
		IPExceedAction:    action,
		TempUntilUnix:     p.TempUntilUnix,
		TempSpeedLimitBPS: p.TempSpeedLimitBPS,
	}
}

// EffectiveSpeedBPS returns the active speed cap (bytes/sec) at instant now.
// Semantics:
//   - If TempUntilUnix > 0 and now < TempUntilUnix:
//     return TempSpeedLimitBPS if > 0, else SpeedLimitBPS.
//   - If TempUntilUnix > 0 and now >= TempUntilUnix (expired):
//     if TempSpeedLimitBPS > 0, revert to base SpeedLimitBPS; else revert to 0 (unlimited).
//   - Otherwise return SpeedLimitBPS.
func (p UserPolicy) EffectiveSpeedBPS(now time.Time) int64 {
	if p.TempUntilUnix > 0 {
		if now.Unix() < p.TempUntilUnix {
			if p.TempSpeedLimitBPS > 0 {
				return p.TempSpeedLimitBPS
			}
			return maxInt64(p.SpeedLimitBPS, 0)
		}
		if p.TempSpeedLimitBPS > 0 {
			return maxInt64(p.SpeedLimitBPS, 0)
		}
		return 0
	}
	return maxInt64(p.SpeedLimitBPS, 0)
}

func maxInt64(a, b int64) int64 {
	if a > b {
		return a
	}
	return b
}
