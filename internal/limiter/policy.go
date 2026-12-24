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
//     when TempSpeedLimitBPS > 0, return the stricter positive limit between
//     SpeedLimitBPS and TempSpeedLimitBPS; otherwise return SpeedLimitBPS.
//   - Otherwise (no temp limit or expired), ALWAYS restore base SpeedLimitBPS.
func (p UserPolicy) EffectiveSpeedBPS(now time.Time) int64 {
	base := maxInt64(p.SpeedLimitBPS, 0)
	if p.TempUntilUnix > 0 && now.Unix() < p.TempUntilUnix {
		if p.TempSpeedLimitBPS > 0 {
			if base > 0 && base < p.TempSpeedLimitBPS {
				return base
			}
			return p.TempSpeedLimitBPS
		}
		return base
	}
	return base
}

func maxInt64(a, b int64) int64 {
	if a > b {
		return a
	}
	return b
}
