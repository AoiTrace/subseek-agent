package limiter

import (
	"errors"
	"net"
	"sort"
	"sync"
	"sync/atomic"
	"time"

	"github.com/AoiTrace/subseek-agent/internal/protocol"
)

var (
	ErrDeviceLimitExceeded   = errors.New("user device/connection limit exceeded")
	ErrOnlineIPLimitExceeded = errors.New("user online IP limit exceeded")
)

type connEntry struct {
	id      uint64
	ip      string
	closeFn func()
	kicked  bool
}

type ipEntry struct {
	ip        string
	firstSeen time.Time
	firstSeq  uint64
	conns     map[uint64]*connEntry
}

type userState struct {
	email  string
	bucket *TokenBucket

	mu          sync.Mutex
	policy      UserPolicy
	activeConns int64
	nextConnID  uint64
	onlineIPs   map[string]*ipEntry

	// Atomic traffic counters for the current reporting window.
	upDelta   atomic.Int64
	downDelta atomic.Int64

	// Peak BPS tracked over 1-second tumbling windows (guarded by rateMu).
	rateMu      sync.Mutex
	winSec      int64
	winUp       int64
	winDown     int64
	peakUpBPS   int64
	peakDownBPS int64
}

func newUserState(email string, nowFn func() time.Time) *userState {
	return &userState{
		email:     email,
		bucket:    NewTokenBucketWithClock(0, nowFn),
		onlineIPs: make(map[string]*ipEntry),
		policy:    UserPolicy{Email: email, IPExceedAction: IPExceedReject},
	}
}

func (u *userState) effectiveRate(now time.Time) int64 {
	u.mu.Lock()
	rate := u.policy.EffectiveSpeedBPS(now)
	u.mu.Unlock()
	u.bucket.SetRate(rate)
	return rate
}

func (u *userState) recordUp(n int64, now time.Time) {
	if n <= 0 {
		return
	}
	u.upDelta.Add(n)
	u.rateMu.Lock()
	sec := now.Unix()
	if sec != u.winSec {
		u.winSec = sec
		u.winUp = 0
		u.winDown = 0
	}
	u.winUp += n
	if u.winUp > u.peakUpBPS {
		u.peakUpBPS = u.winUp
	}
	u.rateMu.Unlock()
}

func (u *userState) recordDown(n int64, now time.Time) {
	if n <= 0 {
		return
	}
	u.downDelta.Add(n)
	u.rateMu.Lock()
	sec := now.Unix()
	if sec != u.winSec {
		u.winSec = sec
		u.winUp = 0
		u.winDown = 0
	}
	u.winDown += n
	if u.winDown > u.peakDownBPS {
		u.peakDownBPS = u.winDown
	}
	u.rateMu.Unlock()
}

// ConnLease represents an admitted user connection; Release must be called on exit.
type ConnLease struct {
	once  sync.Once
	user  *userState
	entry *connEntry
}

// Release releases the connection slot and removes the IP when its last connection closes.
func (l *ConnLease) Release() {
	if l == nil || l.user == nil || l.entry == nil {
		return
	}
	l.once.Do(func() {
		u := l.user
		u.mu.Lock()
		defer u.mu.Unlock()
		if l.entry.kicked {
			return
		}
		l.entry.kicked = true
		if u.activeConns > 0 {
			u.activeConns--
		}
		if l.entry.ip != "" {
			if ie, ok := u.onlineIPs[l.entry.ip]; ok {
				delete(ie.conns, l.entry.id)
				if len(ie.conns) == 0 {
					delete(u.onlineIPs, l.entry.ip)
				}
			}
		}
	})
}

// Registry maintains per-user rate limit policies, active connection leases,
// online IP tables, traffic deltas, and the VisionLimiterHook bridge.
type Registry struct {
	mu    sync.RWMutex
	users map[string]*userState
	nowFn func() time.Time
}

// NewRegistry creates a new thread-safe Registry.
func NewRegistry() *Registry {
	return NewRegistryWithClock(time.Now)
}

// NewRegistryWithClock creates a Registry using an injectable clock.
func NewRegistryWithClock(nowFn func() time.Time) *Registry {
	if nowFn == nil {
		nowFn = time.Now
	}
	return &Registry{
		users: make(map[string]*userState),
		nowFn: nowFn,
	}
}

func (r *Registry) getOrCreateUser(email string) *userState {
	r.mu.RLock()
	u := r.users[email]
	r.mu.RUnlock()
	if u != nil {
		return u
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if u = r.users[email]; u == nil {
		u = newUserState(email, r.nowFn)
		r.users[email] = u
	}
	return u
}

func (r *Registry) getUser(email string) *userState {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.users[email]
}

// ApplyPolicies atomically applies a ratelimit.push payload without restarting Xray.
func (r *Registry) ApplyPolicies(replaceAll bool, policies []protocol.UserRateLimitPolicy, remove []string) int {
	now := r.nowFn()
	seen := make(map[string]struct{}, len(policies))
	applied := 0

	for _, raw := range policies {
		p := PolicyFromProtocol(raw)
		if p.Email == "" {
			continue
		}
		seen[p.Email] = struct{}{}
		u := r.getOrCreateUser(p.Email)
		u.mu.Lock()
		u.policy = p
		rate := p.EffectiveSpeedBPS(now)
		u.mu.Unlock()
		u.bucket.SetRate(rate)
		applied++
	}

	for _, email := range remove {
		u := r.getUser(email)
		if u == nil {
			continue
		}
		u.mu.Lock()
		u.policy = UserPolicy{Email: email, IPExceedAction: IPExceedReject}
		u.mu.Unlock()
		u.bucket.SetRate(0)
	}

	if replaceAll {
		r.mu.RLock()
		var toReset []*userState
		for email, u := range r.users {
			if _, ok := seen[email]; !ok {
				toReset = append(toReset, u)
			}
		}
		r.mu.RUnlock()
		for _, u := range toReset {
			u.mu.Lock()
			u.policy = UserPolicy{Email: u.email, IPExceedAction: IPExceedReject}
			u.mu.Unlock()
			u.bucket.SetRate(0)
		}
	}
	return applied
}

// RefreshExpired recalculates effective rates for users whose temp_until_unix has elapsed.
func (r *Registry) RefreshExpired(now time.Time) {
	r.mu.RLock()
	list := make([]*userState, 0, len(r.users))
	for _, u := range r.users {
		list = append(list, u)
	}
	r.mu.RUnlock()
	for _, u := range list {
		u.effectiveRate(now)
	}
}

// EffectiveSpeedBPS returns the current effective speed cap for email (0 = unlimited).
func (r *Registry) EffectiveSpeedBPS(email string) int64 {
	if email == "" {
		return 0
	}
	u := r.getUser(email)
	if u == nil {
		return 0
	}
	return u.effectiveRate(r.nowFn())
}

// ShouldLimit reports whether email currently has an active speed limit (> 0).
func (r *Registry) ShouldLimit(email string) bool {
	return r.EffectiveSpeedBPS(email) > 0
}

// GetBucket returns the user's dynamic TokenBucket (creating user state if needed).
func (r *Registry) GetBucket(email string) *TokenBucket {
	u := r.getOrCreateUser(email)
	u.effectiveRate(r.nowFn())
	return u.bucket
}

// AddUp records uplink bytes for email and updates peak uplink BPS.
func (r *Registry) AddUp(email string, n int64) {
	if email == "" || n <= 0 {
		return
	}
	r.getOrCreateUser(email).recordUp(n, r.nowFn())
}

// AddDown records downlink bytes for email and updates peak downlink BPS.
func (r *Registry) AddDown(email string, n int64) {
	if email == "" || n <= 0 {
		return
	}
	r.getOrCreateUser(email).recordDown(n, r.nowFn())
}

// AcquireConn enforces device_limit and online_ip_limit for a new user connection.
// On ip_exceed_action == "kick_oldest", all active connections belonging to the oldest
// online IP are evicted and their closeFn callbacks are invoked outside the lock.
func (r *Registry) AcquireConn(email, clientIP string, closeFn func()) (*ConnLease, error) {
	if email == "" {
		return nil, nil
	}
	ip := normalizeIP(clientIP)
	u := r.getOrCreateUser(email)
	now := r.nowFn()

	var toKick []func()

	u.mu.Lock()
	pol := u.policy
	if pol.OnlineIPLimit > 0 && ip != "" {
		if _, alreadyOnline := u.onlineIPs[ip]; !alreadyOnline && len(u.onlineIPs) >= pol.OnlineIPLimit {
			if pol.IPExceedAction != IPExceedKickOldest {
				u.mu.Unlock()
				return nil, ErrOnlineIPLimitExceeded
			}
			// Find oldest online IP deterministically.
			var oldest *ipEntry
			for _, ie := range u.onlineIPs {
				if oldest == nil || ie.firstSeen.Before(oldest.firstSeen) ||
					(ie.firstSeen.Equal(oldest.firstSeen) && ie.firstSeq < oldest.firstSeq) {
					oldest = ie
				}
			}
			if oldest != nil {
				delete(u.onlineIPs, oldest.ip)
				for _, ce := range oldest.conns {
					if !ce.kicked {
						ce.kicked = true
						if u.activeConns > 0 {
							u.activeConns--
						}
						if ce.closeFn != nil {
							toKick = append(toKick, ce.closeFn)
						}
					}
				}
			}
		}
	}

	if pol.DeviceLimit > 0 && int(u.activeConns) >= pol.DeviceLimit {
		u.mu.Unlock()
		// Still kick oldest if we evicted it? Actually device limit applies after eviction.
		for _, fn := range toKick {
			fn()
		}
		return nil, ErrDeviceLimitExceeded
	}

	u.nextConnID++
	ce := &connEntry{
		id:      u.nextConnID,
		ip:      ip,
		closeFn: closeFn,
	}
	u.activeConns++
	if ip != "" {
		ie, ok := u.onlineIPs[ip]
		if !ok {
			ie = &ipEntry{
				ip:        ip,
				firstSeen: now,
				firstSeq:  ce.id,
				conns:     make(map[uint64]*connEntry),
			}
			u.onlineIPs[ip] = ie
		}
		ie.conns[ce.id] = ce
	}
	u.mu.Unlock()

	// Invoke evicted connection callbacks outside mutex to prevent deadlocks.
	for _, fn := range toKick {
		fn()
	}

	return &ConnLease{user: u, entry: ce}, nil
}

// WrapVisionConn implements xray/proxy.VisionLimiterFunc.
// ZERO-OVERHEAD FAST PATH: returns nil when the user has no active speed limit so
// XTLS-RPRX-VISION keeps native Linux splice zero-copy passthrough.
func (r *Registry) WrapVisionConn(email string, rawConn net.Conn) net.Conn {
	if email == "" || rawConn == nil {
		return nil
	}
	u := r.getUser(email)
	if u == nil {
		return nil
	}
	if u.effectiveRate(r.nowFn()) <= 0 {
		return nil
	}
	return NewRateConn(rawConn, u, r.nowFn)
}

// TotalActiveConns returns total active connections across all users.
func (r *Registry) TotalActiveConns() int64 {
	r.mu.RLock()
	list := make([]*userState, 0, len(r.users))
	for _, u := range r.users {
		list = append(list, u)
	}
	r.mu.RUnlock()
	var total int64
	for _, u := range list {
		u.mu.Lock()
		total += u.activeConns
		u.mu.Unlock()
	}
	return total
}

// OnlineUsersCount returns the number of distinct users with >= 1 active connection or online IP.
func (r *Registry) OnlineUsersCount() int {
	r.mu.RLock()
	list := make([]*userState, 0, len(r.users))
	for _, u := range r.users {
		list = append(list, u)
	}
	r.mu.RUnlock()
	count := 0
	for _, u := range list {
		u.mu.Lock()
		if u.activeConns > 0 || len(u.onlineIPs) > 0 {
			count++
		}
		u.mu.Unlock()
	}
	return count
}

// SnapshotAndReset collects per-user byte deltas, peaks, active connection counts,
// and online IP lists, resetting interval delta/peak counters for the next window.
func (r *Registry) SnapshotAndReset(now time.Time) []protocol.UserTrafficDelta {
	r.mu.RLock()
	list := make([]*userState, 0, len(r.users))
	for _, u := range r.users {
		list = append(list, u)
	}
	r.mu.RUnlock()

	out := make([]protocol.UserTrafficDelta, 0, len(list))
	for _, u := range list {
		u.effectiveRate(now)

		up := u.upDelta.Swap(0)
		down := u.downDelta.Swap(0)

		u.rateMu.Lock()
		peakUp := u.peakUpBPS
		peakDown := u.peakDownBPS
		u.peakUpBPS = 0
		u.peakDownBPS = 0
		u.winUp = 0
		u.winDown = 0
		u.winSec = now.Unix()
		u.rateMu.Unlock()

		u.mu.Lock()
		active := u.activeConns
		var ipDetails []protocol.OnlineIPInfo
		if len(u.onlineIPs) > 0 {
			ipDetails = make([]protocol.OnlineIPInfo, 0, len(u.onlineIPs))
			for _, ie := range u.onlineIPs {
				ipDetails = append(ipDetails, protocol.OnlineIPInfo{
					IP:          ie.ip,
					ConnCount:   len(ie.conns),
					FirstSeenAt: ie.firstSeen.Unix(),
				})
			}
		}
		u.mu.Unlock()

		sort.Slice(ipDetails, func(i, j int) bool {
			if ipDetails[i].FirstSeenAt != ipDetails[j].FirstSeenAt {
				return ipDetails[i].FirstSeenAt < ipDetails[j].FirstSeenAt
			}
			return ipDetails[i].IP < ipDetails[j].IP
		})
		var ips []string
		if len(ipDetails) > 0 {
			ips = make([]string, 0, len(ipDetails))
			for _, d := range ipDetails {
				ips = append(ips, d.IP)
			}
		}

		if up == 0 && down == 0 && active == 0 && len(ips) == 0 {
			continue
		}
		out = append(out, protocol.UserTrafficDelta{
			Email:           u.email,
			UpBytes:         up,
			DownBytes:       down,
			PeakUpBPS:       peakUp,
			PeakDownBPS:     peakDown,
			ActiveConns:     int(active),
			OnlineIPs:       ips,
			OnlineIPDetails: ipDetails,
		})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Email < out[j].Email })
	return out
}

func normalizeIP(addr string) string {
	if addr == "" {
		return ""
	}
	if host, _, err := net.SplitHostPort(addr); err == nil {
		return host
	}
	return addr
}
