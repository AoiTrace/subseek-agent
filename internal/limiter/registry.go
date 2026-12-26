package limiter

import (
	"errors"
	"net"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/AoiTrace/subseek-agent/internal/protocol"
)

// SplitCompositeEmail decodes a colon-free runtime email ("<tag>~~<email>" or
// "~0.<email>") or legacy "<inboundTag>::<baseEmail>" identifier.
func SplitCompositeEmail(raw string) (inboundTag, baseEmail string) {
	return protocol.DecodeRuntimeEmail(raw)
}

func resolveEmailAndTag(rawEmail, explicitTag string) (inboundTag, baseEmail string) {
	tagFromEmail, baseEmail := SplitCompositeEmail(rawEmail)
	tag := strings.TrimSpace(explicitTag)
	if tag == "" {
		tag = tagFromEmail
	}
	return tag, baseEmail
}

var (
	ErrDeviceLimitExceeded   = errors.New("user device/connection limit exceeded")
	ErrOnlineIPLimitExceeded = errors.New("user online IP limit exceeded")
)

type connEntry struct {
	id         uint64
	ip         string
	inboundTag string
	closeFn    func()
	kicked     bool
}

type ipEntry struct {
	ip        string
	firstSeen time.Time
	firstSeq  uint64
	conns     map[uint64]*connEntry
}

// inboundFlow tracks byte deltas and 1-second tumbling-window peak BPS for a
// single (baseEmail, inboundTag) stream while sharing the parent userState's
// TokenBucket, DeviceLimit, and OnlineIPLimit.
type inboundFlow struct {
	tag string

	upDelta   atomic.Int64
	downDelta atomic.Int64

	rateMu      sync.Mutex
	winSec      int64
	winUp       int64
	winDown     int64
	peakUpBPS   int64
	peakDownBPS int64
}

func (f *inboundFlow) recordUp(n int64, now time.Time) {
	if n <= 0 {
		return
	}
	f.upDelta.Add(n)
	f.rateMu.Lock()
	sec := now.Unix()
	if sec != f.winSec {
		f.winSec = sec
		f.winUp = 0
		f.winDown = 0
	}
	f.winUp += n
	if f.winUp > f.peakUpBPS {
		f.peakUpBPS = f.winUp
	}
	f.rateMu.Unlock()
}

func (f *inboundFlow) recordDown(n int64, now time.Time) {
	if n <= 0 {
		return
	}
	f.downDelta.Add(n)
	f.rateMu.Lock()
	sec := now.Unix()
	if sec != f.winSec {
		f.winSec = sec
		f.winUp = 0
		f.winDown = 0
	}
	f.winDown += n
	if f.winDown > f.peakDownBPS {
		f.peakDownBPS = f.winDown
	}
	f.rateMu.Unlock()
}

type userState struct {
	email  string
	bucket *TokenBucket

	mu           sync.Mutex
	policy       UserPolicy
	activeConns  int64
	inboundConns map[string]int64
	nextConnID   uint64
	onlineIPs    map[string]*ipEntry

	flowsMu sync.RWMutex
	flows   map[string]*inboundFlow
}

func newUserState(email string, nowFn func() time.Time) *userState {
	return &userState{
		email:        email,
		bucket:       NewTokenBucketWithClock(0, nowFn),
		inboundConns: make(map[string]int64),
		onlineIPs:    make(map[string]*ipEntry),
		flows:        make(map[string]*inboundFlow),
		policy:       UserPolicy{Email: email, IPExceedAction: IPExceedReject},
	}
}

func (u *userState) getOrCreateFlow(inboundTag string) *inboundFlow {
	u.flowsMu.RLock()
	f := u.flows[inboundTag]
	u.flowsMu.RUnlock()
	if f != nil {
		return f
	}
	u.flowsMu.Lock()
	defer u.flowsMu.Unlock()
	if f = u.flows[inboundTag]; f == nil {
		f = &inboundFlow{tag: inboundTag}
		u.flows[inboundTag] = f
	}
	return f
}

func (u *userState) effectiveRate(now time.Time) int64 {
	u.mu.Lock()
	rate := u.policy.EffectiveSpeedBPS(now)
	u.mu.Unlock()
	u.bucket.SetRate(rate)
	return rate
}

func (u *userState) recordUp(inboundTag string, n int64, now time.Time) {
	if n <= 0 {
		return
	}
	u.getOrCreateFlow(inboundTag).recordUp(n, now)
}

func (u *userState) recordDown(inboundTag string, n int64, now time.Time) {
	if n <= 0 {
		return
	}
	u.getOrCreateFlow(inboundTag).recordDown(n, now)
}

func (u *userState) decInboundConnLocked(inboundTag string) {
	if c := u.inboundConns[inboundTag]; c <= 1 {
		delete(u.inboundConns, inboundTag)
	} else {
		u.inboundConns[inboundTag] = c - 1
	}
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
		u.decInboundConnLocked(l.entry.inboundTag)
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
	applyMu             sync.Mutex
	mu                  sync.RWMutex
	users               map[string]*userState
	lastAppliedVersion  int64
	coldBootMaxDeltaVer int64
	nowFn               func() time.Time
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

// LastAppliedVersion returns the highest accepted ratelimit policy version.
func (r *Registry) LastAppliedVersion() int64 {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.lastAppliedVersion
}

// ApplyPolicies atomically applies a ratelimit.push payload without restarting Xray.
func (r *Registry) ApplyPolicies(replaceAll bool, policies []protocol.UserRateLimitPolicy, remove []string) int {
	applied, _ := r.ApplyPoliciesVersioned(0, replaceAll, policies, remove)
	return applied
}

// ApplyPoliciesVersioned applies policies only if version is unset (0) or >= the
// highest previously applied positive version, preventing out-of-order stale pushes
// from overwriting newer rate limit snapshots.
func (r *Registry) ApplyPoliciesVersioned(version int64, replaceAll bool, policies []protocol.UserRateLimitPolicy, remove []string) (applied int, accepted bool) {
	r.applyMu.Lock()
	defer r.applyMu.Unlock()

	r.mu.RLock()
	curVer := r.lastAppliedVersion
	coldMax := r.coldBootMaxDeltaVer
	r.mu.RUnlock()
	if version > 0 {
		if curVer > 0 && version < curVer {
			return 0, false
		}
		if curVer == 0 && !replaceAll && coldMax > 0 && version < coldMax {
			return 0, false
		}
	}

	now := r.nowFn()
	seen := make(map[string]struct{}, len(policies))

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

	for _, rawEmail := range remove {
		_, email := SplitCompositeEmail(rawEmail)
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

	if version > 0 {
		r.mu.Lock()
		if replaceAll {
			if version > r.lastAppliedVersion {
				r.lastAppliedVersion = version
			}
			r.coldBootMaxDeltaVer = 0
		} else if r.lastAppliedVersion > 0 {
			if version > r.lastAppliedVersion {
				r.lastAppliedVersion = version
			}
		} else if version == 1 {
			r.lastAppliedVersion = 1
			r.coldBootMaxDeltaVer = 0
		} else if version > r.coldBootMaxDeltaVer {
			r.coldBootMaxDeltaVer = version
		}
		r.mu.Unlock()
	}
	return applied, true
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
	_, baseEmail := SplitCompositeEmail(email)
	if baseEmail == "" {
		return 0
	}
	u := r.getUser(baseEmail)
	if u == nil {
		return 0
	}
	return u.effectiveRate(r.nowFn())
}

// ShouldLimit reports whether email currently has an active speed limit (> 0).
func (r *Registry) ShouldLimit(email string) bool {
	return r.EffectiveSpeedBPS(email) > 0
}

// GetBucket returns the user's shared dynamic TokenBucket (creating user state if needed).
func (r *Registry) GetBucket(email string) *TokenBucket {
	_, baseEmail := SplitCompositeEmail(email)
	u := r.getOrCreateUser(baseEmail)
	u.effectiveRate(r.nowFn())
	return u.bucket
}

// RestoreTrafficDeltas losslessly restores unaccepted byte/peak deltas back into
// the corresponding (baseEmail, inboundTag) flow counters under backpressure.
func (r *Registry) RestoreTrafficDeltas(deltas []protocol.UserTrafficDelta) {
	for _, d := range deltas {
		if d.UpBytes <= 0 && d.DownBytes <= 0 && d.PeakUpBPS <= 0 && d.PeakDownBPS <= 0 {
			continue
		}
		tag, baseEmail := resolveEmailAndTag(d.Email, d.InboundTag)
		if baseEmail == "" {
			continue
		}
		f := r.getOrCreateUser(baseEmail).getOrCreateFlow(tag)
		if d.UpBytes > 0 {
			f.upDelta.Add(d.UpBytes)
		}
		if d.DownBytes > 0 {
			f.downDelta.Add(d.DownBytes)
		}
		if d.PeakUpBPS > 0 || d.PeakDownBPS > 0 {
			f.rateMu.Lock()
			if d.PeakUpBPS > f.peakUpBPS {
				f.peakUpBPS = d.PeakUpBPS
			}
			if d.PeakDownBPS > f.peakDownBPS {
				f.peakDownBPS = d.PeakDownBPS
			}
			f.rateMu.Unlock()
		}
	}
}

// AddUp records uplink bytes for email (supports composite "<inboundTag>::<email>")
// and updates per-inbound peak uplink BPS.
func (r *Registry) AddUp(email string, n int64) {
	r.AddUpForInbound(email, "", n)
}

// AddUpForInbound records uplink bytes for (baseEmail, resolvedInboundTag).
func (r *Registry) AddUpForInbound(email, inboundTag string, n int64) {
	tag, baseEmail := resolveEmailAndTag(email, inboundTag)
	if baseEmail == "" || n <= 0 {
		return
	}
	r.getOrCreateUser(baseEmail).recordUp(tag, n, r.nowFn())
}

// AddDown records downlink bytes for email (supports composite "<inboundTag>::<email>")
// and updates per-inbound peak downlink BPS.
func (r *Registry) AddDown(email string, n int64) {
	r.AddDownForInbound(email, "", n)
}

// AddDownForInbound records downlink bytes for (baseEmail, resolvedInboundTag).
func (r *Registry) AddDownForInbound(email, inboundTag string, n int64) {
	tag, baseEmail := resolveEmailAndTag(email, inboundTag)
	if baseEmail == "" || n <= 0 {
		return
	}
	r.getOrCreateUser(baseEmail).recordDown(tag, n, r.nowFn())
}

// AcquireConn enforces device_limit and online_ip_limit across all inbounds for a user.
// Composite "<inboundTag>::<email>" identifiers are decoded automatically.
func (r *Registry) AcquireConn(email, clientIP string, closeFn func()) (*ConnLease, error) {
	return r.AcquireConnWithInbound(email, "", clientIP, closeFn)
}

// AcquireConnWithInbound enforces device_limit and online_ip_limit on baseEmail while
// tracking active connection ownership under the resolved inboundTag.
// On ip_exceed_action == "kick_oldest", all active connections belonging to the oldest
// online IP are evicted and their closeFn callbacks are invoked outside the lock.
func (r *Registry) AcquireConnWithInbound(email, inboundTag, clientIP string, closeFn func()) (*ConnLease, error) {
	tag, baseEmail := resolveEmailAndTag(email, inboundTag)
	if baseEmail == "" {
		return nil, nil
	}
	ip := normalizeIP(clientIP)
	u := r.getOrCreateUser(baseEmail)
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
						u.decInboundConnLocked(ce.inboundTag)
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
		// Still invoke closeFn for any connections evicted above.
		for _, fn := range toKick {
			fn()
		}
		return nil, ErrDeviceLimitExceeded
	}

	u.nextConnID++
	ce := &connEntry{
		id:         u.nextConnID,
		ip:         ip,
		inboundTag: tag,
		closeFn:    closeFn,
	}
	u.activeConns++
	u.inboundConns[tag]++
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
// Composite "<inboundTag>::<baseEmail>" identifiers are split so the user's shared
// TokenBucket enforces limits while bytes & peaks are attributed to inboundTag.
// ZERO-OVERHEAD FAST PATH: returns nil when the user has no active speed limit so
// XTLS-RPRX-VISION keeps native Linux splice zero-copy passthrough.
func (r *Registry) WrapVisionConn(rawEmail string, rawConn net.Conn) net.Conn {
	tag, baseEmail := SplitCompositeEmail(rawEmail)
	if baseEmail == "" || rawConn == nil {
		return nil
	}
	u := r.getUser(baseEmail)
	if u == nil {
		return nil
	}
	if u.effectiveRate(r.nowFn()) <= 0 {
		return nil
	}
	return NewRateConnForInbound(rawConn, u, tag, r.nowFn)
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

// SnapshotAndReset collects per-(user, inbound_tag) byte deltas, peaks, active
// connection counts, and online IP lists, resetting interval delta/peak counters
// for the next window. Entries are stably sorted by (Email, InboundTag).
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

		// Snapshot flow pointers without nesting u.mu and u.flowsMu.
		u.flowsMu.RLock()
		flowList := make([]*inboundFlow, 0, len(u.flows))
		for _, f := range u.flows {
			flowList = append(flowList, f)
		}
		u.flowsMu.RUnlock()

		type flowCounters struct {
			up       int64
			down     int64
			peakUp   int64
			peakDown int64
		}
		counters := make(map[string]flowCounters, len(flowList))
		tagSet := make(map[string]struct{}, len(flowList))
		for _, f := range flowList {
			up := f.upDelta.Swap(0)
			down := f.downDelta.Swap(0)

			f.rateMu.Lock()
			peakUp := f.peakUpBPS
			peakDown := f.peakDownBPS
			f.peakUpBPS = 0
			f.peakDownBPS = 0
			f.winUp = 0
			f.winDown = 0
			f.winSec = now.Unix()
			f.rateMu.Unlock()

			if up != 0 || down != 0 || peakUp != 0 || peakDown != 0 {
				counters[f.tag] = flowCounters{
					up:       up,
					down:     down,
					peakUp:   peakUp,
					peakDown: peakDown,
				}
				tagSet[f.tag] = struct{}{}
			}
		}

		// Collect active connection counts and online IPs per inboundTag.
		u.mu.Lock()
		totalActive := u.activeConns
		activeByTag := make(map[string]int64, len(u.inboundConns))
		for tag, cnt := range u.inboundConns {
			if cnt > 0 {
				activeByTag[tag] = cnt
				tagSet[tag] = struct{}{}
			}
		}
		ipDetailsByTag := make(map[string][]protocol.OnlineIPInfo)
		var allIPDetails []protocol.OnlineIPInfo
		if len(u.onlineIPs) > 0 {
			allIPDetails = make([]protocol.OnlineIPInfo, 0, len(u.onlineIPs))
			for _, ie := range u.onlineIPs {
				allIPDetails = append(allIPDetails, protocol.OnlineIPInfo{
					IP:          ie.ip,
					ConnCount:   len(ie.conns),
					FirstSeenAt: ie.firstSeen.Unix(),
				})
				countsForIP := make(map[string]int)
				for _, ce := range ie.conns {
					if !ce.kicked {
						countsForIP[ce.inboundTag]++
					}
				}
				for tag, cnt := range countsForIP {
					tagSet[tag] = struct{}{}
					ipDetailsByTag[tag] = append(ipDetailsByTag[tag], protocol.OnlineIPInfo{
						IP:          ie.ip,
						ConnCount:   cnt,
						FirstSeenAt: ie.firstSeen.Unix(),
					})
				}
			}
		}
		u.mu.Unlock()

		sortIPDetails := func(details []protocol.OnlineIPInfo) []string {
			if len(details) == 0 {
				return nil
			}
			sort.Slice(details, func(i, j int) bool {
				if details[i].FirstSeenAt != details[j].FirstSeenAt {
					return details[i].FirstSeenAt < details[j].FirstSeenAt
				}
				return details[i].IP < details[j].IP
			})
			ips := make([]string, len(details))
			for i, d := range details {
				ips[i] = d.IP
			}
			return ips
		}

		if len(tagSet) == 0 {
			if totalActive > 0 || len(allIPDetails) > 0 {
				ips := sortIPDetails(allIPDetails)
				out = append(out, protocol.UserTrafficDelta{
					Email:           u.email,
					ActiveConns:     int(totalActive),
					OnlineIPs:       ips,
					OnlineIPDetails: allIPDetails,
				})
			}
			continue
		}

		tags := make([]string, 0, len(tagSet))
		for tag := range tagSet {
			tags = append(tags, tag)
		}
		sort.Strings(tags)

		for _, tag := range tags {
			fc := counters[tag]
			active := activeByTag[tag]
			details := ipDetailsByTag[tag]
			ips := sortIPDetails(details)
			if fc.up == 0 && fc.down == 0 && active == 0 && len(ips) == 0 {
				continue
			}
			out = append(out, protocol.UserTrafficDelta{
				Email:           u.email,
				InboundTag:      tag,
				UpBytes:         fc.up,
				DownBytes:       fc.down,
				PeakUpBPS:       fc.peakUp,
				PeakDownBPS:     fc.peakDown,
				ActiveConns:     int(active),
				OnlineIPs:       ips,
				OnlineIPDetails: details,
			})
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Email != out[j].Email {
			return out[i].Email < out[j].Email
		}
		return out[i].InboundTag < out[j].InboundTag
	})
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
