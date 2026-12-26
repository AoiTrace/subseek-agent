package forward

import (
	"context"
	"errors"
	"fmt"
	"hash/fnv"
	"net"
	"net/netip"
	"sort"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/AoiTrace/subseek-agent/internal/limiter"
	"github.com/AoiTrace/subseek-agent/internal/protocol"
)

const maxTrackedClientIPs = 512

type stickyEntry struct {
	target string
	exp    time.Time
}

type activeRelayRule struct {
	rule        protocol.ForwardRule
	targets     []string
	realIPMode  string
	realIPNote  string
	bucket      *limiter.TokenBucket
	ctx         context.Context
	cancel      context.CancelFunc
	wg          sync.WaitGroup
	listeners   []net.Listener
	udpConns    []*net.UDPConn
	activeConns atomic.Int64
	bytesUp     atomic.Int64
	bytesDown   atomic.Int64
	deltaUp     atomic.Int64
	deltaDown   atomic.Int64
	clientIPsMu     sync.Mutex
	clientIPs       map[string]struct{}
	activeClientIPs map[string]int
	stickyMu    sync.Mutex
	sticky      map[string]stickyEntry
	rr          atomic.Uint64
	errMsg      atomic.Value
}

func (ar *activeRelayRule) recordClientIP(ip string) {
	if ip == "" {
		return
	}
	ar.clientIPsMu.Lock()
	if len(ar.clientIPs) < maxTrackedClientIPs {
		ar.clientIPs[ip] = struct{}{}
	}
	ar.clientIPsMu.Unlock()
}

func (ar *activeRelayRule) acquireActiveClientIP(ip string) func() {
	if ip == "" {
		return func() {}
	}
	ar.clientIPsMu.Lock()
	tracked := false
	if cnt, ok := ar.activeClientIPs[ip]; ok {
		ar.activeClientIPs[ip] = cnt + 1
		tracked = true
	} else if len(ar.activeClientIPs) < maxTrackedClientIPs {
		ar.activeClientIPs[ip] = 1
		tracked = true
	}
	ar.clientIPsMu.Unlock()
	if !tracked {
		return func() {}
	}
	var once sync.Once
	return func() {
		once.Do(func() {
			ar.clientIPsMu.Lock()
			if cnt := ar.activeClientIPs[ip]; cnt <= 1 {
				delete(ar.activeClientIPs, ip)
			} else {
				ar.activeClientIPs[ip] = cnt - 1
			}
			ar.clientIPsMu.Unlock()
		})
	}
}

func (ar *activeRelayRule) recordTraffic(up bool, n int) {
	if n <= 0 {
		return
	}
	v := int64(n)
	if up {
		ar.bytesUp.Add(v)
		ar.deltaUp.Add(v)
		return
	}
	ar.bytesDown.Add(v)
	ar.deltaDown.Add(v)
}

func (ar *activeRelayRule) snapshotDeltaAndReset() (protocol.ForwardTrafficDelta, bool) {
	up := ar.deltaUp.Swap(0)
	down := ar.deltaDown.Swap(0)
	active := int(ar.activeConns.Load())
	ar.clientIPsMu.Lock()
	var ips []string
	if len(ar.clientIPs) > 0 || len(ar.activeClientIPs) > 0 {
		seen := make(map[string]struct{}, len(ar.clientIPs)+len(ar.activeClientIPs))
		for ip := range ar.clientIPs {
			seen[ip] = struct{}{}
		}
		for ip, cnt := range ar.activeClientIPs {
			if cnt > 0 {
				seen[ip] = struct{}{}
			}
		}
		if len(seen) > 0 {
			ips = make([]string, 0, len(seen))
			for ip := range seen {
				ips = append(ips, ip)
			}
			sort.Strings(ips)
		}
		clear(ar.clientIPs)
	}
	ar.clientIPsMu.Unlock()
	if up == 0 && down == 0 && active == 0 && len(ips) == 0 {
		return protocol.ForwardTrafficDelta{}, false
	}
	return protocol.ForwardTrafficDelta{
		RuleID:        ar.rule.ID,
		Revision:      ar.rule.Revision,
		ChainID:       ar.rule.ChainID,
		HopIndex:      ar.rule.HopIndex,
		UserPackageID: ar.rule.UserPackageID,
		UpBytes:       up,
		DownBytes:     down,
		ActiveConns:   active,
		ClientIPs:     ips,
	}, true
}

func (ar *activeRelayRule) pickTarget(clientAddr string) string {
	if len(ar.targets) == 1 {
		return ar.targets[0]
	}
	if ar.rule.StickyIP {
		host := clientAddr
		if h, _, err := net.SplitHostPort(clientAddr); err == nil {
			host = h
		}
		ttl := time.Duration(ar.rule.StickyTTLSec) * time.Second
		if ttl <= 0 {
			ttl = 5 * time.Minute
		}
		now := time.Now()
		ar.stickyMu.Lock()
		if ent, ok := ar.sticky[host]; ok && now.Before(ent.exp) {
			ent.exp = now.Add(ttl)
			ar.sticky[host] = ent
			ar.stickyMu.Unlock()
			return ent.target
		}
		h := fnv.New64a()
		_, _ = h.Write([]byte(host))
		picked := ar.targets[int(h.Sum64()%uint64(len(ar.targets)))]
		ar.sticky[host] = stickyEntry{target: picked, exp: now.Add(ttl)}
		ar.stickyMu.Unlock()
		return picked
	}
	idx := ar.rr.Add(1) - 1
	return ar.targets[int(idx%uint64(len(ar.targets)))]
}

func (ar *activeRelayRule) stop() {
	ar.cancel()
	for _, ln := range ar.listeners {
		_ = ln.Close()
	}
	for _, pc := range ar.udpConns {
		_ = pc.Close()
	}
	ar.wg.Wait()
}

const defaultDegradedRetryInterval = 2 * time.Second

type degradedRelayRule struct {
	rule protocol.ForwardRule
	err  string
}

// RelayEngine is a pure userspace TCP + UDP forwarding engine with port ranges,
// byte counters, rate limiting, max_conns caps, sticky IP persistence,
// multi-hop PROXY Protocol v1/v2 parsing/emission, TOA capability fallback, and UOA.
type RelayEngine struct {
	syncMu           sync.Mutex
	mu               sync.Mutex
	runtimeCtx       context.Context
	runtimeCancel    context.CancelFunc
	rules            map[string]*activeRelayRule
	degraded         map[string]degradedRelayRule
	pendingDeltas    []protocol.ForwardTrafficDelta
	recoveryRunning  bool
	recoveryWG       sync.WaitGroup
	RetryInterval    time.Duration
	onBeforeStart    func(protocol.ForwardRule) // tests only
	ProbeTransparent func() (bool, error)
}

// NewRelayEngine constructs an empty userspace relay engine.
func NewRelayEngine() *RelayEngine {
	rctx, rcancel := context.WithCancel(context.Background())
	return &RelayEngine{
		runtimeCtx:    rctx,
		runtimeCancel: rcancel,
		rules:         make(map[string]*activeRelayRule),
		degraded:      make(map[string]degradedRelayRule),
		RetryInterval: defaultDegradedRetryInterval,
	}
}

func (e *RelayEngine) ensureRuntimeCtx() context.Context {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.runtimeCtx == nil {
		e.runtimeCtx, e.runtimeCancel = context.WithCancel(context.Background())
	}
	return e.runtimeCtx
}

func (e *RelayEngine) Kind() string { return EngineRelay }

func sameRelayRuleSpec(a, b protocol.ForwardRule) bool {
	if a.ID != b.ID ||
		a.Revision != b.Revision ||
		a.ChainID != b.ChainID ||
		a.HopIndex != b.HopIndex ||
		a.UserPackageID != b.UserPackageID ||
		normalizedProto(a.Protocol) != normalizedProto(b.Protocol) ||
		normalizeListenHost(a.ListenAddr) != normalizeListenHost(b.ListenAddr) ||
		a.ListenPort != b.ListenPort ||
		a.EffectiveListenPortEnd() != b.EffectiveListenPortEnd() ||
		a.TargetPort != b.TargetPort ||
		a.TargetPortEnd != b.TargetPortEnd ||
		a.SpeedLimitBPS != b.SpeedLimitBPS ||
		a.MaxConns != b.MaxConns ||
		a.EffectiveRealIPMode() != b.EffectiveRealIPMode() ||
		a.AcceptProxyProtocol != b.AcceptProxyProtocol ||
		a.UOAEnabled != b.UOAEnabled ||
		a.StickyIP != b.StickyIP ||
		a.StickyTTLSec != b.StickyTTLSec ||
		a.TunnelID != b.TunnelID ||
		a.Enabled != b.Enabled {
		return false
	}
	ta := ruleTargets(a)
	tb := ruleTargets(b)
	if len(ta) != len(tb) {
		return false
	}
	for i := range ta {
		if ta[i] != tb[i] {
			return false
		}
	}
	return true
}

func normalizeListenHost(addr string) string {
	if addr == "" {
		return "0.0.0.0"
	}
	return addr
}

func isWildcardHost(addr string) bool {
	return addr == "" || addr == "0.0.0.0" || addr == "::"
}

func listenAddrsOverlap(a, b string) bool {
	na := normalizeListenHost(a)
	nb := normalizeListenHost(b)
	return na == nb || isWildcardHost(na) || isWildcardHost(nb)
}

func protosOverlap(a, b string) bool {
	pa := normalizedProto(a)
	pb := normalizedProto(b)
	return pa == pb || pa == "both" || pb == "both"
}

func relayRulesOverlap(a, b protocol.ForwardRule) bool {
	if !protosOverlap(a.Protocol, b.Protocol) {
		return false
	}
	if !listenAddrsOverlap(a.ListenAddr, b.ListenAddr) {
		return false
	}
	return a.ListenPort <= b.EffectiveListenPortEnd() && b.ListenPort <= a.EffectiveListenPortEnd()
}

type forwardDeltaKey struct {
	ruleID        string
	revision      int64
	chainID       string
	hopIndex      int
	userPackageID int64
}

func mergeForwardClientIPs(a, b []string) []string {
	if len(b) == 0 {
		return a
	}
	seen := make(map[string]struct{}, len(a)+len(b))
	out := make([]string, 0, len(a)+len(b))
	for _, s := range a {
		if _, ok := seen[s]; !ok {
			seen[s] = struct{}{}
			out = append(out, s)
		}
	}
	for _, s := range b {
		if _, ok := seen[s]; !ok {
			seen[s] = struct{}{}
			out = append(out, s)
		}
	}
	sort.Strings(out)
	return out
}

func mergeForwardDeltas(dst, src []protocol.ForwardTrafficDelta) []protocol.ForwardTrafficDelta {
	if len(src) == 0 {
		return dst
	}
	idx := make(map[forwardDeltaKey]int, len(dst))
	for i, d := range dst {
		idx[forwardDeltaKey{
			ruleID:        d.RuleID,
			revision:      d.Revision,
			chainID:       d.ChainID,
			hopIndex:      d.HopIndex,
			userPackageID: d.UserPackageID,
		}] = i
	}
	for _, s := range src {
		if s.UpBytes == 0 && s.DownBytes == 0 && s.ActiveConns == 0 && len(s.ClientIPs) == 0 {
			continue
		}
		k := forwardDeltaKey{
			ruleID:        s.RuleID,
			revision:      s.Revision,
			chainID:       s.ChainID,
			hopIndex:      s.HopIndex,
			userPackageID: s.UserPackageID,
		}
		if i, ok := idx[k]; ok {
			dst[i].UpBytes += s.UpBytes
			dst[i].DownBytes += s.DownBytes
			if s.ActiveConns > dst[i].ActiveConns {
				dst[i].ActiveConns = s.ActiveConns
			}
			dst[i].ClientIPs = mergeForwardClientIPs(dst[i].ClientIPs, s.ClientIPs)
			continue
		}
		cp := s
		if len(s.ClientIPs) > 0 {
			cp.ClientIPs = append([]string(nil), s.ClientIPs...)
			sort.Strings(cp.ClientIPs)
		}
		idx[k] = len(dst)
		dst = append(dst, cp)
	}
	return dst
}

func drainRuleDelta(ar *activeRelayRule) (protocol.ForwardTrafficDelta, bool) {
	d, ok := ar.snapshotDeltaAndReset()
	if !ok || (d.UpBytes == 0 && d.DownBytes == 0 && len(d.ClientIPs) == 0) {
		return protocol.ForwardTrafficDelta{}, false
	}
	d.ActiveConns = 0
	return d, true
}

func (e *RelayEngine) Sync(_ context.Context, rules []protocol.ForwardRule) error {
	e.syncMu.Lock()
	defer e.syncMu.Unlock()

	desired := make(map[string]protocol.ForwardRule, len(rules))
	desiredOrder := make([]protocol.ForwardRule, 0, len(rules))
	for _, r := range rules {
		if !r.Enabled {
			continue
		}
		if err := ValidateRule(r); err != nil {
			return err
		}
		if _, dup := desired[r.ID]; !dup {
			desiredOrder = append(desiredOrder, r)
		}
		desired[r.ID] = r
	}

	runtimeCtx := e.ensureRuntimeCtx()
	e.mu.Lock()
	oldRules := make(map[string]*activeRelayRule, len(e.rules))
	for id, ar := range e.rules {
		oldRules[id] = ar
	}
	probeFn := e.ProbeTransparent
	beforeStart := e.onBeforeStart
	e.mu.Unlock()

	callStart := func(r protocol.ForwardRule) (*activeRelayRule, error) {
		if beforeStart != nil {
			beforeStart(r)
		}
		return startRelayRule(runtimeCtx, r, probeFn)
	}

	nextRules := make(map[string]*activeRelayRule, len(desired))
	toStop := make(map[string]*activeRelayRule)
	var toStart []protocol.ForwardRule

	for id, ar := range oldRules {
		if newRule, ok := desired[id]; ok && sameRelayRuleSpec(ar.rule, newRule) {
			nextRules[id] = ar
			continue
		}
		toStop[id] = ar
	}
	for _, r := range desiredOrder {
		if _, kept := nextRules[r.ID]; kept {
			continue
		}
		toStart = append(toStart, desired[r.ID])
	}

	var nonConflict []protocol.ForwardRule
	var conflict []protocol.ForwardRule
	conflictOldIDs := make(map[string]bool)
	for _, r := range toStart {
		hasConflict := false
		for id, old := range toStop {
			if id == r.ID || relayRulesOverlap(r, old.rule) {
				hasConflict = true
				conflictOldIDs[id] = true
			}
		}
		if hasConflict {
			conflict = append(conflict, r)
		} else {
			nonConflict = append(nonConflict, r)
		}
	}

	// Phase A: bind & start all non-conflicting additions before stopping any old rule.
	startedA := make([]*activeRelayRule, 0, len(nonConflict))
	for _, r := range nonConflict {
		ar, err := callStart(r)
		if err != nil {
			for _, s := range startedA {
				s.stop()
			}
			return err
		}
		startedA = append(startedA, ar)
		nextRules[r.ID] = ar
	}

	// Phase B: swap conflicting replacements, rolling back cleanly on any bind/start error.
	var drained []protocol.ForwardTrafficDelta
	stoppedB := make([]*activeRelayRule, 0, len(conflictOldIDs))
	if len(conflict) > 0 {
		for id, old := range toStop {
			if !conflictOldIDs[id] {
				continue
			}
			old.stop()
			stoppedB = append(stoppedB, old)
			if d, ok := drainRuleDelta(old); ok {
				drained = append(drained, d)
			}
		}

		startedB := make([]*activeRelayRule, 0, len(conflict))
		for _, r := range conflict {
			ar, err := callStart(r)
			if err != nil {
				for _, s := range startedB {
					s.stop()
				}
				for _, s := range startedA {
					s.stop()
				}
				// Restore previously running conflicting rules from their original specs.
				// If rollback also fails, retain the rule in degraded state for auto-recovery.
				allErrs := []error{err}
				needRecovery := false
				e.mu.Lock()
				if len(drained) > 0 {
					e.pendingDeltas = mergeForwardDeltas(e.pendingDeltas, drained)
				}
				for _, old := range stoppedB {
					if restored, rerr := startRelayRule(runtimeCtx, old.rule, probeFn); rerr == nil {
						e.rules[old.rule.ID] = restored
						delete(e.degraded, old.rule.ID)
					} else {
						delete(e.rules, old.rule.ID)
						e.degraded[old.rule.ID] = degradedRelayRule{rule: old.rule, err: rerr.Error()}
						allErrs = append(allErrs, fmt.Errorf("rollback rule %s: %w", old.rule.ID, rerr))
						needRecovery = true
					}
				}
				if needRecovery {
					e.ensureRecoveryLoopLocked(runtimeCtx)
				}
				e.mu.Unlock()
				return errors.Join(allErrs...)
			}
			startedB = append(startedB, ar)
			nextRules[r.ID] = ar
		}
	}

	// Phase C: stop remaining removed/modified old rules and commit the new rule map.
	for id, old := range toStop {
		if conflictOldIDs[id] {
			continue
		}
		old.stop()
		if d, ok := drainRuleDelta(old); ok {
			drained = append(drained, d)
		}
	}
	e.mu.Lock()
	if len(drained) > 0 {
		e.pendingDeltas = mergeForwardDeltas(e.pendingDeltas, drained)
	}
	e.rules = nextRules
	for id := range e.degraded {
		if _, active := nextRules[id]; active {
			delete(e.degraded, id)
			continue
		}
		if _, stillDesired := desired[id]; !stillDesired {
			delete(e.degraded, id)
		}
	}
	e.mu.Unlock()
	return nil
}

func startRelayRule(parentCtx context.Context, r protocol.ForwardRule, probeFn func() (bool, error)) (*activeRelayRule, error) {
	ctx, cancel := context.WithCancel(parentCtx)
	effMode, note := resolveRealIPMode(r.EffectiveRealIPMode(), probeFn)
	ar := &activeRelayRule{
		rule:       r,
		targets:    ruleTargets(r),
		realIPMode: effMode,
		realIPNote: note,
		bucket:     limiter.NewTokenBucket(r.SpeedLimitBPS),
		ctx:        ctx,
		cancel:     cancel,
		clientIPs:       make(map[string]struct{}),
		activeClientIPs: make(map[string]int),
		sticky:     make(map[string]stickyEntry),
	}
	endPort := r.EffectiveListenPortEnd()
	protos := expandProtos(normalizedProto(r.Protocol))

	for port := r.ListenPort; port <= endPort; port++ {
		tPort := r.TargetPort + (port - r.ListenPort)
		listenHost := r.ListenAddr
		if listenHost == "" {
			listenHost = "0.0.0.0"
		}
		listenAddr := net.JoinHostPort(listenHost, strconv.Itoa(port))

		for _, p := range protos {
			if p == "tcp" {
				ln, err := net.Listen("tcp", listenAddr)
				if err != nil {
					ar.stop()
					return nil, fmt.Errorf("rule %s tcp listen %s: %w", r.ID, listenAddr, err)
				}
				ar.listeners = append(ar.listeners, ln)
				ar.wg.Add(1)
				go ar.serveTCP(ln, tPort)
			} else {
				ua, err := net.ResolveUDPAddr("udp", listenAddr)
				if err != nil {
					ar.stop()
					return nil, err
				}
				pc, err := net.ListenUDP("udp", ua)
				if err != nil {
					ar.stop()
					return nil, fmt.Errorf("rule %s udp listen %s: %w", r.ID, listenAddr, err)
				}
				ar.udpConns = append(ar.udpConns, pc)
				ar.wg.Add(1)
				go ar.serveUDP(pc, tPort)
			}
		}
	}
	return ar, nil
}

func (ar *activeRelayRule) serveTCP(ln net.Listener, targetPort int) {
	defer ar.wg.Done()
	for {
		client, err := ln.Accept()
		if err != nil {
			return
		}
		ar.wg.Add(1)
		go func(c net.Conn) {
			defer ar.wg.Done()
			ar.handleTCPConn(c, targetPort)
		}(client)
	}
}

func (ar *activeRelayRule) handleTCPConn(client net.Conn, targetPort int) {
	defer client.Close()
	cur := ar.activeConns.Add(1)
	if ar.rule.MaxConns > 0 && cur > int64(ar.rule.MaxConns) {
		ar.activeConns.Add(-1)
		return
	}
	defer ar.activeConns.Add(-1)

	realSrc := client.RemoteAddr()
	realDst := client.LocalAddr()

	if ar.rule.AcceptProxyProtocol {
		wrapped, pSrc, pDst, matched, perr := readUpstreamProxyHeader(client, DefaultProxyHeaderTimeout)
		if perr != nil {
			ar.errMsg.Store(perr.Error())
			return
		}
		client = wrapped
		if matched && pSrc != nil {
			realSrc = pSrc
			if pDst != nil {
				realDst = pDst
			}
		}
	}

	clientIP := extractIPString(realSrc.String())
	ar.recordClientIP(clientIP)
	releaseClientIP := ar.acquireActiveClientIP(clientIP)
	defer releaseClientIP()
	targetHost := ar.pickTarget(realSrc.String())
	upstreamAddr := net.JoinHostPort(targetHost, strconv.Itoa(targetPort))

	dialer := net.Dialer{Timeout: 10 * time.Second}
	if ar.realIPMode == "toa" {
		isV6 := false
		if ip := net.ParseIP(targetHost); ip != nil && ip.To4() == nil {
			isV6 = true
		}
		dialer.Control = ControlTransparent(isV6)
	}
	upstream, err := dialer.DialContext(ar.ctx, "tcp", upstreamAddr)
	if err != nil {
		ar.errMsg.Store(err.Error())
		return
	}
	defer upstream.Close()

	// Emit downstream PROXY Protocol header using the real (possibly unwrapped) client IP:Port.
	switch ar.realIPMode {
	case "proxy_v1":
		if hdr, herr := EncodeProxyProtocolV1(realSrc, realDst); herr == nil {
			_, _ = upstream.Write(hdr)
		}
	case "proxy_v2":
		if hdr, herr := EncodeProxyProtocolV2(realSrc, realDst); herr == nil {
			_, _ = upstream.Write(hdr)
		}
	}

	stopWatch := context.AfterFunc(ar.ctx, func() {
		_ = client.Close()
		_ = upstream.Close()
	})
	defer stopWatch()

	var wg sync.WaitGroup
	wg.Add(2)
	copySide := func(dst, src net.Conn, up bool) {
		defer wg.Done()
		buf := make([]byte, 32*1024)
		for {
			n, rerr := src.Read(buf)
			if n > 0 {
				if err := ar.bucket.WaitN(ar.ctx, n); err != nil {
					break
				}
				wn, werr := dst.Write(buf[:n])
				if wn > 0 {
					ar.recordTraffic(up, wn)
				}
				if werr != nil {
					break
				}
			}
			if rerr != nil {
				break
			}
		}
		if cw, ok := dst.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		}
	}
	go copySide(upstream, client, true)
	go copySide(client, upstream, false)
	wg.Wait()
}

type udpSession struct {
	upstream *net.UDPConn
	lastSeen atomic.Int64
}

func (ar *activeRelayRule) serveUDP(pc *net.UDPConn, targetPort int) {
	defer ar.wg.Done()
	var sessMu sync.Mutex
	var sessWG sync.WaitGroup
	sessions := make(map[string]*udpSession)
	defer func() {
		sessMu.Lock()
		for _, s := range sessions {
			_ = s.upstream.Close()
		}
		sessMu.Unlock()
		sessWG.Wait()
	}()

	reapDone := make(chan struct{})
	sessWG.Add(1)
	go func() {
		defer sessWG.Done()
		ticker := time.NewTicker(15 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-reapDone:
				return
			case <-ar.ctx.Done():
				return
			case <-ticker.C:
				cutoff := time.Now().Add(-60 * time.Second).UnixNano()
				sessMu.Lock()
				for k, s := range sessions {
					if s.lastSeen.Load() < cutoff {
						_ = s.upstream.Close()
						delete(sessions, k)
					}
				}
				sessMu.Unlock()
			}
		}
	}()
	defer close(reapDone)

	buf := make([]byte, 64*1024)
	for {
		n, clientAddr, err := pc.ReadFromUDP(buf)
		if err != nil {
			return
		}
		if n == 0 {
			continue
		}
		if err := ar.bucket.WaitN(ar.ctx, n); err != nil {
			return
		}

		outPayload := buf[:n]
		realClientAP := clientAddr.AddrPort()
		sessionKey := clientAddr.String()

		if ar.rule.UOAEnabled {
			parsedAP, unwrapped, hasUOA, uerr := UnwrapUOA(buf[:n])
			if uerr != nil {
				ar.errMsg.Store(uerr.Error())
				continue
			}
			if hasUOA {
				realClientAP = parsedAP
				sessionKey = clientAddr.String() + "|" + parsedAP.String()
				if ar.realIPMode == "" {
					// Landing hop: strip UOA header to restore raw payload.
					outPayload = unwrapped
				}
				// Intermediate hop (realIPMode != ""): keep UOA header intact.
			} else {
				// Entry hop: encapsulate original client IP:Port.
				wrapped, werr := WrapUOA(realClientAP, buf[:n])
				if werr != nil {
					ar.errMsg.Store(werr.Error())
					continue
				}
				outPayload = wrapped
			}
		}

		ar.recordClientIP(realClientAP.Addr().Unmap().String())

		sessMu.Lock()
		s, ok := sessions[sessionKey]
		if !ok {
			cur := ar.activeConns.Add(1)
			if ar.rule.MaxConns > 0 && cur > int64(ar.rule.MaxConns) {
				ar.activeConns.Add(-1)
				sessMu.Unlock()
				continue
			}
			targetHost := ar.pickTarget(realClientAP.String())
			uaddr, rerr := net.ResolveUDPAddr("udp", net.JoinHostPort(targetHost, strconv.Itoa(targetPort)))
			if rerr != nil {
				ar.activeConns.Add(-1)
				sessMu.Unlock()
				ar.errMsg.Store(rerr.Error())
				continue
			}
			up, derr := net.DialUDP("udp", nil, uaddr)
			if derr != nil {
				ar.activeConns.Add(-1)
				sessMu.Unlock()
				ar.errMsg.Store(derr.Error())
				continue
			}
			s = &udpSession{upstream: up}
			s.lastSeen.Store(time.Now().UnixNano())
			sessions[sessionKey] = s
			sessWG.Add(1)
			go func(cAddr *net.UDPAddr, sess *udpSession, sessKey string) {
				defer sessWG.Done()
				defer func() {
					ar.activeConns.Add(-1)
					sessMu.Lock()
					if cur := sessions[sessKey]; cur == sess {
						delete(sessions, sessKey)
					}
					sessMu.Unlock()
					_ = sess.upstream.Close()
				}()
				rbuf := make([]byte, 64*1024)
				for {
					rn, rerr := sess.upstream.Read(rbuf)
					if rerr != nil {
						return
					}
					if rn == 0 {
						continue
					}
					if err := ar.bucket.WaitN(ar.ctx, rn); err != nil {
						return
					}
					sess.lastSeen.Store(time.Now().UnixNano())
					if wn, werr := pc.WriteToUDP(rbuf[:rn], cAddr); werr == nil {
						ar.recordTraffic(false, wn)
					} else {
						return
					}
				}
			}(clientAddr, s, sessionKey)
		}
		sessMu.Unlock()
		s.lastSeen.Store(time.Now().UnixNano())
		if wn, werr := s.upstream.Write(outPayload); werr == nil {
			ar.recordTraffic(true, wn)
		}
	}
}

// DeltaAndReset returns incremental per-rule byte counters and distinct client IPs
// observed since the last call, preventing double-counting across stats windows.
func (e *RelayEngine) DeltaAndReset() []protocol.ForwardTrafficDelta {
	e.mu.Lock()
	var out []protocol.ForwardTrafficDelta
	if len(e.pendingDeltas) > 0 {
		out = e.pendingDeltas
		e.pendingDeltas = nil
	}
	rules := make([]*activeRelayRule, 0, len(e.rules))
	for _, ar := range e.rules {
		rules = append(rules, ar)
	}
	e.mu.Unlock()

	for _, ar := range rules {
		if d, ok := ar.snapshotDeltaAndReset(); ok {
			out = append(out, d)
		}
	}
	return out
}

func (e *RelayEngine) retryInterval() time.Duration {
	if e.RetryInterval > 0 {
		return e.RetryInterval
	}
	return defaultDegradedRetryInterval
}

func (e *RelayEngine) ensureRecoveryLoopLocked(runtimeCtx context.Context) {
	if e.recoveryRunning || runtimeCtx == nil {
		return
	}
	e.recoveryRunning = true
	interval := e.retryInterval()
	e.recoveryWG.Add(1)
	go func() {
		defer e.recoveryWG.Done()
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-runtimeCtx.Done():
				e.mu.Lock()
				e.recoveryRunning = false
				e.mu.Unlock()
				return
			case <-ticker.C:
				e.recoverDegraded()
				e.mu.Lock()
				if len(e.degraded) == 0 {
					e.recoveryRunning = false
					e.mu.Unlock()
					return
				}
				e.mu.Unlock()
			}
		}
	}()
}

// recoverDegraded attempts to restart any degraded rules whose rollback bind failed.
func (e *RelayEngine) recoverDegraded() {
	if !e.syncMu.TryLock() {
		return
	}
	defer e.syncMu.Unlock()

	e.mu.Lock()
	if len(e.degraded) == 0 || e.runtimeCtx == nil || e.runtimeCtx.Err() != nil {
		e.mu.Unlock()
		return
	}
	snapshot := make([]degradedRelayRule, 0, len(e.degraded))
	for _, d := range e.degraded {
		snapshot = append(snapshot, d)
	}
	runtimeCtx := e.runtimeCtx
	probeFn := e.ProbeTransparent
	e.mu.Unlock()

	for _, d := range snapshot {
		restored, err := startRelayRule(runtimeCtx, d.rule, probeFn)
		if err != nil {
			e.mu.Lock()
			if cur, ok := e.degraded[d.rule.ID]; ok {
				cur.err = err.Error()
				e.degraded[d.rule.ID] = cur
			}
			e.mu.Unlock()
			continue
		}
		e.mu.Lock()
		if _, stillDegraded := e.degraded[d.rule.ID]; stillDegraded && e.runtimeCtx == runtimeCtx {
			e.rules[d.rule.ID] = restored
			delete(e.degraded, d.rule.ID)
			e.mu.Unlock()
		} else {
			e.mu.Unlock()
			restored.stop()
		}
	}
}

func (e *RelayEngine) Status() []protocol.ForwardRuleStatus {
	e.recoverDegraded()
	e.mu.Lock()
	defer e.mu.Unlock()
	out := make([]protocol.ForwardRuleStatus, 0, len(e.rules)+len(e.degraded))
	for _, ar := range e.rules {
		errStr, _ := ar.errMsg.Load().(string)
		out = append(out, protocol.ForwardRuleStatus{
			ID:          ar.rule.ID,
			Active:      true,
			State:       "active",
			ActiveConns: ar.activeConns.Load(),
			BytesUp:     ar.bytesUp.Load(),
			BytesDown:   ar.bytesDown.Load(),
			RealIPMode:  ar.realIPMode,
			Note:        ar.realIPNote,
			Error:       errStr,
		})
	}
	for _, d := range e.degraded {
		out = append(out, protocol.ForwardRuleStatus{
			ID:     d.rule.ID,
			Active: false,
			State:  "degraded",
			Note:   "degraded: pending_retry",
			Error:  d.err,
		})
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].ID < out[j].ID
	})
	return out
}

// DrainAndClose stops the recovery loop and all active rules, waits for every
// connection goroutine to exit and flush its final bytes, and atomically returns
// all aggregated pending and rule-level traffic deltas while clearing internal state.
func (e *RelayEngine) DrainAndClose() []protocol.ForwardTrafficDelta {
	e.syncMu.Lock()
	defer e.syncMu.Unlock()
	e.mu.Lock()
	rules := e.rules
	cancel := e.runtimeCancel
	drained := e.pendingDeltas
	e.pendingDeltas = nil
	e.rules = make(map[string]*activeRelayRule)
	e.degraded = make(map[string]degradedRelayRule)
	e.runtimeCtx = nil
	e.runtimeCancel = nil
	e.mu.Unlock()
	if cancel != nil {
		cancel()
	}
	e.recoveryWG.Wait()
	for _, ar := range rules {
		ar.stop()
		if d, ok := drainRuleDelta(ar); ok {
			drained = mergeForwardDeltas(drained, []protocol.ForwardTrafficDelta{d})
		}
	}
	return drained
}

func (e *RelayEngine) Close() error {
	drained := e.DrainAndClose()
	if len(drained) > 0 {
		e.mu.Lock()
		e.pendingDeltas = mergeForwardDeltas(e.pendingDeltas, drained)
		e.mu.Unlock()
	}
	return nil
}

func extractIPString(addr string) string {
	if ap, err := netip.ParseAddrPort(addr); err == nil {
		return ap.Addr().Unmap().String()
	}
	if h, _, err := net.SplitHostPort(addr); err == nil {
		if ip := net.ParseIP(h); ip != nil {
			return ip.String()
		}
		return h
	}
	return addr
}
