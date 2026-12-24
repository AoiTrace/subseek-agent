package forward

import (
	"context"
	"encoding/binary"
	"fmt"
	"hash/fnv"
	"net"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/AoiTrace/subseek-agent/internal/limiter"
	"github.com/AoiTrace/subseek-agent/internal/protocol"
)

var proxyV2Sig = []byte{0x0D, 0x0A, 0x0D, 0x0A, 0x00, 0x0D, 0x0A, 0x51, 0x55, 0x49, 0x54, 0x0A}

// EncodeProxyProtocolV1 builds a PROXY Protocol v1 header line for TCP connections.
func EncodeProxyProtocolV1(src, dst net.Addr) ([]byte, error) {
	st, ok1 := src.(*net.TCPAddr)
	dt, ok2 := dst.(*net.TCPAddr)
	if !ok1 || !ok2 {
		return []byte("PROXY UNKNOWN\r\n"), nil
	}
	if s4, d4 := st.IP.To4(), dt.IP.To4(); s4 != nil && d4 != nil {
		return []byte(fmt.Sprintf("PROXY TCP4 %s %s %d %d\r\n", s4.String(), d4.String(), st.Port, dt.Port)), nil
	}
	return []byte(fmt.Sprintf("PROXY TCP6 %s %s %d %d\r\n", st.IP.To16().String(), dt.IP.To16().String(), st.Port, dt.Port)), nil
}

// EncodeProxyProtocolV2 builds a binary PROXY Protocol v2 header for TCP connections.
func EncodeProxyProtocolV2(src, dst net.Addr) ([]byte, error) {
	st, ok1 := src.(*net.TCPAddr)
	dt, ok2 := dst.(*net.TCPAddr)
	if !ok1 || !ok2 {
		hdr := make([]byte, 16)
		copy(hdr[:12], proxyV2Sig)
		hdr[12] = 0x20 // version 2, LOCAL
		hdr[13] = 0x00 // UNSPEC
		return hdr, nil
	}
	if s4, d4 := st.IP.To4(), dt.IP.To4(); s4 != nil && d4 != nil {
		hdr := make([]byte, 16+12)
		copy(hdr[:12], proxyV2Sig)
		hdr[12] = 0x21 // version 2, PROXY
		hdr[13] = 0x11 // AF_INET, STREAM (TCP)
		binary.BigEndian.PutUint16(hdr[14:16], 12)
		copy(hdr[16:20], s4)
		copy(hdr[20:24], d4)
		binary.BigEndian.PutUint16(hdr[24:26], uint16(st.Port))
		binary.BigEndian.PutUint16(hdr[26:28], uint16(dt.Port))
		return hdr, nil
	}
	s16, d16 := st.IP.To16(), dt.IP.To16()
	hdr := make([]byte, 16+36)
	copy(hdr[:12], proxyV2Sig)
	hdr[12] = 0x21 // version 2, PROXY
	hdr[13] = 0x21 // AF_INET6, STREAM (TCP)
	binary.BigEndian.PutUint16(hdr[14:16], 36)
	copy(hdr[16:32], s16)
	copy(hdr[32:48], d16)
	binary.BigEndian.PutUint16(hdr[48:50], uint16(st.Port))
	binary.BigEndian.PutUint16(hdr[50:52], uint16(dt.Port))
	return hdr, nil
}

type stickyEntry struct {
	target string
	exp    time.Time
}

type activeRelayRule struct {
	rule        protocol.ForwardRule
	targets     []string
	bucket      *limiter.TokenBucket
	ctx         context.Context
	cancel      context.CancelFunc
	wg          sync.WaitGroup
	listeners   []net.Listener
	udpConns    []*net.UDPConn
	activeConns atomic.Int64
	bytesUp     atomic.Int64
	bytesDown   atomic.Int64
	stickyMu    sync.Mutex
	sticky      map[string]stickyEntry
	rr          atomic.Uint64
	errMsg      atomic.Value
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

// RelayEngine is a pure userspace TCP + UDP forwarding engine with port ranges,
// byte counters, rate limiting, sticky IP persistence, and PROXY Protocol v1/v2.
type RelayEngine struct {
	mu    sync.Mutex
	rules map[string]*activeRelayRule
}

// NewRelayEngine constructs an empty userspace relay engine.
func NewRelayEngine() *RelayEngine {
	return &RelayEngine{
		rules: make(map[string]*activeRelayRule),
	}
}

func (e *RelayEngine) Kind() string { return EngineRelay }

func (e *RelayEngine) Sync(ctx context.Context, rules []protocol.ForwardRule) error {
	for _, r := range rules {
		if r.Enabled {
			if err := ValidateRule(r); err != nil {
				return err
			}
		}
	}

	e.mu.Lock()
	old := e.rules
	e.rules = make(map[string]*activeRelayRule, len(rules))
	e.mu.Unlock()

	for _, ar := range old {
		ar.stop()
	}

	for _, r := range rules {
		if !r.Enabled {
			continue
		}
		ar, err := startRelayRule(ctx, r)
		if err != nil {
			_ = e.Close()
			return err
		}
		e.mu.Lock()
		e.rules[r.ID] = ar
		e.mu.Unlock()
	}
	return nil
}

func startRelayRule(parentCtx context.Context, r protocol.ForwardRule) (*activeRelayRule, error) {
	ctx, cancel := context.WithCancel(parentCtx)
	ar := &activeRelayRule{
		rule:    r,
		targets: ruleTargets(r),
		bucket:  limiter.NewTokenBucket(r.SpeedLimitBPS),
		ctx:     ctx,
		cancel:  cancel,
		sticky:  make(map[string]stickyEntry),
	}
	endPort := r.ListenPortEnd
	if endPort == 0 {
		endPort = r.ListenPort
	}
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
	ar.activeConns.Add(1)
	defer ar.activeConns.Add(-1)

	targetHost := ar.pickTarget(client.RemoteAddr().String())
	upstreamAddr := net.JoinHostPort(targetHost, strconv.Itoa(targetPort))
	dialer := net.Dialer{Timeout: 10 * time.Second}
	upstream, err := dialer.DialContext(ar.ctx, "tcp", upstreamAddr)
	if err != nil {
		ar.errMsg.Store(err.Error())
		return
	}
	defer upstream.Close()

	// Optional PROXY Protocol v1/v2 header injection.
	switch strings.ToLower(strings.TrimSpace(ar.rule.ProxyProtocol)) {
	case "v1":
		hdr, herr := EncodeProxyProtocolV1(client.RemoteAddr(), client.LocalAddr())
		if herr == nil {
			_, _ = upstream.Write(hdr)
		}
	case "v2":
		hdr, herr := EncodeProxyProtocolV2(client.RemoteAddr(), client.LocalAddr())
		if herr == nil {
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
	copySide := func(dst, src net.Conn, counter *atomic.Int64) {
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
					counter.Add(int64(wn))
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
	go copySide(upstream, client, &ar.bytesUp)
	go copySide(client, upstream, &ar.bytesDown)
	wg.Wait()
}

type udpSession struct {
	upstream *net.UDPConn
	lastSeen atomic.Int64
}

func (ar *activeRelayRule) serveUDP(pc *net.UDPConn, targetPort int) {
	defer ar.wg.Done()
	var sessMu sync.Mutex
	sessions := make(map[string]*udpSession)
	defer func() {
		sessMu.Lock()
		for _, s := range sessions {
			_ = s.upstream.Close()
		}
		sessMu.Unlock()
	}()

	// Background idle session reaper.
	reapDone := make(chan struct{})
	defer close(reapDone)
	go func() {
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
		key := clientAddr.String()
		sessMu.Lock()
		s, ok := sessions[key]
		if !ok {
			targetHost := ar.pickTarget(key)
			uaddr, rerr := net.ResolveUDPAddr("udp", net.JoinHostPort(targetHost, strconv.Itoa(targetPort)))
			if rerr != nil {
				sessMu.Unlock()
				ar.errMsg.Store(rerr.Error())
				continue
			}
			up, derr := net.DialUDP("udp", nil, uaddr)
			if derr != nil {
				sessMu.Unlock()
				ar.errMsg.Store(derr.Error())
				continue
			}
			s = &udpSession{upstream: up}
			s.lastSeen.Store(time.Now().UnixNano())
			sessions[key] = s
			ar.activeConns.Add(1)
			go func(cAddr *net.UDPAddr, sess *udpSession, sessKey string) {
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
						ar.bytesDown.Add(int64(wn))
					} else {
						return
					}
				}
			}(clientAddr, s, key)
		}
		sessMu.Unlock()
		s.lastSeen.Store(time.Now().UnixNano())
		if wn, werr := s.upstream.Write(buf[:n]); werr == nil {
			ar.bytesUp.Add(int64(wn))
		}
	}
}

func (e *RelayEngine) Status() []protocol.ForwardRuleStatus {
	e.mu.Lock()
	defer e.mu.Unlock()
	out := make([]protocol.ForwardRuleStatus, 0, len(e.rules))
	for _, ar := range e.rules {
		errStr, _ := ar.errMsg.Load().(string)
		out = append(out, protocol.ForwardRuleStatus{
			ID:          ar.rule.ID,
			Active:      true,
			ActiveConns: ar.activeConns.Load(),
			BytesUp:     ar.bytesUp.Load(),
			BytesDown:   ar.bytesDown.Load(),
			Error:       errStr,
		})
	}
	return out
}

func (e *RelayEngine) Close() error {
	e.mu.Lock()
	rules := e.rules
	e.rules = make(map[string]*activeRelayRule)
	e.mu.Unlock()
	for _, ar := range rules {
		ar.stop()
	}
	return nil
}
