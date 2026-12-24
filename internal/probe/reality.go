package probe

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"net"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/AoiTrace/subseek-agent/internal/protocol"
)

const (
	DefaultMaxConcurrency = 16
	DefaultProbePort      = 443
	DefaultProbeTimeout   = 5 * time.Second
)

// ProberOption configures a Reality SNI Prober.
type ProberOption func(*Prober)

// WithAllowPrivateIPs toggles the SSRF private/loopback guard (tests only).
func WithAllowPrivateIPs(allow bool) ProberOption {
	return func(p *Prober) { p.allowPrivateIPs = allow }
}

// WithLookupIP overrides DNS resolution (useful for deterministic unit tests).
func WithLookupIP(fn func(ctx context.Context, host string) ([]netip.Addr, error)) ProberOption {
	return func(p *Prober) { p.lookupIP = fn }
}

// WithRootCAs overrides the X.509 trust pool used when reporting CertValid (tests only).
func WithRootCAs(pool *x509.CertPool) ProberOption {
	return func(p *Prober) { p.rootCAs = pool }
}

// Prober executes bounded 16-concurrency Reality SNI domain probes.
type Prober struct {
	allowPrivateIPs bool
	maxConcurrency  int
	rootCAs         *x509.CertPool
	lookupIP        func(ctx context.Context, host string) ([]netip.Addr, error)
}

// NewProber constructs a Prober with SSRF protection enabled by default.
func NewProber(opts ...ProberOption) *Prober {
	p := &Prober{
		maxConcurrency: DefaultMaxConcurrency,
		lookupIP: func(ctx context.Context, host string) ([]netip.Addr, error) {
			return net.DefaultResolver.LookupNetIP(ctx, "ip", host)
		},
	}
	for _, opt := range opts {
		opt(p)
	}
	return p
}

// IsDisallowedIP returns true for loopback, private, link-local, multicast, or unspecified IPs.
func IsDisallowedIP(addr netip.Addr) bool {
	addr = addr.Unmap()
	return !addr.IsValid() ||
		addr.IsLoopback() ||
		addr.IsPrivate() ||
		addr.IsLinkLocalUnicast() ||
		addr.IsLinkLocalMulticast() ||
		addr.IsMulticast() ||
		addr.IsUnspecified()
}

// ProbeAll tests all requested domains concurrently (capped at 16 or role limit)
// and sorts results by total RTT ascending (successful TLS 1.3 + h2 first when tied).
func (p *Prober) ProbeAll(ctx context.Context, req protocol.RealityProbePayload, roleMaxConc int) protocol.RealityProbeResultPayload {
	conc := req.Concurrency
	if conc <= 0 || conc > p.maxConcurrency {
		conc = p.maxConcurrency
	}
	if roleMaxConc > 0 && conc > roleMaxConc {
		conc = roleMaxConc
	}
	if conc < 1 {
		conc = 1
	}
	port := req.Port
	if port <= 0 || port > 65535 {
		port = DefaultProbePort
	}
	timeout := DefaultProbeTimeout
	if req.TimeoutMs > 0 {
		timeout = time.Duration(req.TimeoutMs) * time.Millisecond
	}

	results := make([]protocol.ProbeTargetResult, len(req.Domains))
	jobs := make(chan int, len(req.Domains))
	for i := range req.Domains {
		jobs <- i
	}
	close(jobs)

	var wg sync.WaitGroup
	workers := conc
	if len(req.Domains) < workers {
		workers = len(req.Domains)
	}
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for idx := range jobs {
				results[idx] = p.probeOne(ctx, req.Domains[idx], port, timeout)
			}
		}()
	}
	wg.Wait()

	sort.SliceStable(results, func(i, j int) bool {
		a, b := results[i], results[j]
		if a.OK != b.OK {
			return a.OK
		}
		if a.OK && b.OK {
			if a.TotalRTTMs != b.TotalRTTMs {
				return a.TotalRTTMs < b.TotalRTTMs
			}
			aIdeal := a.TLS13 && a.H2 && a.CertValid
			bIdeal := b.TLS13 && b.H2 && b.CertValid
			if aIdeal != bIdeal {
				return aIdeal
			}
		}
		return a.Domain < b.Domain
	})

	return protocol.RealityProbeResultPayload{
		TaskID:  req.TaskID,
		Results: results,
	}
}

func (p *Prober) probeOne(ctx context.Context, rawDomain string, port int, timeout time.Duration) protocol.ProbeTargetResult {
	domain := strings.TrimSpace(rawDomain)
	res := protocol.ProbeTargetResult{Domain: domain}
	if domain == "" {
		res.Error = "empty domain"
		return res
	}

	pctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	var targetIP netip.Addr
	if literal, err := netip.ParseAddr(domain); err == nil {
		if !p.allowPrivateIPs && IsDisallowedIP(literal) {
			res.Error = fmt.Sprintf("blocked non-public IP %s", literal)
			return res
		}
		targetIP = literal
	} else {
		addrs, err := p.lookupIP(pctx, domain)
		if err != nil || len(addrs) == 0 {
			res.Error = fmt.Sprintf("dns resolve failed: %v", err)
			return res
		}
		for _, a := range addrs {
			if p.allowPrivateIPs || !IsDisallowedIP(a) {
				targetIP = a
				break
			}
		}
		if !targetIP.IsValid() {
			res.Error = fmt.Sprintf("all resolved IPs blocked by SSRF guard (first=%s)", addrs[0])
			return res
		}
	}
	res.IP = targetIP.String()

	addr := net.JoinHostPort(targetIP.String(), strconv.Itoa(port))
	dialer := &net.Dialer{Timeout: timeout}

	tcpStart := time.Now()
	tcpConn, err := dialer.DialContext(pctx, "tcp", addr)
	tcpElapsed := time.Since(tcpStart)
	res.TCPRTTMs = float64(tcpElapsed.Microseconds()) / 1000.0
	if err != nil {
		res.Error = fmt.Sprintf("tcp dial failed: %v", err)
		return res
	}
	defer tcpConn.Close()

	tlsCfg := &tls.Config{
		ServerName:         domain,
		MinVersion:         tls.VersionTLS12,
		NextProtos:         []string{"h2", "http/1.1"},
		InsecureSkipVerify: true, // Explicit X.509 verification below lets us report TLS1.3/ALPN and CertValid independently.
	}
	tlsConn := tls.Client(tcpConn, tlsCfg)
	defer tlsConn.Close()

	tlsStart := time.Now()
	if err := tlsConn.HandshakeContext(pctx); err != nil {
		res.TLSRTTMs = float64(time.Since(tlsStart).Microseconds()) / 1000.0
		res.TotalRTTMs = res.TCPRTTMs + res.TLSRTTMs
		res.Error = fmt.Sprintf("tls handshake failed: %v", err)
		return res
	}
	tlsElapsed := time.Since(tlsStart)
	res.TLSRTTMs = float64(tlsElapsed.Microseconds()) / 1000.0
	res.TotalRTTMs = res.TCPRTTMs + res.TLSRTTMs

	state := tlsConn.ConnectionState()
	res.TLS13 = state.Version == tls.VersionTLS13
	res.TLSVersion = tlsVersionName(state.Version)
	res.ALPN = state.NegotiatedProtocol
	res.H2 = state.NegotiatedProtocol == "h2"

	if len(state.PeerCertificates) > 0 {
		leaf := state.PeerCertificates[0]
		res.CertExpiry = leaf.NotAfter.Unix()
		res.CertIssuer = leaf.Issuer.CommonName
		intermediates := x509.NewCertPool()
		for _, ic := range state.PeerCertificates[1:] {
			intermediates.AddCert(ic)
		}
		_, verr := leaf.Verify(x509.VerifyOptions{
			DNSName:       domain,
			Roots:         p.rootCAs,
			Intermediates: intermediates,
			CurrentTime:   time.Now(),
		})
		res.CertValid = verr == nil
	}

	res.OK = true
	return res
}

func tlsVersionName(v uint16) string {
	switch v {
	case tls.VersionTLS13:
		return "TLS1.3"
	case tls.VersionTLS12:
		return "TLS1.2"
	case tls.VersionTLS11:
		return "TLS1.1"
	case tls.VersionTLS10:
		return "TLS1.0"
	default:
		return fmt.Sprintf("0x%04x", v)
	}
}
