package probe

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/AoiTrace/subseek-agent/internal/protocol"
)

func selfSignedTLSServer(t *testing.T, dnsName string) (port int, pool *x509.CertPool, closeFn func()) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: dnsName},
		DNSNames:              []string{dnsName},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	pool = x509.NewCertPool()
	pool.AddCert(cert)

	tlsCert := tls.Certificate{Certificate: [][]byte{der}, PrivateKey: priv}
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		Certificates: []tls.Certificate{tlsCert},
		MinVersion:   tls.VersionTLS13,
		NextProtos:   []string{"h2", "http/1.1"},
	})
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_ = conn.(*tls.Conn).Handshake()
				time.Sleep(10 * time.Millisecond)
			}(c)
		}
	}()
	return ln.Addr().(*net.TCPAddr).Port, pool, func() { _ = ln.Close() }
}

func TestRealityProberTLS13H2AndSSRFGuard(t *testing.T) {
	port, pool, closeFn := selfSignedTLSServer(t, "probe.local")
	defer closeFn()

	// Default prober MUST block loopback/private/link-local SSRF targets.
	safe := NewProber()
	blocked := safe.ProbeAll(context.Background(), protocol.RealityProbePayload{
		TaskID:  "ssrf",
		Domains: []string{"127.0.0.1", "10.0.0.1", "169.254.169.254", "::1"},
		Port:    port,
	}, 16)
	for _, r := range blocked.Results {
		if r.OK || r.LatencyMs != -1 {
			t.Fatalf("SSRF guard failed or latency_ms != -1 for %s: %+v", r.Domain, r)
		}
	}

	// Allow loopback explicitly for local TLS 1.3 + h2 test with 16 concurrent targets.
	prober := NewProber(
		WithAllowPrivateIPs(true),
		WithRootCAs(pool),
		WithLookupIP(func(context.Context, string) ([]netip.Addr, error) {
			return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
		}),
	)
	domains := make([]string, 16)
	for i := range domains {
		domains[i] = "probe.local"
	}
	res := prober.ProbeAll(context.Background(), protocol.RealityProbePayload{
		TaskID:      "t1",
		Domains:     domains,
		Port:        port,
		Concurrency: 16,
		TimeoutMs:   2000,
	}, 16)
	if len(res.Results) != 16 {
		t.Fatalf("got %d results want 16", len(res.Results))
	}
	for i, r := range res.Results {
		if !r.OK || r.LatencyMs < 0 || !r.TLS13 || !r.H2 || !r.CertValid {
			t.Fatalf("result[%d] unexpected: %+v", i, r)
		}
		if i > 0 && res.Results[i-1].TotalRTTMs > r.TotalRTTMs {
			t.Fatalf("results not sorted by RTT ascending")
		}
	}
}

func TestProcParsersAndLiveCollect(t *testing.T) {
	stat := "cpu  100 0 50 800 50 0 0 0 0 0\n"
	s, ok := ParseProcStat(stat)
	if !ok || s.idle != 850 || s.total != 1000 {
		t.Fatalf("ParseProcStat: %+v ok=%v", s, ok)
	}

	mem := "MemTotal: 1024 kB\nMemAvailable: 512 kB\n"
	tot, avail := ParseProcMeminfo(mem)
	if tot != 1024*1024 || avail != 512*1024 {
		t.Fatalf("ParseProcMeminfo: %d %d", tot, avail)
	}

	l1, l5, l15 := ParseProcLoadavg("0.15 0.30 0.45 1/120 42")
	if l1 != 0.15 || l5 != 0.30 || l15 != 0.45 {
		t.Fatalf("ParseProcLoadavg: %v %v %v", l1, l5, l15)
	}

	netdev := `Inter-|   Receive                                                |  Transmit
 face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed
    lo: 999999  10 0 0 0 0 0 0 888888 10 0 0 0 0 0 0
docker0: 55555  10 0 0 0 0 0 0 44444  10 0 0 0 0 0 0
veth12a: 33333  10 0 0 0 0 0 0 22222  10 0 0 0 0 0 0
  tun0:  11111  10 0 0 0 0 0 0 11111  10 0 0 0 0 0 0
  eth0:   1000  10 0 0 0 0 0 0  2000  10 0 0 0 0 0 0
  ens3:    500  10 0 0 0 0 0 0   700  10 0 0 0 0 0 0`
	rx, tx := ParseProcNetDev(netdev)
	if rx != 1500 || tx != 2700 {
		t.Fatalf("ParseProcNetDev got rx=%d tx=%d, want 1500/2700 (virtual NICs filtered)", rx, tx)
	}

	c := NewCollector()
	m := c.Collect()
	if m.MemTotalB == 0 || m.DiskTotalB == 0 {
		t.Fatalf("expected live WSL2 /proc metrics, got %+v", m)
	}
}
