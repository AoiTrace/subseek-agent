package xray

import (
	"context"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/AoiTrace/subseek-agent/internal/limiter"
	wproto "github.com/AoiTrace/subseek-agent/internal/protocol"
	proxymancmd "github.com/xtls/xray-core/app/proxyman/command"
	statscmd "github.com/xtls/xray-core/app/stats/command"
	xprot "github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/infra/conf/serial"
	"google.golang.org/grpc"
)

func freeTCPPort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	return ln.Addr().(*net.TCPAddr).Port
}

func writeSelfSignedCert(t *testing.T) (certFile, keyFile string) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "test.local"},
		DNSNames:     []string{"test.local"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	certFile = filepath.Join(dir, "cert.pem")
	keyFile = filepath.Join(dir, "key.pem")
	_ = os.WriteFile(certFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o644)
	_ = os.WriteFile(keyFile, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}), 0o600)
	return certFile, keyFile
}

func socks5HTTPGet(t *testing.T, socksAddr, targetURL string) (string, error) {
	t.Helper()
	u, err := url.Parse(targetURL)
	if err != nil {
		return "", err
	}
	dialer := &net.Dialer{Timeout: 3 * time.Second}
	tr := &http.Transport{
		DisableKeepAlives: true,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			conn, err := dialer.DialContext(ctx, "tcp", socksAddr)
			if err != nil {
				return nil, err
			}
			_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
			// SOCKS5 no-auth greeting.
			if _, err := conn.Write([]byte{0x05, 0x01, 0x00}); err != nil {
				_ = conn.Close()
				return nil, err
			}
			var greet [2]byte
			if _, err := io.ReadFull(conn, greet[:]); err != nil || greet[0] != 0x05 || greet[1] != 0x00 {
				_ = conn.Close()
				return nil, fmt.Errorf("socks5 greeting failed: %v %x", err, greet)
			}
			host, portStr, err := net.SplitHostPort(addr)
			if err != nil {
				_ = conn.Close()
				return nil, err
			}
			var port int
			_, _ = fmt.Sscanf(portStr, "%d", &port)
			ip := net.ParseIP(host).To4()
			req := []byte{0x05, 0x01, 0x00, 0x01, ip[0], ip[1], ip[2], ip[3], byte(port >> 8), byte(port)}
			if _, err := conn.Write(req); err != nil {
				_ = conn.Close()
				return nil, err
			}
			var resp [10]byte
			if _, err := io.ReadFull(conn, resp[:]); err != nil || resp[1] != 0x00 {
				_ = conn.Close()
				return nil, fmt.Errorf("socks5 connect failed: err=%v rep=%x", err, resp[1])
			}
			return conn, nil
		},
	}
	cli := &http.Client{Transport: tr, Timeout: 3 * time.Second}
	resp, err := cli.Get(u.String())
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	return string(body), err
}

func startVLESSClient(t *testing.T, vlessPort int, uuid string) (socksAddr string, closeFn func()) {
	t.Helper()
	socksPort := freeTCPPort(t)
	cfgJSON := fmt.Sprintf(`{
		"log": {"loglevel": "none"},
		"inbounds": [{
			"tag": "local-socks",
			"listen": "127.0.0.1",
			"port": %d,
			"protocol": "socks",
			"settings": {"auth": "noauth", "udp": false}
		}],
		"outbounds": [{
			"tag": "to-server",
			"protocol": "vless",
			"settings": {
				"vnext": [{
					"address": "127.0.0.1",
					"port": %d,
					"users": [{"id": "%s", "encryption": "none"}]
				}]
			}
		}]
	}`, socksPort, vlessPort, uuid)
	cfg, err := serial.LoadJSONConfig(strings.NewReader(cfgJSON))
	if err != nil {
		t.Fatalf("load client config: %v", err)
	}
	inst, err := core.New(cfg)
	if err != nil {
		t.Fatalf("new client instance: %v", err)
	}
	if err := inst.Start(); err != nil {
		t.Fatalf("start client instance: %v", err)
	}
	return fmt.Sprintf("127.0.0.1:%d", socksPort), func() { _ = inst.Close() }
}

func TestEmbeddedXrayRealTrafficStatsAndDynamicRevoke(t *testing.T) {
	payload := strings.Repeat("SUBSEEK-E2E-PAYLOAD-", 1024) // ~20 KB
	targetSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, payload)
	}))
	defer targetSrv.Close()

	const (
		aliceID = "11111111-1111-1111-1111-111111111111"
		bobID   = "22222222-2222-2222-2222-222222222222"
	)
	vlessPort := freeTCPPort(t)
	serverJSON := fmt.Sprintf(`{
		"log": {"loglevel": "none"},
		"stats": {},
		"policy": {
			"levels": {
				"0": {
					"statsUserUplink": true,
					"statsUserDownlink": true,
					"statsUserOnline": true
				}
			},
			"system": {
				"statsInboundUplink": true,
				"statsInboundDownlink": true
			}
		},
		"inbounds": [{
			"tag": "vless-in",
			"listen": "127.0.0.1",
			"port": %d,
			"protocol": "vless",
			"settings": {
				"decryption": "none",
				"clients": [
					{"id": "%s", "email": "alice@subseek", "level": 0},
					{"id": "%s", "email": "bob@subseek", "level": 0}
				]
			}
		}],
		"outbounds": [{
			"tag": "direct",
			"protocol": "freedom",
			"settings": {"finalRules": [{"action": "allow", "ip": ["127.0.0.1/32"]}]}
		}]
	}`, vlessPort, aliceID, bobID)

	reg := limiter.NewRegistry()
	mgr := NewEmbeddedManager(reg, "")
	if err := mgr.StartJSON([]byte(serverJSON)); err != nil {
		t.Fatalf("StartJSON: %v", err)
	}
	defer mgr.Close()

	aliceSocks, stopAlice := startVLESSClient(t, vlessPort, aliceID)
	defer stopAlice()
	bobSocks, stopBob := startVLESSClient(t, vlessPort, bobID)
	defer stopBob()

	// 1. Real proxy traffic for alice succeeds.
	got, err := socks5HTTPGet(t, aliceSocks, targetSrv.URL)
	if err != nil || got != payload {
		t.Fatalf("alice proxy failed: err=%v len=%d/%d", err, len(got), len(payload))
	}

	// 2. Verify stats.Manager counters and ScanInbounds.
	traffic, inbTraffic, _ := mgr.ReadAllStats(false)
	// Note: Xray's unmodified CounterConnection records inbound>>> bytes on Write/Read;
	// user>>> counters record the exact full payload (20699B for 20480B payload + 219B headers).
	if inbStat, ok := inbTraffic["vless-in"]; !ok || inbStat[0] == 0 || inbStat[1] == 0 {
		t.Fatalf("unexpected inbound stats for vless-in: inb=%+v user=%+v payload=%d", inbTraffic, traffic, len(payload))
	}
	aliceStat, ok := traffic["alice@subseek"]
	if !ok || aliceStat[0] == 0 || aliceStat[1] < int64(len(payload)) {
		t.Fatalf("unexpected xray stats for alice: %+v", traffic)
	}
	inbounds, err := mgr.ScanInbounds(context.Background(), true)
	if err != nil || len(inbounds) != 1 || len(inbounds[0].Users) != 2 || inbounds[0].Users[0].UUIDHash == "" || inbounds[0].Transport == "" {
		t.Fatalf("ScanInbounds unexpected: err=%v list=%+v", err, inbounds)
	}

	// 3. Verify RateLimitDispatcher enforces rate limit and accounts bytes on live proxy traffic.
	reg.ApplyPolicies(false, []wproto.UserRateLimitPolicy{
		{Email: "bob@subseek", SpeedLimitBPS: 32 * 1024},
	}, nil)
	gotBob, err := socks5HTTPGet(t, bobSocks, targetSrv.URL)
	if err != nil || gotBob != payload {
		t.Fatalf("bob rate-limited proxy failed: err=%v len=%d", err, len(gotBob))
	}
	snaps := reg.SnapshotAndReset(time.Now())
	var bobSnap *wproto.UserTrafficDelta
	for i := range snaps {
		if snaps[i].Email == "bob@subseek" {
			bobSnap = &snaps[i]
		}
	}
	if bobSnap == nil || bobSnap.DownBytes < int64(len(payload)) {
		t.Fatalf("expected RateLimitDispatcher to track bob downlink bytes, got %+v", snaps)
	}

	// 4. Verify VisionLimiterHook zero-copy fast path via registry.
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()
	if reg.WrapVisionConn("alice@subseek", c1) != nil {
		t.Fatal("unlimited alice must get nil from WrapVisionConn")
	}
	if reg.WrapVisionConn("bob@subseek", c1) == nil {
		t.Fatal("limited bob must get wrapped RateConn from WrapVisionConn")
	}

	// 5. Dynamic RemoveUser revokes alice immediately while bob keeps working!
	if err := mgr.RemoveUser(context.Background(), "vless-in", "alice@subseek"); err != nil {
		t.Fatalf("RemoveUser(alice): %v", err)
	}
	if _, err := socks5HTTPGet(t, aliceSocks, targetSrv.URL); err == nil {
		t.Fatal("expected revoked alice connection to fail immediately")
	}
	if gotBob2, err := socks5HTTPGet(t, bobSocks, targetSrv.URL); err != nil || gotBob2 != payload {
		t.Fatalf("expected bob to keep working after alice revoked: err=%v len=%d", err, len(gotBob2))
	}
}

func TestExtendedProtocolsJSONBuild(t *testing.T) {
	certFile, keyFile := writeSelfSignedCert(t)
	curve := ecdh.X25519()
	priv, err := curve.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	realityPriv := base64.RawURLEncoding.EncodeToString(priv.Bytes())
	wgPriv := base64.StdEncoding.EncodeToString(priv.Bytes())
	wgPeerPub := base64.StdEncoding.EncodeToString(priv.PublicKey().Bytes())

	cases := []struct {
		name string
		cfg  string
	}{
		{
			name: "anytls-reality",
			cfg: fmt.Sprintf(`{
				"inbounds": [{
					"tag": "anytls-in",
					"port": 14443,
					"protocol": "anytls",
					"settings": {
						"users": [{"password": "anytls-pass", "email": "a@subseek"}],
						"paddingScheme": ["stop=8", "0=30-30"]
					},
					"streamSettings": {
						"network": "tcp",
						"security": "reality",
						"realitySettings": {
							"dest": "www.example.com:443",
							"serverNames": ["www.example.com"],
							"privateKey": "%s",
							"shortIds": ["01234567"]
						}
					}
				}],
				"outbounds": [{"protocol": "freedom"}]
			}`, realityPriv),
		},
		{
			name: "snell-v4-shadowtls",
			cfg: `{
				"inbounds": [{
					"tag": "snell-stls",
					"port": 14444,
					"protocol": "snell",
					"settings": {
						"users": [{"psk": "snell-psk", "version": 4, "email": "s4@subseek"}],
						"shadowTls": {"password": "stls-pw", "handshake": "www.apple.com:443", "strict": true}
					}
				}],
				"outbounds": [{"protocol": "freedom"}]
			}`,
		},
		{
			name: "snell-v6",
			cfg: `{
				"inbounds": [{
					"tag": "snell-v6",
					"port": 14445,
					"protocol": "snell",
					"settings": {
						"users": [{"psk": "snell-psk6", "version": 6, "email": "s6@subseek"}]
					}
				}],
				"outbounds": [{"protocol": "freedom"}]
			}`,
		},
		{
			name: "mieru-tcp-and-udp",
			cfg: `{
				"inbounds": [
					{
						"tag": "mieru-tcp",
						"port": 14446,
						"protocol": "mieru",
						"settings": {
							"transport": "TCP",
							"users": [{"username": "u1", "password": "p1", "email": "mt@subseek"}]
						}
					},
					{
						"tag": "mieru-udp",
						"port": 14447,
						"protocol": "mieru",
						"settings": {
							"transport": "UDP",
							"users": [{"username": "u2", "password": "p2", "email": "mu@subseek"}]
						}
					}
				],
				"outbounds": [{"protocol": "freedom"}]
			}`,
		},
		{
			name: "naive-tls",
			cfg: fmt.Sprintf(`{
				"inbounds": [{
					"tag": "naive-in",
					"port": 14448,
					"protocol": "naive",
					"settings": {
						"network": "tcp",
						"users": [{"username": "nu", "password": "np", "email": "n@subseek"}]
					},
					"streamSettings": {
						"network": "tcp",
						"security": "tls",
						"tlsSettings": {
							"alpn": ["h2", "http/1.1"],
							"certificates": [{"certificateFile": "%s", "keyFile": "%s"}]
						}
					}
				}],
				"outbounds": [{"protocol": "freedom"}]
			}`, certFile, keyFile),
		},
		{
			name: "ssh",
			cfg: `{
				"inbounds": [{
					"tag": "ssh-in",
					"port": 14449,
					"protocol": "ssh",
					"settings": {
						"users": [{"username": "sshuser", "password": "sshpassword", "email": "ssh@subseek"}]
					}
				}],
				"outbounds": [{"protocol": "freedom"}]
			}`,
		},
		{
			name: "wireguard",
			cfg: fmt.Sprintf(`{
				"inbounds": [{
					"tag": "wg-in",
					"port": 14450,
					"protocol": "wireguard",
					"settings": {
						"secretKey": "%s",
						"peers": [{
							"email": "wg@subseek",
							"publicKey": "%s",
							"allowedIPs": ["10.7.0.2/32"]
						}]
					}
				}],
				"outbounds": [{"protocol": "freedom"}]
			}`, wgPriv, wgPeerPub),
		},
		{
			name: "hysteria2",
			cfg: fmt.Sprintf(`{
				"inbounds": [{
					"tag": "hy2-in",
					"port": 14451,
					"protocol": "hysteria",
					"settings": {
						"version": 2,
						"clients": [{"auth": "hy2-auth", "email": "hy2@subseek"}]
					},
					"streamSettings": {
						"network": "hysteria",
						"security": "tls",
						"tlsSettings": {
							"alpn": ["h3"],
							"certificates": [{"certificateFile": "%s", "keyFile": "%s"}]
						}
					}
				}],
				"outbounds": [{"protocol": "freedom"}]
			}`, certFile, keyFile),
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			coreCfg, err := serial.LoadJSONConfig(strings.NewReader(tc.cfg))
			if err != nil {
				t.Fatalf("LoadJSONConfig(%s) failed: %v", tc.name, err)
			}
			if len(coreCfg.Inbound) == 0 {
				t.Fatalf("LoadJSONConfig(%s) produced 0 inbounds", tc.name)
			}
		})
	}
}

func TestModeSwitchConfDirMergeAndGeoData(t *testing.T) {
	dir := t.TempDir()
	confDir := filepath.Join(dir, "confdir")
	geoDir := filepath.Join(dir, "geodata")
	_ = os.MkdirAll(confDir, 0o755)

	port := freeTCPPort(t)
	_ = os.WriteFile(filepath.Join(confDir, "01-in.json"), []byte(fmt.Sprintf(`{
		"log": {"loglevel": "none"},
		"inbounds": [{"tag": "s1", "listen": "127.0.0.1", "port": %d, "protocol": "socks", "settings": {"auth": "noauth"}}]
	}`, port)), 0o644)
	// Second file overrides s1 tag and adds freedom outbound.
	_ = os.WriteFile(filepath.Join(confDir, "02-out.json"), []byte(fmt.Sprintf(`{
		"inbounds": [{"tag": "s1", "listen": "127.0.0.1", "port": %d, "protocol": "socks", "settings": {"auth": "noauth"}}],
		"outbounds": [{"tag": "direct", "protocol": "freedom"}]
	}`, port)), 0o644)

	geoSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("FAKE-GEODATA-BINARY-CONTENT"))
	}))
	defer geoSrv.Close()

	var cmdMu sync.Mutex
	var cmds []string
	extActive := true
	ext := NewExternalManager("xray", "/usr/local/bin/xray", confDir, "127.0.0.1:0")
	ext.RunCmd = func(ctx context.Context, name string, args ...string) ([]byte, error) {
		cmdMu.Lock()
		cmds = append(cmds, name+" "+strings.Join(args, " "))
		if name == "systemctl" && len(args) > 0 {
			switch args[0] {
			case "is-active":
				active := extActive
				cmdMu.Unlock()
				if active {
					return []byte("active\n"), nil
				}
				return []byte("inactive\n"), fmt.Errorf("exit status 3")
			case "stop":
				extActive = false
			case "start":
				extActive = true
			}
		}
		cmdMu.Unlock()
		return []byte("ok"), nil
	}

	reg := limiter.NewRegistry()
	reg.ApplyPolicies(false, []wproto.UserRateLimitPolicy{{Email: "keep@subseek", SpeedLimitBPS: 4096}}, nil)
	ctrl := NewController(ModeExternal, reg, ext, geoDir, "", "")
	// Default SSRF guard blocks http://127.0.0.1 geodata download.
	blockedRes := ctrl.SwitchMode(context.Background(), wproto.XrayModeSwitchPayload{
		TargetMode:    ModeEmbedded,
		MergeConfDir:  true,
		EnsureGeoData: true,
		GeoDataURLs:   map[string]string{"geoip": geoSrv.URL + "/geoip.dat", "geosite": geoSrv.URL + "/geosite.dat"},
		ConfDir:       confDir,
	})
	if blockedRes.OK {
		t.Fatal("expected default SSRF/HTTPS guard to block http://127.0.0.1 geodata URL")
	}
	ctrl.SetAllowInsecureGeoDataDownload(true)
	defer ctrl.Close()

	// Switch external -> embedded.
	res := ctrl.SwitchMode(context.Background(), wproto.XrayModeSwitchPayload{
		TargetMode:    ModeEmbedded,
		MergeConfDir:  true,
		EnsureGeoData: true,
		GeoDataURLs:   map[string]string{"geoip": geoSrv.URL + "/geoip.dat", "geosite": geoSrv.URL + "/geosite.dat"},
		ConfDir:       confDir,
	})
	if !res.OK || res.ActiveMode != ModeEmbedded || res.MergedFiles != 2 || !res.GeoDataReady {
		t.Fatalf("switch to embedded failed: %+v", res)
	}
	if got := reg.EffectiveSpeedBPS("keep@subseek"); got != 4096 {
		t.Fatalf("expected limiter policy preserved across switch, got %d", got)
	}
	if err := ValidateGeoDataFile(filepath.Join(geoDir, GeoIPFileName)); err != nil {
		t.Fatalf("geoip.dat not valid: %v", err)
	}

	// Switch embedded -> external.
	res2 := ctrl.SwitchMode(context.Background(), wproto.XrayModeSwitchPayload{
		TargetMode: ModeExternal,
		ConfDir:    confDir,
	})
	if !res2.OK || res2.ActiveMode != ModeExternal {
		t.Fatalf("switch to external failed: %+v", res2)
	}
	if _, err := os.Stat(filepath.Join(confDir, "00-subseek.json")); err != nil {
		t.Fatalf("expected 00-subseek.json written on switch to external: %v", err)
	}
	cmdMu.Lock()
	joined := strings.Join(cmds, " | ")
	cmdMu.Unlock()
	if !strings.Contains(joined, "systemctl stop xray") || !strings.Contains(joined, "systemctl start xray") {
		t.Fatalf("expected stop/start commands, got: %s", joined)
	}
}

type mockHandlerServer struct {
	proxymancmd.UnimplementedHandlerServiceServer
	mu    sync.Mutex
	users map[string][]*xprot.User
}

func (s *mockHandlerServer) ListInbounds(context.Context, *proxymancmd.ListInboundsRequest) (*proxymancmd.ListInboundsResponse, error) {
	return &proxymancmd.ListInboundsResponse{
		Inbounds: []*core.InboundHandlerConfig{{Tag: "vless-ext"}},
	}, nil
}

func (s *mockHandlerServer) GetInboundUsers(_ context.Context, req *proxymancmd.GetInboundUserRequest) (*proxymancmd.GetInboundUserResponse, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return &proxymancmd.GetInboundUserResponse{Users: s.users[req.Tag]}, nil
}

func (s *mockHandlerServer) AlterInbound(_ context.Context, req *proxymancmd.AlterInboundRequest) (*proxymancmd.AlterInboundResponse, error) {
	op, err := req.Operation.GetInstance()
	if err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	switch v := op.(type) {
	case *proxymancmd.AddUserOperation:
		s.users[req.Tag] = append(s.users[req.Tag], v.User)
	case *proxymancmd.RemoveUserOperation:
		var kept []*xprot.User
		for _, u := range s.users[req.Tag] {
			if u.Email != v.Email {
				kept = append(kept, u)
			}
		}
		s.users[req.Tag] = kept
	}
	return &proxymancmd.AlterInboundResponse{}, nil
}

type mockStatsServer struct {
	statscmd.UnimplementedStatsServiceServer
}

func (mockStatsServer) QueryStats(context.Context, *statscmd.QueryStatsRequest) (*statscmd.QueryStatsResponse, error) {
	return &statscmd.QueryStatsResponse{
		Stat: []*statscmd.Stat{
			{Name: "user>>>ext@subseek>>>traffic>>>uplink", Value: 1234},
			{Name: "user>>>ext@subseek>>>traffic>>>downlink", Value: 5678},
		},
	}, nil
}

func TestExternalManagerGRPC(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	srv := grpc.NewServer()
	proxymancmd.RegisterHandlerServiceServer(srv, &mockHandlerServer{users: make(map[string][]*xprot.User)})
	statscmd.RegisterStatsServiceServer(srv, mockStatsServer{})
	go func() { _ = srv.Serve(ln) }()
	defer srv.Stop()

	ext := NewExternalManager("xray", "", t.TempDir(), ln.Addr().String())
	ctx := context.Background()

	if err := ext.AddUser(ctx, wproto.UserCredential{
		InboundTag: "vless-ext",
		Email:    "ext@subseek",
		Protocol: "vless",
		Account:  json.RawMessage(`{"id":"33333333-3333-3333-3333-333333333333"}`),
	}); err != nil {
		t.Fatalf("AddUser: %v", err)
	}
	list, err := ext.ListInbounds(ctx, true)
	if err != nil || len(list) != 1 || len(list[0].Users) != 1 {
		t.Fatalf("ListInbounds unexpected: err=%v list=%+v", err, list)
	}
	stats, err := ext.QueryUserStats(ctx, false)
	if err != nil || stats["ext@subseek"][0] != 1234 || stats["ext@subseek"][1] != 5678 {
		t.Fatalf("QueryUserStats unexpected: err=%v stats=%+v", err, stats)
	}
	if err := ext.RemoveUser(ctx, "vless-ext", "ext@subseek"); err != nil {
		t.Fatalf("RemoveUser: %v", err)
	}
	list2, _ := ext.ListInbounds(ctx, true)
	if len(list2) != 1 || len(list2[0].Users) != 0 {
		t.Fatalf("expected 0 users after RemoveUser, got %+v", list2)
	}
}

func TestEmbeddedCoreVersionSanitized(t *testing.T) {
	got := EmbeddedCoreVersion()
	want := "embedded-xray/" + core.Version()
	if got != want {
		t.Fatalf("EmbeddedCoreVersion() = %q, want %q", got, want)
	}
	if strings.Contains(strings.ToLower(got), "mmwx") {
		t.Fatalf("EmbeddedCoreVersion() must not leak mmwx: %q", got)
	}
}
