package tunnel

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"net"
	"net/netip"
	"runtime"
	"strconv"
	"testing"
	"time"

	"github.com/AoiTrace/subseek-agent/internal/protocol"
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

func freeUDPPort(t *testing.T) int {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	return pc.LocalAddr().(*net.UDPAddr).Port
}

func sha256Hex(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

func TestIsTargetAllowed(t *testing.T) {
	cases := []struct {
		target string
		allow  []string
		want   bool
	}{
		{"127.0.0.1:1080", []string{"*"}, true},
		{"127.0.0.1:1080", []string{"127.0.0.1:1080"}, true},
		{"127.0.0.1:1081", []string{"127.0.0.1:1080"}, false},
		{"127.0.0.1:9000", []string{"127.0.0.1:*"}, true},
		{"10.10.1.5:443", []string{"10.10.0.0/16"}, true},
		{"10.11.1.5:443", []string{"10.10.0.0/16"}, false},
		{"example.com:443", []string{"*:443"}, true},
		{"example.com:80", []string{"*:443"}, false},
	}
	for _, tc := range cases {
		if got := isTargetAllowed(tc.target, tc.allow); got != tc.want {
			t.Fatalf("isTargetAllowed(%q, %v) = %v, want %v", tc.target, tc.allow, got, tc.want)
		}
	}
}

func TestReverseTunnelTCPUDPUOAAndSOCKS5Exit(t *testing.T) {
	// 1. Local TCP echo target behind tunnel client.
	tcpEchoLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tcpEchoLn.Close()
	go func() {
		for {
			c, err := tcpEchoLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()

	// 2. Local UDP echo target behind tunnel client.
	uAddr, _ := net.ResolveUDPAddr("udp", "127.0.0.1:0")
	udpEchoSrv, err := net.ListenUDP("udp", uAddr)
	if err != nil {
		t.Fatal(err)
	}
	defer udpEchoSrv.Close()
	gotRawUDP := make(chan string, 1)
	go func() {
		buf := make([]byte, 2048)
		for {
			n, ra, err := udpEchoSrv.ReadFromUDP(buf)
			if err != nil {
				return
			}
			gotRawUDP <- string(buf[:n])
			_, _ = udpEchoSrv.WriteToUDP(buf[:n], ra)
		}
	}()

	baseGoroutines := runtime.NumGoroutine()
	const token = "super-secret-tunnel-token"
	bindTCPPort := freeTCPPort(t)
	bindUDPPort := freeUDPPort(t)
	bindSOCKSPort := freeTCPPort(t)

	srvMgr := NewManager()
	defer srvMgr.Close()
	resSrv := srvMgr.Sync(context.Background(), protocol.TunnelSyncPayload{
		Version: 1,
		Servers: []protocol.TunnelServerSpec{
			{
				TunnelID:   "tun-1",
				ListenAddr: "127.0.0.1:0",
				TokenHash:  sha256Hex(token),
				BindForwards: []protocol.TunnelBindForward{
					{ID: "bf-tcp", Protocol: "tcp", ListenAddr: "127.0.0.1", ListenPort: bindTCPPort, RemoteTarget: tcpEchoLn.Addr().String()},
					{ID: "bf-udp", Protocol: "udp", ListenAddr: "127.0.0.1", ListenPort: bindUDPPort, RemoteTarget: udpEchoSrv.LocalAddr().String(), UOAEnabled: true},
					{ID: "bf-s5", Protocol: "tcp", ListenAddr: "127.0.0.1", ListenPort: bindSOCKSPort, RemoteTarget: "socks5"},
				},
				Enabled: true,
			},
		},
	})
	if !resSrv.OK || len(resSrv.ActiveServers) != 1 {
		t.Fatalf("server Sync failed: %+v", resSrv)
	}
	entryAddr := srvMgr.servers["tun-1"].ListenAddr()

	// Wrong token must fail auth.
	badCli, err := StartTunnelClient(context.Background(), protocol.TunnelClientSpec{
		TunnelID: "tun-1", EntryAddr: entryAddr, Token: "wrong-token", Enabled: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if badCli.WaitFirstConnect(300 * time.Millisecond) {
		badCli.Close()
		t.Fatal("expected wrong token to be rejected")
	}
	badCli.Close()

	// Valid client connects via TunnelClient manager.
	cliMgr := NewManager()
	defer cliMgr.Close()
	resCli := cliMgr.Sync(context.Background(), protocol.TunnelSyncPayload{
		Version: 2,
		Clients: []protocol.TunnelClientSpec{
			{
				TunnelID:         "tun-1",
				EntryAddr:        entryAddr,
				Token:            token,
				EnableSOCKS5Exit: true,
				AllowedTargets:   []string{"127.0.0.1:*"},
				Enabled:          true,
			},
		},
	})
	if !resCli.OK || len(resCli.ConnectedClients) != 1 || resCli.ConnectedClients[0] != "tun-1" {
		t.Fatalf("expected connected client tun-1, got %+v", resCli)
	}

	gotClientIP := make(chan netip.AddrPort, 1)
	cliMgr.clients["tun-1"].onUDPClientIP = func(ap netip.AddrPort) {
		select {
		case gotClientIP <- ap:
		default:
		}
	}

	// Test TCP reverse forwarding.
	tc, err := net.Dial("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(bindTCPPort)))
	if err != nil {
		t.Fatal(err)
	}
	_, _ = tc.Write([]byte("reverse-tcp-ok"))
	buf := make([]byte, len("reverse-tcp-ok"))
	if _, err := io.ReadFull(tc, buf); err != nil || string(buf) != "reverse-tcp-ok" {
		t.Fatalf("TCP reverse tunnel failed: %q err=%v", string(buf), err)
	}
	_ = tc.Close()

	// Test UDP reverse forwarding with UOA unwrap on client.
	uc, err := net.DialUDP("udp", nil, &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: bindUDPPort})
	if err != nil {
		t.Fatal(err)
	}
	_ = uc.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err := uc.Write([]byte("reverse-udp-ok")); err != nil {
		t.Fatal(err)
	}
	ubuf := make([]byte, 128)
	un, err := uc.Read(ubuf)
	if err != nil || string(ubuf[:un]) != "reverse-udp-ok" {
		t.Fatalf("UDP reverse tunnel failed: %q err=%v", string(ubuf[:un]), err)
	}
	_ = uc.Close()
	select {
	case raw := <-gotRawUDP:
		if raw != "reverse-udp-ok" {
			t.Fatalf("expected UOA stripped payload, got %q", raw)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timeout waiting for UDP payload")
	}
	select {
	case ap := <-gotClientIP:
		if ap.Addr().String() != "127.0.0.1" || ap.Port() == 0 {
			t.Fatalf("unexpected restored UOA client addr: %s", ap)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timeout waiting for restored UOA client IP")
	}

	// Test built-in SOCKS5 exit over reverse tunnel.
	s5, err := net.Dial("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(bindSOCKSPort)))
	if err != nil {
		t.Fatal(err)
	}
	_ = s5.SetDeadline(time.Now().Add(3 * time.Second))
	_, _ = s5.Write([]byte{0x05, 0x01, 0x00})
	var greet [2]byte
	if _, err := io.ReadFull(s5, greet[:]); err != nil || greet[0] != 0x05 || greet[1] != 0x00 {
		t.Fatalf("socks5 greeting failed: %x err=%v", greet, err)
	}
	echoPort := tcpEchoLn.Addr().(*net.TCPAddr).Port
	_, _ = s5.Write([]byte{0x05, 0x01, 0x00, 0x01, 127, 0, 0, 1, byte(echoPort >> 8), byte(echoPort)})
	var s5Resp [10]byte
	if _, err := io.ReadFull(s5, s5Resp[:]); err != nil || s5Resp[1] != 0x00 {
		t.Fatalf("socks5 connect failed: %x err=%v", s5Resp, err)
	}
	_, _ = s5.Write([]byte("socks5-exit-ok"))
	s5Buf := make([]byte, len("socks5-exit-ok"))
	if _, err := io.ReadFull(s5, s5Buf); err != nil || string(s5Buf) != "socks5-exit-ok" {
		t.Fatalf("socks5 echo failed: %q err=%v", string(s5Buf), err)
	}
	_ = s5.Close()

	// Tear down to empty sync -> zero lingering background goroutines.
	emptyCli := cliMgr.Sync(context.Background(), protocol.TunnelSyncPayload{Version: 3})
	emptySrv := srvMgr.Sync(context.Background(), protocol.TunnelSyncPayload{Version: 3})
	if !emptyCli.OK || len(emptyCli.ConnectedClients) != 0 || !emptySrv.OK || len(emptySrv.ActiveServers) != 0 {
		t.Fatalf("expected empty teardown, got cli=%+v srv=%+v", emptyCli, emptySrv)
	}
	time.Sleep(80 * time.Millisecond)
	afterGoroutines := runtime.NumGoroutine()
	if afterGoroutines > baseGoroutines+2 {
		t.Fatalf("potential goroutine leak after teardown: before=%d after=%d", baseGoroutines, afterGoroutines)
	}
}
