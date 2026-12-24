package forward

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/AoiTrace/subseek-agent/internal/protocol"
)

func TestTOAEncodeDecodeAndFallback(t *testing.T) {
	cases := []struct {
		name string
		kind uint8
		ap   string
	}{
		{"v4-254", TOAKindExperimental, "203.0.113.42:54321"},
		{"v4-200", TOAKindLegacy, "198.51.100.7:12345"},
		{"v6-254", TOAKindExperimental, "[2001:db8::42]:8443"},
		{"v6-200", TOAKindLegacy, "[2001:db8::99]:443"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ap := netip.MustParseAddrPort(tc.ap)
			encoded, err := EncodeTOAOption(tc.kind, ap)
			if err != nil {
				t.Fatalf("EncodeTOAOption: %v", err)
			}
			gotKind, gotAP, err := DecodeTOAOption(encoded)
			if err != nil {
				t.Fatalf("DecodeTOAOption: %v", err)
			}
			if gotKind != tc.kind || gotAP != ap {
				t.Fatalf("got (%d, %s), want (%d, %s)", gotKind, gotAP, tc.kind, ap)
			}

			// Embed inside raw TCP options stream with NOP + MSS + TOA + EOL.
			opts := append([]byte{1, 2, 4, 5, 0xB4}, encoded...)
			opts = append(opts, 0, 1, 1)
			fk, fap, ok, err := FindTOAOption(opts)
			if err != nil || !ok || fk != tc.kind || fap != ap {
				t.Fatalf("FindTOAOption got ok=%v (%d,%s) err=%v", ok, fk, fap, err)
			}
		})
	}

	if _, err := EncodeTOAOption(99, netip.MustParseAddrPort("1.2.3.4:80")); err == nil {
		t.Fatal("expected error for invalid TOA kind")
	}
	if _, _, err := DecodeTOAOption([]byte{254, 8, 0, 80, 1, 2}); err == nil {
		t.Fatal("expected error for truncated TOA option")
	}

	eff, note := resolveRealIPMode("toa", func() (bool, error) { return false, errors.New("EPERM") })
	if eff != "proxy_v2" || !strings.Contains(note, "proxy_v2") {
		t.Fatalf("expected fallback to proxy_v2, got mode=%q note=%q", eff, note)
	}
	effOK, _ := resolveRealIPMode("toa", func() (bool, error) { return true, nil })
	if effOK != "toa" {
		t.Fatalf("expected toa when supported, got %q", effOK)
	}
}

func TestUOAEncodeWrapUnwrap(t *testing.T) {
	v4 := netip.MustParseAddrPort("198.51.100.12:40001")
	wrappedV4, err := WrapUOA(v4, []byte("hello-uoa"))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(wrappedV4[:4], []byte{0x53, 0x53, 0x55, 0x4F}) || wrappedV4[4] != 0x01 || wrappedV4[5] != 0x04 {
		t.Fatalf("unexpected UOA v4 header: %x", wrappedV4[:12])
	}
	gotAP, payload, ok, err := UnwrapUOA(wrappedV4)
	if err != nil || !ok || gotAP != v4 || string(payload) != "hello-uoa" {
		t.Fatalf("UnwrapUOA v4 got ok=%v ap=%s payload=%q err=%v", ok, gotAP, payload, err)
	}

	v6 := netip.MustParseAddrPort("[2001:db8::cafe]:50002")
	wrappedV6, err := WrapUOA(v6, []byte("v6-data"))
	if err != nil {
		t.Fatal(err)
	}
	gotAP6, payload6, ok, err := UnwrapUOA(wrappedV6)
	if err != nil || !ok || gotAP6 != v6 || string(payload6) != "v6-data" {
		t.Fatalf("UnwrapUOA v6 got ok=%v ap=%s payload=%q err=%v", ok, gotAP6, payload6, err)
	}

	// Non-UOA payload passes through untouched.
	_, raw, ok, err := UnwrapUOA([]byte("plain-packet"))
	if err != nil || ok || string(raw) != "plain-packet" {
		t.Fatalf("expected passthrough, got ok=%v raw=%q err=%v", ok, raw, err)
	}
	// Truncated UOA header errors out.
	if _, _, _, err := UnwrapUOA([]byte{0x53, 0x53, 0x55, 0x4F, 0x01, 0x04, 1, 2}); err == nil {
		t.Fatal("expected truncated UOA error")
	}
}

func TestParseProxyHeader(t *testing.T) {
	v1Raw := "PROXY TCP4 203.0.113.55 10.0.0.1 45678 443\r\nDATA"
	src, dst, matched, err := ParseProxyHeader(bufio.NewReader(strings.NewReader(v1Raw)))
	if err != nil || !matched || src.String() != "203.0.113.55:45678" || dst.String() != "10.0.0.1:443" {
		t.Fatalf("v1 parse got matched=%v src=%v dst=%v err=%v", matched, src, dst, err)
	}

	v2Hdr, _ := EncodeProxyProtocolV2(
		&net.TCPAddr{IP: net.ParseIP("2001:db8::10"), Port: 51234},
		&net.TCPAddr{IP: net.ParseIP("2001:db8::1"), Port: 8443},
	)
	br := bufio.NewReader(bytes.NewReader(append(v2Hdr, []byte("BODY")...)))
	src2, dst2, matched2, err2 := ParseProxyHeader(br)
	if err2 != nil || !matched2 || src2.String() != "[2001:db8::10]:51234" || dst2.String() != "[2001:db8::1]:8443" {
		t.Fatalf("v2 parse got matched=%v src=%v dst=%v err=%v", matched2, src2, dst2, err2)
	}
	rem, _ := io.ReadAll(br)
	if string(rem) != "BODY" {
		t.Fatalf("expected remaining BODY, got %q", string(rem))
	}

	// Non-PROXY traffic stays intact.
	brPlain := bufio.NewReader(strings.NewReader("hi"))
	_, _, mp, errp := ParseProxyHeader(brPlain)
	if errp != nil || mp {
		t.Fatalf("expected non-PROXY passthrough, got matched=%v err=%v", mp, errp)
	}
	plainRem, _ := io.ReadAll(brPlain)
	if string(plainRem) != "hi" {
		t.Fatalf("expected intact payload hi, got %q", string(plainRem))
	}

	// Oversized v1 header rejected.
	over := "PROXY TCP4 " + strings.Repeat("1", 120) + "\r\n"
	if _, _, _, err := ParseProxyHeader(bufio.NewReader(strings.NewReader(over))); err == nil {
		t.Fatal("expected error for oversized v1 header")
	}

	// Oversized v2 length rejected.
	evilV2 := make([]byte, 16)
	copy(evilV2[:12], proxyV2Sig)
	evilV2[12] = 0x21
	evilV2[13] = 0x11
	binary.BigEndian.PutUint16(evilV2[14:16], MaxProxyV2PayloadLen+100)
	if _, _, _, err := ParseProxyHeader(bufio.NewReader(bytes.NewReader(evilV2))); err == nil {
		t.Fatal("expected error for oversized v2 payload length")
	}
}

func TestMultiHopProxyProtocolStickyIPAndDeltas(t *testing.T) {
	// Capture upstream PROXY v2 header at landing target.
	gotHdr := make(chan []byte, 4)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				hdr := make([]byte, 28)
				if _, err := io.ReadFull(conn, hdr); err != nil {
					return
				}
				gotHdr <- hdr
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()

	hop1Port := freeTCPPort(t)
	hop2Port := freeTCPPort(t)
	eng := NewRelayEngine()
	eng.ProbeTransparent = func() (bool, error) { return false, errors.New("no CAP_NET_ADMIN") }
	defer eng.Close()

	err = eng.Sync(context.Background(), []protocol.ForwardRule{
		{
			ID: "hop-1", ChainID: "chain-a", HopIndex: 0, UserPackageID: 42,
			Protocol: "tcp", ListenAddr: "127.0.0.1", ListenPort: hop1Port,
			TargetHost: "127.0.0.1", TargetPort: hop2Port,
			AcceptProxyProtocol: true, RealIPMode: "toa", StickyIP: true, Enabled: true,
		},
		{
			ID: "hop-2", ChainID: "chain-a", HopIndex: 1, UserPackageID: 42,
			Protocol: "tcp", ListenAddr: "127.0.0.1", ListenPort: hop2Port,
			TargetHost: "127.0.0.1", TargetPort: ln.Addr().(*net.TCPAddr).Port,
			AcceptProxyProtocol: true, RealIPMode: "proxy_v2", StickyIP: true, Enabled: true,
		},
	})
	if err != nil {
		t.Fatalf("Sync: %v", err)
	}

	// Verify TOA fell back cleanly to proxy_v2.
	foundFallback := false
	for _, st := range eng.Status() {
		if st.ID == "hop-1" && st.RealIPMode == "proxy_v2" && st.Note != "" {
			foundFallback = true
		}
	}
	if !foundFallback {
		t.Fatalf("expected hop-1 TOA fallback annotation, got %+v", eng.Status())
	}

	// Send spoofed upstream PROXY v1 header carrying real client 203.0.113.99:34567.
	conn, err := net.Dial("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(hop1Port)))
	if err != nil {
		t.Fatal(err)
	}
	_, _ = conn.Write([]byte("PROXY TCP4 203.0.113.99 10.0.0.2 34567 20000\r\nmultihop-ok"))
	reply := make([]byte, len("multihop-ok"))
	if _, err := io.ReadFull(conn, reply); err != nil {
		t.Fatalf("read echo: %v", err)
	}
	_ = conn.Close()
	if string(reply) != "multihop-ok" {
		t.Fatalf("got %q want multihop-ok", string(reply))
	}

	// Target must see real client IP 203.0.113.99:34567 inside PROXY v2!
	select {
	case h := <-gotHdr:
		srcIP := net.IP(h[16:20]).String()
		srcPort := binary.BigEndian.Uint16(h[24:26])
		if srcIP != "203.0.113.99" || srcPort != 34567 {
			t.Fatalf("expected preserved client 203.0.113.99:34567, got %s:%d", srcIP, srcPort)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timeout waiting for multi-hop v2 header")
	}

	// Wait until hop-1 finishes recording the connection teardown before snapshotting.
	time.Sleep(50 * time.Millisecond)
	deltas := eng.DeltaAndReset()
	if len(deltas) == 0 {
		t.Fatal("expected non-empty forward_deltas")
	}
	foundRealIP := false
	for _, d := range deltas {
		if d.RuleID == "hop-1" && d.ChainID == "chain-a" && d.UserPackageID == 42 {
			for _, ip := range d.ClientIPs {
				if ip == "203.0.113.99" {
					foundRealIP = true
				}
			}
		}
	}
	if !foundRealIP {
		t.Fatalf("expected 203.0.113.99 in hop-1 client_ips, got %+v", deltas)
	}
	// Second snapshot after connections close should have zero byte deltas.
	deltas2 := eng.DeltaAndReset()
	for _, d := range deltas2 {
		if d.UpBytes != 0 || d.DownBytes != 0 {
			t.Fatalf("expected zeroed byte deltas on second read, got %+v", deltas2)
		}
	}
}

func TestMultiHopUDPUOAAndMaxConns(t *testing.T) {
	// Final UDP echo server must receive raw payload with UOA stripped!
	echoAddr, _ := net.ResolveUDPAddr("udp", "127.0.0.1:0")
	echoSrv, err := net.ListenUDP("udp", echoAddr)
	if err != nil {
		t.Fatal(err)
	}
	defer echoSrv.Close()
	gotPayload := make(chan string, 1)
	go func() {
		buf := make([]byte, 4096)
		for {
			n, ra, err := echoSrv.ReadFromUDP(buf)
			if err != nil {
				return
			}
			gotPayload <- string(buf[:n])
			_, _ = echoSrv.WriteToUDP(buf[:n], ra)
		}
	}()

	entryPort := freeUDPPort(t)
	midPort := freeUDPPort(t)
	landPort := freeUDPPort(t)

	eng := NewRelayEngine()
	defer eng.Close()
	err = eng.Sync(context.Background(), []protocol.ForwardRule{
		{
			ID: "uoa-entry", ChainID: "cuoa", HopIndex: 0, Protocol: "udp",
			ListenAddr: "127.0.0.1", ListenPort: entryPort,
			TargetHost: "127.0.0.1", TargetPort: midPort,
			RealIPMode: "proxy_v2", UOAEnabled: true, Enabled: true,
		},
		{
			ID: "uoa-mid", ChainID: "cuoa", HopIndex: 1, Protocol: "udp",
			ListenAddr: "127.0.0.1", ListenPort: midPort,
			TargetHost: "127.0.0.1", TargetPort: landPort,
			RealIPMode: "proxy_v2", UOAEnabled: true, Enabled: true,
		},
		{
			ID: "uoa-land", ChainID: "cuoa", HopIndex: 2, Protocol: "udp",
			ListenAddr: "127.0.0.1", ListenPort: landPort,
			TargetHost: "127.0.0.1", TargetPort: echoSrv.LocalAddr().(*net.UDPAddr).Port,
			RealIPMode: "none", UOAEnabled: true, Enabled: true,
		},
	})
	if err != nil {
		t.Fatalf("Sync UDP UOA chain: %v", err)
	}

	cli, err := net.DialUDP("udp", nil, &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: entryPort})
	if err != nil {
		t.Fatal(err)
	}
	defer cli.Close()
	_ = cli.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err := cli.Write([]byte("raw-udp-msg")); err != nil {
		t.Fatal(err)
	}
	resp := make([]byte, 128)
	n, err := cli.Read(resp)
	if err != nil || string(resp[:n]) != "raw-udp-msg" {
		t.Fatalf("expected roundtrip raw-udp-msg, got %q err=%v", string(resp[:n]), err)
	}
	select {
	case p := <-gotPayload:
		if p != "raw-udp-msg" {
			t.Fatalf("expected stripped payload at landing target, got %q", p)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timeout waiting for landing UDP payload")
	}

	// Test max_conns=1 enforcement on TCP.
	holdLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer holdLn.Close()
	go func() {
		for {
			c, err := holdLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()
	limPort := freeTCPPort(t)
	limEng := NewRelayEngine()
	defer limEng.Close()
	if err := limEng.Sync(context.Background(), []protocol.ForwardRule{
		{
			ID: "lim", Protocol: "tcp", ListenAddr: "127.0.0.1", ListenPort: limPort,
			TargetHost: "127.0.0.1", TargetPort: holdLn.Addr().(*net.TCPAddr).Port,
			MaxConns: 1, Enabled: true,
		},
	}); err != nil {
		t.Fatal(err)
	}
	c1, err := net.Dial("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(limPort)))
	if err != nil {
		t.Fatal(err)
	}
	defer c1.Close()
	_, _ = c1.Write([]byte("x"))
	b1 := make([]byte, 1)
	if _, err := io.ReadFull(c1, b1); err != nil {
		t.Fatalf("first conn should succeed: %v", err)
	}

	c2, err := net.Dial("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(limPort)))
	if err == nil {
		defer c2.Close()
		_ = c2.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
		_, _ = c2.Write([]byte("y"))
		b2 := make([]byte, 1)
		if rn, rerr := c2.Read(b2); rerr == nil && rn > 0 {
			t.Fatal("expected second concurrent connection to be rejected by max_conns=1")
		}
	}
}

func TestValidateRuleTargetHostSecurityAndIPv6(t *testing.T) {
	for _, bad := range []string{"-evil", "--flag", "[not-an-ip]", "[::1", "bad host"} {
		err := ValidateRule(protocol.ForwardRule{
			ID: "r-bad", Protocol: "tcp", ListenPort: 8080, TargetHost: bad, TargetPort: 9090, Enabled: true,
		})
		if err == nil {
			t.Fatalf("expected target_host %q to be rejected", bad)
		}
	}
	for _, bad := range []string{"-t", "--opt"} {
		err := ValidateRule(protocol.ForwardRule{
			ID: "r-bad-list", Protocol: "tcp", ListenPort: 8080, Targets: []string{"127.0.0.1", bad}, TargetPort: 9090, Enabled: true,
		})
		if err == nil {
			t.Fatalf("expected targets entry %q to be rejected", bad)
		}
	}
	for _, good := range []string{"::1", "[::1]", "2001:db8::1", "[2001:db8::1]", "198.51.100.2", "edge.example.com"} {
		r := protocol.ForwardRule{
			ID: "r-ok", Protocol: "tcp", ListenPort: 8080, TargetHost: good, TargetPort: 9090, Enabled: true,
		}
		if err := ValidateRule(r); err != nil {
			t.Fatalf("expected target_host %q to be accepted, got %v", good, err)
		}
		got := ruleTargets(r)
		if len(got) != 1 || strings.ContainsAny(got[0], "[]") {
			t.Fatalf("expected normalized target without brackets for %q, got %v", good, got)
		}
	}
}

func TestRelayEnginePreservesDeltasAcrossResync(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()

	eng := NewRelayEngine()
	defer eng.Close()
	p1 := freeTCPPort(t)
	p2 := freeTCPPort(t)
	tPort := ln.Addr().(*net.TCPAddr).Port

	r1 := protocol.ForwardRule{
		ID: "r1", ChainID: "c1", Protocol: "tcp", ListenAddr: "127.0.0.1",
		ListenPort: p1, TargetHost: "127.0.0.1", TargetPort: tPort, Enabled: true,
	}
	if err := eng.Sync(context.Background(), []protocol.ForwardRule{r1}); err != nil {
		t.Fatal(err)
	}
	conn, err := net.Dial("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(p1)))
	if err != nil {
		t.Fatal(err)
	}
	payload := []byte("delta-must-survive-resync")
	_, _ = conn.Write(payload)
	buf := make([]byte, len(payload))
	if _, err := io.ReadFull(conn, buf); err != nil {
		t.Fatal(err)
	}
	_ = conn.Close()

	// Wait for r1's handler goroutine to finish recording teardown counters
	// now that diff-based Sync keeps unchanged rule r1 running without stopping it.
	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		var active int64
		for _, st := range eng.Status() {
			if st.ID == "r1" {
				active = st.ActiveConns
			}
		}
		if active == 0 {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}

	// Re-sync adding a second rule before DeltaAndReset is called.
	r2 := protocol.ForwardRule{
		ID: "r2", ChainID: "c2", Protocol: "tcp", ListenAddr: "127.0.0.1",
		ListenPort: p2, TargetHost: "127.0.0.1", TargetPort: tPort, Enabled: true,
	}
	if err := eng.Sync(context.Background(), []protocol.ForwardRule{r1, r2}); err != nil {
		t.Fatal(err)
	}
	deltas := eng.DeltaAndReset()
	var found bool
	for _, d := range deltas {
		if d.RuleID == "r1" && d.UpBytes >= int64(len(payload)) && d.DownBytes >= int64(len(payload)) {
			found = true
		}
	}
	if !found {
		t.Fatalf("expected r1 traffic delta preserved across resync, got %+v", deltas)
	}
}
