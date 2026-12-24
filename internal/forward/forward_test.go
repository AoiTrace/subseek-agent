package forward

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"strconv"
	"strings"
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

func TestRelayTCPUDPAndProxyProtocolV1V2(t *testing.T) {
	// 1. Echo TCP upstream capturing PROXY v1 header.
	v1Hdr := make(chan string, 1)
	v1Ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer v1Ln.Close()
	go func() {
		c, err := v1Ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		buf := make([]byte, 256)
		n, err := c.Read(buf)
		if err != nil {
			return
		}
		idx := bytes.Index(buf[:n], []byte("\r\n"))
		if idx >= 0 {
			v1Hdr <- string(buf[:idx+2])
			_, _ = c.Write(buf[idx+2 : n])
		}
		_, _ = io.Copy(c, c)
	}()

	// 2. Echo TCP upstream capturing PROXY v2 header.
	v2Hdr := make(chan []byte, 1)
	v2Ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer v2Ln.Close()
	go func() {
		c, err := v2Ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		hdr := make([]byte, 28)
		if _, err := io.ReadFull(c, hdr); err != nil {
			return
		}
		v2Hdr <- hdr
		_, _ = io.Copy(c, c)
	}()

	// 3. Echo UDP upstream.
	uAddr, _ := net.ResolveUDPAddr("udp", "127.0.0.1:0")
	uSrv, err := net.ListenUDP("udp", uAddr)
	if err != nil {
		t.Fatal(err)
	}
	defer uSrv.Close()
	go func() {
		buf := make([]byte, 4096)
		for {
			n, ra, err := uSrv.ReadFromUDP(buf)
			if err != nil {
				return
			}
			_, _ = uSrv.WriteToUDP(buf[:n], ra)
		}
	}()

	relayPortV1 := freeTCPPort(t)
	relayPortV2 := freeTCPPort(t)
	relayUDPPort := freeUDPPort(t)

	eng := NewRelayEngine()
	defer eng.Close()
	err = eng.Sync(context.Background(), []protocol.ForwardRule{
		{
			ID: "r-v1", Protocol: "tcp", ListenAddr: "127.0.0.1", ListenPort: relayPortV1,
			TargetHost: "127.0.0.1", TargetPort: v1Ln.Addr().(*net.TCPAddr).Port,
			ProxyProtocol: "v1", Enabled: true,
		},
		{
			ID: "r-v2", Protocol: "tcp", ListenAddr: "127.0.0.1", ListenPort: relayPortV2,
			TargetHost: "127.0.0.1", TargetPort: v2Ln.Addr().(*net.TCPAddr).Port,
			ProxyProtocol: "v2", Enabled: true,
		},
		{
			ID: "r-udp", Protocol: "udp", ListenAddr: "127.0.0.1", ListenPort: relayUDPPort,
			TargetHost: "127.0.0.1", TargetPort: uSrv.LocalAddr().(*net.UDPAddr).Port,
			Enabled: true,
		},
	})
	if err != nil {
		t.Fatalf("Relay Sync: %v", err)
	}

	// Test v1.
	c1, err := net.Dial("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(relayPortV1)))
	if err != nil {
		t.Fatal(err)
	}
	_, _ = c1.Write([]byte("hello-v1"))
	out1 := make([]byte, 8)
	if _, err := io.ReadFull(c1, out1); err != nil {
		t.Fatalf("read v1 echo: %v", err)
	}
	_ = c1.Close()
	if string(out1) != "hello-v1" {
		t.Fatalf("got %q want hello-v1", string(out1))
	}
	select {
	case h := <-v1Hdr:
		if !strings.HasPrefix(h, "PROXY TCP4 127.0.0.1 127.0.0.1 ") || !strings.HasSuffix(h, "\r\n") {
			t.Fatalf("unexpected v1 header: %q", h)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timeout waiting for v1 header")
	}

	// Test v2.
	c2, err := net.Dial("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(relayPortV2)))
	if err != nil {
		t.Fatal(err)
	}
	_, _ = c2.Write([]byte("hello-v2"))
	out2 := make([]byte, 8)
	if _, err := io.ReadFull(c2, out2); err != nil {
		t.Fatalf("read v2 echo: %v", err)
	}
	_ = c2.Close()
	if string(out2) != "hello-v2" {
		t.Fatalf("got %q want hello-v2", string(out2))
	}
	select {
	case h := <-v2Hdr:
		if !bytes.Equal(h[:12], proxyV2Sig) || h[12] != 0x21 || h[13] != 0x11 || binary.BigEndian.Uint16(h[14:16]) != 12 {
			t.Fatalf("unexpected v2 header: %x", h)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timeout waiting for v2 header")
	}

	// Test UDP.
	uc, err := net.DialUDP("udp", nil, &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: relayUDPPort})
	if err != nil {
		t.Fatal(err)
	}
	defer uc.Close()
	_ = uc.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err := uc.Write([]byte("ping-udp")); err != nil {
		t.Fatal(err)
	}
	ubuf := make([]byte, 64)
	un, err := uc.Read(ubuf)
	if err != nil || string(ubuf[:un]) != "ping-udp" {
		t.Fatalf("udp echo got %q err=%v", string(ubuf[:un]), err)
	}

	// Verify counters populated (UDP WriteToUDP returns after kernel queue, so poll briefly).
	deadline := time.Now().Add(500 * time.Millisecond)
	var statuses []protocol.ForwardRuleStatus
	for {
		statuses = eng.Status()
		allReady := len(statuses) == 3
		for _, st := range statuses {
			if st.BytesUp == 0 || st.BytesDown == 0 {
				allReady = false
			}
		}
		if allReady || time.Now().After(deadline) {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	if len(statuses) != 3 {
		t.Fatalf("expected 3 rule statuses, got %d", len(statuses))
	}
	for _, st := range statuses {
		if st.BytesUp == 0 || st.BytesDown == 0 {
			t.Fatalf("expected non-zero counters for %s: %+v", st.ID, st)
		}
	}
}

func TestNFTablesIPTablesAndAutoFallback(t *testing.T) {
	rules := []protocol.ForwardRule{
		{ID: "web-1", Protocol: "both", ListenPort: 8000, ListenPortEnd: 8005, TargetHost: "203.0.113.10", TargetPort: 9000, Enabled: true},
	}
	script, err := BuildNFTablesRuleset(rules)
	if err != nil {
		t.Fatalf("BuildNFTablesRuleset: %v", err)
	}
	if !strings.Contains(script, "table inet subseek_fwd") || !strings.Contains(script, "8000-8005") || !strings.Contains(script, "203.0.113.10:9000-9005") {
		t.Fatalf("unexpected nftables script:\n%s", script)
	}

	// Reject injection.
	bad := []protocol.ForwardRule{{ID: "x;rm -rf /", Protocol: "tcp", ListenPort: 80, TargetHost: "1.2.3.4", TargetPort: 80, Enabled: true}}
	if _, err := BuildNFTablesRuleset(bad); err == nil {
		t.Fatal("expected injection rejection")
	}

	cmds, err := BuildIPTablesCommands(rules)
	if err != nil || len(cmds) < 6 {
		t.Fatalf("BuildIPTablesCommands unexpected: len=%d err=%v", len(cmds), err)
	}

	// Auto fallback nftables (fails) -> iptables (fails) -> relay (succeeds).
	mgr := NewManager(EngineAuto)
	defer mgr.Close()
	mgr.LookPath = func(bin string) (string, error) { return "/usr/sbin/" + bin, nil }
	mgr.NFT.RunCmd = func(context.Context, []byte, string, ...string) ([]byte, error) {
		return nil, errors.New("nft unavailable")
	}
	mgr.IPT.RunCmd = func(context.Context, []byte, string, ...string) ([]byte, error) {
		return nil, errors.New("iptables unavailable")
	}
	port := freeTCPPort(t)
	res := mgr.Sync(context.Background(), protocol.ForwardSyncPayload{
		Rules: []protocol.ForwardRule{
			{ID: "fb", Protocol: "tcp", ListenAddr: "127.0.0.1", ListenPort: port, TargetHost: "127.0.0.1", TargetPort: 9999, Enabled: true},
		},
	})
	if !res.OK || res.ActiveEngine != EngineRelay || res.RuleBytes == nil {
		t.Fatalf("expected auto-fallback to relay, got %+v", res)
	}
}

