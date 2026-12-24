package forward

import (
	"context"
	"io"
	"net"
	"strconv"
	"testing"
	"time"

	"github.com/AoiTrace/subseek-agent/internal/protocol"
)

func startEchoTCP(t *testing.T) (port int, closeFn func()) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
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
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()
	return ln.Addr().(*net.TCPAddr).Port, func() { _ = ln.Close() }
}

func assertTCPEcho(t *testing.T, port int, msg string) {
	t.Helper()
	c, err := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)), time.Second)
	if err != nil {
		t.Fatalf("dial port %d: %v", port, err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err := c.Write([]byte(msg)); err != nil {
		t.Fatalf("write port %d: %v", port, err)
	}
	buf := make([]byte, len(msg))
	if _, err := io.ReadFull(c, buf); err != nil {
		t.Fatalf("read echo port %d: %v", port, err)
	}
	if string(buf) != msg {
		t.Fatalf("port %d got %q want %q", port, string(buf), msg)
	}
}

func TestForwardManagerSyncSurvivesContextCancel(t *testing.T) {
	echoPort, stopEcho := startEchoTCP(t)
	defer stopEcho()
	relayPort := freeTCPPort(t)

	mgr := NewManager(EngineRelay)
	defer mgr.Close()

	cmdCtx, cmdCancel := context.WithCancel(context.Background())
	res := mgr.Sync(cmdCtx, protocol.ForwardSyncPayload{
		Rules: []protocol.ForwardRule{{
			ID: "survive", Protocol: "tcp", ListenAddr: "127.0.0.1",
			ListenPort: relayPort, TargetHost: "127.0.0.1", TargetPort: echoPort, Enabled: true,
		}},
	})
	if !res.OK {
		t.Fatalf("Sync failed: %+v", res)
	}

	// Open active TCP connection BEFORE canceling command context.
	conn, err := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(relayPort)), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()

	cmdCancel()
	time.Sleep(50 * time.Millisecond)

	_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
	msg := "still-alive-after-cancel"
	if _, err := conn.Write([]byte(msg)); err != nil {
		t.Fatalf("write failed after Sync ctx cancel: %v", err)
	}
	buf := make([]byte, len(msg))
	if _, err := io.ReadFull(conn, buf); err != nil || string(buf) != msg {
		t.Fatalf("active TCP relay broke after Sync ctx cancel: got=%q err=%v", string(buf), err)
	}
}

func TestRelaySyncRollbackPreservesHealthyRulesOnAddConflict(t *testing.T) {
	echoPort, stopEcho := startEchoTCP(t)
	defer stopEcho()

	p1 := freeTCPPort(t)
	p2 := freeTCPPort(t)
	p3 := freeTCPPort(t)

	// Occupy a port to force rule 4 bind failure.
	occLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer occLn.Close()
	occPort := occLn.Addr().(*net.TCPAddr).Port

	eng := NewRelayEngine()
	defer eng.Close()

	r1 := protocol.ForwardRule{ID: "r1", Protocol: "tcp", ListenAddr: "127.0.0.1", ListenPort: p1, TargetHost: "127.0.0.1", TargetPort: echoPort, Enabled: true}
	r2 := protocol.ForwardRule{ID: "r2", Protocol: "tcp", ListenAddr: "127.0.0.1", ListenPort: p2, TargetHost: "127.0.0.1", TargetPort: echoPort, Enabled: true}
	r3 := protocol.ForwardRule{ID: "r3", Protocol: "tcp", ListenAddr: "127.0.0.1", ListenPort: p3, TargetHost: "127.0.0.1", TargetPort: echoPort, Enabled: true}
	if err := eng.Sync(context.Background(), []protocol.ForwardRule{r1, r2, r3}); err != nil {
		t.Fatal(err)
	}

	// Hold an active TCP connection on rule 1 across the failed Sync.
	conn1, err := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(p1)), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn1.Close()

	r4Bad := protocol.ForwardRule{ID: "r4", Protocol: "tcp", ListenAddr: "127.0.0.1", ListenPort: occPort, TargetHost: "127.0.0.1", TargetPort: echoPort, Enabled: true}
	if err := eng.Sync(context.Background(), []protocol.ForwardRule{r1, r2, r3, r4Bad}); err == nil {
		t.Fatal("expected Sync to fail when rule 4 port is already occupied")
	}

	// Active connection on rule 1 MUST remain unbroken!
	_ = conn1.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err := conn1.Write([]byte("r1-still-open")); err != nil {
		t.Fatalf("r1 active conn write broken by failed Sync: %v", err)
	}
	b1 := make([]byte, len("r1-still-open"))
	if _, err := io.ReadFull(conn1, b1); err != nil || string(b1) != "r1-still-open" {
		t.Fatalf("r1 active conn broken by failed Sync: %q err=%v", string(b1), err)
	}

	// Rules 1, 2, 3 must all remain active and serving.
	assertTCPEcho(t, p1, "ok1")
	assertTCPEcho(t, p2, "ok2")
	assertTCPEcho(t, p3, "ok3")
}

func TestRelaySyncRollbackRestoresModifiedRule(t *testing.T) {
	echoPort, stopEcho := startEchoTCP(t)
	defer stopEcho()

	p1 := freeTCPPort(t)
	p2 := freeTCPPort(t)

	occLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer occLn.Close()
	occPort := occLn.Addr().(*net.TCPAddr).Port

	eng := NewRelayEngine()
	defer eng.Close()

	r1 := protocol.ForwardRule{ID: "r1", Protocol: "tcp", ListenAddr: "127.0.0.1", ListenPort: p1, TargetHost: "127.0.0.1", TargetPort: echoPort, Enabled: true}
	r2 := protocol.ForwardRule{ID: "r2", Protocol: "tcp", ListenAddr: "127.0.0.1", ListenPort: p2, TargetHost: "127.0.0.1", TargetPort: echoPort, Enabled: true}
	if err := eng.Sync(context.Background(), []protocol.ForwardRule{r1, r2}); err != nil {
		t.Fatal(err)
	}

	conn1, err := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(p1)), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn1.Close()

	// Modify r2 to an occupied port -> must fail AND restore r2 on original port p2.
	r2Bad := r2
	r2Bad.ListenPort = occPort
	if err := eng.Sync(context.Background(), []protocol.ForwardRule{r1, r2Bad}); err == nil {
		t.Fatal("expected Sync modifying r2 to occupied port to fail")
	}

	// r1 active connection unbroken AND r2 still serving on p2.
	_ = conn1.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err := conn1.Write([]byte("r1-ok")); err != nil {
		t.Fatalf("r1 write failed: %v", err)
	}
	b1 := make([]byte, len("r1-ok"))
	if _, err := io.ReadFull(conn1, b1); err != nil || string(b1) != "r1-ok" {
		t.Fatalf("r1 broken: %q err=%v", string(b1), err)
	}
	assertTCPEcho(t, p2, "r2-restored")
}
