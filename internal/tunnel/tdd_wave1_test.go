package tunnel

import (
	"context"
	"io"
	"net"
	"strconv"
	"testing"
	"time"

	"github.com/AoiTrace/subseek-agent/internal/protocol"
)

func TestTunnelManagerSyncSurvivesContextCancel(t *testing.T) {
	echoLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer echoLn.Close()
	go func() {
		for {
			c, err := echoLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()

	const token = "survive-tunnel-token"
	bindPort := freeTCPPort(t)

	srvMgr := NewManager()
	defer srvMgr.Close()
	srvCtx, srvCancel := context.WithCancel(context.Background())
	resSrv := srvMgr.Sync(srvCtx, protocol.TunnelSyncPayload{
		Version: 1,
		Servers: []protocol.TunnelServerSpec{{
			TunnelID:   "tun-s",
			ListenAddr: "127.0.0.1:0",
			TokenHash:  sha256Hex(token),
			BindForwards: []protocol.TunnelBindForward{{
				ID: "bf1", Protocol: "tcp", ListenAddr: "127.0.0.1", ListenPort: bindPort, RemoteTarget: echoLn.Addr().String(),
			}},
			Enabled: true,
		}},
	})
	if !resSrv.OK {
		t.Fatalf("srv Sync failed: %+v", resSrv)
	}
	entryAddr := srvMgr.servers["tun-s"].ListenAddr()

	cliMgr := NewManager()
	defer cliMgr.Close()
	cliCtx, cliCancel := context.WithCancel(context.Background())
	resCli := cliMgr.Sync(cliCtx, protocol.TunnelSyncPayload{
		Version: 1,
		Clients: []protocol.TunnelClientSpec{{
			TunnelID:       "tun-s",
			EntryAddr:      entryAddr,
			Token:          token,
			AllowedTargets: []string{"127.0.0.1:*"},
			Enabled:        true,
		}},
	})
	if !resCli.OK || len(resCli.ConnectedClients) != 1 {
		t.Fatalf("cli Sync failed: %+v", resCli)
	}

	// Cancel BOTH transient Sync command contexts.
	srvCancel()
	cliCancel()
	time.Sleep(60 * time.Millisecond)

	c, err := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(bindPort)), time.Second)
	if err != nil {
		t.Fatalf("dial tunnel bind port after ctx cancel failed: %v", err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(2 * time.Second))
	msg := "tunnel-survived"
	if _, err := c.Write([]byte(msg)); err != nil {
		t.Fatalf("write failed: %v", err)
	}
	buf := make([]byte, len(msg))
	if _, err := io.ReadFull(c, buf); err != nil || string(buf) != msg {
		t.Fatalf("tunnel broken after Sync ctx cancel: %q err=%v", string(buf), err)
	}
}

func TestTunnelManagerSyncRollbackPreservesExistingAndRestoresModified(t *testing.T) {
	echoLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer echoLn.Close()
	go func() {
		for {
			c, err := echoLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()

	occLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer occLn.Close()

	const token = "rb-tunnel-token"
	bind1 := freeTCPPort(t)
	srv1 := protocol.TunnelServerSpec{
		TunnelID:   "tun-1",
		ListenAddr: "127.0.0.1:0",
		TokenHash:  sha256Hex(token),
		BindForwards: []protocol.TunnelBindForward{{
			ID: "bf1", Protocol: "tcp", ListenAddr: "127.0.0.1", ListenPort: bind1, RemoteTarget: echoLn.Addr().String(),
		}},
		Enabled: true,
	}

	mgr := NewManager()
	defer mgr.Close()
	res := mgr.Sync(context.Background(), protocol.TunnelSyncPayload{Version: 1, Servers: []protocol.TunnelServerSpec{srv1}})
	if !res.OK {
		t.Fatalf("initial Sync failed: %+v", res)
	}
	origCtrlAddr := mgr.servers["tun-1"].ListenAddr()

	// Add tun-2 on occupied listen address -> must fail while leaving tun-1 untouched!
	srv2Bad := protocol.TunnelServerSpec{
		TunnelID:   "tun-2",
		ListenAddr: occLn.Addr().String(),
		TokenHash:  sha256Hex(token),
		Enabled:    true,
	}
	resBadAdd := mgr.Sync(context.Background(), protocol.TunnelSyncPayload{Version: 2, Servers: []protocol.TunnelServerSpec{srv1, srv2Bad}})
	if resBadAdd.OK {
		t.Fatal("expected Sync adding tun-2 on occupied addr to fail")
	}
	if _, ok := mgr.servers["tun-1"]; !ok || mgr.servers["tun-1"].ListenAddr() != origCtrlAddr {
		t.Fatalf("expected tun-1 preserved untouched on %s, got %+v", origCtrlAddr, mgr.servers)
	}

	// Modify tun-1's listen addr to occupied addr -> must fail AND restore tun-1!
	srv1ModBad := srv1
	srv1ModBad.ListenAddr = occLn.Addr().String()
	resBadMod := mgr.Sync(context.Background(), protocol.TunnelSyncPayload{Version: 3, Servers: []protocol.TunnelServerSpec{srv1ModBad}})
	if resBadMod.OK {
		t.Fatal("expected Sync modifying tun-1 to occupied addr to fail")
	}
	if _, ok := mgr.servers["tun-1"]; !ok {
		t.Fatalf("expected tun-1 restored after failed modification, got %+v", mgr.servers)
	}
}
