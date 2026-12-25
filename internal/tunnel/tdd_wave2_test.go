package tunnel

import (
	"context"
	"net"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/AoiTrace/subseek-agent/internal/protocol"
)

func TestTunnelRollbackFailureRetainsDegradedAndAutoRecovers(t *testing.T) {
	ctrlPort := freeTCPPort(t)
	bindPort := freeTCPPort(t)
	ctrlAddr := net.JoinHostPort("127.0.0.1", strconv.Itoa(ctrlPort))
	bindAddr := net.JoinHostPort("127.0.0.1", strconv.Itoa(bindPort))

	srv1 := protocol.TunnelServerSpec{
		TunnelID:   "tun-deg",
		ListenAddr: ctrlAddr,
		TokenHash:  sha256Hex("deg-token"),
		BindForwards: []protocol.TunnelBindForward{{
			ID: "bf1", Protocol: "tcp", ListenAddr: "127.0.0.1", ListenPort: bindPort, RemoteTarget: "127.0.0.1:9999",
		}},
		Enabled: true,
	}

	mgr := NewManager()
	mgr.RetryInterval = 40 * time.Millisecond
	defer mgr.Close()

	if res := mgr.Sync(context.Background(), protocol.TunnelSyncPayload{Version: 1, Servers: []protocol.TunnelServerSpec{srv1}}); !res.OK {
		t.Fatalf("initial sync failed: %+v", res)
	}

	// Simulate an external port thief stealing bindPort right after old server closes during conflicting swap!
	var thief net.Listener
	mgr.onBeforeServerStart = func(spec protocol.TunnelServerSpec) {
		if spec.TunnelID == "tun-deg" && thief == nil {
			if ln, err := net.Listen("tcp", bindAddr); err == nil {
				thief = ln
			}
		}
	}

	srv1Mod := srv1
	srv1Mod.BindForwards = []protocol.TunnelBindForward{{
		ID: "bf1", Protocol: "tcp", ListenAddr: "127.0.0.1", ListenPort: bindPort, RemoteTarget: "127.0.0.1:8888",
	}}
	resFail := mgr.Sync(context.Background(), protocol.TunnelSyncPayload{Version: 2, Servers: []protocol.TunnelServerSpec{srv1Mod}})
	mgr.onBeforeServerStart = nil

	if resFail.OK {
		t.Fatalf("expected Sync to fail when thief stole bindPort, got %+v", resFail)
	}
	if !strings.Contains(resFail.Error, "rollback server tun-deg") {
		t.Fatalf("expected aggregated error with rollback failure, got: %s", resFail.Error)
	}
	if len(resFail.DegradedServers) != 1 || resFail.DegradedServers[0] != "tun-deg" {
		t.Fatalf("expected DegradedServers=[tun-deg], got %+v", resFail)
	}

	if thief == nil {
		t.Fatal("expected thief listener to bind bindPort")
	}
	_ = thief.Close()

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		st := mgr.Status()
		if len(st.DegradedServers) == 0 && len(st.ActiveServers) == 1 && st.ActiveServers[0] == "tun-deg" {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	finalSt := mgr.Status()
	if len(finalSt.DegradedServers) != 0 || len(finalSt.ActiveServers) != 1 || finalSt.ActiveServers[0] != "tun-deg" {
		t.Fatalf("expected tun-deg auto-recovered after thief closed, got %+v", finalSt)
	}
}
