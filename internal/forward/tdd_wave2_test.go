package forward

import (
	"context"
	"net"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/AoiTrace/subseek-agent/internal/protocol"
)

func TestRelayRollbackFailureRetainsDegradedAndAutoRecovers(t *testing.T) {
	echoPort, stopEcho := startEchoTCP(t)
	defer stopEcho()
	origPort := freeTCPPort(t)

	eng := NewRelayEngine()
	eng.RetryInterval = 40 * time.Millisecond
	defer eng.Close()

	origRule := protocol.ForwardRule{
		ID: "r-swap", Protocol: "tcp", ListenAddr: "127.0.0.1",
		ListenPort: origPort, TargetHost: "127.0.0.1", TargetPort: echoPort, Enabled: true,
	}
	if err := eng.Sync(context.Background(), []protocol.ForwardRule{origRule}); err != nil {
		t.Fatalf("initial sync failed: %v", err)
	}

	// Simulate an external port thief binding origPort right after old.stop() during conflicting swap!
	var thief net.Listener
	thiefAddr := net.JoinHostPort("127.0.0.1", strconv.Itoa(origPort))
	eng.onBeforeStart = func(r protocol.ForwardRule) {
		if r.ID == "r-swap" && thief == nil {
			ln, lerr := net.Listen("tcp", thiefAddr)
			if lerr == nil {
				thief = ln
			}
		}
	}

	// Trigger conflicting swap on r-swap (same ID + overlapping port).
	newRule := origRule
	newRule.TargetPort = echoPort + 1
	syncErr := eng.Sync(context.Background(), []protocol.ForwardRule{newRule})
	eng.onBeforeStart = nil
	if syncErr == nil {
		t.Fatal("expected Sync to fail when thief stole port")
	}
	if !strings.Contains(syncErr.Error(), "rollback rule r-swap") {
		t.Fatalf("expected aggregated error containing rollback failure, got: %v", syncErr)
	}

	// Status MUST retain r-swap as degraded (pending_retry) instead of forgetting it!
	statuses := eng.Status()
	foundDegraded := false
	for _, st := range statuses {
		if st.ID == "r-swap" && !st.Active && st.State == "degraded" && strings.Contains(st.Note, "pending_retry") && st.Error != "" {
			foundDegraded = true
		}
	}
	if !foundDegraded {
		t.Fatalf("expected r-swap reported as degraded in Status(), got %+v", statuses)
	}

	// Release port thief -> auto-recovery background loop must restore r-swap automatically!
	if thief == nil {
		t.Fatal("expected thief listener to have bound origPort")
	}
	_ = thief.Close()

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		sts := eng.Status()
		if len(sts) == 1 && sts[0].ID == "r-swap" && sts[0].Active && sts[0].State == "active" {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	finalSt := eng.Status()
	if len(finalSt) != 1 || finalSt[0].ID != "r-swap" || !finalSt[0].Active || finalSt[0].State != "active" {
		t.Fatalf("expected r-swap auto-recovered to active after thief closed, got %+v", finalSt)
	}
	assertTCPEcho(t, origPort, "recovered-ok")
}
