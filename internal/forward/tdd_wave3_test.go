package forward

import (
	"context"
	"testing"
	"time"

	"github.com/AoiTrace/subseek-agent/internal/protocol"
)

func waitForRelayRuleAccounting(t *testing.T, eng *RelayEngine, ruleID string, wantUp, wantDown int64) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		for _, st := range eng.Status() {
			if st.ID == ruleID && st.BytesUp >= wantUp && st.BytesDown >= wantDown && st.ActiveConns == 0 {
				return
			}
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for rule %s accounting (wantUp>=%d wantDown>=%d ActiveConns==0), status=%+v",
		ruleID, wantUp, wantDown, eng.Status())
}

// C3-04: Changing a rule's Revision (or UserPackageID) must stop the old instance,
// drain residual traffic strictly under the old Revision and old UserPackageID,
// and count subsequent traffic under the new Revision.
func TestC304RelayRevisionSwitchDrainsOldRevisionBeforeNew(t *testing.T) {
	echoPort, stopEcho := startEchoTCP(t)
	defer stopEcho()
	listenPort := freeTCPPort(t)

	eng := NewRelayEngine()
	defer eng.Close()

	ruleV1 := protocol.ForwardRule{
		ID:            "fwd-1",
		Revision:      1,
		ChainID:       "chain-a",
		UserPackageID: 101,
		Protocol:      "tcp",
		ListenAddr:    "127.0.0.1",
		ListenPort:    listenPort,
		TargetHost:    "127.0.0.1",
		TargetPort:    echoPort,
		Enabled:       true,
	}
	if err := eng.Sync(context.Background(), []protocol.ForwardRule{ruleV1}); err != nil {
		t.Fatalf("sync v1: %v", err)
	}
	const msgA = "traffic-pkg-A"
	assertTCPEcho(t, listenPort, msgA)
	waitForRelayRuleAccounting(t, eng, ruleV1.ID, int64(len(msgA)), int64(len(msgA)))

	// Switch same RuleID to Revision 2 & UserPackageID 202 (without reading DeltaAndReset first!).
	ruleV2 := ruleV1
	ruleV2.Revision = 2
	ruleV2.UserPackageID = 202
	if err := eng.Sync(context.Background(), []protocol.ForwardRule{ruleV2}); err != nil {
		t.Fatalf("sync v2: %v", err)
	}
	const msgB = "traffic-pkg-B-longer"
	assertTCPEcho(t, listenPort, msgB)
	waitForRelayRuleAccounting(t, eng, ruleV2.ID, int64(len(msgB)), int64(len(msgB)))

	deltas := eng.DeltaAndReset()
	if len(deltas) != 2 {
		t.Fatalf("C3-04 FAILED: expected 2 separate deltas (rev 1 and rev 2), got %+v", deltas)
	}
	byRev := make(map[int64]protocol.ForwardTrafficDelta, 2)
	for _, d := range deltas {
		byRev[d.Revision] = d
	}
	d1, ok1 := byRev[1]
	d2, ok2 := byRev[2]
	if !ok1 || !ok2 {
		t.Fatalf("missing rev 1 or rev 2 delta: %+v", deltas)
	}
	if d1.UserPackageID != 101 || d1.UpBytes != int64(len(msgA)) {
		t.Fatalf("unexpected rev 1 delta: %+v", d1)
	}
	if d2.UserPackageID != 202 || d2.UpBytes != int64(len(msgB)) {
		t.Fatalf("unexpected rev 2 delta: %+v", d2)
	}
}
