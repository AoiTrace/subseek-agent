package forward

import (
	"context"
	"io"
	"net"
	"slices"
	"strconv"
	"testing"
	"time"

	"github.com/AoiTrace/subseek-agent/internal/protocol"
)

func waitForRelayStatus(t *testing.T, eng *RelayEngine, ruleID string, wantUp, wantDown, wantActive int64) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		for _, st := range eng.Status() {
			if st.ID == ruleID && st.BytesUp >= wantUp && st.BytesDown >= wantDown && st.ActiveConns == wantActive {
				return
			}
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for rule %s status (wantUp>=%d wantDown>=%d wantActive=%d), got=%+v",
		ruleID, wantUp, wantDown, wantActive, eng.Status())
}

// R6-CRIT-01: User self-forward rules (UserPackageID > 0) with SpeedLimitBPS == 0
// must require RelayEngine so per-rule billing counters are collected, while admin
// rules (UserPackageID == 0, SpeedLimitBPS == 0) remain eligible for kernel engines.
func TestUserSelfForwardUnlimitedSpeedRequiresRelayForBilling(t *testing.T) {
	echoPort, stopEcho := startEchoTCP(t)
	defer stopEcho()
	relayPort := freeTCPPort(t)

	adminRule := protocol.ForwardRule{
		ID:            "admin-unlimited",
		Revision:      1,
		UserPackageID: 0,
		Protocol:      "tcp",
		ListenAddr:    "127.0.0.1",
		ListenPort:    freeTCPPort(t),
		TargetHost:    "127.0.0.1",
		TargetPort:    echoPort,
		SpeedLimitBPS: 0,
		Enabled:       true,
	}
	userRule := protocol.ForwardRule{
		ID:            "user-unlimited",
		Revision:      7,
		UserPackageID: 42,
		Protocol:      "tcp",
		ListenAddr:    "127.0.0.1",
		ListenPort:    relayPort,
		TargetHost:    "127.0.0.1",
		TargetPort:    echoPort,
		SpeedLimitBPS: 0,
		Enabled:       true,
	}

	if ruleRequiresRelay(adminRule) {
		t.Fatalf("admin rule without relay-only features must stay kernel-eligible")
	}
	if !ruleRequiresRelay(userRule) {
		t.Fatalf("R6-CRIT-01: user self-forward rule (UserPackageID=%d, SpeedLimitBPS=0) must require relay engine", userRule.UserPackageID)
	}

	mgr := NewManager(EngineAuto)
	defer mgr.Close()
	mgr.LookPath = func(bin string) (string, error) { return "/usr/sbin/" + bin, nil }
	mgr.NFT.RunCmd = func(context.Context, []byte, string, ...string) ([]byte, error) { return nil, nil }
	mgr.IPT.RunCmd = func(context.Context, []byte, string, ...string) ([]byte, error) { return nil, nil }

	adminRes := mgr.Sync(context.Background(), protocol.ForwardSyncPayload{
		Version: 1,
		Rules:   []protocol.ForwardRule{adminRule},
	})
	if !adminRes.OK || mgr.ActiveEngine() != EngineNFTables {
		t.Fatalf("expected admin rule to select nftables under auto, got ok=%v engine=%q res=%+v",
			adminRes.OK, mgr.ActiveEngine(), adminRes)
	}

	userRes := mgr.Sync(context.Background(), protocol.ForwardSyncPayload{
		Version: 2,
		Rules:   []protocol.ForwardRule{userRule},
	})
	if !userRes.OK || mgr.ActiveEngine() != EngineRelay {
		t.Fatalf("R6-CRIT-01: expected unlimited-speed user rule to select relay under auto, got ok=%v engine=%q res=%+v",
			userRes.OK, mgr.ActiveEngine(), userRes)
	}

	const msg = "billing-bytes-unlimited-speed"
	assertTCPEcho(t, relayPort, msg)
	waitForRelayRuleAccounting(t, mgr.Relay, userRule.ID, int64(len(msg)), int64(len(msg)))

	deltas := mgr.DeltaAndReset()
	if len(deltas) != 1 {
		t.Fatalf("expected 1 billing delta, got %+v", deltas)
	}
	d := deltas[0]
	wantBytes := int64(len(msg))
	if d.RuleID != userRule.ID || d.Revision != userRule.Revision || d.UserPackageID != userRule.UserPackageID ||
		d.UpBytes != wantBytes || d.DownBytes != wantBytes {
		t.Fatalf("unexpected billing delta: got=%+v want(rule=%s rev=%d pkg=%d up=%d down=%d)",
			d, userRule.ID, userRule.Revision, userRule.UserPackageID, wantBytes, wantBytes)
	}
}

// R6-REQ-03: Long-lived TCP relay connections must keep reporting their client IP
// in every stats window while active, and stop reporting once closed and idle.
func TestRelayLongLivedTCPPreservesClientIPAcrossWindows(t *testing.T) {
	echoPort, stopEcho := startEchoTCP(t)
	defer stopEcho()
	listenPort := freeTCPPort(t)

	eng := NewRelayEngine()
	defer eng.Close()

	rule := protocol.ForwardRule{
		ID:            "long-lived-tcp",
		Revision:      3,
		UserPackageID: 99,
		Protocol:      "tcp",
		ListenAddr:    "127.0.0.1",
		ListenPort:    listenPort,
		TargetHost:    "127.0.0.1",
		TargetPort:    echoPort,
		Enabled:       true,
	}
	if err := eng.Sync(context.Background(), []protocol.ForwardRule{rule}); err != nil {
		t.Fatalf("sync: %v", err)
	}

	conn, err := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(listenPort)), time.Second)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))

	const msg1 = "window-one-payload"
	if _, err := conn.Write([]byte(msg1)); err != nil {
		t.Fatalf("write msg1: %v", err)
	}
	buf1 := make([]byte, len(msg1))
	if _, err := io.ReadFull(conn, buf1); err != nil || string(buf1) != msg1 {
		t.Fatalf("read msg1 echo: got=%q err=%v", string(buf1), err)
	}
	waitForRelayStatus(t, eng, rule.ID, int64(len(msg1)), int64(len(msg1)), 1)

	deltas1 := eng.DeltaAndReset()
	if len(deltas1) != 1 {
		t.Fatalf("window 1: expected 1 delta, got %+v", deltas1)
	}
	if deltas1[0].UpBytes != int64(len(msg1)) || deltas1[0].DownBytes != int64(len(msg1)) || !slices.Contains(deltas1[0].ClientIPs, "127.0.0.1") {
		t.Fatalf("window 1: expected bytes=%d and client IP 127.0.0.1, got %+v", len(msg1), deltas1[0])
	}

	const msg2 = "window-two-payload-extended"
	if _, err := conn.Write([]byte(msg2)); err != nil {
		t.Fatalf("write msg2: %v", err)
	}
	buf2 := make([]byte, len(msg2))
	if _, err := io.ReadFull(conn, buf2); err != nil || string(buf2) != msg2 {
		t.Fatalf("read msg2 echo: got=%q err=%v", string(buf2), err)
	}
	totalBytes := int64(len(msg1) + len(msg2))
	waitForRelayStatus(t, eng, rule.ID, totalBytes, totalBytes, 1)

	deltas2 := eng.DeltaAndReset()
	if len(deltas2) != 1 {
		t.Fatalf("window 2: expected 1 delta, got %+v", deltas2)
	}
	if deltas2[0].UpBytes != int64(len(msg2)) || deltas2[0].DownBytes != int64(len(msg2)) || !slices.Contains(deltas2[0].ClientIPs, "127.0.0.1") {
		t.Fatalf("R6-REQ-03: window 2 must preserve active client IP 127.0.0.1 and bytes=%d, got %+v", len(msg2), deltas2[0])
	}

	_ = conn.Close()
	waitForRelayStatus(t, eng, rule.ID, totalBytes, totalBytes, 0)

	deltas3 := eng.DeltaAndReset()
	if len(deltas3) != 0 {
		t.Fatalf("window 3: expected no phantom delta or stale client IP after close, got %+v", deltas3)
	}
}
