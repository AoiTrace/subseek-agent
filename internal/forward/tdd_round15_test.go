package forward

import (
	"context"
	"testing"

	"github.com/AoiTrace/subseek-agent/internal/protocol"
)

func newAutoTestManager(t *testing.T, nftErr, iptErr error) *Manager {
	t.Helper()
	mgr := NewManager(EngineAuto)
	mgr.LookPath = func(bin string) (string, error) { return "/usr/sbin/" + bin, nil }
	mgr.NFT.RunCmd = func(context.Context, []byte, string, ...string) ([]byte, error) { return nil, nftErr }
	mgr.IPT.RunCmd = func(context.Context, []byte, string, ...string) ([]byte, error) { return nil, iptErr }
	return mgr
}

// C4-01: Deleting the last billing self-forward rule switches auto manager from
// relay -> nftables. Pre-switch relay bytes and billing metadata must be conserved.
func TestManagerRelayToNFTablesSwitchConservesBytes(t *testing.T) {
	echoPort, stopEcho := startEchoTCP(t)
	defer stopEcho()
	relayPort := freeTCPPort(t)
	adminPort := freeTCPPort(t)

	mgr := newAutoTestManager(t, nil, nil)
	defer mgr.Close()

	billingRule := protocol.ForwardRule{
		ID:            "user-pkg-rule",
		Revision:      5,
		UserPackageID: 77,
		ChainID:       "ch-1",
		HopIndex:      1,
		Protocol:      "tcp",
		ListenAddr:    "127.0.0.1",
		ListenPort:    relayPort,
		TargetHost:    "127.0.0.1",
		TargetPort:    echoPort,
		Enabled:       true,
	}
	adminRule := protocol.ForwardRule{
		ID:            "admin-kernel-rule",
		Revision:      2,
		UserPackageID: 0,
		Protocol:      "tcp",
		ListenAddr:    "127.0.0.1",
		ListenPort:    adminPort,
		TargetHost:    "127.0.0.1",
		TargetPort:    echoPort,
		Enabled:       true,
	}

	res1 := mgr.Sync(context.Background(), protocol.ForwardSyncPayload{
		Version: 1,
		Rules:   []protocol.ForwardRule{billingRule, adminRule},
	})
	if !res1.OK || mgr.ActiveEngine() != EngineRelay {
		t.Fatalf("expected initial active engine relay, got ok=%v engine=%q res=%+v", res1.OK, mgr.ActiveEngine(), res1)
	}

	const msg = "c401-relay-to-nftables-bytes"
	assertTCPEcho(t, relayPort, msg)
	waitForRelayStatus(t, mgr.Relay, billingRule.ID, int64(len(msg)), int64(len(msg)), 0)

	// Remove the last self-forward billing rule -> switches relay -> nftables.
	res2 := mgr.Sync(context.Background(), protocol.ForwardSyncPayload{
		Version: 2,
		Rules:   []protocol.ForwardRule{adminRule},
	})
	if !res2.OK || mgr.ActiveEngine() != EngineNFTables {
		t.Fatalf("expected switch to nftables, got ok=%v engine=%q res=%+v", res2.OK, mgr.ActiveEngine(), res2)
	}

	deltas := mgr.DeltaAndReset()
	if len(deltas) != 1 {
		t.Fatalf("C4-01 FAILED: expected 1 carry-over delta after relay->nftables switch, got %+v", deltas)
	}
	d := deltas[0]
	want := int64(len(msg))
	if d.RuleID != billingRule.ID || d.Revision != billingRule.Revision || d.UserPackageID != billingRule.UserPackageID ||
		d.ChainID != billingRule.ChainID || d.HopIndex != billingRule.HopIndex ||
		d.UpBytes != want || d.DownBytes != want {
		t.Fatalf("C4-01 FAILED: carry-over delta mismatch: got=%+v want(id=%s rev=%d pkg=%d bytes=%d)",
			d, billingRule.ID, billingRule.Revision, billingRule.UserPackageID, want)
	}
	if again := mgr.DeltaAndReset(); len(again) != 0 {
		t.Fatalf("expected empty delta on second read (no double-counting), got %+v", again)
	}
}

// C4-01: Switching relay -> iptables must conserve all pre-switch billing bytes.
func TestManagerRelayToIPTablesSwitchConservesBytes(t *testing.T) {
	echoPort, stopEcho := startEchoTCP(t)
	defer stopEcho()
	relayPort := freeTCPPort(t)
	adminPort := freeTCPPort(t)

	mgr := newAutoTestManager(t, context.DeadlineExceeded, nil)
	defer mgr.Close()

	billingRule := protocol.ForwardRule{
		ID:            "user-pkg-ipt",
		Revision:      9,
		UserPackageID: 88,
		Protocol:      "tcp",
		ListenAddr:    "127.0.0.1",
		ListenPort:    relayPort,
		TargetHost:    "127.0.0.1",
		TargetPort:    echoPort,
		Enabled:       true,
	}
	adminRule := protocol.ForwardRule{
		ID:         "admin-ipt",
		Revision:   1,
		Protocol:   "tcp",
		ListenAddr: "127.0.0.1",
		ListenPort: adminPort,
		TargetHost: "127.0.0.1",
		TargetPort: echoPort,
		Enabled:    true,
	}

	res1 := mgr.Sync(context.Background(), protocol.ForwardSyncPayload{
		Version: 1,
		Rules:   []protocol.ForwardRule{billingRule, adminRule},
	})
	if !res1.OK || mgr.ActiveEngine() != EngineRelay {
		t.Fatalf("expected initial relay engine, got ok=%v engine=%q", res1.OK, mgr.ActiveEngine())
	}

	const msg = "c401-relay-to-iptables-bytes"
	assertTCPEcho(t, relayPort, msg)
	waitForRelayStatus(t, mgr.Relay, billingRule.ID, int64(len(msg)), int64(len(msg)), 0)

	res2 := mgr.Sync(context.Background(), protocol.ForwardSyncPayload{
		Version: 2,
		Rules:   []protocol.ForwardRule{adminRule},
	})
	if !res2.OK || mgr.ActiveEngine() != EngineIPTables {
		t.Fatalf("expected switch to iptables, got ok=%v engine=%q", res2.OK, mgr.ActiveEngine())
	}

	deltas := mgr.DeltaAndReset()
	if len(deltas) != 1 {
		t.Fatalf("C4-01 FAILED: expected 1 carry-over delta after relay->iptables switch, got %+v", deltas)
	}
	want := int64(len(msg))
	if deltas[0].RuleID != billingRule.ID || deltas[0].Revision != billingRule.Revision ||
		deltas[0].UserPackageID != billingRule.UserPackageID || deltas[0].UpBytes != want || deltas[0].DownBytes != want {
		t.Fatalf("C4-01 FAILED: unexpected delta %+v", deltas[0])
	}
}

// C4-01: When an engine switch fails midway and falls back/rolls back, bytes remain
// conserved with zero loss and zero double-counting.
func TestManagerEngineSwitchFailureRollbackConservesBytes(t *testing.T) {
	echoPort, stopEcho := startEchoTCP(t)
	defer stopEcho()
	relayPort := freeTCPPort(t)

	// Force nftables and iptables to fail so switching tries them and falls back to relay.
	mgr := newAutoTestManager(t, context.DeadlineExceeded, context.DeadlineExceeded)
	defer mgr.Close()

	billingRule := protocol.ForwardRule{
		ID:            "rb-rule",
		Revision:      3,
		UserPackageID: 55,
		Protocol:      "tcp",
		ListenAddr:    "127.0.0.1",
		ListenPort:    relayPort,
		TargetHost:    "127.0.0.1",
		TargetPort:    echoPort,
		Enabled:       true,
	}
	if res := mgr.Sync(context.Background(), protocol.ForwardSyncPayload{Version: 1, Rules: []protocol.ForwardRule{billingRule}}); !res.OK {
		t.Fatalf("initial sync failed: %+v", res)
	}

	const msg1 = "before-failed-switch"
	assertTCPEcho(t, relayPort, msg1)
	waitForRelayStatus(t, mgr.Relay, billingRule.ID, int64(len(msg1)), int64(len(msg1)), 0)

	// Attempt to force replacement with an invalid target (fails relay start after nft/ipt fail).
	badRule := billingRule
	badRule.Revision = 4
	badRule.ListenPort = relayPort
	badRule.TargetHost = "-invalid-host"
	resBad := mgr.Sync(context.Background(), protocol.ForwardSyncPayload{
		Version:         2,
		PreferredEngine: EngineNFTables,
		Rules:           []protocol.ForwardRule{badRule},
	})
	if resBad.OK {
		t.Fatalf("expected invalid rule sync to fail")
	}

	// Conflicting replacement with an unbindable port after stopping old rule.
	conflictBad := billingRule
	conflictBad.Revision = 4
	conflictBad.ListenAddr = "203.0.113.250" // non-local unbindable address
	resConflict := mgr.Sync(context.Background(), protocol.ForwardSyncPayload{
		Version: 3,
		Rules:   []protocol.ForwardRule{conflictBad},
	})
	if resConflict.OK {
		t.Fatalf("expected unbindable conflicting replacement to fail")
	}

	deltas := mgr.DeltaAndReset()
	if len(deltas) != 1 || deltas[0].UpBytes != int64(len(msg1)) || deltas[0].DownBytes != int64(len(msg1)) ||
		deltas[0].RuleID != billingRule.ID || deltas[0].Revision != billingRule.Revision || deltas[0].UserPackageID != billingRule.UserPackageID {
		t.Fatalf("C4-01 FAILED: rollback lost or duplicated bytes: got=%+v want=%d", deltas, len(msg1))
	}
	if again := mgr.DeltaAndReset(); len(again) != 0 {
		t.Fatalf("expected empty delta on second read, got %+v", again)
	}
}
