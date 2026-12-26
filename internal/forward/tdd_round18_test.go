package forward

import (
	"context"
	"fmt"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/AoiTrace/subseek-agent/internal/protocol"
)

// T5-06: When nftables or iptables cleanup fails during Manager.Disable(),
// Close() must return the error, Manager MUST retain m.active so ActiveEngine()
// continues reporting the live kernel engine, and subsequent Disable() calls
// must retry cleanup until it succeeds.
func TestT506_DemotionKernelForwardCleanupFailureRetainsActiveEngineAndRetries(t *testing.T) {
	t.Run("nftables", func(t *testing.T) {
		var (
			mu             sync.Mutex
			failDelete     = true
			deleteAttempts int
			deleteErrMsg   = "Error: Operation not permitted"
		)
		mgr := NewManager(EngineNFTables)
		mgr.NFT.RunCmd = func(_ context.Context, _ []byte, name string, args ...string) ([]byte, error) {
			mu.Lock()
			defer mu.Unlock()
			if name == "nft" && len(args) >= 2 && args[0] == "delete" && args[1] == "table" {
				deleteAttempts++
				if failDelete {
					return []byte(deleteErrMsg), fmt.Errorf("exit status 1")
				}
				return []byte(""), nil
			}
			return []byte(""), nil
		}

		res := mgr.Sync(context.Background(), protocol.ForwardSyncPayload{
			Version:         1,
			PreferredEngine: EngineNFTables,
			Rules: []protocol.ForwardRule{{
				ID:         "r-nft",
				Protocol:   "tcp",
				ListenPort: 18080,
				TargetHost: "192.0.2.10",
				TargetPort: 443,
				Enabled:    true,
			}},
		})
		if !res.OK || mgr.ActiveEngine() != EngineNFTables {
			t.Fatalf("expected active nftables, got res=%+v active=%q", res, mgr.ActiveEngine())
		}

		// 1st Disable fails -> must return err and keep ActiveEngine() == nftables.
		if err := mgr.Disable(); err == nil {
			t.Fatalf("T5-06 FAILED (nftables): expected error on 1st Disable when nft delete fails")
		}
		if got := mgr.ActiveEngine(); got != EngineNFTables {
			t.Fatalf("T5-06 FAILED (nftables): expected ActiveEngine()==nftables after failed Disable, got %q", got)
		}
		if len(mgr.Status().Rules) != 1 {
			t.Fatalf("T5-06 FAILED (nftables): expected rules retained after failed Disable, got %+v", mgr.Status().Rules)
		}

		// 2nd Disable must retry nft delete.
		if err := mgr.Disable(); err == nil {
			t.Fatalf("T5-06 FAILED (nftables): expected error on 2nd Disable")
		}
		mu.Lock()
		d2 := deleteAttempts
		mu.Unlock()
		if d2 != 2 {
			t.Fatalf("T5-06 FAILED (nftables): expected deleteAttempts=2, got %d", d2)
		}

		// Fault cleared -> 3rd Disable succeeds and clears ActiveEngine.
		mu.Lock()
		failDelete = false
		mu.Unlock()
		if err := mgr.Disable(); err != nil {
			t.Fatalf("T5-06 FAILED (nftables): expected nil error after fault cleared, got %v", err)
		}
		if got := mgr.ActiveEngine(); got != "" {
			t.Fatalf("T5-06 FAILED (nftables): expected empty ActiveEngine after success, got %q", got)
		}

		// Missing table error must be treated as already cleaned up.
		_ = mgr.Sync(context.Background(), protocol.ForwardSyncPayload{
			Version:         2,
			PreferredEngine: EngineNFTables,
			Rules: []protocol.ForwardRule{{
				ID: "r-nft-2", Protocol: "tcp", ListenPort: 18081, TargetHost: "192.0.2.11", TargetPort: 443, Enabled: true,
			}},
		})
		mu.Lock()
		failDelete = true
		deleteErrMsg = "Error: Could not process rule: No such file or directory"
		mu.Unlock()
		if err := mgr.Disable(); err != nil {
			t.Fatalf("expected missing nft table treated as success, got %v", err)
		}
		if got := mgr.ActiveEngine(); got != "" {
			t.Fatalf("expected empty ActiveEngine when table missing, got %q", got)
		}
	})

	t.Run("iptables", func(t *testing.T) {
		var (
			mu            sync.Mutex
			synced        = false
			failFlush     = true
			flushAttempts int
			flushErrMsg   = "iptables: Permission denied (you must be root)."
		)
		mgr := NewManager(EngineIPTables)
		mgr.IPT.RunCmd = func(_ context.Context, _ []byte, name string, args ...string) ([]byte, error) {
			mu.Lock()
			defer mu.Unlock()
			if name == "iptables" && len(args) >= 4 && args[2] == "-F" && (args[3] == IPTablesPreChain || args[3] == IPTablesPostChain) {
				if synced {
					flushAttempts++
					if failFlush && args[3] == IPTablesPreChain {
						return []byte(flushErrMsg), fmt.Errorf("exit status 4")
					}
				}
				return []byte(""), nil
			}
			return []byte(""), nil
		}

		res := mgr.Sync(context.Background(), protocol.ForwardSyncPayload{
			Version:         1,
			PreferredEngine: EngineIPTables,
			Rules: []protocol.ForwardRule{{
				ID:         "r-ipt",
				Protocol:   "tcp",
				ListenPort: 18082,
				TargetHost: "192.0.2.12",
				TargetPort: 443,
				Enabled:    true,
			}},
		})
		if !res.OK || mgr.ActiveEngine() != EngineIPTables {
			t.Fatalf("expected active iptables, got res=%+v active=%q", res, mgr.ActiveEngine())
		}

		mu.Lock()
		synced = true
		flushAttempts = 0
		mu.Unlock()

		// Use direct close failure via injected error on pre-chain flush.
		if err := mgr.Disable(); err == nil {
			t.Fatalf("T5-06 FAILED (iptables): expected error on 1st Disable when iptables -F fails")
		}
		if got := mgr.ActiveEngine(); got != EngineIPTables {
			t.Fatalf("T5-06 FAILED (iptables): expected ActiveEngine()==iptables after failed Disable, got %q", got)
		}
		if len(mgr.Status().Rules) != 1 {
			t.Fatalf("T5-06 FAILED (iptables): expected rules retained after failed Disable, got %+v", mgr.Status().Rules)
		}

		if err := mgr.Disable(); err == nil {
			t.Fatalf("T5-06 FAILED (iptables): expected error on 2nd Disable")
		}
		mu.Lock()
		a2 := flushAttempts
		mu.Unlock()
		if a2 < 2 {
			t.Fatalf("T5-06 FAILED (iptables): expected >=2 flush attempts across 2 Disables, got %d", a2)
		}

		mu.Lock()
		failFlush = false
		mu.Unlock()
		if err := mgr.Disable(); err != nil {
			t.Fatalf("T5-06 FAILED (iptables): expected nil error after fault cleared, got %v", err)
		}
		if got := mgr.ActiveEngine(); got != "" {
			t.Fatalf("T5-06 FAILED (iptables): expected empty ActiveEngine after success, got %q", got)
		}

		// Missing chain error must be treated as already cleaned up.
		_ = mgr.Sync(context.Background(), protocol.ForwardSyncPayload{
			Version:         2,
			PreferredEngine: EngineIPTables,
			Rules: []protocol.ForwardRule{{
				ID: "r-ipt-2", Protocol: "tcp", ListenPort: 18083, TargetHost: "192.0.2.13", TargetPort: 443, Enabled: true,
			}},
		})
		mu.Lock()
		failFlush = true
		flushErrMsg = "iptables: No chain/target/match by that name."
		mu.Unlock()
		if err := mgr.Disable(); err != nil {
			t.Fatalf("expected missing iptables chain treated as success, got %v", err)
		}
		if got := mgr.ActiveEngine(); got != "" {
			t.Fatalf("expected empty ActiveEngine when chain missing, got %q", got)
		}
	})
}

func freeTCPAndUDPPort(t *testing.T) int {
	t.Helper()
	for i := 0; i < 32; i++ {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			continue
		}
		port := ln.Addr().(*net.TCPAddr).Port
		pc, uerr := net.ListenPacket("udp", fmt.Sprintf("127.0.0.1:%d", port))
		if uerr != nil {
			_ = ln.Close()
			continue
		}
		_ = pc.Close()
		_ = ln.Close()
		return port
	}
	t.Fatal("failed to allocate port free on both TCP and UDP")
	return 0
}

func assertPortsRebindable(t *testing.T, port int) {
	t.Helper()
	addr := fmt.Sprintf("127.0.0.1:%d", port)
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		t.Fatalf("T6-07 FAILED: TCP port %d could not be rebound after rollback: %v", port, err)
	}
	_ = ln.Close()
	pc, err := net.ListenPacket("udp", addr)
	if err != nil {
		t.Fatalf("T6-07 FAILED: UDP port %d could not be rebound after rollback: %v", port, err)
	}
	_ = pc.Close()
}

func assertTCPPortClosed(t *testing.T, port int) {
	t.Helper()
	conn, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", port), 150*time.Millisecond)
	if err == nil {
		_ = conn.Close()
		t.Fatalf("T6-07 FAILED: relay listener on port %d remained open after rollback", port)
	}
}

// T6-07 (C6-05): When switching from a kernel forwarding engine (nftables or iptables)
// to userspace relay (explicitly or via auto fallback) and cleanup of the previous
// kernel table/chain fails, Manager.Sync must roll back the new relay listener,
// retain m.active as the old kernel engine, return OK=false, and truly delete the
// kernel rules once the fault clears on either Disable() or retry Sync().
func TestT607_EngineSwitchKernelCleanupFailureRetainsOldEngineAndCleansOnRecovery(t *testing.T) {
	newNFTManager := func(failApply, failDelete *bool, installed *bool, mu *sync.Mutex) *Manager {
		mgr := NewManager(EngineAuto)
		mgr.LookPath = func(bin string) (string, error) {
			if bin == "nft" {
				return "/usr/sbin/nft", nil
			}
			return "", fmt.Errorf("not found")
		}
		mgr.NFT.RunCmd = func(_ context.Context, _ []byte, name string, args ...string) ([]byte, error) {
			mu.Lock()
			defer mu.Unlock()
			if name == "nft" && len(args) >= 2 && args[0] == "-f" && args[1] == "-" {
				if *failApply {
					return []byte("Error: syntax error"), fmt.Errorf("exit status 1")
				}
				*installed = true
				return []byte(""), nil
			}
			if name == "nft" && len(args) >= 2 && args[0] == "delete" && args[1] == "table" {
				if *failDelete {
					return []byte("Error: Operation not permitted"), fmt.Errorf("exit status 1")
				}
				*installed = false
				return []byte(""), nil
			}
			return []byte(""), nil
		}
		return mgr
	}

	newIPTManager := func(failFlush *bool, installed *bool, synced *bool, mu *sync.Mutex) *Manager {
		mgr := NewManager(EngineIPTables)
		mgr.IPT.RunCmd = func(_ context.Context, _ []byte, name string, args ...string) ([]byte, error) {
			mu.Lock()
			defer mu.Unlock()
			if name == "iptables" && len(args) >= 4 && args[2] == "-F" && (args[3] == IPTablesPreChain || args[3] == IPTablesPostChain) {
				if *synced {
					if *failFlush && args[3] == IPTablesPreChain {
						return []byte("iptables: Permission denied"), fmt.Errorf("exit status 4")
					}
					if args[3] == IPTablesPostChain {
						*installed = false
					}
				}
				return []byte(""), nil
			}
			if name == "iptables" && len(args) >= 4 && args[2] == "-A" {
				*installed = true
				return []byte(""), nil
			}
			return []byte(""), nil
		}
		return mgr
	}

	for _, recovery := range []string{"disable", "retry_relay"} {
		t.Run("nftables_to_relay_"+recovery, func(t *testing.T) {
			var (
				mu        sync.Mutex
				failApply bool
				failDel   = true
				installed bool
			)
			mgr := newNFTManager(&failApply, &failDel, &installed, &mu)
			t.Cleanup(func() {
				mu.Lock()
				failDel = false
				mu.Unlock()
				_ = mgr.Close()
			})

			relayPort := freeTCPAndUDPPort(t)
			initRes := mgr.Sync(context.Background(), protocol.ForwardSyncPayload{
				Version:         1,
				PreferredEngine: EngineNFTables,
				Rules: []protocol.ForwardRule{{
					ID: "r1", Protocol: "both", ListenPort: relayPort, TargetHost: "192.0.2.10", TargetPort: 443, Enabled: true,
				}},
			})
			if !initRes.OK || mgr.ActiveEngine() != EngineNFTables || !installed {
				t.Fatalf("setup nftables failed: res=%+v active=%q installed=%v", initRes, mgr.ActiveEngine(), installed)
			}

			swRes := mgr.Sync(context.Background(), protocol.ForwardSyncPayload{
				Version:         2,
				PreferredEngine: EngineRelay,
				Rules: []protocol.ForwardRule{{
					ID: "r1", Protocol: "both", ListenAddr: "127.0.0.1", ListenPort: relayPort, TargetHost: "127.0.0.1", TargetPort: 65500, Enabled: true,
				}},
			})
			if swRes.OK {
				t.Fatalf("T6-07 FAILED: expected OK=false when nft cleanup fails during switch to relay, got %+v", swRes)
			}
			if got := mgr.ActiveEngine(); got != EngineNFTables {
				t.Fatalf("T6-07 FAILED: expected ActiveEngine() retained as %q, got %q", EngineNFTables, got)
			}
			if swRes.ActiveEngine != EngineNFTables || swRes.Engine != EngineNFTables {
				t.Fatalf("T6-07 FAILED: expected status engine=%q, got %+v", EngineNFTables, swRes)
			}
			assertTCPPortClosed(t, relayPort)
			assertPortsRebindable(t, relayPort)

			mu.Lock()
			failDel = false
			mu.Unlock()
			if recovery == "disable" {
				if err := mgr.Disable(); err != nil {
					t.Fatalf("T6-07 FAILED: Disable() after fault cleared failed: %v", err)
				}
				if installed || mgr.ActiveEngine() != "" {
					t.Fatalf("T6-07 FAILED: expected kernel rules removed and active cleared, installed=%v active=%q", installed, mgr.ActiveEngine())
				}
			} else {
				retryRes := mgr.Sync(context.Background(), protocol.ForwardSyncPayload{
					Version:         2,
					PreferredEngine: EngineRelay,
					Rules: []protocol.ForwardRule{{
						ID: "r1", Protocol: "both", ListenAddr: "127.0.0.1", ListenPort: relayPort, TargetHost: "127.0.0.1", TargetPort: 65500, Enabled: true,
					}},
				})
				if !retryRes.OK || installed || mgr.ActiveEngine() != EngineRelay {
					t.Fatalf("T6-07 FAILED: expected retry switch to relay clean up nftables, res=%+v installed=%v active=%q", retryRes, installed, mgr.ActiveEngine())
				}
			}
		})

		t.Run("iptables_to_relay_"+recovery, func(t *testing.T) {
			var (
				mu        sync.Mutex
				failFlush = true
				installed bool
				synced    bool
			)
			mgr := newIPTManager(&failFlush, &installed, &synced, &mu)
			t.Cleanup(func() {
				mu.Lock()
				failFlush = false
				mu.Unlock()
				_ = mgr.Close()
			})

			relayPort := freeTCPAndUDPPort(t)
			initRes := mgr.Sync(context.Background(), protocol.ForwardSyncPayload{
				Version:         1,
				PreferredEngine: EngineIPTables,
				Rules: []protocol.ForwardRule{{
					ID: "r1", Protocol: "both", ListenPort: relayPort, TargetHost: "192.0.2.12", TargetPort: 443, Enabled: true,
				}},
			})
			if !initRes.OK || mgr.ActiveEngine() != EngineIPTables || !installed {
				t.Fatalf("setup iptables failed: res=%+v active=%q installed=%v", initRes, mgr.ActiveEngine(), installed)
			}
			mu.Lock()
			synced = true
			mu.Unlock()

			swRes := mgr.Sync(context.Background(), protocol.ForwardSyncPayload{
				Version:         2,
				PreferredEngine: EngineRelay,
				Rules: []protocol.ForwardRule{{
					ID: "r1", Protocol: "both", ListenAddr: "127.0.0.1", ListenPort: relayPort, TargetHost: "127.0.0.1", TargetPort: 65500, Enabled: true,
				}},
			})
			if swRes.OK {
				t.Fatalf("T6-07 FAILED: expected OK=false when iptables cleanup fails during switch to relay, got %+v", swRes)
			}
			if got := mgr.ActiveEngine(); got != EngineIPTables {
				t.Fatalf("T6-07 FAILED: expected ActiveEngine() retained as %q, got %q", EngineIPTables, got)
			}
			assertTCPPortClosed(t, relayPort)
			assertPortsRebindable(t, relayPort)

			mu.Lock()
			failFlush = false
			mu.Unlock()
			if recovery == "disable" {
				if err := mgr.Disable(); err != nil {
					t.Fatalf("T6-07 FAILED: Disable() after fault cleared failed: %v", err)
				}
				if installed || mgr.ActiveEngine() != "" {
					t.Fatalf("T6-07 FAILED: expected iptables rules removed and active cleared, installed=%v active=%q", installed, mgr.ActiveEngine())
				}
			} else {
				retryRes := mgr.Sync(context.Background(), protocol.ForwardSyncPayload{
					Version:         2,
					PreferredEngine: EngineRelay,
					Rules: []protocol.ForwardRule{{
						ID: "r1", Protocol: "both", ListenAddr: "127.0.0.1", ListenPort: relayPort, TargetHost: "127.0.0.1", TargetPort: 65500, Enabled: true,
					}},
				})
				if !retryRes.OK || installed || mgr.ActiveEngine() != EngineRelay {
					t.Fatalf("T6-07 FAILED: expected retry switch to relay clean up iptables, res=%+v installed=%v active=%q", retryRes, installed, mgr.ActiveEngine())
				}
			}
		})

		t.Run("auto_nft_fallback_to_relay_"+recovery, func(t *testing.T) {
			var (
				mu        sync.Mutex
				failApply bool
				failDel   = true
				installed bool
			)
			mgr := newNFTManager(&failApply, &failDel, &installed, &mu)
			t.Cleanup(func() {
				mu.Lock()
				failDel = false
				mu.Unlock()
				_ = mgr.Close()
			})

			relayPort := freeTCPAndUDPPort(t)
			initRes := mgr.Sync(context.Background(), protocol.ForwardSyncPayload{
				Version:         1,
				PreferredEngine: EngineAuto,
				Rules: []protocol.ForwardRule{{
					ID: "r1", Protocol: "both", ListenPort: relayPort, TargetHost: "192.0.2.15", TargetPort: 443, Enabled: true,
				}},
			})
			if !initRes.OK || mgr.ActiveEngine() != EngineNFTables || !installed {
				t.Fatalf("setup auto->nftables failed: res=%+v active=%q installed=%v", initRes, mgr.ActiveEngine(), installed)
			}

			// nft apply fails so auto falls back to relay, while old nft table delete also fails.
			mu.Lock()
			failApply = true
			mu.Unlock()
			fbRes := mgr.Sync(context.Background(), protocol.ForwardSyncPayload{
				Version:         2,
				PreferredEngine: EngineAuto,
				Rules: []protocol.ForwardRule{{
					ID: "r1", Protocol: "both", ListenAddr: "127.0.0.1", ListenPort: relayPort, TargetHost: "127.0.0.1", TargetPort: 65500, Enabled: true,
				}},
			})
			if fbRes.OK || mgr.ActiveEngine() != EngineNFTables {
				t.Fatalf("T6-07 FAILED (auto): expected OK=false and ActiveEngine=nftables, got res=%+v active=%q", fbRes, mgr.ActiveEngine())
			}
			assertTCPPortClosed(t, relayPort)
			assertPortsRebindable(t, relayPort)

			mu.Lock()
			failDel = false
			mu.Unlock()
			if recovery == "disable" {
				if err := mgr.Disable(); err != nil {
					t.Fatalf("T6-07 FAILED (auto): Disable() after fault cleared failed: %v", err)
				}
				if installed || mgr.ActiveEngine() != "" {
					t.Fatalf("T6-07 FAILED (auto): expected nft removed and active cleared, installed=%v active=%q", installed, mgr.ActiveEngine())
				}
			} else {
				retryRes := mgr.Sync(context.Background(), protocol.ForwardSyncPayload{
					Version:         2,
					PreferredEngine: EngineAuto,
					Rules: []protocol.ForwardRule{{
						ID: "r1", Protocol: "both", ListenAddr: "127.0.0.1", ListenPort: relayPort, TargetHost: "127.0.0.1", TargetPort: 65500, Enabled: true,
					}},
				})
				if !retryRes.OK || installed || mgr.ActiveEngine() != EngineRelay {
					t.Fatalf("T6-07 FAILED (auto): expected retry auto fallback to clean up nft, res=%+v installed=%v active=%q", retryRes, installed, mgr.ActiveEngine())
				}
			}
		})
	}

	t.Run("nftables_to_iptables_cleanup_failure_rolls_back_new_iptables_chains", func(t *testing.T) {
		var (
			mu              sync.Mutex
			failNFTApply    bool
			failNFTDel      = true
			nftInstalled    bool
			iptInstalled    bool
			iptDirty        bool
			iptAppendCalls  int
			rollbackFlushed = map[string]bool{}
		)
		mgr := newNFTManager(&failNFTApply, &failNFTDel, &nftInstalled, &mu)
		mgr.IPT.RunCmd = func(_ context.Context, _ []byte, name string, args ...string) ([]byte, error) {
			mu.Lock()
			defer mu.Unlock()
			if name == "iptables" && len(args) >= 4 && args[0] == "-t" && args[1] == "nat" {
				switch args[2] {
				case "-A":
					iptInstalled = true
					iptDirty = true
					iptAppendCalls++
				case "-F":
					if iptDirty && (args[3] == IPTablesPreChain || args[3] == IPTablesPostChain) {
						rollbackFlushed[args[3]] = true
						if rollbackFlushed[IPTablesPreChain] && rollbackFlushed[IPTablesPostChain] {
							iptInstalled = false
							iptDirty = false
						}
					}
				}
			}
			return []byte(""), nil
		}
		t.Cleanup(func() {
			mu.Lock()
			failNFTDel = false
			mu.Unlock()
			_ = mgr.Close()
		})

		port := freeTCPAndUDPPort(t)
		rule := protocol.ForwardRule{
			ID: "r-nft-ipt", Protocol: "both", ListenPort: port, TargetHost: "192.0.2.20", TargetPort: 443, Enabled: true,
		}
		initRes := mgr.Sync(context.Background(), protocol.ForwardSyncPayload{
			Version:         1,
			PreferredEngine: EngineNFTables,
			Rules:           []protocol.ForwardRule{rule},
		})
		if !initRes.OK || mgr.ActiveEngine() != EngineNFTables || !nftInstalled {
			t.Fatalf("setup nftables failed: res=%+v active=%q nftInstalled=%v", initRes, mgr.ActiveEngine(), nftInstalled)
		}

		swRes := mgr.Sync(context.Background(), protocol.ForwardSyncPayload{
			Version:         2,
			PreferredEngine: EngineIPTables,
			Rules:           []protocol.ForwardRule{rule},
		})
		if swRes.OK {
			t.Fatalf("T6-07 FAILED (nft->ipt): expected OK=false when nft delete fails, got %+v", swRes)
		}
		if mgr.ActiveEngine() != EngineNFTables || swRes.ActiveEngine != EngineNFTables || swRes.Engine != EngineNFTables {
			t.Fatalf("T6-07 FAILED (nft->ipt): expected active engine retained as %q, got active=%q res=%+v",
				EngineNFTables, mgr.ActiveEngine(), swRes)
		}
		mu.Lock()
		appends := iptAppendCalls
		flushedPre := rollbackFlushed[IPTablesPreChain]
		flushedPost := rollbackFlushed[IPTablesPostChain]
		iptLeft := iptInstalled
		nftStill := nftInstalled
		mu.Unlock()
		if appends == 0 {
			t.Fatal("T6-07 FAILED (nft->ipt): expected iptables -A rule writes before rollback")
		}
		if !flushedPre || !flushedPost || iptLeft {
			t.Fatalf("T6-07 FAILED (nft->ipt): expected rollback iptables -t nat -F on both chains, flushedPre=%v flushedPost=%v iptInstalled=%v",
				flushedPre, flushedPost, iptLeft)
		}
		if len(mgr.IPT.Status()) != 0 {
			t.Fatalf("T6-07 FAILED (nft->ipt): expected empty mgr.IPT.Status() after rollback, got %+v", mgr.IPT.Status())
		}
		if !nftStill {
			t.Fatal("T6-07 FAILED (nft->ipt): expected nftables table retained while delete fails")
		}

		mu.Lock()
		failNFTDel = false
		mu.Unlock()
		retryRes := mgr.Sync(context.Background(), protocol.ForwardSyncPayload{
			Version:         2,
			PreferredEngine: EngineIPTables,
			Rules:           []protocol.ForwardRule{rule},
		})
		mu.Lock()
		iptAfter := iptInstalled
		nftAfter := nftInstalled
		mu.Unlock()
		if !retryRes.OK || mgr.ActiveEngine() != EngineIPTables || retryRes.ActiveEngine != EngineIPTables || retryRes.Engine != EngineIPTables {
			t.Fatalf("T6-07 FAILED (nft->ipt): expected clean convergence to iptables after fault cleared, res=%+v active=%q", retryRes, mgr.ActiveEngine())
		}
		if nftAfter || !iptAfter || len(mgr.IPT.Status()) != 1 || len(mgr.NFT.Status()) != 0 {
			t.Fatalf("T6-07 FAILED (nft->ipt): unexpected post-retry state nftInstalled=%v iptInstalled=%v nftStatus=%+v iptStatus=%+v",
				nftAfter, iptAfter, mgr.NFT.Status(), mgr.IPT.Status())
		}
	})
}
