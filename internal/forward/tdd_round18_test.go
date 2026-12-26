package forward

import (
	"context"
	"fmt"
	"sync"
	"testing"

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
