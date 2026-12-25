package xray

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	wproto "github.com/AoiTrace/subseek-agent/internal/protocol"
	proxymancmd "github.com/xtls/xray-core/app/proxyman/command"
	xprot "github.com/xtls/xray-core/common/protocol"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// T-03 / R3-03: Full sync must NOT fast-return Applied=0 when embedded or external runtime is stopped.
func TestT03FullSyncRestartsStoppedEmbeddedAndExternal(t *testing.T) {
	ctx := context.Background()

	t.Run("embedded-stopped", func(t *testing.T) {
		p := freeTCPPort(t)
		cfg := fmt.Sprintf(`{"log":{"loglevel":"none"},"inbounds":[{"tag":"vless-in","listen":"127.0.0.1","port":%d,"protocol":"vless","settings":{"decryption":"none","clients":[{"id":"11111111-1111-1111-1111-111111111111","email":"u1@subseek"}]}}],"outbounds":[{"protocol":"freedom"}]}`, p)
		ctrl := NewController(ModeEmbedded, nil, nil, "", "", "")
		defer ctrl.Close()

		r1 := ctrl.SyncConfig(ctx, wproto.XrayConfigSyncPayload{
			Mode:       "full",
			Version:    5,
			ConfigHash: "h5",
			FullConfig: json.RawMessage(cfg),
		})
		if !r1.OK || r1.Applied != 1 {
			t.Fatalf("initial full sync failed: %+v", r1)
		}
		if err := ctrl.Stop(ctx); err != nil {
			t.Fatalf("Stop failed: %v", err)
		}
		if ctrl.Embedded().IsRunning() {
			t.Fatal("expected embedded stopped")
		}

		// Re-sending exact same version + hash while stopped MUST restart embedded (Applied == 1).
		r2 := ctrl.SyncConfig(ctx, wproto.XrayConfigSyncPayload{
			Mode:       "full",
			Version:    5,
			ConfigHash: "h5",
			FullConfig: json.RawMessage(cfg),
		})
		if !r2.OK || r2.Applied != 1 || !ctrl.Embedded().IsRunning() {
			t.Fatalf("T-03 failed: expected stopped embedded restarted with Applied=1, got %+v running=%v", r2, ctrl.Embedded().IsRunning())
		}
	})

	t.Run("external-stopped", func(t *testing.T) {
		confDir := t.TempDir()
		p := freeTCPPort(t)
		cfg := fmt.Sprintf(`{"log":{"loglevel":"none"},"inbounds":[{"tag":"s1","listen":"127.0.0.1","port":%d,"protocol":"socks","settings":{"auth":"noauth"}}],"outbounds":[{"protocol":"freedom"}]}`, p)
		var mu sync.Mutex
		running := true
		starts := 0
		ext := NewExternalManager("xray", "/nonexistent/xray-bin", confDir, "127.0.0.1:0")
		ext.RunCmd = func(_ context.Context, name string, args ...string) ([]byte, error) {
			mu.Lock()
			defer mu.Unlock()
			if name == "systemctl" && len(args) > 0 {
				switch args[0] {
				case "is-active":
					if running {
						return []byte("active\n"), nil
					}
					return []byte("inactive\n"), errors.New("inactive")
				case "start":
					starts++
					running = true
					return []byte("ok"), nil
				case "stop":
					running = false
					return []byte("ok"), nil
				}
			}
			return []byte("ok"), nil
		}

		ctrl := NewController(ModeExternal, nil, ext, "", "", "")
		defer ctrl.Close()

		r1 := ctrl.SyncConfig(ctx, wproto.XrayConfigSyncPayload{
			Mode:       "full",
			Version:    8,
			ConfigHash: "h8",
			FullConfig: json.RawMessage(cfg),
		})
		if !r1.OK || r1.Applied != 1 {
			t.Fatalf("initial external full sync failed: %+v", r1)
		}
		mu.Lock()
		running = false
		mu.Unlock()

		r2 := ctrl.SyncConfig(ctx, wproto.XrayConfigSyncPayload{
			Mode:       "full",
			Version:    8,
			ConfigHash: "h8",
			FullConfig: json.RawMessage(cfg),
		})
		mu.Lock()
		gotStarts := starts
		gotRunning := running
		mu.Unlock()
		if !r2.OK || r2.Applied != 1 || !gotRunning || gotStarts < 2 {
			t.Fatalf("T-03 failed: expected stopped external restarted with Applied=1, got %+v running=%v starts=%d", r2, gotRunning, gotStarts)
		}
	})
}

// R3-03: Delta sync must strictly enforce haveVer > 0 && BaseVersion == haveVer && Version > haveVer.
func TestT03DeltaRejectsNonIncreasingVersionAndEmptyBase(t *testing.T) {
	ctx := context.Background()
	p := freeTCPPort(t)
	cfg := fmt.Sprintf(`{"log":{"loglevel":"none"},"inbounds":[{"tag":"vless-in","listen":"127.0.0.1","port":%d,"protocol":"vless","settings":{"decryption":"none","clients":[{"id":"11111111-1111-1111-1111-111111111111","email":"u1@subseek"}]}}],"outbounds":[{"protocol":"freedom"}]}`, p)
	ctrl := NewController(ModeEmbedded, nil, nil, "", "", "")
	defer ctrl.Close()

	if res := ctrl.SyncConfig(ctx, wproto.XrayConfigSyncPayload{
		Mode:       "full",
		Version:    10,
		ConfigHash: "full-hash-10",
		FullConfig: json.RawMessage(cfg),
	}); !res.OK {
		t.Fatalf("seed v10 failed: %+v", res)
	}

	// BaseVersion=0 must be rejected with NeedFullSync=true.
	rZeroBase := ctrl.SyncConfig(ctx, wproto.XrayConfigSyncPayload{
		Mode:        "delta",
		BaseVersion: 0,
		Version:     11,
		Delta:       &wproto.XrayConfigDelta{},
	})
	if rZeroBase.OK || !rZeroBase.NeedFullSync {
		t.Fatalf("expected BaseVersion=0 rejected with NeedFullSync=true, got %+v", rZeroBase)
	}

	// Version <= haveVer (even with matching BaseVersion) must be rejected.
	rSameVer := ctrl.SyncConfig(ctx, wproto.XrayConfigSyncPayload{
		Mode:        "delta",
		BaseVersion: 10,
		Version:     10,
		Delta:       &wproto.XrayConfigDelta{},
	})
	if rSameVer.OK || !rSameVer.NeedFullSync {
		t.Fatalf("expected Version==BaseVersion rejected with NeedFullSync=true, got %+v", rSameVer)
	}

	// Valid delta without explicit ConfigHash must clear stale full config hash.
	rOK := ctrl.SyncConfig(ctx, wproto.XrayConfigSyncPayload{
		Mode:        "delta",
		BaseVersion: 10,
		Version:     11,
		Delta: &wproto.XrayConfigDelta{
			UpsertUsers: []wproto.UserCredential{{
				InboundTag: "vless-in", Email: "u2@subseek", Protocol: "vless",
				Account: json.RawMessage(`{"id":"22222222-2222-2222-2222-222222222222"}`),
			}},
		},
	})
	if !rOK.OK || rOK.Version != 11 {
		t.Fatalf("expected valid delta v11 ok, got %+v", rOK)
	}
	if ctrl.ConfigHash() != "" {
		t.Fatalf("expected stale full configHash cleared after delta without ConfigHash, got %q", ctrl.ConfigHash())
	}
}

// T-09 / C3-09: Embedded VLESS v5 (1 user) -> delta v6 remove user (0 users) -> switch external fails -> rollback must keep 0 users!
func TestT09EmbeddedModeSwitchRollbackPreservesDeltaUserRemoval(t *testing.T) {
	ctx := context.Background()
	confDir := t.TempDir()
	p := freeTCPPort(t)
	userEmail := wproto.EncodeRuntimeEmail("vless-in", "alice@subseek")
	cfgV5 := fmt.Sprintf(`{"log":{"loglevel":"none"},"inbounds":[{"tag":"vless-in","listen":"127.0.0.1","port":%d,"protocol":"vless","settings":{"decryption":"none","clients":[{"id":"11111111-1111-1111-1111-111111111111","email":%q}]}}],"outbounds":[{"tag":"direct","protocol":"freedom"}]}`, p, userEmail)

	ext := NewExternalManager("xray", "/nonexistent/xray-bin", confDir, "127.0.0.1:0")
	ext.RunCmd = func(_ context.Context, name string, args ...string) ([]byte, error) {
		if name == "systemctl" && len(args) > 0 && args[0] == "start" {
			return []byte("boom"), errors.New("start failed")
		}
		return []byte("ok"), nil
	}

	ctrl := NewController(ModeEmbedded, nil, ext, "", "", "")
	defer ctrl.Close()

	// Step 1: full v5 with 1 user.
	if res := ctrl.SyncConfig(ctx, wproto.XrayConfigSyncPayload{
		Mode:       "full",
		Version:    5,
		ConfigHash: "h5",
		FullConfig: json.RawMessage(cfgV5),
	}); !res.OK {
		t.Fatalf("v5 full sync failed: %+v", res)
	}

	// Step 2: delta v6 removes the user -> live scan has 0 users.
	if res := ctrl.SyncConfig(ctx, wproto.XrayConfigSyncPayload{
		Mode:        "delta",
		BaseVersion: 5,
		Version:     6,
		Delta: &wproto.XrayConfigDelta{
			RemoveUsers: []wproto.UserCredential{{InboundTag: "vless-in", Email: userEmail}},
		},
	}); !res.OK {
		t.Fatalf("v6 delta remove failed: %+v", res)
	}
	scanBefore := ctrl.ScanInbounds(ctx, wproto.XrayInboundsScanPayload{IncludeUsers: true})
	if !scanBefore.OK || len(scanBefore.Inbounds) != 1 || len(scanBefore.Inbounds[0].Users) != 0 {
		t.Fatalf("expected 0 users before switch, got %+v", scanBefore)
	}

	// Step 3: switch embedded -> external fails -> rollback restarts embedded.
	sw := ctrl.SwitchMode(ctx, wproto.XrayModeSwitchPayload{TargetMode: ModeExternal, ConfDir: confDir})
	if sw.OK || sw.ActiveMode != ModeEmbedded {
		t.Fatalf("expected failed switch rolled back to embedded, got %+v", sw)
	}
	if !ctrl.Embedded().IsRunning() {
		t.Fatal("expected embedded instance running after rollback")
	}

	// Step 4: scan recovered embedded kernel -> MUST STILL HAVE 0 USERS (no zombie user resurrection!).
	scanAfter := ctrl.ScanInbounds(ctx, wproto.XrayInboundsScanPayload{IncludeUsers: true})
	if !scanAfter.OK || len(scanAfter.Inbounds) != 1 {
		t.Fatalf("expected 1 inbound after rollback, got %+v", scanAfter)
	}
	if got := len(scanAfter.Inbounds[0].Users); got != 0 {
		t.Fatalf("T-09 FAILED: revoked user resurrected after rollback! users=%+v", scanAfter.Inbounds[0].Users)
	}
	if ctrl.ConfigVersion() != 6 {
		t.Fatalf("expected ConfigVersion preserved at 6, got %d", ctrl.ConfigVersion())
	}
}

// Section 8.3: EnsureExternalAPIConfig must auto-complete missing services/stats/inbound/routing even when doc["api"] or sibling exists.
func TestExternalAPIConfigCompletesIncompleteServicesAndSibling(t *testing.T) {
	t.Run("main-config-has-only-StatsService", func(t *testing.T) {
		ext := NewExternalManager("xray", "", t.TempDir(), "127.0.0.1:19086")
		raw := []byte(`{"api":{"tag":"my-api","services":["StatsService","ReflectionService"]},"inbounds":[{"tag":"vless-in","listen":"0.0.0.0","port":443,"protocol":"vless","settings":{"clients":[],"decryption":"none"}}],"outbounds":[{"tag":"direct","protocol":"freedom"}]}`)
		out, err := ext.EnsureExternalAPIConfig(raw)
		if err != nil {
			t.Fatalf("EnsureExternalAPIConfig: %v", err)
		}
		var doc map[string]any
		if err := json.Unmarshal(out, &doc); err != nil {
			t.Fatal(err)
		}
		apiObj, _ := doc["api"].(map[string]any)
		if apiObj["tag"] != "my-api" {
			t.Fatalf("expected existing api.tag preserved as my-api, got %#v", apiObj["tag"])
		}
		svcs := toStringSet(apiObj["services"])
		for _, want := range []string{"StatsService", "ReflectionService", "HandlerService"} {
			if !svcs[want] {
				t.Fatalf("expected service %q in %#v", want, apiObj["services"])
			}
		}
		if _, ok := doc["stats"].(map[string]any); !ok {
			t.Fatalf("expected stats block injected, got %#v", doc["stats"])
		}
		inbs, _ := doc["inbounds"].([]any)
		hasPort := false
		for _, item := range inbs {
			if m, ok := item.(map[string]any); ok {
				if p, ok := m["port"].(float64); ok && int(p) == 19086 {
					hasPort = true
				}
			}
		}
		if !hasPort {
			t.Fatalf("expected api inbound on 19086 added, got %#v", inbs)
		}
		routing, _ := doc["routing"].(map[string]any)
		rules, _ := routing["rules"].([]any)
		hasRule := false
		for _, r := range rules {
			if m, ok := r.(map[string]any); ok && m["outboundTag"] == "my-api" {
				hasRule = true
			}
		}
		if !hasRule {
			t.Fatalf("expected routing rule -> my-api added, got %#v", rules)
		}
	})

	t.Run("sibling-complete-leaves-raw-untouched", func(t *testing.T) {
		dir := t.TempDir()
		ext := NewExternalManager("xray", "", dir, "127.0.0.1:19087")
		sibling := `{"api":{"tag":"custom","services":["HandlerService","StatsService"]},"stats":{},"inbounds":[{"tag":"api-in","listen":"127.0.0.1","port":19087,"protocol":"dokodemo-door","settings":{"address":"127.0.0.1"}}],"routing":{"rules":[{"type":"field","inboundTag":["api-in"],"outboundTag":"custom"}]}}`
		if err := os.WriteFile(filepath.Join(dir, "99-api.json"), []byte(sibling), 0o600); err != nil {
			t.Fatal(err)
		}
		base := []byte(`{"inbounds":[{"tag":"vless-in","port":443,"protocol":"vless","settings":{"clients":[],"decryption":"none"}}],"outbounds":[{"tag":"direct","protocol":"freedom"}]}`)
		out, err := ext.EnsureExternalAPIConfig(base)
		if err != nil {
			t.Fatal(err)
		}
		var doc map[string]any
		if err := json.Unmarshal(out, &doc); err != nil {
			t.Fatal(err)
		}
		if _, exists := doc["api"]; exists {
			t.Fatalf("must not duplicate api when sibling file already has complete API setup, got %s", out)
		}
	})
}

func toStringSet(v any) map[string]bool {
	out := make(map[string]bool)
	if list, ok := v.([]any); ok {
		for _, item := range list {
			if s, ok := item.(string); ok {
				out[s] = true
			}
		}
	}
	return out
}

type flakyHandlerServer struct {
	proxymancmd.UnimplementedHandlerServiceServer
	mu       sync.Mutex
	users    map[string]bool
	addErr   error
	rmErr    error
	addCalls int
	rmCalls  int
}

func (s *flakyHandlerServer) AlterInbound(_ context.Context, req *proxymancmd.AlterInboundRequest) (*proxymancmd.AlterInboundResponse, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	inst, err := req.Operation.GetInstance()
	if err != nil {
		return nil, err
	}
	switch op := inst.(type) {
	case *proxymancmd.AddUserOperation:
		s.addCalls++
		if s.addErr != nil {
			return nil, s.addErr
		}
		if s.users[op.User.Email] {
			return nil, errors.New("User " + op.User.Email + " already exists")
		}
		s.users[op.User.Email] = true
		return &proxymancmd.AlterInboundResponse{}, nil
	case *proxymancmd.RemoveUserOperation:
		s.rmCalls++
		if s.rmErr != nil {
			return nil, s.rmErr
		}
		if !s.users[op.Email] {
			return nil, errors.New("User " + op.Email + " not found")
		}
		delete(s.users, op.Email)
		return &proxymancmd.AlterInboundResponse{}, nil
	}
	return nil, errors.New("unexpected op")
}

// P1-08: AddUser replaces existing email idempotently; RemoveUser ignores missing user;
// handler missing / Unimplemented / Unavailable wrap ErrNeedFullSync.
func TestExternalAddRemoveUserIdempotentAndNeedFullSync(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	mock := &flakyHandlerServer{users: map[string]bool{"alice@subseek": true}}
	srv := grpc.NewServer()
	proxymancmd.RegisterHandlerServiceServer(srv, mock)
	go func() { _ = srv.Serve(ln) }()
	defer srv.Stop()

	ext := NewExternalManager("xray", "", t.TempDir(), ln.Addr().String())
	ctx := context.Background()
	cred := wproto.UserCredential{
		InboundTag: "vless-in",
		Email:      "alice@subseek",
		Protocol:   "vless",
		Account:    json.RawMessage(`{"id":"11111111-1111-1111-1111-111111111111"}`),
	}

	// AddUser on already existing email MUST remove+re-add cleanly!
	if err := ext.AddUser(ctx, cred); err != nil {
		t.Fatalf("P1-08 failed: expected idempotent AddUser overwrite, got %v", err)
	}
	mock.mu.Lock()
	if mock.rmCalls != 1 || mock.addCalls != 2 {
		t.Fatalf("expected 1 remove + 2 add calls, got rm=%d add=%d", mock.rmCalls, mock.addCalls)
	}
	mock.mu.Unlock()

	// RemoveUser on non-existent user MUST return nil.
	if err := ext.RemoveUser(ctx, "vless-in", "ghost@subseek"); err != nil {
		t.Fatalf("expected idempotent RemoveUser for missing user, got %v", err)
	}

	// Handler not found MUST wrap ErrNeedFullSync (NOT be swallowed as missing user!).
	mock.mu.Lock()
	mock.rmErr = errors.New("handler not found: dormant-in")
	mock.mu.Unlock()
	if err := ext.RemoveUser(ctx, "dormant-in", "alice@subseek"); !errors.Is(err, ErrNeedFullSync) {
		t.Fatalf("expected handler not found to wrap ErrNeedFullSync, got %v", err)
	}

	// Unimplemented / Unavailable / FailedPrecondition MUST wrap ErrNeedFullSync.
	for _, gErr := range []error{
		status.Error(codes.Unimplemented, "method not implemented"),
		status.Error(codes.Unavailable, "connection refused"),
		status.Error(codes.FailedPrecondition, "unsupported"),
	} {
		mock.mu.Lock()
		mock.rmErr = nil
		mock.addErr = gErr
		mock.mu.Unlock()
		if err := ext.AddUser(ctx, cred); !errors.Is(err, ErrNeedFullSync) {
			t.Fatalf("expected %v wrapped with ErrNeedFullSync, got %v", gErr, err)
		}
	}
	_ = strings.Contains
	var _ *xprot.User
}

func TestParseProcStatStarttimeAndInstanceEpochRestart(t *testing.T) {
	// Process comm may contain spaces and parentheses; parser must split after LAST ')'.
	stat := []byte("4242 (xray (prod) bin) S 1 4242 4242 0 -1 4194304 100 0 0 0 1 2 0 0 20 0 8 0 987654321 123456 789")
	st, ok := parseProcStatStarttime(stat)
	if !ok || st != "987654321" {
		t.Fatalf("expected starttime=987654321, got %q ok=%v", st, ok)
	}

	b, err := NewExternalStatsBaseline("")
	if err != nil {
		t.Fatal(err)
	}
	// Initial read at epoch 100:10 with counter 1000.
	u1, _, _, n1 := b.ComputeDeltasWithEpoch(map[string][2]int64{"u": {1000, 0}}, nil, nil, "100:10")
	if u1["u"][0] != 1000 {
		t.Fatalf("step 1 got %v want 1000", u1)
	}
	b.SetBaseline(n1)

	// Same epoch, counter advances to 1500 -> delta = 500.
	u2, _, _, n2 := b.ComputeDeltasWithEpoch(map[string][2]int64{"u": {1500, 0}}, nil, nil, "100:10")
	if u2["u"][0] != 500 {
		t.Fatalf("same epoch got %v want 500", u2)
	}
	b.SetBaseline(n2)

	// Restarted epoch 200:55 where counter ALREADY exceeded old baseline (2000 > 1500) -> delta MUST be 2000!
	u3, _, _, _ := b.ComputeDeltasWithEpoch(map[string][2]int64{"u": {2000, 0}}, nil, nil, "200:55")
	if u3["u"][0] != 2000 {
		t.Fatalf("T-05 FAILED: restarted InstanceEpoch with cur>base got delta=%d want=2000", u3["u"][0])
	}
}

func TestT09EmbeddedRollbackDesyncResetsVersionAndSetsNeedFullSync(t *testing.T) {
	ctx := context.Background()
	confDir := t.TempDir()
	p := freeTCPPort(t)
	cfg := fmt.Sprintf(`{"log":{"loglevel":"none"},"inbounds":[{"tag":"vless-in","listen":"127.0.0.1","port":%d,"protocol":"vless","settings":{"decryption":"none","clients":[{"id":"11111111-1111-1111-1111-111111111111","email":"u1@subseek"}]}}],"outbounds":[{"tag":"direct","protocol":"freedom"}]}`, p)

	ext := NewExternalManager("xray", "/nonexistent/xray-bin", confDir, "127.0.0.1:0")
	ext.RunCmd = func(_ context.Context, name string, args ...string) ([]byte, error) {
		if name == "systemctl" && len(args) > 0 && args[0] == "start" {
			return []byte("boom"), errors.New("start failed")
		}
		return []byte("ok"), nil
	}
	ctrl := NewController(ModeEmbedded, nil, ext, "", "", "")
	defer ctrl.Close()

	if res := ctrl.SyncConfig(ctx, wproto.XrayConfigSyncPayload{
		Mode: "full", Version: 7, ConfigHash: "h7", FullConfig: json.RawMessage(cfg),
	}); !res.OK {
		t.Fatalf("seed v7 failed: %+v", res)
	}

	// Simulate effectiveRawConfig desync before failed mode switch.
	ctrl.Embedded().mu.Lock()
	ctrl.Embedded().configDesynced = true
	ctrl.Embedded().mu.Unlock()

	sw := ctrl.SwitchMode(ctx, wproto.XrayModeSwitchPayload{TargetMode: ModeExternal, ConfDir: confDir})
	if sw.OK || !sw.NeedFullSync {
		t.Fatalf("C3-09 FAILED: expected NeedFullSync=true when rollback cannot guarantee effective user set, got %+v", sw)
	}
	if ctrl.ConfigVersion() != 0 || ctrl.ConfigHash() != "" {
		t.Fatalf("C3-09 FAILED: expected configVersion/hash reset to 0/empty, got %d/%q", ctrl.ConfigVersion(), ctrl.ConfigHash())
	}
}
