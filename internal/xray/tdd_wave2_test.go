package xray

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	wproto "github.com/AoiTrace/subseek-agent/internal/protocol"
)

func TestControllerRejectsStaleFullConfigAndHashMismatch(t *testing.T) {
	ctrl := NewController(ModeEmbedded, nil, nil, "", "", "")
	defer ctrl.Close()

	p1 := freeTCPPort(t)
	cfg20 := fmt.Sprintf(`{"log":{"loglevel":"none"},"inbounds":[{"tag":"vless-in","listen":"127.0.0.1","port":%d,"protocol":"vless","settings":{"decryption":"none","clients":[{"id":"11111111-1111-1111-1111-111111111111","email":"u1@subseek"}]}}],"outbounds":[{"protocol":"freedom"}]}`, p1)
	res20 := ctrl.SyncConfig(context.Background(), wproto.XrayConfigSyncPayload{
		Mode:       "full",
		Version:    20,
		ConfigHash: "hash-20",
		FullConfig: json.RawMessage(cfg20),
	})
	if !res20.OK || res20.Version != 20 || res20.ConfigHash != "hash-20" {
		t.Fatalf("expected v20 ok, got %+v", res20)
	}

	// Stale v18 MUST be rejected!
	cfg18 := fmt.Sprintf(`{"log":{"loglevel":"none"},"inbounds":[{"tag":"vless-in","listen":"127.0.0.1","port":%d,"protocol":"vless","settings":{"decryption":"none","clients":[{"id":"22222222-2222-2222-2222-222222222222","email":"old@subseek"}]}}],"outbounds":[{"protocol":"freedom"}]}`, p1)
	res18 := ctrl.SyncConfig(context.Background(), wproto.XrayConfigSyncPayload{
		Mode:       "full",
		Version:    18,
		ConfigHash: "hash-18",
		FullConfig: json.RawMessage(cfg18),
	})
	if res18.OK {
		t.Fatalf("expected stale full config v18 to be rejected after v20, got %+v", res18)
	}
	if ctrl.ConfigVersion() != 20 || ctrl.ConfigHash() != "hash-20" {
		t.Fatalf("controller mutated by stale v18: ver=%d hash=%s", ctrl.ConfigVersion(), ctrl.ConfigHash())
	}

	// Same v20 with mismatched hash MUST be rejected!
	resMismatch := ctrl.SyncConfig(context.Background(), wproto.XrayConfigSyncPayload{
		Mode:       "full",
		Version:    20,
		ConfigHash: "hash-20-different",
		FullConfig: json.RawMessage(cfg18),
	})
	if resMismatch.OK {
		t.Fatalf("expected same-version hash mismatch to be rejected, got %+v", resMismatch)
	}
	if ctrl.ConfigVersion() != 20 || ctrl.ConfigHash() != "hash-20" {
		t.Fatalf("controller mutated by hash mismatch: ver=%d hash=%s", ctrl.ConfigVersion(), ctrl.ConfigHash())
	}

	// Same v20 with matching hash MUST return idempotent OK.
	resIdemp := ctrl.SyncConfig(context.Background(), wproto.XrayConfigSyncPayload{
		Mode:       "full",
		Version:    20,
		ConfigHash: "hash-20",
		FullConfig: json.RawMessage(cfg20),
	})
	if !resIdemp.OK || resIdemp.Version != 20 || resIdemp.ConfigHash != "hash-20" {
		t.Fatalf("expected idempotent ok for same version+hash, got %+v", resIdemp)
	}
}

func TestControllerExternalFullConfigAutoRollback(t *testing.T) {
	confDir := t.TempDir()
	dst := filepath.Join(confDir, "00-subseek.json")
	p1 := freeTCPPort(t)
	origCfg := fmt.Sprintf(`{"log":{"loglevel":"none"},"inbounds":[{"tag":"s1","listen":"127.0.0.1","port":%d,"protocol":"socks","settings":{"auth":"noauth"}}],"outbounds":[{"protocol":"freedom"}]}`, p1)
	if err := os.WriteFile(dst, []byte(origCfg), 0o600); err != nil {
		t.Fatal(err)
	}

	var mu sync.Mutex
	var cmds []string
	failFirstStart := true

	ext := NewExternalManager("xray", "/nonexistent/xray-test-bin", confDir, "127.0.0.1:0")
	ext.RunCmd = func(_ context.Context, name string, args ...string) ([]byte, error) {
		cmd := name + " " + strings.Join(args, " ")
		mu.Lock()
		cmds = append(cmds, cmd)
		mu.Unlock()
		if name == "systemctl" && len(args) >= 1 && args[0] == "start" {
			data, _ := os.ReadFile(dst)
			if failFirstStart && strings.Contains(string(data), "bad-tag") {
				failFirstStart = false
				return []byte("boom"), errors.New("exit 1")
			}
		}
		return []byte("ok"), nil
	}

	ctrl := NewController(ModeExternal, nil, ext, "", "", "")
	defer ctrl.Close()

	// Seed version 10 with origCfg.
	r10 := ctrl.SyncConfig(context.Background(), wproto.XrayConfigSyncPayload{
		Mode:       "full",
		Version:    10,
		ConfigHash: "h10",
		FullConfig: json.RawMessage(origCfg),
	})
	if !r10.OK {
		t.Fatalf("seed v10 failed: %+v", r10)
	}

	// 1. Syntactically invalid config must fail WITHOUT touching 00-subseek.json or stopping xray.
	mu.Lock()
	cmds = nil
	mu.Unlock()
	rBadJSON := ctrl.SyncConfig(context.Background(), wproto.XrayConfigSyncPayload{
		Mode:       "full",
		Version:    11,
		ConfigHash: "h11",
		FullConfig: json.RawMessage(`{"inbounds": [INVALID`),
	})
	if rBadJSON.OK {
		t.Fatalf("expected invalid JSON rejected, got %+v", rBadJSON)
	}
	gotAfterBad, _ := os.ReadFile(dst)
	if string(gotAfterBad) != origCfg {
		t.Fatalf("00-subseek.json was overwritten on invalid JSON: %s", gotAfterBad)
	}

	// 2. Valid JSON whose restart fails must restore 00-subseek.json AND restart previous service!
	badStartCfg := fmt.Sprintf(`{"log":{"loglevel":"none"},"inbounds":[{"tag":"bad-tag","listen":"127.0.0.1","port":%d,"protocol":"socks","settings":{"auth":"noauth"}}],"outbounds":[{"protocol":"freedom"}]}`, p1)
	r12 := ctrl.SyncConfig(context.Background(), wproto.XrayConfigSyncPayload{
		Mode:       "full",
		Version:    12,
		ConfigHash: "h12",
		FullConfig: json.RawMessage(badStartCfg),
	})
	if r12.OK {
		t.Fatalf("expected failed restart to return OK=false, got %+v", r12)
	}
	gotRestored, _ := os.ReadFile(dst)
	if string(gotRestored) != origCfg {
		t.Fatalf("expected 00-subseek.json rolled back to origCfg, got: %s", gotRestored)
	}
	if ctrl.ConfigVersion() != 10 || ctrl.ConfigHash() != "h10" {
		t.Fatalf("expected version/hash unchanged at 10/h10, got %d/%s", ctrl.ConfigVersion(), ctrl.ConfigHash())
	}
	mu.Lock()
	startCount := 0
	for _, c := range cmds {
		if strings.HasPrefix(c, "systemctl start ") {
			startCount++
		}
	}
	mu.Unlock()
	if startCount < 2 {
		t.Fatalf("expected rollback to restart previous external service (startCount>=2), got %d cmds=%v", startCount, cmds)
	}
}

func TestControllerModeSwitchAutoRollback(t *testing.T) {
	confDir := t.TempDir()
	dst := filepath.Join(confDir, "00-subseek.json")
	p1 := freeTCPPort(t)
	embCfg := fmt.Sprintf(`{"log":{"loglevel":"none"},"inbounds":[{"tag":"s-emb","listen":"127.0.0.1","port":%d,"protocol":"socks","settings":{"auth":"noauth"}}],"outbounds":[{"protocol":"freedom"}]}`, p1)
	if err := os.WriteFile(dst, []byte(`{"marker":"old-external"}`), 0o600); err != nil {
		t.Fatal(err)
	}

	ext := NewExternalManager("xray", "/nonexistent/xray-test-bin", confDir, "127.0.0.1:0")
	ext.RunCmd = func(_ context.Context, name string, args ...string) ([]byte, error) {
		if name == "systemctl" && len(args) > 0 && args[0] == "start" {
			return []byte("failed to start"), errors.New("exit 1")
		}
		return []byte("ok"), nil
	}

	ctrl := NewController(ModeEmbedded, nil, ext, "", "", "")
	defer ctrl.Close()

	if res := ctrl.SyncConfig(context.Background(), wproto.XrayConfigSyncPayload{
		Mode:       "full",
		Version:    5,
		ConfigHash: "emb-5",
		FullConfig: json.RawMessage(embCfg),
	}); !res.OK {
		t.Fatalf("initial embedded start failed: %+v", res)
	}

	// Switch embedded -> external fails at systemctl start -> MUST restore 00-subseek.json AND restart embedded!
	sw := ctrl.SwitchMode(context.Background(), wproto.XrayModeSwitchPayload{
		TargetMode: ModeExternal,
		ConfDir:    confDir,
	})
	if sw.OK {
		t.Fatalf("expected switch to external to fail, got %+v", sw)
	}
	if sw.ActiveMode != ModeEmbedded || ctrl.Mode() != ModeEmbedded {
		t.Fatalf("expected ActiveMode rolled back to embedded, got sw=%+v mode=%s", sw, ctrl.Mode())
	}
	if !ctrl.Embedded().IsRunning() {
		t.Fatal("expected embedded instance automatically restarted after failed switch to external")
	}
	restored, _ := os.ReadFile(dst)
	if string(restored) != `{"marker":"old-external"}` {
		t.Fatalf("expected 00-subseek.json restored, got %s", restored)
	}
	if ctrl.ConfigVersion() != 5 || ctrl.ConfigHash() != "emb-5" {
		t.Fatalf("expected version/hash preserved at 5/emb-5, got %d/%s", ctrl.ConfigVersion(), ctrl.ConfigHash())
	}

	// Test external -> embedded failure auto-restarts external!
	ext2Dir := t.TempDir()
	ext2 := NewExternalManager("xray", "/nonexistent/xray-test-bin", ext2Dir, "127.0.0.1:0")
	var ext2Mu sync.Mutex
	var ext2Starts int
	ext2.RunCmd = func(_ context.Context, name string, args ...string) ([]byte, error) {
		if name == "systemctl" && len(args) > 0 && args[0] == "start" {
			ext2Mu.Lock()
			ext2Starts++
			ext2Mu.Unlock()
		}
		return []byte("ok"), nil
	}
	ctrl2 := NewController(ModeExternal, nil, ext2, "", "", "")
	defer ctrl2.Close()

	// Invalid embedded config should fail and keep external mode + restarted/running external.
	sw2 := ctrl2.SwitchMode(context.Background(), wproto.XrayModeSwitchPayload{
		TargetMode: ModeEmbedded,
		ConfigJSON: json.RawMessage(`{"inbounds":[{"protocol":"nonexistent-proto","port":12345}]}`),
	})
	if sw2.OK || sw2.ActiveMode != ModeExternal || ctrl2.Mode() != ModeExternal {
		t.Fatalf("expected failed switch to embedded to stay external, got %+v", sw2)
	}
}

func TestEmbeddedUnsupportedUserManagerReturnsNeedFullSync(t *testing.T) {
	pSocks := freeTCPPort(t)
	pHTTP := freeTCPPort(t)
	cfg := fmt.Sprintf(`{
		"log": {"loglevel": "none"},
		"inbounds": [
			{"tag": "socks-in", "listen": "127.0.0.1", "port": %d, "protocol": "socks", "settings": {"auth": "password", "accounts": [{"user": "u1", "pass": "p1"}]}},
			{"tag": "http-in", "listen": "127.0.0.1", "port": %d, "protocol": "http", "settings": {"accounts": [{"user": "u1", "pass": "p1"}]}}
		],
		"outbounds": [{"protocol": "freedom"}]
	}`, pSocks, pHTTP)

	ctrl := NewController(ModeEmbedded, nil, nil, "", "", "")
	defer ctrl.Close()

	if res := ctrl.SyncConfig(context.Background(), wproto.XrayConfigSyncPayload{
		Mode:       "full",
		Version:    1,
		FullConfig: json.RawMessage(cfg),
	}); !res.OK {
		t.Fatalf("full sync failed: %+v", res)
	}

	for _, tc := range []struct {
		name string
		cred wproto.UserCredential
	}{
		{
			name: "socks",
			cred: wproto.UserCredential{InboundTag: "socks-in", Email: "u2@subseek", Protocol: "socks", Account: json.RawMessage(`{"user":"u2","pass":"p2"}`)},
		},
		{
			name: "http",
			cred: wproto.UserCredential{InboundTag: "http-in", Email: "u2@subseek", Protocol: "http", Account: json.RawMessage(`{"user":"u2","pass":"p2"}`)},
		},
		{
			name: "dormant-absent-tag",
			cred: wproto.UserCredential{InboundTag: "dormant-vless", Email: "u2@subseek", Protocol: "vless", Account: json.RawMessage(`{"id":"11111111-1111-1111-1111-111111111111"}`)},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			res := ctrl.SyncConfig(context.Background(), wproto.XrayConfigSyncPayload{
				Mode:        "delta",
				BaseVersion: 1,
				Version:     2,
				Delta: &wproto.XrayConfigDelta{
					UpsertUsers: []wproto.UserCredential{tc.cred},
				},
			})
			if res.OK || !res.NeedFullSync {
				t.Fatalf("expected NeedFullSync=true for %s, got %+v", tc.name, res)
			}
		})
	}
}

func TestControllerConcurrentOperationsSerialized(t *testing.T) {
	p1 := freeTCPPort(t)
	cfg1 := fmt.Sprintf(`{"log":{"loglevel":"none"},"inbounds":[{"tag":"vless-in","listen":"127.0.0.1","port":%d,"protocol":"vless","settings":{"decryption":"none","clients":[{"id":"11111111-1111-1111-1111-111111111111","email":"u1@subseek"}]}}],"outbounds":[{"protocol":"freedom"}]}`, p1)
	ctrl := NewController(ModeEmbedded, nil, nil, "", "", "")
	defer ctrl.Close()

	if res := ctrl.SyncConfig(context.Background(), wproto.XrayConfigSyncPayload{
		Mode:       "full",
		Version:    1,
		FullConfig: json.RawMessage(cfg1),
	}); !res.OK {
		t.Fatalf("seed failed: %+v", res)
	}

	var wg sync.WaitGroup
	for i := 0; i < 6; i++ {
		wg.Add(1)
		go func(v int64) {
			defer wg.Done()
			_ = ctrl.SyncConfig(context.Background(), wproto.XrayConfigSyncPayload{
				Mode:       "full",
				Version:    wproto.FlexInt64(v),
				FullConfig: json.RawMessage(cfg1),
			})
		}(int64(i + 2))
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, _, _, _ = ctrl.Status(context.Background())
			_ = ctrl.ConfigVersion()
		}()
	}
	wg.Wait()
	if ctrl.ConfigVersion() < 2 {
		t.Fatalf("expected ConfigVersion advanced >= 2, got %d", ctrl.ConfigVersion())
	}
}
