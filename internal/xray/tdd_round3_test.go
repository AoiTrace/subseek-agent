package xray

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"sync"
	"testing"

	wproto "github.com/AoiTrace/subseek-agent/internal/protocol"
	xprot "github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/infra/conf"
	"github.com/xtls/xray-core/infra/conf/serial"
)

func loadConfDirWithOverrideForTest(t *testing.T, dir string) *conf.Config {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("read confdir %s: %v", dir, err)
	}
	var files []string
	for _, e := range entries {
		if !e.IsDir() && strings.HasSuffix(strings.ToLower(e.Name()), ".json") {
			files = append(files, filepath.Join(dir, e.Name()))
		}
	}
	sort.Strings(files)
	var merged *conf.Config
	for i, f := range files {
		raw, err := os.ReadFile(f)
		if err != nil {
			t.Fatalf("read %s: %v", f, err)
		}
		c, err := serial.DecodeJSONConfig(bytes.NewReader(raw))
		if err != nil {
			t.Fatalf("decode %s: %v", f, err)
		}
		if i == 0 {
			merged = c
			continue
		}
		merged.Override(c, f)
	}
	if merged == nil {
		t.Fatalf("no json configs found in %s", dir)
	}
	if _, err := merged.Build(); err != nil {
		t.Fatalf("merged.Build() failed: %v", err)
	}
	return merged
}

func ruleMatchesInboundOutbound(raw json.RawMessage, wantIn, wantOut string) bool {
	var r struct {
		InboundTag  []string `json:"inboundTag"`
		OutboundTag string   `json:"outboundTag"`
	}
	if err := json.Unmarshal(raw, &r); err != nil {
		return false
	}
	if r.OutboundTag != wantOut {
		return false
	}
	for _, in := range r.InboundTag {
		if in == wantIn {
			return true
		}
	}
	return false
}

// P2-A (1): Shared isUserNotFoundErr matches missing-user errors without matching
// handler/inbound missing errors or last-user refusal errors.
func TestP2AIsUserNotFoundErrClassification(t *testing.T) {
	cases := []struct {
		err  string
		want bool
	}{
		{"proxy/vless: User alice@subseek not found.", true},
		{"User bob@subseek not found", true},
		{"email ghost@subseek does not exist", true},
		{"user: gone@subseek does not exist.", true},
		{"handler not found: vless-in", false},
		{"inbound not found: vless-in", false},
		{"inbound vless-in for user alice not found", false},
		{"usermanager not found", false},
		{"app/proxyman/command: refusing to remove the last user", false},
		{"cannot remove the last user", false},
		{"at least one user required", false},
	}
	for _, tc := range cases {
		if got := isUserNotFoundErr(errors.New(tc.err)); got != tc.want {
			t.Errorf("isUserNotFoundErr(%q) = %v, want %v", tc.err, got, tc.want)
		}
	}
}

// P2-A (2): Embedded RemoveUser for an already-absent user is idempotent (returns nil,
// cleans effectiveRawConfig, does not desync or trigger NeedFullSync/full restart).
func TestP2AEmbeddedRemoveUserIdempotentNoDesync(t *testing.T) {
	ctx := context.Background()
	p := freeTCPPort(t)
	alice := wproto.EncodeRuntimeEmail("vless-in", "alice@subseek")
	ghost := wproto.EncodeRuntimeEmail("vless-in", "ghost@subseek")
	cfg := fmt.Sprintf(`{"log":{"loglevel":"none"},"inbounds":[{"tag":"vless-in","listen":"127.0.0.1","port":%d,"protocol":"vless","settings":{"decryption":"none","clients":[{"id":"11111111-1111-1111-1111-111111111111","email":%q}]}}],"outbounds":[{"tag":"direct","protocol":"freedom"}]}`, p, alice)

	ctrl := NewController(ModeEmbedded, nil, nil, "", "", "")
	defer ctrl.Close()

	if res := ctrl.SyncConfig(ctx, wproto.XrayConfigSyncPayload{
		Mode: "full", Version: 1, ConfigHash: "h1", FullConfig: json.RawMessage(cfg),
	}); !res.OK {
		t.Fatalf("seed v1 failed: %+v", res)
	}
	genBefore := ctrl.Embedded().Generation()

	// Idempotent retry removing a user that does not exist in runtime.
	res := ctrl.SyncConfig(ctx, wproto.XrayConfigSyncPayload{
		Mode:        "delta",
		BaseVersion: 1,
		Version:     2,
		Delta: &wproto.XrayConfigDelta{
			RemoveUsers: []wproto.UserCredential{{InboundTag: "vless-in", Email: ghost}},
		},
	})
	if !res.OK || res.NeedFullSync || res.Version != 2 {
		t.Fatalf("P2-A FAILED: expected idempotent RemoveUser delta OK without NeedFullSync, got %+v", res)
	}
	if ctrl.ConfigVersion() != 2 || ctrl.Embedded().ConfigDesynced() {
		t.Fatalf("P2-A FAILED: expected ver=2 desynced=false, got ver=%d desynced=%v",
			ctrl.ConfigVersion(), ctrl.Embedded().ConfigDesynced())
	}
	if ctrl.Embedded().Generation() != genBefore {
		t.Fatalf("P2-A FAILED: embedded core restarted unexpectedly: before=%d after=%d", genBefore, ctrl.Embedded().Generation())
	}

	// Ensure alice remains intact.
	scan := ctrl.ScanInbounds(ctx, wproto.XrayInboundsScanPayload{IncludeUsers: true})
	if !scan.OK || len(scan.Inbounds) != 1 || len(scan.Inbounds[0].Users) != 1 || scan.Inbounds[0].Users[0].Email != alice {
		t.Fatalf("expected alice untouched, got %+v", scan)
	}

	// Direct EmbeddedManager.RemoveUser also scrubs stale entry from effectiveRawConfig if present.
	ctrl.Embedded().mu.Lock()
	var doc map[string]any
	if err := json.Unmarshal(ctrl.Embedded().rawConfig, &doc); err != nil {
		ctrl.Embedded().mu.Unlock()
		t.Fatal(err)
	}
	inbs := doc["inbounds"].([]any)
	inb0 := inbs[0].(map[string]any)
	st := inb0["settings"].(map[string]any)
	st["clients"] = append(st["clients"].([]any), map[string]any{"id": "99999999-9999-9999-9999-999999999999", "email": ghost})
	inb0["settings"] = st
	inbs[0] = inb0
	doc["inbounds"] = inbs
	ctrl.Embedded().rawConfig, _ = json.Marshal(doc)
	ctrl.Embedded().mu.Unlock()

	if err := ctrl.Embedded().RemoveUser(ctx, "vless-in", ghost); err != nil {
		t.Fatalf("direct EmbeddedManager.RemoveUser for ghost failed: %v", err)
	}
	if strings.Contains(string(ctrl.Embedded().RawConfig()), ghost) {
		t.Fatalf("expected ghost scrubbed from effectiveRawConfig, got %s", ctrl.Embedded().RawConfig())
	}
}

// P2-A (3): Step-0 delta failures with zero runtime mutation must NOT desync embedded or reset configVersion.
func TestP2ADeltaStep0FailureDoesNotMutateOrDesync(t *testing.T) {
	ctx := context.Background()
	p := freeTCPPort(t)
	cfg := fmt.Sprintf(`{"log":{"loglevel":"none"},"inbounds":[{"tag":"vless-in","listen":"127.0.0.1","port":%d,"protocol":"vless","settings":{"decryption":"none","clients":[{"id":"11111111-1111-1111-1111-111111111111","email":"u1@subseek"}]}}],"outbounds":[{"tag":"direct","protocol":"freedom"}]}`, p)

	cases := []struct {
		name  string
		delta *wproto.XrayConfigDelta
	}{
		{
			name:  "remove-nonexistent-inbound",
			delta: &wproto.XrayConfigDelta{RemoveInboundTags: []string{"does-not-exist"}},
		},
		{
			name:  "upsert-new-invalid-inbound",
			delta: &wproto.XrayConfigDelta{UpsertInbounds: []json.RawMessage{json.RawMessage(`{"tag":"brand-new-bad","listen":"127.0.0.1","port":12346,"protocol":"nonexistent-protocol","settings":{}}`)}},
		},
		{
			name:  "remove-empty-outbound-tag",
			delta: &wproto.XrayConfigDelta{RemoveOutboundTags: []string{""}},
		},
		{
			name:  "upsert-new-invalid-outbound",
			delta: &wproto.XrayConfigDelta{UpsertOutbounds: []json.RawMessage{json.RawMessage(`{"tag":"brand-new-bad-out","protocol":"nonexistent-protocol","settings":{}}`)}},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ctrl := NewController(ModeEmbedded, nil, nil, "", "", "")
			defer ctrl.Close()
			if res := ctrl.SyncConfig(ctx, wproto.XrayConfigSyncPayload{
				Mode: "full", Version: 5, ConfigHash: "h5", FullConfig: json.RawMessage(cfg),
			}); !res.OK {
				t.Fatalf("seed v5 failed: %+v", res)
			}
			res := ctrl.SyncConfig(ctx, wproto.XrayConfigSyncPayload{
				Mode: "delta", BaseVersion: 5, Version: 6, Delta: tc.delta,
			})
			if res.OK {
				t.Fatalf("expected failure, got %+v", res)
			}
			if res.NeedFullSync || res.Version != 5 || res.ConfigHash != "h5" {
				t.Fatalf("P2-A FAILED: zero-mutation step-0 failure wrongly triggered NeedFullSync/reset: %+v", res)
			}
			if ctrl.ConfigVersion() != 5 || ctrl.ConfigHash() != "h5" || ctrl.Embedded().ConfigDesynced() {
				t.Fatalf("P2-A FAILED: controller state poisoned: ver=%d hash=%q desynced=%v",
					ctrl.ConfigVersion(), ctrl.ConfigHash(), ctrl.Embedded().ConfigDesynced())
			}
		})
	}
}

type failingReAddUserManager struct {
	users  map[string]*xprot.MemoryUser
	addErr error
}

func (f *failingReAddUserManager) AddUser(_ context.Context, u *xprot.MemoryUser) error {
	if f.addErr != nil {
		return f.addErr
	}
	f.users[u.Email] = u
	return nil
}

func (f *failingReAddUserManager) RemoveUser(_ context.Context, email string) error {
	if _, ok := f.users[email]; !ok {
		return errors.New("User " + email + " not found.")
	}
	delete(f.users, email)
	return nil
}

func (f *failingReAddUserManager) GetUser(_ context.Context, email string) *xprot.MemoryUser {
	return f.users[email]
}

func (f *failingReAddUserManager) GetUsers(_ context.Context) []*xprot.MemoryUser {
	out := make([]*xprot.MemoryUser, 0, len(f.users))
	for _, u := range f.users {
		out = append(out, u)
	}
	return out
}

func (f *failingReAddUserManager) GetUsersCount(_ context.Context) int64 {
	return int64(len(f.users))
}

// P2-A (4): EmbeddedManager.UpsertUser removing an existing user then failing um.AddUser
// must markDesynced() and wrap ErrNeedFullSync.
func TestP2AEmbeddedUpsertUserReAddFailureMarksDesynced(t *testing.T) {
	ctx := context.Background()
	emb := NewEmbeddedManager(nil, "")
	defer emb.Close()

	bob := wproto.EncodeRuntimeEmail("vless-in", "bob@subseek")
	emb.rawConfig = []byte(fmt.Sprintf(`{"inbounds":[{"tag":"vless-in","protocol":"vless","settings":{"clients":[{"id":"22222222-2222-2222-2222-222222222222","email":%q}]}}]}`, bob))

	um := &failingReAddUserManager{
		users:  map[string]*xprot.MemoryUser{bob: {Email: bob}},
		addErr: errors.New("simulated add failure after remove"),
	}
	err := emb.upsertUserWithManager(ctx, um, wproto.UserCredential{
		InboundTag: "vless-in",
		Email:      bob,
		Protocol:   "vless",
		Account:    json.RawMessage(`{"id":"33333333-3333-3333-3333-333333333333"}`),
	})
	if !errors.Is(err, ErrNeedFullSync) || !emb.ConfigDesynced() {
		t.Fatalf("P2-A FAILED: expected ErrNeedFullSync and ConfigDesynced=true after remove-then-failed-add, got err=%v desynced=%v",
			err, emb.ConfigDesynced())
	}
	if _, stillPresent := um.users[bob]; stillPresent {
		t.Fatalf("expected test invariant: bob was removed before AddUser failed")
	}
}

// P3-A: Exact (effectiveInTag, apiTag) routing rule matching, same-port sibling reuse,
// and dangling old API outboundTag cleanup.
func TestP3AExternalAPIConfigExactInboundTagMatchAndDanglingCleanup(t *testing.T) {
	ctx := context.Background()

	t.Run("distinct-sibling-api-port-still-injects-subseek-rule", func(t *testing.T) {
		dir := t.TempDir()
		sib := `{"api":{"tag":"api","services":["HandlerService","StatsService"]},"stats":{},"inbounds":[{"tag":"panel-api-in","listen":"127.0.0.1","port":20085,"protocol":"dokodemo-door","settings":{"address":"127.0.0.1"}}],"routing":{"rules":[{"type":"field","inboundTag":["panel-api-in"],"outboundTag":"api"}]}}`
		if err := os.WriteFile(filepath.Join(dir, "10-panel-api.json"), []byte(sib), 0o600); err != nil {
			t.Fatal(err)
		}
		ext := NewExternalManager("xray", "/nonexistent/xray-bin", dir, "127.0.0.1:10085")
		ext.RunCmd = func(_ context.Context, _ string, _ ...string) ([]byte, error) { return []byte("ok"), nil }
		base := []byte(fmt.Sprintf(`{"log":{"loglevel":"none"},"inbounds":[{"tag":"vless-in","listen":"127.0.0.1","port":%d,"protocol":"vless","settings":{"clients":[],"decryption":"none"}}],"outbounds":[{"tag":"direct","protocol":"freedom"}]}`, freeTCPPort(t)))

		if err := applyExternalFullConfigWithRollback(ctx, ext, base); err != nil {
			t.Fatalf("applyExternalFullConfigWithRollback failed: %v", err)
		}
		merged := loadConfDirWithOverrideForTest(t, dir)
		if merged.API == nil || merged.API.Tag != "api" {
			t.Fatalf("expected merged API tag=api, got %+v", merged.API)
		}
		if merged.RouterConfig == nil || len(merged.RouterConfig.RuleList) < 2 {
			t.Fatalf("P3-A FAILED: expected both subseek-api-in and panel-api-in routing rules, got %+v", merged.RouterConfig)
		}
		if !ruleMatchesInboundOutbound(merged.RouterConfig.RuleList[0], "subseek-api-in", "api") {
			t.Fatalf("P3-A FAILED: expected first rule subseek-api-in -> api, got %s", merged.RouterConfig.RuleList[0])
		}
		foundPanel := false
		for _, r := range merged.RouterConfig.RuleList {
			if ruleMatchesInboundOutbound(r, "panel-api-in", "api") {
				foundPanel = true
			}
		}
		if !foundPanel {
			t.Fatalf("expected panel-api-in -> api preserved, got %+v", merged.RouterConfig.RuleList)
		}
	})

	t.Run("dangling-old-api-tag-rewritten-when-sibling-overrides-tag", func(t *testing.T) {
		dir := t.TempDir()
		sib := `{"api":{"tag":"ext-api","services":["StatsService"]}}`
		if err := os.WriteFile(filepath.Join(dir, "10-ext-api.json"), []byte(sib), 0o600); err != nil {
			t.Fatal(err)
		}
		ext := NewExternalManager("xray", "/nonexistent/xray-bin", dir, "127.0.0.1:10086")
		ext.RunCmd = func(_ context.Context, _ string, _ ...string) ([]byte, error) { return []byte("ok"), nil }
		base := []byte(fmt.Sprintf(`{"log":{"loglevel":"none"},"api":{"tag":"subseek-api","services":["HandlerService","StatsService"]},"stats":{},"inbounds":[{"tag":"subseek-api-in","listen":"127.0.0.1","port":10086,"protocol":"dokodemo-door","settings":{"address":"127.0.0.1"}},{"tag":"vless-in","listen":"127.0.0.1","port":%d,"protocol":"vless","settings":{"clients":[],"decryption":"none"}}],"outbounds":[{"tag":"direct","protocol":"freedom"}],"routing":{"rules":[{"type":"field","inboundTag":["subseek-api-in"],"outboundTag":"subseek-api"}]}}`, freeTCPPort(t)))

		if err := applyExternalFullConfigWithRollback(ctx, ext, base); err != nil {
			t.Fatalf("applyExternalFullConfigWithRollback failed: %v", err)
		}
		mainRaw, err := os.ReadFile(filepath.Join(dir, mainConfigFileName))
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(mainRaw), `"outboundTag":"subseek-api"`) || strings.Contains(string(mainRaw), `"outboundTag": "subseek-api"`) {
			t.Fatalf("P3-A FAILED: dangling outboundTag subseek-api left in 00-subseek.json: %s", mainRaw)
		}
		merged := loadConfDirWithOverrideForTest(t, dir)
		if merged.API == nil || merged.API.Tag != "ext-api" {
			t.Fatalf("expected effective API tag=ext-api, got %+v", merged.API)
		}
		if merged.RouterConfig == nil || !ruleMatchesInboundOutbound(merged.RouterConfig.RuleList[0], "subseek-api-in", "ext-api") {
			t.Fatalf("P3-A FAILED: expected subseek-api-in -> ext-api rule, got %+v", merged.RouterConfig)
		}
	})

	t.Run("same-port-sibling-dokodemo-reused-without-duplicate", func(t *testing.T) {
		dir := t.TempDir()
		sib := `{"inbounds":[{"tag":"panel-api-in","listen":"127.0.0.1","port":10087,"protocol":"dokodemo-door","settings":{"address":"127.0.0.1"}}]}`
		if err := os.WriteFile(filepath.Join(dir, "10-same-port.json"), []byte(sib), 0o600); err != nil {
			t.Fatal(err)
		}
		ext := NewExternalManager("xray", "/nonexistent/xray-bin", dir, "127.0.0.1:10087")
		base := []byte(fmt.Sprintf(`{"log":{"loglevel":"none"},"inbounds":[{"tag":"vless-in","listen":"127.0.0.1","port":%d,"protocol":"vless","settings":{"clients":[],"decryption":"none"}}],"outbounds":[{"tag":"direct","protocol":"freedom"}]}`, freeTCPPort(t)))
		mainCfg, overrideCfg, err := ext.EnsureExternalAPIConfigWithOverride(base)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := ext.WriteConfigFilesAtomic(mainCfg, overrideCfg); err != nil {
			t.Fatal(err)
		}
		merged := loadConfDirWithOverrideForTest(t, dir)
		count10087 := 0
		for _, inb := range merged.InboundConfigs {
			if inb.PortList != nil && len(inb.PortList.Range) > 0 && inb.PortList.Range[0].From == 10087 {
				count10087++
			}
		}
		if count10087 != 1 {
			t.Fatalf("expected exactly 1 inbound on port 10087, got %d", count10087)
		}
		if merged.RouterConfig == nil || !ruleMatchesInboundOutbound(merged.RouterConfig.RuleList[0], "panel-api-in", "subseek-api") {
			t.Fatalf("expected reused panel-api-in -> subseek-api rule, got %+v", merged.RouterConfig)
		}
	})
}

// P3-B: Later sibling with "routing" must NOT wipe out 00-subseek.json's routing under real
// xray-core conf.Config.Override semantics, and validateMergedConfDir must use conf.Config.Override.
func TestP3BConfDirRoutingOverrideProtectionAndRealPreflight(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	sib := `{"routing":{"domainStrategy":"IPIfNonMatch","balancers":[{"tag":"b1","selector":["direct"]}],"rules":[{"type":"field","domain":["example.invalid"],"outboundTag":"direct"}]}}`
	if err := os.WriteFile(filepath.Join(dir, "10-custom-routing.json"), []byte(sib), 0o600); err != nil {
		t.Fatal(err)
	}

	ext := NewExternalManager("xray", "/nonexistent/xray-bin", dir, "127.0.0.1:10088")
	ext.RunCmd = func(_ context.Context, _ string, _ ...string) ([]byte, error) { return []byte("ok"), nil }
	base := []byte(fmt.Sprintf(`{"log":{"loglevel":"none"},"inbounds":[{"tag":"vless-in","listen":"127.0.0.1","port":%d,"protocol":"vless","settings":{"clients":[],"decryption":"none"}}],"outbounds":[{"tag":"direct","protocol":"freedom"},{"tag":"block","protocol":"blackhole"}],"routing":{"domainStrategy":"AsIs","rules":[{"type":"field","ip":["10.0.0.0/8"],"outboundTag":"block"}]}}`, freeTCPPort(t)))

	if err := applyExternalFullConfigWithRollback(ctx, ext, base); err != nil {
		t.Fatalf("applyExternalFullConfigWithRollback failed: %v", err)
	}

	// zz-subseek-api.json MUST exist and protect both api and merged routing.
	overridePath := filepath.Join(dir, overrideAPIFileName)
	rawOverride, err := os.ReadFile(overridePath)
	if err != nil {
		t.Fatalf("P3-B FAILED: expected zz-subseek-api.json written when later sibling has routing, err=%v", err)
	}
	var ovDoc map[string]any
	if err := json.Unmarshal(rawOverride, &ovDoc); err != nil {
		t.Fatal(err)
	}
	if _, ok := ovDoc["api"].(map[string]any); !ok {
		t.Fatalf("P3-B FAILED: expected api block in zz-subseek-api.json, got %s", rawOverride)
	}
	if _, ok := ovDoc["routing"].(map[string]any); !ok {
		t.Fatalf("P3-B FAILED: expected routing block in zz-subseek-api.json, got %s", rawOverride)
	}

	merged := loadConfDirWithOverrideForTest(t, dir)
	if merged.RouterConfig == nil || len(merged.RouterConfig.RuleList) < 3 {
		t.Fatalf("P3-B FAILED: expected 3 rules (api + subseek business + sibling), got %+v", merged.RouterConfig)
	}
	if !ruleMatchesInboundOutbound(merged.RouterConfig.RuleList[0], "subseek-api-in", "subseek-api") {
		t.Fatalf("P3-B FAILED: rule[0] must be subseek-api-in -> subseek-api, got %s", merged.RouterConfig.RuleList[0])
	}
	if merged.RouterConfig.DomainStrategy == nil || *merged.RouterConfig.DomainStrategy != "IPIfNonMatch" {
		t.Fatalf("expected domainStrategy preserved as IPIfNonMatch, got %#v", merged.RouterConfig.DomainStrategy)
	}
	if len(merged.RouterConfig.Balancers) != 1 || merged.RouterConfig.Balancers[0].Tag != "b1" {
		t.Fatalf("expected balancer b1 preserved, got %+v", merged.RouterConfig.Balancers)
	}
	rawRules := string(mustJSON(t, merged.RouterConfig.RuleList))
	if !strings.Contains(rawRules, "10.0.0.0/8") || !strings.Contains(rawRules, "example.invalid") {
		t.Fatalf("expected both subseek and sibling rules preserved, got %s", rawRules)
	}

	// validateMergedConfDir MUST fail when a later sibling replaces routing and drops the API rule!
	badDir := t.TempDir()
	badMain := `{"api":{"tag":"subseek-api","services":["HandlerService","StatsService"]},"stats":{},"inbounds":[{"tag":"subseek-api-in","listen":"127.0.0.1","port":10089,"protocol":"dokodemo-door","settings":{"address":"127.0.0.1"}}],"outbounds":[{"tag":"direct","protocol":"freedom"}],"routing":{"rules":[{"type":"field","inboundTag":["subseek-api-in"],"outboundTag":"subseek-api"}]}}`
	badSib := `{"routing":{"rules":[{"type":"field","domain":["only-sib.invalid"],"outboundTag":"direct"}]}}`
	if err := os.WriteFile(filepath.Join(badDir, "00-subseek.json"), []byte(badMain), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(badDir, "10-custom-routing.json"), []byte(badSib), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := validateMergedConfDir(badDir); err == nil {
		t.Fatalf("P3-B FAILED: expected validateMergedConfDir to reject dir where 10-custom-routing.json wiped out API routing rule")
	}

	// ValidateConfig must invoke -test -confdir when ConfDir is set, and -test -config when empty.
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	var gotArgs []string
	extConf := NewExternalManager("xray", exe, dir, "127.0.0.1:10088")
	extConf.RunCmd = func(_ context.Context, _ string, args ...string) ([]byte, error) {
		gotArgs = append([]string(nil), args...)
		return []byte("ok"), nil
	}
	if err := extConf.ValidateConfig(ctx, filepath.Join(dir, mainConfigFileName)); err != nil {
		t.Fatalf("ValidateConfig confdir failed: %v", err)
	}
	if !reflect.DeepEqual(gotArgs, []string{"-test", "-confdir", dir}) {
		t.Fatalf("P3-B FAILED: expected ValidateConfig args [-test -confdir %s], got %v", dir, gotArgs)
	}

	extSingle := NewExternalManager("xray", exe, "", "127.0.0.1:10088")
	extSingle.RunCmd = func(_ context.Context, _ string, args ...string) ([]byte, error) {
		gotArgs = append([]string(nil), args...)
		return []byte("ok"), nil
	}
	cfgPath := filepath.Join(dir, mainConfigFileName)
	if err := extSingle.ValidateConfig(ctx, cfgPath); err != nil {
		t.Fatalf("ValidateConfig single-file failed: %v", err)
	}
	if !reflect.DeepEqual(gotArgs, []string{"-test", "-config", cfgPath}) {
		t.Fatalf("expected single-file ValidateConfig args [-test -config %s], got %v", cfgPath, gotArgs)
	}
}

func mustJSON(t *testing.T, v any) []byte {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// P4-A2: Concurrent SwitchMode (mutating ExternalManager.ConfDir) and ScanInbounds(IncludeConfDir: true)
// must be race-free under -race.
func TestP4A2ConcurrentSwitchModeAndScanInboundsNoRace(t *testing.T) {
	dirA := t.TempDir()
	dirB := t.TempDir()
	p := freeTCPPort(t)
	cfg := fmt.Sprintf(`{"log":{"loglevel":"none"},"inbounds":[{"tag":"s1","listen":"127.0.0.1","port":%d,"protocol":"socks","settings":{"auth":"noauth"}}],"outbounds":[{"tag":"direct","protocol":"freedom"}]}`, p)
	if err := os.WriteFile(filepath.Join(dirA, "00-subseek.json"), []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dirB, "00-subseek.json"), []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}

	ext := NewExternalManager("xray", "/nonexistent/xray-bin", dirA, "127.0.0.1:0")
	ext.RunCmd = func(_ context.Context, name string, args ...string) ([]byte, error) {
		if name == "systemctl" && len(args) > 0 && args[0] == "start" {
			return []byte("boom"), errors.New("start failed")
		}
		return []byte("ok"), nil
	}
	ctrl := NewController(ModeExternal, nil, ext, "", "", "")
	defer ctrl.Close()

	var wg sync.WaitGroup
	ctx := context.Background()
	for i := 0; i < 8; i++ {
		wg.Add(2)
		targetDir := dirA
		if i%2 == 1 {
			targetDir = dirB
		}
		go func(d string) {
			defer wg.Done()
			for j := 0; j < 10; j++ {
				_ = ctrl.SwitchMode(ctx, wproto.XrayModeSwitchPayload{
					TargetMode: ModeExternal,
					ConfDir:    d,
					ConfigJSON: json.RawMessage(cfg),
				})
			}
		}(targetDir)
		go func() {
			defer wg.Done()
			for j := 0; j < 20; j++ {
				_ = ctrl.ScanInbounds(ctx, wproto.XrayInboundsScanPayload{IncludeConfDir: true})
			}
		}()
	}
	wg.Wait()
}
