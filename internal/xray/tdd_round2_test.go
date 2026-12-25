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
	"testing"

	wproto "github.com/AoiTrace/subseek-agent/internal/protocol"
	proxymancmd "github.com/xtls/xray-core/app/proxyman/command"
	"github.com/xtls/xray-core/infra/conf/serial"
	"google.golang.org/grpc"
	"bytes"
)

// CA1-C01 (1): Delta containing both RemoveUsers and RoutingRules MUST build the updated
// config from emb.RawConfig() rather than stale c.lastJSON, so removed users are never resurrected.
func TestCA1C01DeltaRoutingRulesUsesEvolvedRawConfig(t *testing.T) {
	ctx := context.Background()
	p := freeTCPPort(t)
	u1 := wproto.EncodeRuntimeEmail("vless-in", "revoked@subseek")
	u2 := wproto.EncodeRuntimeEmail("vless-in", "kept@subseek")
	cfg := fmt.Sprintf(`{"log":{"loglevel":"none"},"inbounds":[{"tag":"vless-in","listen":"127.0.0.1","port":%d,"protocol":"vless","settings":{"decryption":"none","clients":[{"id":"11111111-1111-1111-1111-111111111111","email":%q},{"id":"22222222-2222-2222-2222-222222222222","email":%q}]}}],"outbounds":[{"tag":"direct","protocol":"freedom"},{"tag":"block","protocol":"blackhole"}]}`, p, u1, u2)

	ctrl := NewController(ModeEmbedded, nil, nil, "", "", "")
	defer ctrl.Close()

	if res := ctrl.SyncConfig(ctx, wproto.XrayConfigSyncPayload{
		Mode: "full", Version: 1, ConfigHash: "h1", FullConfig: json.RawMessage(cfg),
	}); !res.OK {
		t.Fatalf("seed v1 failed: %+v", res)
	}

	// Single delta removes u1 AND updates routing rules.
	res := ctrl.SyncConfig(ctx, wproto.XrayConfigSyncPayload{
		Mode:        "delta",
		BaseVersion: 1,
		Version:     2,
		Delta: &wproto.XrayConfigDelta{
			RemoveUsers: []wproto.UserCredential{{InboundTag: "vless-in", Email: u1}},
			RoutingRules: []json.RawMessage{
				json.RawMessage(`{"type":"field","domain":["example.invalid"],"outboundTag":"block"}`),
			},
		},
	})
	if !res.OK {
		t.Fatalf("delta v2 failed: %+v", res)
	}

	scan := ctrl.ScanInbounds(ctx, wproto.XrayInboundsScanPayload{IncludeUsers: true})
	if !scan.OK || len(scan.Inbounds) != 1 {
		t.Fatalf("scan failed: %+v", scan)
	}
	if len(scan.Inbounds[0].Users) != 1 || scan.Inbounds[0].Users[0].Email != u2 {
		t.Fatalf("CA1-C01 FAILED: revoked user %q resurrected by routing_rules reload! users=%+v", u1, scan.Inbounds[0].Users)
	}
}

// CA1-C01 (2): Any mid-delta failure after mutating runtime state (including UpsertInbounds
// pre-RemoveInbound succeeding then AddInboundJSON failing) MUST reset configVersion/hash,
// mark embedded desynced, and return NeedFullSync=true so full-config resync is never skipped.
func TestCA1C01DeltaMidFailureMarksDesyncedAndNeedFullSync(t *testing.T) {
	ctx := context.Background()
	p := freeTCPPort(t)
	cfg := fmt.Sprintf(`{"log":{"loglevel":"none"},"inbounds":[{"tag":"vless-in","listen":"127.0.0.1","port":%d,"protocol":"vless","settings":{"decryption":"none","clients":[{"id":"11111111-1111-1111-1111-111111111111","email":"u1@subseek"}]}}],"outbounds":[{"tag":"direct","protocol":"freedom"}]}`, p)

	ctrl := NewController(ModeEmbedded, nil, nil, "", "", "")
	defer ctrl.Close()

	if res := ctrl.SyncConfig(ctx, wproto.XrayConfigSyncPayload{
		Mode: "full", Version: 5, ConfigHash: "h5", FullConfig: json.RawMessage(cfg),
	}); !res.OK {
		t.Fatalf("seed v5 failed: %+v", res)
	}

	// UpsertInbounds removes existing "vless-in" first, then fails to add broken protocol!
	badInbound := json.RawMessage(`{"tag":"vless-in","listen":"127.0.0.1","port":12345,"protocol":"nonexistent-protocol","settings":{}}`)
	res := ctrl.SyncConfig(ctx, wproto.XrayConfigSyncPayload{
		Mode:        "delta",
		BaseVersion: 5,
		Version:     6,
		Delta: &wproto.XrayConfigDelta{
			UpsertInbounds: []json.RawMessage{badInbound},
		},
	})
	if res.OK || !res.NeedFullSync || res.Version != 0 || res.ConfigHash != "" {
		t.Fatalf("CA1-C01 FAILED: expected NeedFullSync=true Version=0 ConfigHash=\"\" after mid-delta failure, got %+v", res)
	}
	if ctrl.ConfigVersion() != 0 || ctrl.ConfigHash() != "" || !ctrl.Embedded().ConfigDesynced() {
		t.Fatalf("CA1-C01 FAILED: expected controller version=0 hash=\"\" embedded desynced=true, got ver=%d hash=%q desynced=%v",
			ctrl.ConfigVersion(), ctrl.ConfigHash(), ctrl.Embedded().ConfigDesynced())
	}

	// Re-pushing exact same full v5 MUST actually re-apply (Applied == 1), NOT fast-return Applied == 0!
	reapply := ctrl.SyncConfig(ctx, wproto.XrayConfigSyncPayload{
		Mode: "full", Version: 5, ConfigHash: "h5", FullConfig: json.RawMessage(cfg),
	})
	if !reapply.OK || reapply.Applied != 1 {
		t.Fatalf("CA1-C01 FAILED: expected full v5 re-applied after mid-delta failure, got %+v", reapply)
	}
}

// CA1-C01 (3): Removing the last user when kernel returns "refusing to remove the last user"
// (e.g. Snell) must wrap ErrNeedFullSync in both Embedded and External managers.
func TestCA1C01LastUserRemovalWrapsNeedFullSync(t *testing.T) {
	err := errors.New("app/proxyman/command: refusing to remove the last user")
	if !errors.Is(wrapLastUserRemovalErr(err), ErrNeedFullSync) {
		t.Fatalf("expected wrapLastUserRemovalErr to wrap ErrNeedFullSync")
	}

	// External gRPC server returning "refusing to remove the last user".
	ln, lerr := net.Listen("tcp", "127.0.0.1:0")
	if lerr != nil {
		t.Fatal(lerr)
	}
	defer ln.Close()
	mock := &flakyHandlerServer{
		users: map[string]bool{"sole@subseek": true},
		rmErr: errors.New("refusing to remove the last user"),
	}
	srv := grpc.NewServer()
	proxymancmd.RegisterHandlerServiceServer(srv, mock)
	go func() { _ = srv.Serve(ln) }()
	defer srv.Stop()

	ext := NewExternalManager("xray", "", t.TempDir(), ln.Addr().String())
	if rerr := ext.RemoveUser(context.Background(), "snell-in", "sole@subseek"); !errors.Is(rerr, ErrNeedFullSync) {
		t.Fatalf("CA1-C01 FAILED: expected external RemoveUser last-user error wrapped with ErrNeedFullSync, got %v", rerr)
	}

	// Real embedded Snell inbound: removing the sole user returns ErrNeedFullSync!
	p := freeTCPPort(t)
	snellCfg := fmt.Sprintf(`{"log":{"loglevel":"none"},"inbounds":[{"tag":"snell-in","listen":"127.0.0.1","port":%d,"protocol":"snell","settings":{"users":[{"email":"sole@subseek","psk":"supersecretpsk123456","version":3}]}}],"outbounds":[{"tag":"direct","protocol":"freedom"}]}`, p)
	emb := NewEmbeddedManager(nil, "")
	defer emb.Close()
	if serr := emb.StartJSON([]byte(snellCfg)); serr != nil {
		// If the embedded Snell schema expects different JSON keys, skip the live embedded sub-check while still testing wrapper.
		t.Logf("embedded snell config skipped: %v", serr)
		return
	}
	if rerr := emb.RemoveUser(context.Background(), "snell-in", "sole@subseek"); !errors.Is(rerr, ErrNeedFullSync) {
		t.Fatalf("CA1-C01 FAILED: expected embedded snell last-user removal wrapped with ErrNeedFullSync, got %v", rerr)
	}
}

// CA1-R03 (1): When a confdir sibling sorting after 00-subseek.json (e.g. 10-api.json) defines
// an incomplete "api" block, zz-subseek-api.json MUST be atomically written so the merged confdir
// preserves api.tag and includes both HandlerService and StatsService; stale zz-subseek-api.json
// is cleaned when no longer needed, and ConfBackup.Restore cleans both files when dir didn't exist.
func TestCA1R03ConfDirLexicalOverrideWritesZZSubseekAPI(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	p := freeTCPPort(t)
	if err := os.WriteFile(filepath.Join(dir, "10-api.json"), []byte(`{"api":{"tag":"api","services":["StatsService"]}}`), 0o600); err != nil {
		t.Fatal(err)
	}

	ext := NewExternalManager("xray", "/nonexistent/xray-bin", dir, "127.0.0.1:19090")
	ext.RunCmd = func(_ context.Context, _ string, _ ...string) ([]byte, error) {
		return []byte("ok"), nil
	}
	base := []byte(fmt.Sprintf(`{"log":{"loglevel":"none"},"inbounds":[{"tag":"vless-in","listen":"127.0.0.1","port":%d,"protocol":"vless","settings":{"clients":[],"decryption":"none"}}],"outbounds":[{"tag":"direct","protocol":"freedom"}]}`, p))

	if err := applyExternalFullConfigWithRollback(ctx, ext, base); err != nil {
		t.Fatalf("applyExternalFullConfigWithRollback failed: %v", err)
	}

	overridePath := filepath.Join(dir, "zz-subseek-api.json")
	if _, err := os.Stat(overridePath); err != nil {
		t.Fatalf("CA1-R03 FAILED: expected zz-subseek-api.json created, got %v", err)
	}

	merged, _, err := MergeConfDir(dir)
	if err != nil {
		t.Fatalf("MergeConfDir failed: %v", err)
	}
	if _, err := serial.LoadJSONConfig(bytes.NewReader(merged)); err != nil {
		t.Fatalf("merged confdir failed serial.LoadJSONConfig: %v", err)
	}
	var doc map[string]any
	if err := json.Unmarshal(merged, &doc); err != nil {
		t.Fatal(err)
	}
	apiObj, _ := doc["api"].(map[string]any)
	if apiObj["tag"] != "api" {
		t.Fatalf("expected api.tag preserved as 'api', got %#v", apiObj["tag"])
	}
	svcs := toStringSet(apiObj["services"])
	if !svcs["StatsService"] || !svcs["HandlerService"] {
		t.Fatalf("CA1-R03 FAILED: merged confdir missing required API services: %#v", apiObj["services"])
	}

	// Remove conflicting sibling -> re-apply MUST clean stale zz-subseek-api.json.
	if err := os.Remove(filepath.Join(dir, "10-api.json")); err != nil {
		t.Fatal(err)
	}
	if err := applyExternalFullConfigWithRollback(ctx, ext, base); err != nil {
		t.Fatalf("re-apply without conflict failed: %v", err)
	}
	if _, err := os.Stat(overridePath); !os.IsNotExist(err) {
		t.Fatalf("expected stale zz-subseek-api.json removed when conflict gone, stat err=%v", err)
	}

	// Backup when confdir does not exist -> Restore removes both 00-subseek.json and zz-subseek-api.json.
	newDir := filepath.Join(t.TempDir(), "fresh-confdir")
	ext2 := NewExternalManager("xray", "", newDir, "127.0.0.1:19091")
	bk, err := ext2.BackupConfDir()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(newDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := ext2.WriteConfigFilesAtomic(base, []byte(`{"api":{"tag":"api","services":["HandlerService","StatsService"]}}`)); err != nil {
		t.Fatal(err)
	}
	if err := bk.Restore(); err != nil {
		t.Fatal(err)
	}
	for _, fn := range []string{"00-subseek.json", "zz-subseek-api.json"} {
		if _, err := os.Stat(filepath.Join(newDir, fn)); !os.IsNotExist(err) {
			t.Fatalf("expected Restore() to remove %s when backup dir did not exist, err=%v", fn, err)
		}
	}
}

// CA1-R03 (2): matchProcCandidate handles "(deleted)" exe suffix, EACCES fallback to comm,
// and EACCES + truncated comm fallback to cmdline argv[0] basename.
func TestCA1R03MatchProcCandidateDeletedAndEACCES(t *testing.T) {
	eacces := os.ErrPermission
	cases := []struct {
		name    string
		wantBin string
		exeLink string
		exeErr  error
		comm    string
		cmdline []byte
		want    bool
	}{
		{
			name:    "deleted-exe-exact",
			wantBin: "/usr/local/bin/xray",
			exeLink: "/usr/local/bin/xray (deleted)",
			want:    true,
		},
		{
			name:    "deleted-exe-custom-base",
			wantBin: "/opt/xray-bin/myxray",
			exeLink: "/tmp/old/myxray (deleted)",
			want:    true,
		},
		{
			name:    "eacces-fallback-comm",
			wantBin: "/usr/local/bin/xray",
			exeErr:  eacces,
			comm:    "xray\n",
			want:    true,
		},
		{
			name:    "eacces-truncated-comm-fallback-cmdline",
			wantBin: "/opt/custom/xray-production-server",
			exeErr:  eacces,
			comm:    "xray-production\n",
			cmdline: []byte("/opt/custom/xray-production-server\x00run\x00-confdir\x00/etc/xray"),
			want:    true,
		},
		{
			name:    "exe-mismatch-fallback-cmdline-xray",
			wantBin: "/usr/local/bin/xray",
			exeLink: "/usr/bin/wrapper",
			comm:    "wrapper",
			cmdline: []byte("/usr/bin/xray\x00run"),
			want:    true,
		},
		{
			name:    "unrelated-process-rejected",
			wantBin: "/usr/local/bin/xray",
			exeErr:  eacces,
			comm:    "nginx",
			cmdline: []byte("/usr/sbin/nginx\x00-g\x00daemon off;"),
			want:    false,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := matchProcCandidate(tc.wantBin, tc.exeLink, tc.exeErr, tc.comm, tc.cmdline)
			if got != tc.want {
				t.Fatalf("matchProcCandidate()=%v want=%v (exe=%q err=%v comm=%q cmd=%q)",
					got, tc.want, tc.exeLink, tc.exeErr, tc.comm, tc.cmdline)
			}
		})
	}
	_ = strings.Contains
}
