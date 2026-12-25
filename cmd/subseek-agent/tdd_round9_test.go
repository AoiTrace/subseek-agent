package main

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/AoiTrace/subseek-agent/internal/config"
	"github.com/AoiTrace/subseek-agent/internal/control"
	"github.com/AoiTrace/subseek-agent/internal/protocol"
	"github.com/AoiTrace/subseek-agent/internal/xray"
)

func testEmbeddedCfgJSON(t *testing.T) json.RawMessage {
	t.Helper()
	ln, err := netListenLocal()
	if err != nil {
		t.Fatal(err)
	}
	port := ln.port
	ln.close()
	return json.RawMessage(fmt.Sprintf(`{
		"log": {"loglevel": "none"},
		"inbounds": [{"tag": "s1", "listen": "127.0.0.1", "port": %d, "protocol": "socks", "settings": {"auth": "noauth"}}],
		"outbounds": [{"tag": "direct", "protocol": "freedom"}]
	}`, port))
}

func TestRuntimeDynamicAckDisablesAndReenablesXray(t *testing.T) {
	ctx := context.Background()
	cfg := config.DefaultConfig()
	cfg.ServerID = 42
	cfg.Role = protocol.RoleFull
	cfg.XrayMode = xray.ModeEmbedded
	cfg.MasterURL = "https://panel.example.com"
	cfg.Token = "tok"
	cfg.Secret = "sec"
	rt := newAgentRuntime(cfg)
	defer rt.close()

	cli, err := control.NewClient(control.ClientConfig{
		ServerID:        cfg.ServerID,
		Token:           cfg.Token,
		Secret:          cfg.Secret,
		Mode:            "ws",
		MasterURL:       cfg.MasterURL,
		XrayMode:        cfg.XrayMode,
		ConfigVersionFn: rt.xrayCtrl.ConfigVersion,
		ConfigHashFn:    rt.xrayCtrl.ConfigHash,
	})
	if err != nil {
		t.Fatal(err)
	}
	rt.client = cli

	// 1. Start embedded Xray at v3.
	raw := testEmbeddedCfgJSON(t)
	if res := rt.xrayCtrl.SyncConfig(ctx, protocol.XrayConfigSyncPayload{
		Mode:       "full",
		Version:    3,
		ConfigHash: "h3",
		FullConfig: raw,
	}); !res.OK {
		t.Fatalf("seed v3 failed: %+v", res)
	}
	rt.client.SetConfigVersion(3)

	// 2. Dynamic ack disables Xray.
	rt.applyDynamicAck(ctx, control.RegisterAckInfo{XrayMode: xray.ModeDisabled})
	if rt.xrayCtrl.Mode() != xray.ModeDisabled || rt.xrayCtrl.Embedded().IsRunning() {
		t.Fatalf("expected xray disabled and stopped, mode=%q running=%v", rt.xrayCtrl.Mode(), rt.xrayCtrl.Embedded().IsRunning())
	}
	if rt.client.ConfigVersion() != 0 {
		t.Fatalf("expected config version reset to 0 on disable, got %d", rt.client.ConfigVersion())
	}

	// 3. Re-enable via dynamic ack -> active mode restored, version stays 0 for full sync.
	rt.applyDynamicAck(ctx, control.RegisterAckInfo{Role: protocol.RoleFull, XrayMode: xray.ModeEmbedded})
	if rt.xrayCtrl.Mode() != xray.ModeEmbedded {
		t.Fatalf("expected xray mode re-enabled to embedded, got %q", rt.xrayCtrl.Mode())
	}
	if rt.client.ConfigVersion() != 0 {
		t.Fatalf("expected config version 0 after re-enable, got %d", rt.client.ConfigVersion())
	}
	if res := rt.xrayCtrl.SyncConfig(ctx, protocol.XrayConfigSyncPayload{
		Mode:       "full",
		Version:    3,
		ConfigHash: "h3",
		FullConfig: raw,
	}); !res.OK {
		t.Fatalf("resync v3 after re-enable failed: %+v", res)
	}
	rt.client.SetConfigVersion(3)

	// 4. Role change to monitor_only (even without explicit xray_mode) disables Xray.
	rt.applyDynamicAck(ctx, control.RegisterAckInfo{Role: protocol.RoleMonitorOnly})
	if rt.xrayCtrl.Mode() != xray.ModeDisabled || rt.xrayCtrl.Embedded().IsRunning() {
		t.Fatalf("expected monitor_only role update to disable xray, mode=%q running=%v", rt.xrayCtrl.Mode(), rt.xrayCtrl.Embedded().IsRunning())
	}
	if rt.role() != protocol.RoleMonitorOnly || rt.opsExec.Role != protocol.RoleMonitorOnly {
		t.Fatalf("expected role updated to monitor_only, rt=%q ops=%q", rt.role(), rt.opsExec.Role)
	}

	// 5. Contradictory ack (monitor_only + embedded) keeps Xray disabled.
	rt.applyDynamicAck(ctx, control.RegisterAckInfo{Role: protocol.RoleMonitorOnly, XrayMode: xray.ModeEmbedded})
	if rt.xrayCtrl.Mode() != xray.ModeDisabled {
		t.Fatalf("expected contradictory monitor_only+embedded ack to keep xray disabled, got %q", rt.xrayCtrl.Mode())
	}
}

func TestRunCheckConfigDisabledMode(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "agent.yaml")
	content := `
server_id: 99
token: tok-99
secret: sec-99
role: monitor_only
mode: ws
master_url: https://panel.example.com
xray_mode: disabled
`
	if err := os.WriteFile(cfgPath, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := run([]string{"-config", cfgPath, "-check-config"}); err != nil {
		t.Fatalf("check-config failed for disabled xray_mode: %v", err)
	}
}
