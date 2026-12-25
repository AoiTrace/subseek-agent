package main

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/AoiTrace/subseek-agent/internal/protocol"
	"github.com/AoiTrace/subseek-agent/internal/config"
)

func TestNginxDeployStringSiteIDEndToEnd(t *testing.T) {
	for _, role := range []string{protocol.RoleFull, protocol.RoleMonitorOnly} {
		t.Run(role, func(t *testing.T) {
			dir := t.TempDir()
			cfg := config.DefaultConfig()
			cfg.ServerID = 21
			cfg.Role = role
			cfg.XrayMode = "disabled"
			cfg.NginxConfDir = filepath.Join(dir, "conf.d")
			cfg.NginxCertDir = filepath.Join(dir, "ssl")
			if err := os.MkdirAll(cfg.NginxConfDir, 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.MkdirAll(cfg.NginxCertDir, 0o755); err != nil {
				t.Fatal(err)
			}
			rt := newAgentRuntime(cfg)
			defer rt.close()
			rt.nginxDep.RunCmd = func(context.Context, string, ...string) ([]byte, error) {
				return []byte("syntax ok"), nil
			}

			env := protocol.Envelope{
				ID:       "ng-str-1",
				Type:     protocol.TypeNginxDeploy,
				ServerID: 21,
				Payload:  json.RawMessage(`{"site_id":"selfsteal-vless1","domain":"self.example.com","config_content":"server { server_name self.example.com; }","reload":true}`),
			}
			rep, err := rt.handleCommand(context.Background(), env)
			if err != nil || rep == nil {
				t.Fatalf("handleCommand(nginx.deploy) failed: err=%v rep=%+v", err, rep)
			}
			if rep.Type != protocol.TypeNginxDeployResult {
				t.Fatalf("reply type = %q, want %q", rep.Type, protocol.TypeNginxDeployResult)
			}
			var raw map[string]any
			if err := json.Unmarshal(rep.Payload, &raw); err != nil {
				t.Fatalf("unmarshal reply payload: %v", err)
			}
			if okVal, _ := raw["ok"].(bool); !okVal {
				t.Fatalf("expected ok=true for role=%s, got payload=%s", role, rep.Payload)
			}
			if gotID, _ := raw["site_id"].(string); gotID != "selfsteal-vless1" {
				t.Fatalf("expected string site_id=%q, got payload=%s", "selfsteal-vless1", rep.Payload)
			}
			confPath := filepath.Join(cfg.NginxConfDir, "subseek-self.example.com.conf")
			data, err := os.ReadFile(confPath)
			if err != nil || !strings.Contains(string(data), "self.example.com") {
				t.Fatalf("expected conf written to %s, err=%v data=%q", confPath, err, string(data))
			}
		})
	}
}

func TestRuntimeThreeRoleMatrixCapabilitiesAndCommands(t *testing.T) {
	hasCap := func(caps []string, want string) bool {
		for _, c := range caps {
			if c == want {
				return true
			}
		}
		return false
	}
	assertForbiddenReply := func(t *testing.T, rt *agentRuntime, msgType, wantReplyType string, payload any) {
		t.Helper()
		env, err := protocol.NewEnvelope("cmd-"+msgType, msgType, rt.serverID(), 1, "", payload)
		if err != nil {
			t.Fatal(err)
		}
		rep, err := rt.handleCommand(context.Background(), env)
		if err != nil || rep == nil {
			t.Fatalf("role=%s type=%s: expected structured reply, got err=%v rep=%+v", rt.role(), msgType, err, rep)
		}
		if rep.Type != wantReplyType {
			t.Fatalf("role=%s type=%s: reply type=%q want=%q", rt.role(), msgType, rep.Type, wantReplyType)
		}
		var raw map[string]any
		if err := json.Unmarshal(rep.Payload, &raw); err != nil {
			t.Fatalf("unmarshal reply payload: %v", err)
		}
		if okVal, hasOK := raw["ok"].(bool); hasOK && okVal {
			t.Fatalf("role=%s type=%s: expected ok=false, got %s", rt.role(), msgType, rep.Payload)
		}
		if errStr, _ := raw["error"].(string); !strings.Contains(errStr, "forbidden") {
			t.Fatalf("role=%s type=%s: expected forbidden error, got %s", rt.role(), msgType, rep.Payload)
		}
	}

	// 1. RoleFull capabilities.
	fullCfg := config.DefaultConfig()
	fullCfg.ServerID = 1
	fullCfg.Role = protocol.RoleFull
	fullCfg.XrayMode = "disabled"
	fullRT := newAgentRuntime(fullCfg)
	defer fullRT.close()
	fullCaps := fullRT.capabilities()
	for _, want := range []string{"xray.embedded", "ratelimit.vision", "nginx.deploy", "forward", "tunnel", "linktest.iperf3", "agent.logs"} {
		if !hasCap(fullCaps, want) {
			t.Errorf("full missing capability %q in %v", want, fullCaps)
		}
	}

	// 2. RoleMonitorOnly capabilities and command enforcement.
	monCfg := config.DefaultConfig()
	monCfg.ServerID = 2
	monCfg.Role = protocol.RoleMonitorOnly
	monCfg.XrayMode = "disabled"
	monRT := newAgentRuntime(monCfg)
	defer monRT.close()
	monCaps := monRT.capabilities()
	if !hasCap(monCaps, "nginx.deploy") || !hasCap(monCaps, "agent.logs") {
		t.Fatalf("monitor_only missing nginx.deploy/agent.logs in %v", monCaps)
	}
	for _, forbid := range []string{"xray.embedded", "xray.external", "xray.switch", "ratelimit.vision", "forward", "tunnel", "linktest.iperf3"} {
		if hasCap(monCaps, forbid) {
			t.Errorf("monitor_only should omit capability %q in %v", forbid, monCaps)
		}
	}
	assertForbiddenReply(t, monRT, protocol.TypeXrayModeSwitch, protocol.TypeXrayModeSwitchResult, protocol.XrayModeSwitchPayload{TargetMode: "embedded"})
	assertForbiddenReply(t, monRT, protocol.TypeXrayConfigSync, protocol.TypeXrayConfigSyncResult, protocol.XrayConfigSyncPayload{Mode: "full"})
	assertForbiddenReply(t, monRT, protocol.TypeXrayInboundsScan, protocol.TypeXrayInboundsScanRes, protocol.XrayInboundsScanPayload{})
	assertForbiddenReply(t, monRT, protocol.TypeRateLimitPush, protocol.TypeRateLimitAck, protocol.RateLimitPushPayload{Version: 1})
	assertForbiddenReply(t, monRT, protocol.TypeForwardSync, protocol.TypeForwardSyncResult, protocol.ForwardSyncPayload{Version: 1})
	assertForbiddenReply(t, monRT, protocol.TypeTunnelSync, protocol.TypeTunnelSyncResult, protocol.TunnelSyncPayload{Version: 1})
	assertForbiddenReply(t, monRT, protocol.TypeForwardIperf3, protocol.TypeForwardIperf3Result, protocol.ForwardIperf3Payload{TaskID: "t1", Action: "start_server"})

	// 3. RoleLiteLanding capabilities and command enforcement.
	liteCfg := config.DefaultConfig()
	liteCfg.ServerID = 3
	liteCfg.Role = protocol.RoleLiteLanding
	liteCfg.XrayMode = "disabled"
	liteRT := newAgentRuntime(liteCfg)
	defer liteRT.close()
	liteCaps := liteRT.capabilities()
	for _, want := range []string{"forward", "tunnel", "linktest.iperf3", "agent.logs"} {
		if !hasCap(liteCaps, want) {
			t.Errorf("lite_landing missing capability %q in %v", want, liteCaps)
		}
	}
	for _, forbid := range []string{"nginx.deploy", "xray.embedded", "xray.external", "xray.switch", "ratelimit.vision"} {
		if hasCap(liteCaps, forbid) {
			t.Errorf("lite_landing should omit capability %q in %v", forbid, liteCaps)
		}
	}
	assertForbiddenReply(t, liteRT, protocol.TypeXrayModeSwitch, protocol.TypeXrayModeSwitchResult, protocol.XrayModeSwitchPayload{TargetMode: "embedded"})
	assertForbiddenReply(t, liteRT, protocol.TypeXrayConfigSync, protocol.TypeXrayConfigSyncResult, protocol.XrayConfigSyncPayload{Mode: "full"})
	assertForbiddenReply(t, liteRT, protocol.TypeXrayInboundsScan, protocol.TypeXrayInboundsScanRes, protocol.XrayInboundsScanPayload{})
	assertForbiddenReply(t, liteRT, protocol.TypeRateLimitPush, protocol.TypeRateLimitAck, protocol.RateLimitPushPayload{Version: 1})
	assertForbiddenReply(t, liteRT, protocol.TypeNginxDeploy, protocol.TypeNginxDeployResult, protocol.NginxDeployPayload{Domain: "a.example.com"})
}
