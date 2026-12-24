package main

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/AoiTrace/subseek-agent/internal/config"
	"github.com/AoiTrace/subseek-agent/internal/protocol"
)

func TestRunVersion(t *testing.T) {
	if err := run([]string{"version"}); err != nil {
		t.Fatalf("run(version) unexpected error: %v", err)
	}
}

func TestRunCheckConfig(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "agent.yaml")
	cfg := `
server_id: s-1
token: tok-1
secret: sec-1
role: full
mode: ws
master_url: https://panel.example.com
agent_domain: agent.example.com
xray_mode: embedded
`
	if err := os.WriteFile(cfgPath, []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := run([]string{"-config", cfgPath, "-check-config"}); err != nil {
		t.Fatalf("check-config failed: %v", err)
	}
}

func TestRuntimeRoleGuardAndRateLimitDispatch(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.ServerID = "s-1"
	cfg.Role = protocol.RoleMonitorOnly
	rt := newAgentRuntime(cfg)
	defer rt.close()

	// monitor_only must reject xray.mode.switch and nginx.deploy.
	swEnv, _ := protocol.NewEnvelope("1", protocol.TypeXrayModeSwitch, "s-1", 1, "", protocol.XrayModeSwitchPayload{TargetMode: "embedded"})
	rep, err := rt.handleCommand(context.Background(), swEnv)
	if err != nil || rep == nil {
		t.Fatalf("expected reply envelope, got err=%v", err)
	}
	swRes, _ := protocol.DecodePayload[protocol.XrayModeSwitchResultPayload](*rep)
	if swRes.OK {
		t.Fatal("expected monitor_only to reject xray.mode.switch")
	}

	ngEnv, _ := protocol.NewEnvelope("2", protocol.TypeNginxDeploy, "s-1", 2, "", protocol.NginxDeployPayload{Domain: "a.com"})
	nrep, _ := rt.handleCommand(context.Background(), ngEnv)
	ngRes, _ := protocol.DecodePayload[protocol.NginxDeployResultPayload](*nrep)
	if ngRes.OK {
		t.Fatal("expected monitor_only to reject nginx.deploy")
	}

	// ratelimit.push works cleanly.
	rlEnv, _ := protocol.NewEnvelope("3", protocol.TypeRateLimitPush, "s-1", 3, "", protocol.RateLimitPushPayload{
		Policies: []protocol.UserRateLimitPolicy{{Email: "u@test", SpeedLimitBPS: 10240}},
	})
	rlRep, err := rt.handleCommand(context.Background(), rlEnv)
	if err != nil || rlRep == nil {
		t.Fatalf("ratelimit.push failed: %v", err)
	}
	if rt.registry.EffectiveSpeedBPS("u@test") != 10240 {
		t.Fatal("expected rate limit applied")
	}
}
