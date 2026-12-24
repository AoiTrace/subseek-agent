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
server_id: 12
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

func TestRuntimeRoleGuardRateLimitAndStatsContract(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.ServerID = 12
	cfg.Role = protocol.RoleMonitorOnly
	rt := newAgentRuntime(cfg)
	defer rt.close()

	swEnv, _ := protocol.NewEnvelope("1", protocol.TypeXrayModeSwitch, 12, 1, "", protocol.XrayModeSwitchPayload{TargetMode: "embedded"})
	rep, err := rt.handleCommand(context.Background(), swEnv)
	if err != nil || rep == nil || rep.ServerID != 12 {
		t.Fatalf("expected reply envelope with server_id=12, got err=%v rep=%+v", err, rep)
	}
	swRes, _ := protocol.DecodePayload[protocol.XrayModeSwitchResultPayload](*rep)
	if swRes.OK {
		t.Fatal("expected monitor_only to reject xray.mode.switch")
	}

	ngEnv, _ := protocol.NewEnvelope("2", protocol.TypeNginxDeploy, 12, 2, "", protocol.NginxDeployPayload{Domain: "a.com"})
	nrep, _ := rt.handleCommand(context.Background(), ngEnv)
	ngRes, _ := protocol.DecodePayload[protocol.NginxDeployResultPayload](*nrep)
	if ngRes.OK {
		t.Fatal("expected monitor_only to reject nginx.deploy")
	}

	rlEnv, _ := protocol.NewEnvelope("3", protocol.TypeRateLimitPush, 12, 3, "", protocol.RateLimitPushPayload{
		Version: 7,
		Users:   []protocol.UserRateLimitPolicy{{Email: "u@test", SpeedLimitBPS: 10240}},
	})
	rlRep, err := rt.handleCommand(context.Background(), rlEnv)
	if err != nil || rlRep == nil {
		t.Fatalf("ratelimit.push failed: %v", err)
	}
	if rt.registry.EffectiveSpeedBPS("u@test") != 10240 {
		t.Fatal("expected rate limit applied")
	}
	rlAck, _ := protocol.DecodePayload[protocol.RateLimitAckPayload](*rlRep)
	if rlAck.Version != 7 {
		t.Fatalf("expected ratelimit.ack version=7, got %+v", rlAck)
	}

	// Check stats.report uses flat window_start/window_end/user_deltas/nic_delta.
	rt.registry.AddUp("u@test", 512)
	sr := rt.buildStatsReport()
	if sr.WindowEnd < sr.WindowStart || len(sr.UserDeltas) != 1 || sr.UserDeltas[0].UpBytes != 512 {
		t.Fatalf("unexpected stats report: %+v", sr)
	}
}
