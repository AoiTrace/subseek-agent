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

func TestPhase2CommandsAndLiteLandingCapabilities(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.ServerID = 99
	cfg.Role = protocol.RoleLiteLanding
	rt := newAgentRuntime(cfg)
	defer rt.close()

	caps := rt.capabilities()
	capSet := make(map[string]bool, len(caps))
	for _, c := range caps {
		capSet[c] = true
	}
	for _, want := range []string{"tunnel", "forward.uoa", "forward.proxy_protocol", "forward.toa", "linktest.hop_probe", "linktest.iperf3", "probe.netcheck"} {
		if !capSet[want] {
			t.Fatalf("missing capability %q in %v", want, caps)
		}
	}

	tunEnv, _ := protocol.NewEnvelope("t1", protocol.TypeTunnelSync, 99, 1, "", protocol.TunnelSyncPayload{Version: 1})
	trep, err := rt.handleCommand(context.Background(), tunEnv)
	if err != nil || trep == nil || trep.Type != protocol.TypeTunnelSyncResult {
		t.Fatalf("tunnel.sync failed: err=%v rep=%+v", err, trep)
	}
	tres, _ := protocol.DecodePayload[protocol.TunnelSyncResultPayload](*trep)
	if !tres.OK {
		t.Fatalf("expected empty tunnel.sync OK, got %+v", tres)
	}

	hpEnv, _ := protocol.NewEnvelope("h1", protocol.TypeForwardHopProbe, 99, 2, "", protocol.ForwardHopProbePayload{TaskID: "hp-1"})
	hrep, err := rt.handleCommand(context.Background(), hpEnv)
	if err != nil || hrep == nil || hrep.Type != protocol.TypeForwardHopProbeRes {
		t.Fatalf("forward.hop_probe failed: err=%v rep=%+v", err, hrep)
	}

	ipfEnv, _ := protocol.NewEnvelope("i1", protocol.TypeForwardIperf3, 99, 3, "", protocol.ForwardIperf3Payload{
		TaskID: "ipf-1", Action: "start_server", ListenPort: 0, TTLSec: 10, Token: "tok",
	})
	irep, err := rt.handleCommand(context.Background(), ipfEnv)
	if err != nil || irep == nil || irep.Type != protocol.TypeForwardIperf3Result {
		t.Fatalf("forward.iperf3 failed: err=%v rep=%+v", err, irep)
	}
	ires, _ := protocol.DecodePayload[protocol.ForwardIperf3ResultPayload](*irep)
	if !ires.OK || ires.ListenPort == 0 {
		t.Fatalf("expected iperf3 server started, got %+v", ires)
	}

	ncEnv, _ := protocol.NewEnvelope("n1", protocol.TypeProbeNetcheck, 99, 4, "", protocol.ProbeNetcheckPayload{TaskID: "nc-1"})
	nrep, err := rt.handleCommand(context.Background(), ncEnv)
	if err != nil || nrep == nil || nrep.Type != protocol.TypeProbeNetcheckResult {
		t.Fatalf("probe.netcheck failed: err=%v rep=%+v", err, nrep)
	}
}
