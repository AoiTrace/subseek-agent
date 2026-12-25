package main

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/AoiTrace/subseek-agent/internal/config"
	"github.com/AoiTrace/subseek-agent/internal/protocol"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/infra/conf/serial"
)

type localPort struct {
	ln   net.Listener
	port int
}

func netListenLocal() (*localPort, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	return &localPort{ln: ln, port: ln.Addr().(*net.TCPAddr).Port}, nil
}

func (p *localPort) close() { _ = p.ln.Close() }

func httpGetViaSOCKS5(socksAddr, targetHostPort string) (string, error) {
	dialer := &net.Dialer{Timeout: 3 * time.Second}
	tr := &http.Transport{
		DisableKeepAlives: true,
		DialContext: func(ctx context.Context, _, addr string) (net.Conn, error) {
			conn, err := dialer.DialContext(ctx, "tcp", socksAddr)
			if err != nil {
				return nil, err
			}
			_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
			if _, err := conn.Write([]byte{0x05, 0x01, 0x00}); err != nil {
				_ = conn.Close()
				return nil, err
			}
			var greet [2]byte
			if _, err := io.ReadFull(conn, greet[:]); err != nil || greet[0] != 0x05 || greet[1] != 0x00 {
				_ = conn.Close()
				return nil, fmt.Errorf("socks5 greeting failed: %v %x", err, greet)
			}
			host, portStr, err := net.SplitHostPort(addr)
			if err != nil {
				_ = conn.Close()
				return nil, err
			}
			var port int
			_, _ = fmt.Sscanf(portStr, "%d", &port)
			ip := net.ParseIP(host).To4()
			req := []byte{0x05, 0x01, 0x00, 0x01, ip[0], ip[1], ip[2], ip[3], byte(port >> 8), byte(port)}
			if _, err := conn.Write(req); err != nil {
				_ = conn.Close()
				return nil, err
			}
			var resp [10]byte
			if _, err := io.ReadFull(conn, resp[:]); err != nil || resp[1] != 0x00 {
				_ = conn.Close()
				return nil, fmt.Errorf("socks5 connect failed: err=%v rep=%x", err, resp[1])
			}
			return conn, nil
		},
	}
	cli := &http.Client{Transport: tr, Timeout: 3 * time.Second}
	resp, err := cli.Get("http://" + targetHostPort)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	return string(body), err
}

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
	if strings.Contains(ngRes.Error, "forbidden") {
		t.Fatalf("expected monitor_only to allow nginx.deploy past role guard, got %+v", ngRes)
	}

	rlDeniedEnv, _ := protocol.NewEnvelope("3a", protocol.TypeRateLimitPush, 12, 3, "", protocol.RateLimitPushPayload{
		Version: 7,
		Users:   []protocol.UserRateLimitPolicy{{Email: "u@test", SpeedLimitBPS: 10240}},
	})
	rlDeniedRep, err := rt.handleCommand(context.Background(), rlDeniedEnv)
	if err != nil || rlDeniedRep == nil {
		t.Fatalf("monitor_only ratelimit.push failed: %v", err)
	}
	rlDeniedAck, _ := protocol.DecodePayload[protocol.RateLimitAckPayload](*rlDeniedRep)
	if rlDeniedAck.OK || !strings.Contains(rlDeniedAck.Error, "forbidden") {
		t.Fatalf("expected monitor_only to reject ratelimit.push, got %+v", rlDeniedAck)
	}

	fullCfg := config.DefaultConfig()
	fullCfg.ServerID = 12
	fullCfg.Role = protocol.RoleFull
	fullRT := newAgentRuntime(fullCfg)
	defer fullRT.close()

	rlEnv, _ := protocol.NewEnvelope("3", protocol.TypeRateLimitPush, 12, 3, "", protocol.RateLimitPushPayload{
		Version: 7,
		Users:   []protocol.UserRateLimitPolicy{{Email: "u@test", SpeedLimitBPS: 10240}},
	})
	rlRep, err := fullRT.handleCommand(context.Background(), rlEnv)
	if err != nil || rlRep == nil {
		t.Fatalf("ratelimit.push failed: %v", err)
	}
	if fullRT.registry.EffectiveSpeedBPS("u@test") != 10240 {
		t.Fatal("expected rate limit applied")
	}
	rlAck, _ := protocol.DecodePayload[protocol.RateLimitAckPayload](*rlRep)
	if rlAck.Version != 7 {
		t.Fatalf("expected ratelimit.ack version=7, got %+v", rlAck)
	}

	// Check stats.report uses flat window_start/window_end/user_deltas/nic_delta.
	fullRT.registry.AddUp("u@test", 512)
	sr := fullRT.buildStatsReport()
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

func TestMergeStatsUserDeltasDualKeyAndCoalesce(t *testing.T) {
	regDeltas := []protocol.UserTrafficDelta{
		{Email: "alice@subseek", InboundTag: "vless-1x", UpBytes: 100, DownBytes: 400, PeakUpBPS: 100, PeakDownBPS: 400, ActiveConns: 1, OnlineIPs: []string{"1.1.1.1"}},
		{Email: "alice@subseek", InboundTag: "vmess-2x", UpBytes: 200, DownBytes: 800, PeakUpBPS: 200, PeakDownBPS: 800, ActiveConns: 1, OnlineIPs: []string{"2.2.2.2"}},
		{Email: "solo@subseek", InboundTag: "vless-1x", UpBytes: 50, DownBytes: 150, ActiveConns: 1},
	}
	xrayTraffic := map[string][2]int64{
		// Composite keys matching registry flows (higher byte count wins).
		"vless-1x::alice@subseek": {120, 450},
		"vmess-2x::alice@subseek": {250, 700},
		// Composite keys simulating two unlimited Vision splice inbounds (absent from registry).
		"vision-1x::bob@subseek": {1000, 5000},
		"vision-2x::bob@subseek": {2000, 9000},
		// Plain key with exactly ONE non-empty inboundTag subflow -> coalesced, no duplicate tagless entry.
		"solo@subseek": {80, 220},
		// Plain key with NO known inboundTag -> kept as empty InboundTag.
		"legacy@subseek": {10, 20},
	}
	xrayOnline := map[string][]string{
		"vision-1x::bob@subseek": {"3.3.3.3"},
		"solo@subseek":           {"4.4.4.4"},
		"idle@subseek":           {"5.5.5.5"},
	}

	got := mergeStatsUserDeltas(regDeltas, xrayTraffic, xrayOnline)
	byKey := make(map[userInboundKey]protocol.UserTrafficDelta, len(got))
	for _, d := range got {
		k := userInboundKey{email: d.Email, inboundTag: d.InboundTag}
		if _, dup := byKey[k]; dup {
			t.Fatalf("duplicate key %+v in %+v", k, got)
		}
		byKey[k] = d
	}

	if d := byKey[userInboundKey{"alice@subseek", "vless-1x"}]; d.UpBytes != 120 || d.DownBytes != 450 || d.PeakDownBPS != 400 || d.ActiveConns != 1 {
		t.Fatalf("unexpected alice vless-1x: %+v", d)
	}
	if d := byKey[userInboundKey{"alice@subseek", "vmess-2x"}]; d.UpBytes != 250 || d.DownBytes != 800 || d.PeakDownBPS != 800 || d.ActiveConns != 1 {
		t.Fatalf("unexpected alice vmess-2x: %+v", d)
	}
	if d := byKey[userInboundKey{"bob@subseek", "vision-1x"}]; d.UpBytes != 1000 || d.DownBytes != 5000 || len(d.OnlineIPs) != 1 || d.OnlineIPs[0] != "3.3.3.3" {
		t.Fatalf("unexpected bob vision-1x: %+v", d)
	}
	if d := byKey[userInboundKey{"bob@subseek", "vision-2x"}]; d.UpBytes != 2000 || d.DownBytes != 9000 {
		t.Fatalf("unexpected bob vision-2x: %+v", d)
	}
	if _, hasTagless := byKey[userInboundKey{"solo@subseek", ""}]; hasTagless {
		t.Fatalf("expected plain solo@subseek stats to coalesce into vless-1x, got %+v", got)
	}
	if d := byKey[userInboundKey{"solo@subseek", "vless-1x"}]; d.UpBytes != 80 || d.DownBytes != 220 || len(d.OnlineIPs) != 1 || d.OnlineIPs[0] != "4.4.4.4" {
		t.Fatalf("unexpected coalesced solo delta: %+v", d)
	}
	if d := byKey[userInboundKey{"legacy@subseek", ""}]; d.UpBytes != 10 || d.DownBytes != 20 {
		t.Fatalf("unexpected legacy delta: %+v", d)
	}
	if d := byKey[userInboundKey{"idle@subseek", ""}]; len(d.OnlineIPs) != 1 || d.OnlineIPs[0] != "5.5.5.5" {
		t.Fatalf("unexpected idle online delta: %+v", d)
	}
}

func TestBuildStatsReportMultiInboundCompositeEmbeddedXray(t *testing.T) {
	payload := strings.Repeat("DUALKEY-", 512)
	targetSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, payload)
	}))
	defer targetSrv.Close()

	var targetHostPort string
	targetHostPort = strings.TrimPrefix(targetSrv.URL, "http://")

	const aliceID = "11111111-2222-3333-4444-555555555555"
	cfg := config.DefaultConfig()
	cfg.ServerID = 77
	cfg.Role = protocol.RoleFull
	cfg.XrayMode = "embedded"
	rt := newAgentRuntime(cfg)
	defer rt.close()

	ln1, err := netListenLocal()
	if err != nil {
		t.Fatal(err)
	}
	p1 := ln1.port
	ln1.close()
	ln2, err := netListenLocal()
	if err != nil {
		t.Fatal(err)
	}
	p2 := ln2.port
	ln2.close()

	serverJSON := fmt.Sprintf(`{
		"log": {"loglevel": "none"},
		"stats": {},
		"policy": {
			"levels": {"0": {"statsUserUplink": true, "statsUserDownlink": true, "statsUserOnline": true}},
			"system": {"statsInboundUplink": true, "statsInboundDownlink": true}
		},
		"inbounds": [
			{
				"tag": "vless-1x",
				"listen": "127.0.0.1",
				"port": %d,
				"protocol": "vless",
				"settings": {
					"decryption": "none",
					"clients": [{"id": "%s", "email": "vless-1x::alice@subseek", "level": 0}]
				}
			},
			{
				"tag": "vless-2x",
				"listen": "127.0.0.1",
				"port": %d,
				"protocol": "vless",
				"settings": {
					"decryption": "none",
					"clients": [{"id": "%s", "email": "vless-2x::alice@subseek", "level": 0}]
				}
			}
		],
		"outbounds": [{"tag": "direct", "protocol": "freedom", "settings": {"finalRules": [{"action": "allow", "ip": ["127.0.0.1/32"]}]}}]
	}`, p1, aliceID, p2, aliceID)
	if err := rt.xrayCtrl.Embedded().StartJSON([]byte(serverJSON)); err != nil {
		t.Fatalf("StartJSON: %v", err)
	}

	sendViaInbound := func(vlessPort int) {
		t.Helper()
		sLn, err := netListenLocal()
		if err != nil {
			t.Fatal(err)
		}
		socksPort := sLn.port
		sLn.close()
		cliJSON := fmt.Sprintf(`{
			"log": {"loglevel": "none"},
			"inbounds": [{"tag": "s", "listen": "127.0.0.1", "port": %d, "protocol": "socks", "settings": {"auth": "noauth"}}],
			"outbounds": [{"tag": "o", "protocol": "vless", "settings": {"vnext": [{"address": "127.0.0.1", "port": %d, "users": [{"id": "%s", "encryption": "none"}]}]}}]
		}`, socksPort, vlessPort, aliceID)
		cc, err := serial.LoadJSONConfig(strings.NewReader(cliJSON))
		if err != nil {
			t.Fatal(err)
		}
		inst, err := core.New(cc)
		if err != nil {
			t.Fatal(err)
		}
		if err := inst.Start(); err != nil {
			t.Fatal(err)
		}
		defer inst.Close()

		got, err := httpGetViaSOCKS5(fmt.Sprintf("127.0.0.1:%d", socksPort), targetHostPort)
		if err != nil || got != payload {
			t.Fatalf("proxy via port %d failed: err=%v len=%d/%d", vlessPort, err, len(got), len(payload))
		}
	}

	sendViaInbound(p1)
	sendViaInbound(p2)

	sr := rt.buildStatsReport()
	var found1, found2 *protocol.UserTrafficDelta
	for i := range sr.UserDeltas {
		d := &sr.UserDeltas[i]
		if d.Email == "alice@subseek" && d.InboundTag == "vless-1x" {
			found1 = d
		}
		if d.Email == "alice@subseek" && d.InboundTag == "vless-2x" {
			found2 = d
		}
	}
	if found1 == nil || found2 == nil {
		t.Fatalf("expected both vless-1x and vless-2x deltas for alice@subseek, got %+v", sr.UserDeltas)
	}
	if found1.DownBytes < int64(len(payload)) || found2.DownBytes < int64(len(payload)) {
		t.Fatalf("expected full downlink bytes on both inbounds, got f1=%+v f2=%+v", found1, found2)
	}
}

func TestAgentLogsCapabilityAndCommand(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.ServerID = 55
	cfg.Role = protocol.RoleMonitorOnly
	rt := newAgentRuntime(cfg)
	defer rt.close()

	hasCap := false
	for _, c := range rt.capabilities() {
		if c == "agent.logs" {
			hasCap = true
			break
		}
	}
	if !hasCap {
		t.Fatalf("expected agent.logs in capabilities: %v", rt.capabilities())
	}

	rt.logBuf.AppendLine("2026/12/24 15:10:00 subseek-agent: [INFO] startup ok")
	rt.logBuf.AppendLine("2026/12/24 15:10:01 subseek-agent: [ERROR] ws reconnect failed")

	env, _ := protocol.NewEnvelope("l1", protocol.TypeAgentLogs, 55, 1, "", protocol.AgentLogsPayload{Lines: 10, Level: "error", Query: "reconnect"})
	rep, err := rt.handleCommand(context.Background(), env)
	if err != nil || rep == nil || rep.Type != protocol.TypeAgentLogsResult {
		t.Fatalf("agent.logs failed: err=%v rep=%+v", err, rep)
	}
	res, err := protocol.DecodePayload[protocol.AgentLogsResultPayload](*rep)
	if err != nil || !res.OK || len(res.Lines) != 1 || res.Lines[0].Level != "ERROR" {
		t.Fatalf("unexpected agent.logs_result: %+v err=%v", res, err)
	}

	// Verify optional LogFile tail takes effect when configured.
	logPath := filepath.Join(t.TempDir(), "custom.log")
	if err := os.WriteFile(logPath, []byte("2026-12-24T15:20:00Z [WARN] from-file\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg.LogFile = logPath
	envFile, _ := protocol.NewEnvelope("l2", protocol.TypeAgentLogs, 55, 2, "", protocol.AgentLogsPayload{Lines: 10, Level: "warn"})
	repFile, err := rt.handleCommand(context.Background(), envFile)
	if err != nil || repFile == nil {
		t.Fatalf("agent.logs (file) failed: %v", err)
	}
	resFile, _ := protocol.DecodePayload[protocol.AgentLogsResultPayload](*repFile)
	if !resFile.OK || len(resFile.Lines) != 1 || !strings.Contains(resFile.Lines[0].Msg, "from-file") {
		t.Fatalf("unexpected file log result: %+v", resFile)
	}
}
