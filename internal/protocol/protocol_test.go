package protocol

import (
	"encoding/json"
	"net/http"
	"sync"
	"testing"
	"time"
)

func TestMasterWireFormatRoundTrip(t *testing.T) {
	// 1. Envelope with int64 server_id.
	var env Envelope
	if err := json.Unmarshal([]byte(`{"id":"e1","type":"ratelimit.push","seq":7,"timestamp":1700000000,"server_id":12,"payload":{"version":9,"users":[{"email":"a@x","speed_limit_bps":65536,"device_limit":2,"online_ip_limit":1,"ip_exceed_action":"kick_oldest","temp_until_unix":1700000999}],"remove_emails":["old@x"]}}`), &env); err != nil {
		t.Fatalf("unmarshal envelope: %v", err)
	}
	if env.ServerID != 12 {
		t.Fatalf("server_id got %d want 12", env.ServerID)
	}
	rl, err := DecodePayload[RateLimitPushPayload](env)
	if err != nil || rl.Version != 9 || len(rl.EffectiveUsers()) != 1 || len(rl.EffectiveRemove()) != 1 {
		t.Fatalf("unexpected ratelimit.push: %+v err=%v", rl, err)
	}

	// 2. agent.register_ack.
	var ack AgentRegisterAckPayload
	if err := json.Unmarshal([]byte(`{"server_id":42,"role":"full","comm_mode":"ws","xray_mode":"embedded","agent_domain":"ag.ex.com","backup_master_urls":["https://b1"],"config_version":5,"heartbeat_interval_sec":10,"stats_interval_sec":20,"pull_interval_sec":30,"traffic_limit_bytes":1000,"need_config_sync":true}`), &ack); err != nil {
		t.Fatal(err)
	}
	if ack.ServerID != 42 || ack.HeartbeatIntervalSec != 10 || !ack.NeedConfigSync || len(ack.BackupMasterURLs) != 1 {
		t.Fatalf("unexpected register_ack: %+v", ack)
	}

	// 3. Flat agent.heartbeat JSON tags.
	hbBytes, _ := json.Marshal(AgentHeartbeatPayload{
		UptimeSec: 120, CPUPct: 12.5, MemUsed: 100, MemTotal: 200, DiskUsed: 300, DiskTotal: 400,
		Load1: 0.5, NICRxBytes: 10, NICTxBytes: 20, XrayRunning: true, XrayMode: "embedded",
		ConfigVersion: 5, ActiveConns: 3, OnlineUsers: 2,
	})
	var hbMap map[string]any
	_ = json.Unmarshal(hbBytes, &hbMap)
	for _, k := range []string{"uptime_sec", "cpu_pct", "mem_used", "mem_total", "disk_used", "disk_total", "load1", "nic_rx_bytes", "nic_tx_bytes", "xray_running", "xray_mode", "config_version", "active_conns", "online_users"} {
		if _, ok := hbMap[k]; !ok {
			t.Fatalf("heartbeat missing flat key %q: %s", k, hbBytes)
		}
	}

	// 4. stats.report schema (online_ips is []string, inbound_tag, inbound_deltas, nic_delta).
	stBytes, _ := json.Marshal(StatsReportPayload{
		WindowStart: 100, WindowEnd: 115,
		UserDeltas:    []UserTrafficDelta{{Email: "u1", InboundTag: "vless-1x", UpBytes: 1, DownBytes: 2, PeakUpBPS: 3, PeakDownBPS: 4, ActiveConns: 1, OnlineIPs: []string{"1.2.3.4"}}},
		InboundDeltas: []InboundTrafficDelta{{Tag: "vless-in", UpBytes: 10, DownBytes: 20}},
		NICDelta:      NICDelta{Rx: 100, Tx: 200},
	})
	var stMap map[string]any
	_ = json.Unmarshal(stBytes, &stMap)
	if _, ok := stMap["user_deltas"]; !ok {
		t.Fatalf("stats.report missing user_deltas: %s", stBytes)
	}
	udList, _ := stMap["user_deltas"].([]any)
	if len(udList) != 1 {
		t.Fatalf("expected 1 user_delta: %s", stBytes)
	}
	if ud0, _ := udList[0].(map[string]any); ud0["inbound_tag"] != "vless-1x" {
		t.Fatalf("expected inbound_tag=vless-1x in user_deltas: %s", stBytes)
	}
	if _, ok := stMap["inbound_deltas"]; !ok {
		t.Fatalf("stats.report missing inbound_deltas: %s", stBytes)
	}
	if _, ok := stMap["nic_delta"]; !ok {
		t.Fatalf("stats.report missing nic_delta: %s", stBytes)
	}

	// 4b. agent.logs / agent.logs_result schema.
	logReqBytes, _ := json.Marshal(AgentLogsPayload{Lines: 50, Level: "ERROR", Query: "dial"})
	var logReq AgentLogsPayload
	if err := json.Unmarshal(logReqBytes, &logReq); err != nil || logReq.Lines != 50 || logReq.Level != "ERROR" || logReq.Query != "dial" {
		t.Fatalf("unexpected agent.logs payload round-trip: %+v err=%v", logReq, err)
	}
	logResBytes, _ := json.Marshal(AgentLogsResultPayload{
		OK:       true,
		Lines:    []AgentLogEntry{{Time: "2026-12-24T15:00:00Z", Level: "INFO", Source: "agent", Msg: "ok"}},
		RawLines: []string{"2026-12-24T15:00:00Z [INFO] ok"},
	})
	var logRes AgentLogsResultPayload
	if err := json.Unmarshal(logResBytes, &logRes); err != nil || !logRes.OK || len(logRes.Lines) != 1 || logRes.Lines[0].Source != "agent" {
		t.Fatalf("unexpected agent.logs_result round-trip: %+v err=%v", logRes, err)
	}

	// 5. xray.mode.switch (merge_confdir, geodata_urls).
	var sw XrayModeSwitchPayload
	if err := json.Unmarshal([]byte(`{"target_mode":"embedded","merge_confdir":true,"ensure_geodata":true,"geodata_urls":{"geoip":"https://a/geoip.dat","geosite":"https://a/geosite.dat"}}`), &sw); err != nil {
		t.Fatal(err)
	}
	if !sw.MergeConfDir || sw.EffectiveGeoIPURL() != "https://a/geoip.dat" || sw.EffectiveGeoSiteURL() != "https://a/geosite.dat" {
		t.Fatalf("unexpected mode switch payload: %+v", sw)
	}

	// 6. xray.config.sync (string and int version, full_config, nested delta with inbound_tag).
	var syncInt, syncStr XrayConfigSyncPayload
	if err := json.Unmarshal([]byte(`{"mode":"full","version":12,"full_config":{"inbounds":[]}}`), &syncInt); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal([]byte(`{"mode":"delta","version":"13","delta":{"upsert_users":[{"inbound_tag":"vless-in","email":"u@x","protocol":"vless","account":{"id":"1"}}],"remove_inbound_tags":["old"]}}`), &syncStr); err != nil {
		t.Fatal(err)
	}
	if syncInt.Version != 12 || syncStr.Version != 13 || syncStr.Delta == nil || syncStr.Delta.UpsertUsers[0].EffectiveTag() != "vless-in" {
		t.Fatalf("unexpected config sync payloads: int=%+v str=%+v", syncInt, syncStr)
	}

	// 7. ops.exec (op, params) & forward.sync (proxy_protocol bool true/false & string "v1", port_end).
	var op OpsExecPayload
	if err := json.Unmarshal([]byte(`{"task_id":"t1","op":"geodata.update","params":{"geoip_url":"https://x"}}`), &op); err != nil {
		t.Fatal(err)
	}
	if op.EffectiveOp() != "geodata.update" || op.EffectiveParams()["geoip_url"] != "https://x" {
		t.Fatalf("unexpected ops.exec: %+v", op)
	}

	var fwd ForwardSyncPayload
	if err := json.Unmarshal([]byte(`{"version":4,"preferred_engine":"relay","rules":[{"id":"r1","protocol":"tcp","listen_port":1000,"port_end":1005,"target_host":"127.0.0.1","target_port":2000,"proxy_protocol":true,"enabled":true},{"id":"r2","protocol":"tcp","listen_port":1010,"target_host":"127.0.0.1","target_port":2010,"proxy_protocol":false,"enabled":true},{"id":"r3","protocol":"tcp","listen_port":1020,"target_host":"127.0.0.1","target_port":2020,"proxy_protocol":"v1","enabled":true}]}`), &fwd); err != nil {
		t.Fatalf("forward.sync unmarshal failed: %v", err)
	}
	if fwd.Version != 4 || fwd.EffectiveEngine() != "relay" || fwd.Rules[0].EffectiveListenPortEnd() != 1005 || fwd.Rules[0].ProxyProtocol != "v2" || fwd.Rules[1].ProxyProtocol != "" || fwd.Rules[2].ProxyProtocol != "v1" {
		t.Fatalf("unexpected forward.sync: %+v", fwd)
	}
}

func TestHMACSignVerifyAndReplayProtection(t *testing.T) {
	now := time.Unix(1700000000, 0).UTC()
	body := []byte(`{"hello":"subseek"}`)
	cache := NewNonceCache(10 * time.Minute)

	hdr, err := SignRequest("super-secret", "tok-1", http.MethodPost, "/api/agent/heartbeat", body, now, "nonce-abc")
	if err != nil {
		t.Fatalf("SignRequest: %v", err)
	}
	if err := VerifyRequest("super-secret", hdr, http.MethodPost, "/api/agent/heartbeat", body, now.Add(10*time.Second), cache); err != nil {
		t.Fatalf("VerifyRequest valid failed: %v", err)
	}
	if err := VerifyRequest("super-secret", hdr, http.MethodPost, "/api/agent/heartbeat", body, now.Add(10*time.Second), cache); err != ErrReplayNonce {
		t.Fatalf("expected ErrReplayNonce, got %v", err)
	}
	if err := VerifyRequest("super-secret", hdr, http.MethodPost, "/api/agent/heartbeat", []byte(`{"hello":"tampered"}`), now, nil); err != ErrInvalidSignature {
		t.Fatalf("expected ErrInvalidSignature for body tamper, got %v", err)
	}
	if err := VerifyRequest("super-secret", hdr, http.MethodPost, "/api/agent/other", body, now, nil); err != ErrInvalidSignature {
		t.Fatalf("expected ErrInvalidSignature for path tamper, got %v", err)
	}
	if err := VerifyRequest("super-secret", hdr, http.MethodPost, "/api/agent/heartbeat", body, now.Add(301*time.Second), nil); err != ErrTimestampSkew {
		t.Fatalf("expected ErrTimestampSkew, got %v", err)
	}
	if err := VerifyRequest("super-secret", http.Header{}, http.MethodPost, "/api/agent/heartbeat", body, now, nil); err != ErrMissingAuthHeader {
		t.Fatalf("expected ErrMissingAuthHeader, got %v", err)
	}
}

func TestNonceCacheConcurrent(t *testing.T) {
	cache := NewNonceCache(time.Minute)
	now := time.Now()
	var wg sync.WaitGroup
	replays := make(chan bool, 20)
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			replays <- cache.SeenOrAdd("same-nonce", now)
		}()
	}
	wg.Wait()
	close(replays)
	firstCount := 0
	for seen := range replays {
		if !seen {
			firstCount++
		}
	}
	if firstCount != 1 {
		t.Fatalf("expected exactly 1 first acceptance, got %d", firstCount)
	}
}

func TestRoleHelpers(t *testing.T) {
	if !AllowsXray(RoleFull) || AllowsXray(RoleMonitorOnly) || AllowsXray(RoleLiteLanding) {
		t.Fatalf("unexpected AllowsXray behavior")
	}
	if MaxProbeConcurrency(RoleFull) != 16 || MaxProbeConcurrency(RoleLiteLanding) != 4 {
		t.Fatalf("unexpected MaxProbeConcurrency behavior")
	}
}
