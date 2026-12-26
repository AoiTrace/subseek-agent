package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/AoiTrace/subseek-agent/internal/config"
	"github.com/AoiTrace/subseek-agent/internal/control"
	"github.com/AoiTrace/subseek-agent/internal/protocol"
	wproto "github.com/AoiTrace/subseek-agent/internal/protocol"
)

// CA1-S01: Under backpressure (e.g. pendingBytes=472B < maxPendingBytes=512B),
// 1 forward rule sampled across 15 cycles MUST aggregate in-place inside the single
// TelemetryCheckpoint.StagedReport slot (len(ForwardDeltas)==1, NOT 15!) and conserve 100% bytes.
func TestCA1S01BackpressureSingleStagedReportNoSliceBloat(t *testing.T) {
	dir := t.TempDir()
	qPath := filepath.Join(dir, "checkpoint.json")
	cfg := config.DefaultConfig()
	cfg.Role = protocol.RoleFull
	cfg.XrayMode = "embedded"
	cfg.StatsQueuePath = qPath
	rt := newAgentRuntime(cfg)
	defer rt.close()

	cli, err := control.NewClient(control.ClientConfig{
		ServerID:             1,
		Token:                "t",
		Secret:               "s",
		Mode:                 "ws",
		MasterURL:            "http://127.0.0.1:1",
		StatsQueuePath:       qPath,
		MaxPendingStats:      10,
		MaxPendingStatsBytes: 512,
		MaxSingleReportBytes: 512,
	})
	if err != nil {
		t.Fatal(err)
	}
	rt.client = cli

	// Fill pendingItems close to budget (e.g. ~420-472B < 512B) with a frozen item.
	pad := "padding-user-email-for-tight-budget@subseek.example"
	var seededReportID string
	for i := 0; i < 4; i++ {
		rt.registry.AddUpForInbound(pad, "vless-1x", 10)
		_ = rt.collectAndEnqueueStatsWithClient(cli)
	}
	// Manually seed a single frozen item occupying ~472B if queue is smaller.
	raw0, err := os.ReadFile(qPath)
	if err != nil {
		t.Fatal(err)
	}
	var ck0 control.TelemetryCheckpoint
	if err := json.Unmarshal(raw0, &ck0); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Unix()
	ck0.Items = []control.QueuedStatsItem{{
		Frozen:   true,
		EverSent: true,
		Report: &protocol.StatsReportPayload{
			ReportID:    "frozen-filler-1",
			WindowStart: now - 10,
			WindowEnd:   now,
			UserDeltas: []protocol.UserTrafficDelta{{
				Email:      "aaaaaaaaaaaaaaaaaaaaaaaaaaaa@subseek.example",
				InboundTag: "vless-in-aaaaaaaaaaaaaaaaaaaaaaaaa",
				UpBytes:    1,
				OnlineIPs:  []string{"192.0.2.1", "192.0.2.2", "192.0.2.3", "192.0.2.4", "192.0.2.5", "192.0.2.6", "192.0.2.7", "192.0.2.8", "192.0.2.9", "192.0.2.10"},
			}},
		},
	}}
	ck0.StagedReport = nil
	seededReportID = "frozen-filler-1"
	b0, _ := json.Marshal(ck0)
	if err := os.WriteFile(qPath, b0, 0o600); err != nil {
		t.Fatal(err)
	}
	cli, err = control.NewClient(control.ClientConfig{
		ServerID:             1,
		Token:                "t",
		Secret:               "s",
		Mode:                 "ws",
		MasterURL:            "http://127.0.0.1:1",
		StatsQueuePath:       qPath,
		MaxPendingStats:      1,
		MaxPendingStatsBytes: 768,
		MaxSingleReportBytes: 768,
	})
	if err != nil {
		t.Fatal(err)
	}
	rt.client = cli

	// Ensure filler sits below 512B so HasStatsCapacity would have returned true in Round-1!
	if pb := cli.PendingStatsBytes(); pb >= 512 || pb < 380 {
		t.Fatalf("test setup invariant: expected 380 <= pendingBytes < 512, got %d", pb)
	}

	// Start a tiny relay rule and push 15 cycles of traffic under backpressure.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, aerr := ln.Accept()
			if aerr != nil {
				return
			}
			go func(cc net.Conn) {
				defer cc.Close()
				buf := make([]byte, 128)
				_, _ = cc.Read(buf)
			}(c)
		}
	}()
	echoPort := ln.Addr().(*net.TCPAddr).Port

	freeLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	relayPort := freeLn.Addr().(*net.TCPAddr).Port
	_ = freeLn.Close()

	res := rt.fwdMgr.Sync(context.Background(), protocol.ForwardSyncPayload{
		PreferredEngine: "relay",
		Rules: []protocol.ForwardRule{{
			ID:         "fwd-bloat-check",
			Revision:   1,
			Protocol:   "tcp",
			ListenAddr: "127.0.0.1",
			ListenPort: relayPort,
			TargetHost: "127.0.0.1",
			TargetPort: echoPort,
			Enabled:    true,
		}},
	})
	if !res.OK {
		t.Fatalf("forward sync failed: %+v", res)
	}

	const cycles = 15
	const bytesPerCycle = 10
	for i := 0; i < cycles; i++ {
		c, derr := net.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", relayPort))
		if derr != nil {
			t.Fatalf("cycle %d dial failed: %v", i, derr)
		}
		_, _ = c.Write([]byte("0123456789"))
		_ = c.Close()
		// Deterministically wait for the relay goroutine to finish accounting & close the conn.
		wantUp := int64((i + 1) * bytesPerCycle)
		deadline := time.Now().Add(2 * time.Second)
		ready := false
		for time.Now().Before(deadline) {
			st := rt.fwdMgr.Status()
			if len(st.Rules) == 1 && st.Rules[0].BytesUp >= wantUp && st.Rules[0].ActiveConns == 0 {
				ready = true
				break
			}
			time.Sleep(5 * time.Millisecond)
		}
		if !ready {
			t.Fatalf("cycle %d timed out waiting for BytesUp >= %d and ActiveConns == 0 (status=%+v)", i, wantUp, rt.fwdMgr.Status())
		}
		_ = rt.collectAndEnqueueStatsWithClient(cli)
	}

	raw, err := os.ReadFile(qPath)
	if err != nil {
		t.Fatal(err)
	}
	if len(raw) > 768 {
		t.Fatalf("R4-02 FAILED: checkpoint size=%d exceeded unified budget 768", len(raw))
	}
	var ck control.TelemetryCheckpoint
	if err := json.Unmarshal(raw, &ck); err != nil {
		t.Fatal(err)
	}
	if ck.StagedReport == nil {
		t.Fatalf("CA1-S01 FAILED: expected aggregated StagedReport persisted in checkpoint, got nil (raw=%s)", raw)
	}
	if gotLen := len(ck.StagedReport.ForwardDeltas); gotLen != 1 {
		t.Fatalf("CA1-S01 FAILED: expected 1 aggregated ForwardTrafficDelta (no bloat), got %d: %+v", gotLen, ck.StagedReport.ForwardDeltas)
	}
	if gotUp := ck.StagedReport.ForwardDeltas[0].UpBytes; gotUp != cycles*bytesPerCycle {
		t.Fatalf("CA1-S01 FAILED: byte conservation mismatch in StagedReport: got=%d want=%d", gotUp, cycles*bytesPerCycle)
	}
	// Ensure frozen filler was not mutated.
	if len(ck.Items) != 1 || ck.Items[0].Report.ReportID != seededReportID {
		t.Fatalf("expected frozen filler untouched, got %+v", ck.Items)
	}
}

// CA1-C06: OnBeforeRuntimeStop drains traffic into StagedReport before Controller stops/replaces
// the running embedded Xray instance (even under queue backpressure).
func TestCA1C06BeforeRuntimeStopDrainsTrafficUnderBackpressure(t *testing.T) {
	dir := t.TempDir()
	qPath := filepath.Join(dir, "checkpoint.json")
	cfg := config.DefaultConfig()
	cfg.Role = protocol.RoleFull
	cfg.XrayMode = "embedded"
	cfg.StatsQueuePath = qPath
	rt := newAgentRuntime(cfg)
	defer rt.close()

	// Seed a single frozen item occupying the single queue slot (backpressure!).
	now := time.Now().UTC().Unix()
	seedCK := control.TelemetryCheckpoint{
		Version: 1,
		Items: []control.QueuedStatsItem{{
			Frozen:   true,
			EverSent: true,
			Report: &protocol.StatsReportPayload{
				ReportID:    "frozen-slot-1",
				WindowStart: now - 10,
				WindowEnd:   now,
				UserDeltas:  []protocol.UserTrafficDelta{{Email: "filler@subseek", UpBytes: 1}},
			},
		}},
	}
	seedRaw, _ := json.Marshal(seedCK)
	if err := os.WriteFile(qPath, seedRaw, 0o600); err != nil {
		t.Fatal(err)
	}
	cli, err := control.NewClient(control.ClientConfig{
		ServerID:             1,
		Token:                "t",
		Secret:               "s",
		Mode:                 "ws",
		MasterURL:            "http://127.0.0.1:1",
		StatsQueuePath:       qPath,
		MaxPendingStats:      1,
		MaxPendingStatsBytes: 4096,
	})
	if err != nil {
		t.Fatal(err)
	}
	rt.client = cli

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	p := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()
	cfgJSON := fmt.Sprintf(`{"log":{"loglevel":"none"},"inbounds":[{"tag":"vless-in","listen":"127.0.0.1","port":%d,"protocol":"vless","settings":{"decryption":"none","clients":[{"id":"11111111-1111-1111-1111-111111111111","email":"alice@subseek"}]}}],"outbounds":[{"tag":"direct","protocol":"freedom"}]}`, p)

	res := rt.xrayCtrl.SyncConfig(context.Background(), wproto.XrayConfigSyncPayload{
		Mode: "full", Version: 1, ConfigHash: "h1", FullConfig: json.RawMessage(cfgJSON),
	})
	if !res.OK {
		t.Fatalf("initial sync failed: %+v", res)
	}

	// Simulate traffic recorded in limiter registry before Stop/restart during backpressure.
	rt.registry.AddUpForInbound("alice@subseek", "vless-in", 4321)
	if err := rt.xrayCtrl.Stop(context.Background()); err != nil {
		t.Fatal(err)
	}

	raw, err := os.ReadFile(qPath)
	if err != nil {
		t.Fatal(err)
	}
	if len(raw) > 4096 {
		t.Fatalf("R4-02 FAILED: checkpoint size=%d exceeded unified budget 4096", len(raw))
	}
	var ck control.TelemetryCheckpoint
	if err := json.Unmarshal(raw, &ck); err != nil {
		t.Fatal(err)
	}
	if ck.StagedReport == nil || len(ck.StagedReport.UserDeltas) != 1 || ck.StagedReport.UserDeltas[0].UpBytes != 4321 {
		t.Fatalf("CA1-C06 FAILED: expected pre-stop drain into StagedReport with 4321 bytes, got %+v", ck.StagedReport)
	}
}
