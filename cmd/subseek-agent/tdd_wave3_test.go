package main

import (
	"context"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"testing"

	"github.com/AoiTrace/subseek-agent/internal/config"
	"github.com/AoiTrace/subseek-agent/internal/control"
	"github.com/AoiTrace/subseek-agent/internal/protocol"
	statscmd "github.com/xtls/xray-core/app/stats/command"
	"google.golang.org/grpc"
)

// C3-02: Limiter deltas sampled during disk write failure must NOT be lost!
func TestC302LimiterAndRelayDeltasSurviveDiskFailure(t *testing.T) {
	dir := t.TempDir()
	badPath := filepath.Join(dir, "blocked-queue")
	if err := os.MkdirAll(badPath, 0o700); err != nil {
		t.Fatal(err)
	}

	cfg := config.DefaultConfig()
	cfg.Role = protocol.RoleFull
	cfg.XrayMode = "embedded"
	cfg.StatsQueuePath = badPath
	rt := newAgentRuntime(cfg)
	defer rt.close()

	cli, err := control.NewClient(control.ClientConfig{
		ServerID:       1,
		Token:          "t",
		Secret:         "s",
		Mode:           "ws",
		MasterURL:      "http://127.0.0.1:1",
		StatsQueuePath: badPath,
	})
	if err != nil {
		t.Fatal(err)
	}
	rt.client = cli

	rt.registry.AddUpForInbound("alice@subseek", "vless-1x", 4096)
	rt.registry.AddDownForInbound("alice@subseek", "vless-1x", 8192)

	if err := rt.collectAndEnqueueStatsWithClient(cli); err == nil {
		t.Fatal("expected disk persistence error on unwritable checkpoint path")
	}
	if cli.PendingStatsCount() != 1 {
		t.Fatalf("C3-02 FAILED: expected sampled report retained in memory queue, got %d", cli.PendingStatsCount())
	}

	// Recover disk -> next cycle persists original 4096/8192 without losing or doubling.
	if err := os.Remove(badPath); err != nil {
		t.Fatal(err)
	}
	if err := rt.collectAndEnqueueStatsWithClient(cli); err != nil {
		t.Fatalf("expected second cycle to succeed after disk recovery, got %v", err)
	}

	raw, err := os.ReadFile(badPath)
	if err != nil {
		t.Fatal(err)
	}
	var ck control.TelemetryCheckpoint
	if err := json.Unmarshal(raw, &ck); err != nil {
		t.Fatal(err)
	}
	var userReports int
	var gotUp, gotDown int64
	for _, it := range ck.Items {
		for _, u := range it.Report.UserDeltas {
			userReports++
			gotUp += u.UpBytes
			gotDown += u.DownBytes
		}
	}
	if userReports != 1 || gotUp != 4096 || gotDown != 8192 {
		t.Fatalf("C3-02 FAILED: expected single user delta 4096/8192 persisted, got userReports=%d up=%d down=%d items=%+v", userReports, gotUp, gotDown, ck.Items)
	}
}

// T-05 / C3-01: Single-file checkpoint guarantees disk failure NEVER causes duplicate ReportIDs for the same external delta.
func TestT05SingleFileCheckpointNoDuplicateReportIDOnDiskFailure(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	mock := &resetCheckStatsServer{userUp: 1000, inbDown: 2000}
	srv := grpc.NewServer()
	statscmd.RegisterStatsServiceServer(srv, mock)
	go func() { _ = srv.Serve(ln) }()
	defer srv.Stop()

	dir := t.TempDir()
	qPath := filepath.Join(dir, "checkpoint.json")
	if err := os.MkdirAll(qPath, 0o700); err != nil {
		t.Fatal(err)
	}

	cfg := config.DefaultConfig()
	cfg.Role = protocol.RoleFull
	cfg.XrayMode = "external"
	cfg.XrayAPIAddr = ln.Addr().String()
	cfg.StatsQueuePath = qPath
	cfg.StatsBaselinePath = ""
	rt := newAgentRuntime(cfg)
	defer rt.close()

	cli, err := control.NewClient(control.ClientConfig{
		ServerID:       1,
		Token:          "t",
		Secret:         "s",
		Mode:           "ws",
		MasterURL:      "http://127.0.0.1:1",
		StatsQueuePath: qPath,
	})
	if err != nil {
		t.Fatal(err)
	}
	rt.client = cli

	// Attempt 1: disk write fails -> report retained in memory (dirty=true) AND in-memory baseline updated!
	if err := rt.collectAndEnqueueStatsWithClient(cli); err == nil {
		t.Fatal("expected persistence failure")
	}
	if cli.PendingStatsCount() != 1 || !cli.CheckpointDirty() {
		t.Fatalf("expected 1 dirty retained report after failure, got count=%d dirty=%v", cli.PendingStatsCount(), cli.CheckpointDirty())
	}

	// Recover disk and run Attempt 2 while external counter is STILL 1000/2000.
	if err := os.Remove(qPath); err != nil {
		t.Fatal(err)
	}
	if err := rt.collectAndEnqueueStatsWithClient(cli); err != nil {
		t.Fatalf("attempt 2 after disk recovery failed: %v", err)
	}
	if cli.CheckpointDirty() {
		t.Fatal("expected CheckpointDirty=false after disk recovery flush")
	}

	raw, err := os.ReadFile(qPath)
	if err != nil {
		t.Fatal(err)
	}
	var ck control.TelemetryCheckpoint
	if err := json.Unmarshal(raw, &ck); err != nil {
		t.Fatal(err)
	}
	var userReportIDs []string
	var totalUp int64
	for _, it := range ck.Items {
		for _, u := range it.Report.UserDeltas {
			if u.Email == "alice@subseek" {
				userReportIDs = append(userReportIDs, it.Report.ReportID)
				totalUp += u.UpBytes
			}
		}
	}
	if len(userReportIDs) != 1 || totalUp != 1000 {
		t.Fatalf("T-05 FAILED: expected exactly 1 user delta report totaling 1000 bytes (no duplicate ReportID!), got ids=%v totalUp=%d", userReportIDs, totalUp)
	}
	if len(ck.ExternalBaseline) == 0 {
		t.Fatal("T-05 FAILED: expected external_baseline stored inside single checkpoint file")
	}
}

// T-05: External Xray process restart detected via InstanceEpoch even when new counter (1500) > old baseline (1000).
func TestT05ExternalInstanceEpochRestart1500Over1000(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	mock := &resetCheckStatsServer{userUp: 1000, inbDown: 0}
	srv := grpc.NewServer()
	statscmd.RegisterStatsServiceServer(srv, mock)
	go func() { _ = srv.Serve(ln) }()
	defer srv.Stop()

	epoch := "111:10"
	dir := t.TempDir()
	qPath := filepath.Join(dir, "checkpoint.json")
	cfg := config.DefaultConfig()
	cfg.Role = protocol.RoleFull
	cfg.XrayMode = "external"
	cfg.XrayAPIAddr = ln.Addr().String()
	cfg.StatsQueuePath = qPath
	cfg.StatsBaselinePath = ""
	rt := newAgentRuntime(cfg)
	defer rt.close()
	rt.xrayCtrl.External().InstanceEpochFn = func(context.Context) string { return epoch }

	cli, err := control.NewClient(control.ClientConfig{
		ServerID:       1,
		Token:          "t",
		Secret:         "s",
		Mode:           "ws",
		MasterURL:      "http://127.0.0.1:1",
		StatsQueuePath: qPath,
	})
	if err != nil {
		t.Fatal(err)
	}
	rt.client = cli

	if err := rt.collectAndEnqueueStatsWithClient(cli); err != nil {
		t.Fatalf("step 1 failed: %v", err)
	}

	// Simulate external Xray restart (epoch changed) where counter already reached 1500 > old baseline 1000.
	epoch = "222:99"
	mock.mu.Lock()
	mock.userUp = 1500
	mock.mu.Unlock()
	if err := rt.collectAndEnqueueStatsWithClient(cli); err != nil {
		t.Fatalf("step 2 failed: %v", err)
	}

	raw, err := os.ReadFile(qPath)
	if err != nil {
		t.Fatal(err)
	}
	var ck control.TelemetryCheckpoint
	if err := json.Unmarshal(raw, &ck); err != nil {
		t.Fatal(err)
	}
	var totalUp int64
	for _, it := range ck.Items {
		for _, u := range it.Report.UserDeltas {
			if u.Email == "alice@subseek" {
				totalUp += u.UpBytes
			}
		}
	}
	if totalUp != 2500 {
		t.Fatalf("T-05 FAILED: expected 1000 + 1500 = 2500 bytes across InstanceEpoch restart, got %d", totalUp)
	}
}

// C3-03: Under strict MaxPendingStatsBytes backpressure, runtime pauses consuming source counters
// and restores unaccepted chunks so 100% of bytes are conserved after ACKs free space.
func TestC303BackpressurePausesCountersAndConservesTotalBytes(t *testing.T) {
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
		MaxPendingStatsBytes: 600,
		MaxSingleReportBytes: 300,
	})
	if err != nil {
		t.Fatal(err)
	}
	rt.client = cli

	// Generate traffic for 12 distinct users (far exceeding 600B budget).
	var wantTotal int64
	for i := 0; i < 12; i++ {
		up := int64((i + 1) * 100)
		wantTotal += up
		rt.registry.AddUpForInbound("user"+string(rune('a'+i))+"@subseek.example", "vless-1x", up)
	}

	// First collect accepts only prefix fitting <= 600B and restores the rest into rt.registry!
	_ = rt.collectAndEnqueueStatsWithClient(cli)
	if gotBytes := cli.PendingStatsBytes(); gotBytes > 600 {
		t.Fatalf("C3-03 FAILED: PendingStatsBytes=%d exceeded budget 600", gotBytes)
	}

	// Drain in rounds: simulate ACK freeing space, collect again until all bytes arrive.
	var gotTotal int64
	for round := 0; round < 20; round++ {
		raw, rerr := os.ReadFile(qPath)
		if rerr != nil {
			t.Fatal(rerr)
		}
		var ck control.TelemetryCheckpoint
		if err := json.Unmarshal(raw, &ck); err != nil {
			t.Fatal(err)
		}
		if len(ck.Items) == 0 {
			break
		}
		// Sum and drop acknowledged items directly by deleting and reloading through a simulated ACK cycle:
		for _, it := range ck.Items {
			for _, u := range it.Report.UserDeltas {
				gotTotal += u.UpBytes
			}
		}
		ck.Items = nil
		emptyRaw, _ := json.Marshal(ck)
		if err := os.WriteFile(qPath, emptyRaw, 0o600); err != nil {
			t.Fatal(err)
		}
		cli, err = control.NewClient(control.ClientConfig{
			ServerID:             1,
			Token:                "t",
			Secret:               "s",
			Mode:                 "ws",
			MasterURL:            "http://127.0.0.1:1",
			StatsQueuePath:       qPath,
			MaxPendingStats:      10,
			MaxPendingStatsBytes: 600,
			MaxSingleReportBytes: 300,
		})
		if err != nil {
			t.Fatal(err)
		}
		rt.client = cli
		_ = rt.collectAndEnqueueStatsWithClient(cli)
	}
	if gotTotal != wantTotal {
		t.Fatalf("C3-03 FAILED: byte conservation violated under backpressure: got=%d want=%d", gotTotal, wantTotal)
	}
}

func TestR306HandleCommandUsesVersionedRateLimitPush(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.ServerID = 1
	cfg.Role = protocol.RoleFull
	rt := newAgentRuntime(cfg)
	defer rt.close()

	env10, _ := protocol.NewEnvelope("e10", protocol.TypeRateLimitPush, 1, 1, "", protocol.RateLimitPushPayload{
		Version:    10,
		ReplaceAll: true,
		Users:      []protocol.UserRateLimitPolicy{{Email: "alice@subseek", SpeedLimitBPS: 5000}},
	})
	if _, err := rt.handleCommand(context.Background(), env10); err != nil {
		t.Fatal(err)
	}
	env8, _ := protocol.NewEnvelope("e8", protocol.TypeRateLimitPush, 1, 2, "", protocol.RateLimitPushPayload{
		Version:    8,
		ReplaceAll: true,
		Users:      []protocol.UserRateLimitPolicy{{Email: "alice@subseek", SpeedLimitBPS: 99999}},
	})
	rep8, err := rt.handleCommand(context.Background(), env8)
	if err != nil || rep8 == nil {
		t.Fatalf("unexpected error handling stale v8: %v", err)
	}
	if got := rt.registry.EffectiveSpeedBPS("alice@subseek"); got != 5000 {
		t.Fatalf("R3-06 FAILED: stale v8 overwrote rate limit to %d (want 5000)", got)
	}
	ack, _ := protocol.DecodePayload[protocol.RateLimitAckPayload](*rep8)
	if !ack.OK || ack.Version != 10 || ack.Applied != 0 {
		t.Fatalf("expected ack OK=true Version=10 Applied=0 for ignored stale push, got %+v", ack)
	}
}
