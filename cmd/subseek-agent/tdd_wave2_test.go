package main

import (
	"bytes"
	"context"
	"errors"
	"log"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/AoiTrace/subseek-agent/internal/config"
	"github.com/AoiTrace/subseek-agent/internal/control"
	"github.com/AoiTrace/subseek-agent/internal/protocol"
	statscmd "github.com/xtls/xray-core/app/stats/command"
	"google.golang.org/grpc"
)

type resetCheckStatsServer struct {
	statscmd.UnimplementedStatsServiceServer
	mu         sync.Mutex
	resetFlags []bool
	userUp     int64
	inbDown    int64
	failInb    bool
	failOnline bool
}

func (s *resetCheckStatsServer) QueryStats(_ context.Context, req *statscmd.QueryStatsRequest) (*statscmd.QueryStatsResponse, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.resetFlags = append(s.resetFlags, req.Reset_)
	switch req.Pattern {
	case "user>>>":
		return &statscmd.QueryStatsResponse{
			Stat: []*statscmd.Stat{
				{Name: "user>>>masque-1x~~alice@subseek>>>traffic>>>uplink", Value: s.userUp},
			},
		}, nil
	case "inbound>>>":
		if s.failInb {
			return nil, errors.New("simulated inbound rpc timeout")
		}
		return &statscmd.QueryStatsResponse{
			Stat: []*statscmd.Stat{
				{Name: "inbound>>>masque-1x>>>traffic>>>downlink", Value: s.inbDown},
			},
		}, nil
	default:
		return &statscmd.QueryStatsResponse{}, nil
	}
}

func (s *resetCheckStatsServer) GetAllOnlineUsers(context.Context, *statscmd.GetAllOnlineUsersRequest) (*statscmd.GetAllOnlineUsersResponse, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.failOnline {
		return nil, errors.New("simulated online rpc error")
	}
	return &statscmd.GetAllOnlineUsersResponse{}, nil
}

func TestExternalStatsUsesResetFalseAndDefaultVersion010(t *testing.T) {
	if Version != "0.1.0" {
		t.Fatalf("expected default Version=0.1.0, got %q", Version)
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	mock := &resetCheckStatsServer{userUp: 100, inbDown: 200}
	srv := grpc.NewServer()
	statscmd.RegisterStatsServiceServer(srv, mock)
	go func() { _ = srv.Serve(ln) }()
	defer srv.Stop()

	cfg := config.DefaultConfig()
	cfg.Role = protocol.RoleFull
	cfg.XrayMode = "external"
	cfg.XrayAPIAddr = ln.Addr().String()
	rt := newAgentRuntime(cfg)
	defer rt.close()

	_ = rt.buildStatsReport()
	mock.mu.Lock()
	defer mock.mu.Unlock()
	if len(mock.resetFlags) == 0 {
		t.Fatal("expected QueryStats calls")
	}
	for i, rf := range mock.resetFlags {
		if rf {
			t.Fatalf("QueryStats call %d used reset=true; MUST be reset=false", i)
		}
	}
}

func TestExternalStatsNonDestructiveBaselineTransactionalCommit(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	mock := &resetCheckStatsServer{userUp: 1000, inbDown: 2000, failInb: true, failOnline: true}
	srv := grpc.NewServer()
	statscmd.RegisterStatsServiceServer(srv, mock)
	go func() { _ = srv.Serve(ln) }()
	defer srv.Stop()

	dir := t.TempDir()
	// Unified single-file checkpoint path (no separate baseline.json written).
	badQueuePath := filepath.Join(dir, "queue-is-dir")
	if err := os.MkdirAll(badQueuePath, 0o700); err != nil {
		t.Fatal(err)
	}
	goodQueuePath := filepath.Join(dir, "checkpoint.json")
	legacyBasePath := filepath.Join(dir, "baseline.json")

	var logBuf bytes.Buffer
	prevWriter := log.Writer()
	log.SetOutput(&logBuf)
	defer log.SetOutput(prevWriter)

	cfg := config.DefaultConfig()
	cfg.Role = protocol.RoleFull
	cfg.XrayMode = "external"
	cfg.XrayAPIAddr = ln.Addr().String()
	cfg.StatsQueuePath = goodQueuePath
	cfg.StatsBaselinePath = ""
	rt := newAgentRuntime(cfg)
	defer rt.close()

	// Attempt 1: gRPC fails midway on inbound>>> AND QueryOnlineIPs fails -> error logged, checkpoint has no baseline!
	cliGood, err := control.NewClient(control.ClientConfig{
		ServerID:       1,
		Token:          "t",
		Secret:         "s",
		Mode:           "http",
		MasterURL:      "http://127.0.0.1:1",
		StatsQueuePath: goodQueuePath,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := rt.collectAndEnqueueStatsWithClient(cliGood); err != nil {
		t.Fatalf("attempt 1 unexpected enqueue error: %v", err)
	}
	if !strings.Contains(logBuf.String(), "QueryOnlineIPs") {
		t.Fatalf("expected QueryOnlineIPs error logged, got logs: %s", logBuf.String())
	}
	if len(cliGood.ExternalBaseline()) != 0 {
		t.Fatalf("expected external baseline NOT updated when gRPC failed midway")
	}

	// Attempt 2: gRPC succeeds (userUp=1000, inbDown=2000), single-file checkpoint write fails -> dirty retained, no separate baseline file written!
	mock.mu.Lock()
	mock.failInb = false
	mock.failOnline = false
	mock.mu.Unlock()

	rtBad := newAgentRuntime(cfg)
	defer rtBad.close()
	cliBad, err := control.NewClient(control.ClientConfig{
		ServerID:       1,
		Token:          "t",
		Secret:         "s",
		Mode:           "http",
		MasterURL:      "http://127.0.0.1:1",
		StatsQueuePath: badQueuePath,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := rtBad.collectAndEnqueueStatsWithClient(cliBad); err == nil {
		t.Fatal("expected attempt 2 to fail due to unwritable checkpoint path")
	}
	if !cliBad.CheckpointDirty() || cliBad.PendingStatsCount() != 1 {
		t.Fatalf("expected dirty retained report on disk error, got dirty=%v pending=%d", cliBad.CheckpointDirty(), cliBad.PendingStatsCount())
	}
	if _, statErr := os.Stat(legacyBasePath); !os.IsNotExist(statErr) {
		t.Fatalf("expected NO separate baseline.json written")
	}

	// Attempt 3: gRPC succeeds AND single-file checkpoint write succeeds -> exact 1000/2000 reported and baseline embedded!
	if err := rt.collectAndEnqueueStatsWithClient(cliGood); err != nil {
		t.Fatalf("attempt 3 failed: %v", err)
	}
	if len(cliGood.ExternalBaseline()) == 0 {
		t.Fatalf("expected external_baseline persisted inside unified checkpoint")
	}
	if _, statErr := os.Stat(legacyBasePath); !os.IsNotExist(statErr) {
		t.Fatalf("expected NO separate baseline.json created in unified mode")
	}

	// Restart runtime pointing at unified checkpoint -> counter still 1000/2000 yields 0 delta (no double counting)!
	rt2 := newAgentRuntime(cfg)
	defer rt2.close()
	cliReload, err := control.NewClient(control.ClientConfig{
		ServerID:       1,
		Token:          "t",
		Secret:         "s",
		Mode:           "http",
		MasterURL:      "http://127.0.0.1:1",
		StatsQueuePath: goodQueuePath,
	})
	if err != nil {
		t.Fatal(err)
	}
	rt2.seedExternalBaselineFromClient(cliReload)
	repAfterRestart := rt2.buildStatsReport()
	if len(repAfterRestart.UserDeltas) != 0 || len(repAfterRestart.InboundDeltas) != 0 {
		t.Fatalf("expected 0 delta after restart at same counter baseline, got users=%+v inbounds=%+v", repAfterRestart.UserDeltas, repAfterRestart.InboundDeltas)
	}

	// Increment counter to 1500/2700 -> delta MUST be 500/700, decoded with colon-free masque email!
	mock.mu.Lock()
	mock.userUp = 1500
	mock.inbDown = 2700
	mock.mu.Unlock()
	if err := rt2.collectAndEnqueueStatsWithClient(cliReload); err != nil {
		t.Fatalf("attempt 4 failed: %v", err)
	}
	if got := cliReload.PendingStatsCount(); got < 2 {
		t.Fatalf("expected at least 2 queued reports (1000/2000 + 500/700), got %d", got)
	}
	mock.mu.Lock()
	for i, rf := range mock.resetFlags {
		if rf {
			t.Fatalf("QueryStats call %d used reset=true", i)
		}
	}
	mock.mu.Unlock()
}

func TestExternalStatsHandlesXrayRestart(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	mock := &resetCheckStatsServer{}
	srv := grpc.NewServer()
	statscmd.RegisterStatsServiceServer(srv, mock)
	go func() { _ = srv.Serve(ln) }()
	defer srv.Stop()

	dir := t.TempDir()
	cfg := config.DefaultConfig()
	cfg.Role = protocol.RoleFull
	cfg.XrayMode = "external"
	cfg.XrayAPIAddr = ln.Addr().String()
	cfg.StatsBaselinePath = filepath.Join(dir, "baseline.json")
	rt := newAgentRuntime(cfg)
	defer rt.close()

	seq := []int64{1000, 1500, 300, 900}
	want := []int64{1000, 500, 300, 600}
	var total int64

	for i, val := range seq {
		mock.mu.Lock()
		mock.userUp = val
		mock.mu.Unlock()

		var captured *protocol.StatsReportPayload
		err := rt.collectAndEnqueueStats(func(p *protocol.StatsReportPayload) (*protocol.StatsReportPayload, error) {
			captured = p
			return p, nil
		})
		if err != nil {
			t.Fatalf("step %d failed: %v", i, err)
		}
		if len(captured.UserDeltas) != 1 || captured.UserDeltas[0].Email != "alice@subseek" || captured.UserDeltas[0].InboundTag != "masque-1x" {
			t.Fatalf("step %d unexpected user delta: %+v", i, captured.UserDeltas)
		}
		got := captured.UserDeltas[0].UpBytes
		if got != want[i] {
			t.Fatalf("step %d (counter=%d): got delta %d want %d", i, val, got, want[i])
		}
		total += got
	}
	if total != 2400 {
		t.Fatalf("expected cumulative delta 2400, got %d", total)
	}
}
