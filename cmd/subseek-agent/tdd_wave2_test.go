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
	basePath := filepath.Join(dir, "baseline.json")
	badQueuePath := filepath.Join(dir, "queue-is-dir")
	if err := os.MkdirAll(badQueuePath, 0o700); err != nil {
		t.Fatal(err)
	}
	goodQueuePath := filepath.Join(dir, "queue.json")

	var logBuf bytes.Buffer
	prevWriter := log.Writer()
	log.SetOutput(&logBuf)
	defer log.SetOutput(prevWriter)

	cfg := config.DefaultConfig()
	cfg.Role = protocol.RoleFull
	cfg.XrayMode = "external"
	cfg.XrayAPIAddr = ln.Addr().String()
	cfg.StatsBaselinePath = basePath
	rt := newAgentRuntime(cfg)
	defer rt.close()

	// Attempt 1: gRPC fails midway on inbound>>> AND QueryOnlineIPs fails -> error logged, baseline untouched!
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
	if err := rt.collectAndEnqueueStats(cliGood.EnqueueStats); err != nil {
		t.Fatalf("attempt 1 unexpected enqueue error: %v", err)
	}
	if !strings.Contains(logBuf.String(), "QueryOnlineIPs") {
		t.Fatalf("expected QueryOnlineIPs error logged, got logs: %s", logBuf.String())
	}
	if _, statErr := os.Stat(basePath); !os.IsNotExist(statErr) {
		t.Fatalf("expected baseline NOT persisted when gRPC failed midway")
	}

	// Attempt 2: gRPC succeeds (userUp=1000, inbDown=2000), queue disk persistence fails -> baseline untouched!
	mock.mu.Lock()
	mock.failInb = false
	mock.failOnline = false
	mock.mu.Unlock()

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
	if err := rt.collectAndEnqueueStats(cliBad.EnqueueStats); err == nil {
		t.Fatal("expected attempt 2 to fail due to unwritable queue path")
	}
	if _, statErr := os.Stat(basePath); !os.IsNotExist(statErr) {
		t.Fatalf("expected baseline NOT persisted when queue persistence failed")
	}

	// Attempt 3: gRPC succeeds AND queue disk write succeeds -> exact 1000/2000 reported and baseline persisted!
	cliGood2, err := control.NewClient(control.ClientConfig{
		ServerID:       1,
		Token:          "t",
		Secret:         "s",
		Mode:           "http",
		MasterURL:      "http://127.0.0.1:1",
		StatsQueuePath: filepath.Join(dir, "queue2.json"),
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := rt.collectAndEnqueueStats(cliGood2.EnqueueStats); err != nil {
		t.Fatalf("attempt 3 failed: %v", err)
	}
	if _, statErr := os.Stat(basePath); statErr != nil {
		t.Fatalf("expected baseline persisted after durable enqueue, got %v", statErr)
	}

	// Restart runtime pointing at persisted baseline -> counter still 1000/2000 yields 0 delta (no double counting)!
	rt2 := newAgentRuntime(cfg)
	defer rt2.close()
	repAfterRestart := rt2.buildStatsReport()
	if len(repAfterRestart.UserDeltas) != 0 || len(repAfterRestart.InboundDeltas) != 0 {
		t.Fatalf("expected 0 delta after restart at same counter baseline, got users=%+v inbounds=%+v", repAfterRestart.UserDeltas, repAfterRestart.InboundDeltas)
	}

	// Increment counter to 1500/2700 -> delta MUST be 500/700, decoded with colon-free masque email!
	mock.mu.Lock()
	mock.userUp = 1500
	mock.inbDown = 2700
	mock.mu.Unlock()
	if err := rt2.collectAndEnqueueStats(cliGood2.EnqueueStats); err != nil {
		t.Fatalf("attempt 4 failed: %v", err)
	}
	if got := cliGood2.PendingStatsCount(); got != 2 {
		t.Fatalf("expected 2 queued reports, got %d", got)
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
