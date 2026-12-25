package control

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/AoiTrace/subseek-agent/internal/protocol"
	"github.com/gorilla/websocket"
)

func TestPullConfigSkipsStalePendingSyncCommands(t *testing.T) {
	idOld, _ := protocol.GenerateNonce()
	idNew, _ := protocol.GenerateNonce()
	cmdOld, _ := protocol.NewEnvelope(idOld, protocol.TypeXrayConfigSync, 1, 1, "", protocol.XrayConfigSyncPayload{
		Mode:       "full",
		Version:    18,
		FullConfig: json.RawMessage(`{"ver":18}`),
	})
	cmdSame, _ := protocol.NewEnvelope(idOld+"-same", protocol.TypeXrayConfigSync, 1, 2, "", protocol.XrayConfigSyncPayload{
		Mode:       "full",
		Version:    20,
		FullConfig: json.RawMessage(`{"ver":20}`),
	})
	cmdNew, _ := protocol.NewEnvelope(idNew, protocol.TypeXrayConfigSync, 1, 3, "", protocol.XrayConfigSyncPayload{
		Mode:        "delta",
		BaseVersion: 20,
		Version:     21,
		Delta:       &protocol.XrayConfigDelta{},
	})

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/agent/config" {
			resp := PullConfigResponse{
				UpToDate:        false,
				Version:         20,
				Config:          json.RawMessage(`{"ver":20}`),
				PendingCommands: []protocol.Envelope{cmdOld, cmdSame, cmdNew},
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(resp)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	var mu sync.Mutex
	var seen []int64
	cli, err := NewClient(ClientConfig{
		ServerID:  1,
		Token:     "tok",
		Secret:    "sec",
		Mode:      "pull",
		MasterURL: srv.URL,
		Handler: func(_ context.Context, env protocol.Envelope) (*protocol.Envelope, error) {
			if env.Type == protocol.TypeXrayConfigSync {
				p, _ := protocol.DecodePayload[protocol.XrayConfigSyncPayload](env)
				mu.Lock()
				seen = append(seen, int64(p.Version))
				mu.Unlock()
				rep, _ := protocol.NewEnvelope("r", protocol.TypeXrayConfigSyncResult, 1, 1, env.ID, protocol.XrayConfigSyncResultPayload{
					OK:      true,
					Version: int64(p.Version),
				})
				return &rep, nil
			}
			return nil, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	if err := cli.pullOnce(context.Background()); err != nil {
		t.Fatalf("pullOnce: %v", err)
	}

	mu.Lock()
	defer mu.Unlock()
	if len(seen) != 2 || seen[0] != 20 || seen[1] != 21 {
		t.Fatalf("expected only [20, 21] executed (skipping stale <=20 pending commands), got %v", seen)
	}
}

func TestWSStatsSameConnectionTimeoutRetryAndInFlightWindow(t *testing.T) {
	upgrader := websocket.Upgrader{}
	var sessCount atomic.Int32
	var mu sync.Mutex
	seenCounts := make(map[string]int)
	var maxConcurrent int
	inFlightAtServer := make(map[string]bool)
	firstDropped := make(map[string]bool)
	allAcked := make(chan struct{}, 1)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, err := upgrader.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		defer conn.Close()
		sessCount.Add(1)

		for {
			var env protocol.Envelope
			if err := conn.ReadJSON(&env); err != nil {
				return
			}
			switch env.Type {
			case protocol.TypeAgentRegister:
				ack, _ := protocol.NewEnvelope("ack", protocol.TypeAgentRegisterAck, 1, 1, env.ID, protocol.AgentRegisterAckPayload{
					ServerID: 1,
					Role:     protocol.RoleFull,
				})
				_ = conn.WriteJSON(ack)
			case protocol.TypeStatsReport:
				sp, _ := protocol.DecodePayload[protocol.StatsReportPayload](env)
				mu.Lock()
				seenCounts[sp.ReportID]++
				inFlightAtServer[sp.ReportID] = true
				if len(inFlightAtServer) > maxConcurrent {
					maxConcurrent = len(inFlightAtServer)
				}
				shouldDrop := sp.UserDeltas[0].Email == "u1" && !firstDropped[sp.ReportID]
				if shouldDrop {
					firstDropped[sp.ReportID] = true
				}
				mu.Unlock()

				if shouldDrop {
					// Stay connected on the SAME WS connection, simply drop ACK for first send!
					continue
				}
				ack, _ := protocol.NewEnvelope("sack", protocol.TypeStatsReportAck, 1, 2, env.ID, protocol.StatsReportAckPayload{
					ReportID: sp.ReportID,
					OK:       true,
				})
				_ = conn.WriteJSON(ack)
				mu.Lock()
				delete(inFlightAtServer, sp.ReportID)
				mu.Unlock()
				select {
				case allAcked <- struct{}{}:
				default:
				}
			}
		}
	}))
	defer srv.Close()

	cli, err := NewClient(ClientConfig{
		ServerID:          1,
		Token:             "tok",
		Secret:            "sec",
		Mode:              "ws",
		MasterURL:         srv.URL,
		HeartbeatInterval: 5 * time.Second,
		StatsInterval:     5 * time.Second,
		MaxStatsInFlight:  2,
		StatsAckTimeout:   120 * time.Millisecond,
	})
	if err != nil {
		t.Fatal(err)
	}

	now := time.Now().UTC().Unix()
	for _, em := range []string{"u1", "u2", "u3", "u4"} {
		if _, err := cli.EnqueueStats(&protocol.StatsReportPayload{
			WindowStart: now - 10,
			WindowEnd:   now,
			UserDeltas:  []protocol.UserTrafficDelta{{Email: em, UpBytes: 100}},
		}); err != nil {
			t.Fatal(err)
		}
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- cli.Run(ctx) }()

	deadline := time.Now().Add(4 * time.Second)
	for time.Now().Before(deadline) {
		if cli.PendingStatsCount() == 0 {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	cancel()
	<-done

	if got := cli.PendingStatsCount(); got != 0 {
		t.Fatalf("expected all 4 reports ACKed after same-connection retry, pending=%d", got)
	}
	if sessCount.Load() != 1 {
		t.Fatalf("expected retry on SAME WS session (1 session), got %d sessions", sessCount.Load())
	}
	mu.Lock()
	defer mu.Unlock()
	if maxConcurrent > 2 {
		t.Fatalf("expected MaxStatsInFlight=2 enforced, observed %d concurrent unacked reports", maxConcurrent)
	}
	retried := false
	for _, cnt := range seenCounts {
		if cnt >= 2 {
			retried = true
		}
	}
	if !retried {
		t.Fatalf("expected dropped first report to be retransmitted on same WS connection, seenCounts=%v", seenCounts)
	}
}

func TestStatsQueueCoalescesWithoutDroppingHeadOnCountAndByteCap(t *testing.T) {
	now := time.Now().UTC().Unix()
	qPath := filepath.Join(t.TempDir(), "queue.json")
	var errMu sync.Mutex
	var errs []string

	// 1. Count cap while head is in-flight unacked.
	cli, err := NewClient(ClientConfig{
		ServerID:        1,
		Token:           "t",
		Secret:          "s",
		Mode:            "ws",
		MasterURL:       "http://127.0.0.1:1",
		StatsQueuePath:  qPath,
		MaxPendingStats: 2,
		OnError: func(e error) {
			errMu.Lock()
			errs = append(errs, e.Error())
			errMu.Unlock()
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	r1, err := cli.EnqueueStats(&protocol.StatsReportPayload{
		WindowStart: now - 40, WindowEnd: now - 30,
		UserDeltas: []protocol.UserTrafficDelta{{Email: "alice", InboundTag: "in1", UpBytes: 100, DownBytes: 200, PeakUpBPS: 10}},
		NICDelta:   protocol.NICDelta{Rx: 1, Tx: 2},
	})
	if err != nil {
		t.Fatal(err)
	}
	r2, err := cli.EnqueueStats(&protocol.StatsReportPayload{
		WindowStart: now - 30, WindowEnd: now - 20,
		UserDeltas: []protocol.UserTrafficDelta{{Email: "alice", InboundTag: "in1", UpBytes: 300, DownBytes: 400, PeakUpBPS: 25}},
		NICDelta:   protocol.NICDelta{Rx: 3, Tx: 4},
	})
	if err != nil {
		t.Fatal(err)
	}
	// Mark r1 and r2 as currently in-flight.
	cli.statsMu.Lock()
	cli.inFlight[r1.ReportID] = &wsInFlightEntry{sentAt: time.Now(), nextRetryAt: time.Now().Add(time.Minute)}
	cli.inFlight[r2.ReportID] = &wsInFlightEntry{sentAt: time.Now(), nextRetryAt: time.Now().Add(time.Minute)}
	cli.statsMu.Unlock()

	// r3 and r4 arrive while queue is at cap and r1/r2 are in-flight.
	for i, up := range []int64{500, 700} {
		if _, err := cli.EnqueueStats(&protocol.StatsReportPayload{
			WindowStart: now - 20 + int64(i*10), WindowEnd: now - 10 + int64(i*10),
			UserDeltas:    []protocol.UserTrafficDelta{{Email: "alice", InboundTag: "in1", UpBytes: up, DownBytes: 100, PeakUpBPS: int64(30 + i*10)}},
			InboundDeltas: []protocol.InboundTrafficDelta{{Tag: "in1", UpBytes: up, DownBytes: 100}},
			ForwardDeltas: []protocol.ForwardTrafficDelta{{RuleID: "f1", UpBytes: 10, DownBytes: 20}},
			NICDelta:      protocol.NICDelta{Rx: 5, Tx: 6},
		}); err != nil {
			t.Fatal(err)
		}
	}

	snap := cli.snapshotPendingStats()
	if snap[0].ReportID != r1.ReportID {
		t.Fatalf("oldest unacked report r1 was dropped! got head=%s want=%s", snap[0].ReportID, r1.ReportID)
	}
	if len(snap) != 3 {
		t.Fatalf("expected 2 in-flight + 1 coalescing overflow slot = 3 items, got %d", len(snap))
	}
	var totalUp, totalDown, totalRx, totalTx, maxPeak int64
	for _, s := range snap {
		for _, u := range s.UserDeltas {
			totalUp += u.UpBytes
			totalDown += u.DownBytes
			if u.PeakUpBPS > maxPeak {
				maxPeak = u.PeakUpBPS
			}
		}
		totalRx += s.NICDelta.Rx
		totalTx += s.NICDelta.Tx
	}
	if totalUp != 1600 || totalDown != 800 || maxPeak != 40 || totalRx != 14 || totalTx != 18 {
		t.Fatalf("lost bytes on count-cap coalescing: up=%d down=%d peak=%d rx=%d tx=%d", totalUp, totalDown, maxPeak, totalRx, totalTx)
	}

	// 2. Byte cap coalescing.
	cliByte, err := NewClient(ClientConfig{
		ServerID:             1,
		Token:                "t",
		Secret:               "s",
		Mode:                 "ws",
		MasterURL:            "http://127.0.0.1:1",
		MaxPendingStats:      100,
		MaxPendingStatsBytes: 280,
		OnError: func(e error) {
			errMu.Lock()
			errs = append(errs, e.Error())
			errMu.Unlock()
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	b1, err := cliByte.EnqueueStats(&protocol.StatsReportPayload{
		WindowStart: now - 30, WindowEnd: now - 20,
		UserDeltas: []protocol.UserTrafficDelta{{Email: "very-long-user-email-1@subseek.example", InboundTag: "vless-1x", UpBytes: 111}},
	})
	if err != nil {
		t.Fatal(err)
	}
	cliByte.statsMu.Lock()
	cliByte.inFlight[b1.ReportID] = &wsInFlightEntry{sentAt: time.Now(), nextRetryAt: time.Now().Add(time.Minute)}
	cliByte.statsMu.Unlock()

	for _, up := range []int64{222, 333, 444} {
		if _, err := cliByte.EnqueueStats(&protocol.StatsReportPayload{
			WindowStart: now - 20, WindowEnd: now - 10,
			UserDeltas: []protocol.UserTrafficDelta{{Email: "very-long-user-email-1@subseek.example", InboundTag: "vless-1x", UpBytes: up}},
		}); err != nil {
			t.Fatal(err)
		}
	}
	bsnap := cliByte.snapshotPendingStats()
	if bsnap[0].ReportID != b1.ReportID {
		t.Fatalf("byte cap dropped head report b1!")
	}
	if len(bsnap) != 2 {
		t.Fatalf("expected byte cap to coalesce into 1 overflow slot (total len=2), got %d", len(bsnap))
	}
	var bTotal int64
	for _, s := range bsnap {
		for _, u := range s.UserDeltas {
			bTotal += u.UpBytes
		}
	}
	if bTotal != 1110 {
		t.Fatalf("expected exact 1110 bytes preserved under byte cap, got %d", bTotal)
	}

	errMu.Lock()
	hasBP := false
	for _, msg := range errs {
		if strings.Contains(msg, "backpressure") {
			hasBP = true
		}
	}
	errMu.Unlock()
	if !hasBP {
		t.Fatalf("expected explicit backpressure warning logged, got %v", errs)
	}
}

func TestStatsQueueReadOnlyDiskError(t *testing.T) {
	// Using an existing directory path as StatsQueuePath deterministically fails rename/write on all OSes including root in WSL2.
	dirAsFile := filepath.Join(t.TempDir(), "is-a-dir")
	if err := os.MkdirAll(dirAsFile, 0o700); err != nil {
		t.Fatal(err)
	}
	var errMu sync.Mutex
	var logged []string
	cli, err := NewClient(ClientConfig{
		ServerID:       1,
		Token:          "t",
		Secret:         "s",
		Mode:           "http",
		MasterURL:      "http://127.0.0.1:1",
		StatsQueuePath: dirAsFile,
		OnError: func(e error) {
			errMu.Lock()
			logged = append(logged, e.Error())
			errMu.Unlock()
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	_, eqErr := cli.EnqueueStats(&protocol.StatsReportPayload{
		WindowStart: 100,
		WindowEnd:   110,
		UserDeltas:  []protocol.UserTrafficDelta{{Email: "alice", UpBytes: 123}},
	})
	if eqErr == nil {
		t.Fatal("expected explicit error when queue path cannot be persisted")
	}
	if cli.PendingStatsCount() != 0 {
		t.Fatalf("expected failed EnqueueStats rolled back from memory, got pending=%d", cli.PendingStatsCount())
	}
	errMu.Lock()
	defer errMu.Unlock()
	if len(logged) == 0 {
		t.Fatal("expected disk persistence error logged via OnError")
	}
}

func TestStatsQueuePurgesExpiredOver30Days(t *testing.T) {
	now := time.Unix(1800000000, 0).UTC()
	qPath := filepath.Join(t.TempDir(), "stats-queue.json")
	oldReport := &protocol.StatsReportPayload{
		ReportID:    "orphan-old",
		WindowStart: now.Add(-31 * 24 * time.Hour).Unix(),
		WindowEnd:   now.Add(-31 * 24 * time.Hour).Unix(),
		UserDeltas:  []protocol.UserTrafficDelta{{Email: "old", UpBytes: 10}},
	}
	freshReport := &protocol.StatsReportPayload{
		ReportID:    "fresh-ok",
		WindowStart: now.Add(-10 * time.Minute).Unix(),
		WindowEnd:   now.Add(-5 * time.Minute).Unix(),
		UserDeltas:  []protocol.UserTrafficDelta{{Email: "fresh", UpBytes: 20}},
	}
	raw, _ := json.Marshal([]*protocol.StatsReportPayload{oldReport, freshReport})
	if err := os.WriteFile(qPath, raw, 0o600); err != nil {
		t.Fatal(err)
	}

	var mu sync.Mutex
	var auditLogs []string
	cli, err := NewClient(ClientConfig{
		ServerID:       1,
		Token:          "t",
		Secret:         "s",
		Mode:           "http",
		MasterURL:      "http://127.0.0.1:1",
		StatsQueuePath: qPath,
		StatsRetention: 30 * 24 * time.Hour,
		NowFn:          func() time.Time { return now },
		OnError: func(e error) {
			mu.Lock()
			auditLogs = append(auditLogs, e.Error())
			mu.Unlock()
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	snap := cli.snapshotPendingStats()
	if len(snap) != 1 || snap[0].ReportID != "fresh-ok" {
		t.Fatalf("expected only fresh-ok retained after 30d purge, got %+v", snap)
	}
	mu.Lock()
	defer mu.Unlock()
	foundAudit := false
	for _, msg := range auditLogs {
		if strings.Contains(msg, "AUDIT") && strings.Contains(msg, "orphan-old") {
			foundAudit = true
		}
	}
	if !foundAudit {
		t.Fatalf("expected AUDIT warning for purged expired orphan report, got %v", auditLogs)
	}
}
