package control

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/AoiTrace/subseek-agent/internal/protocol"
	"github.com/gorilla/websocket"
)

func TestWSStatsReportAckAndReconnectRedelivery(t *testing.T) {
	const secret = "ws-ack-secret"
	const token = "ws-ack-token"
	upgrader := websocket.Upgrader{}

	var sessNum atomic.Int32
	var handlerSawAck atomic.Bool
	var regHash, hbHash atomic.Value

	type receivedReport struct {
		sess int32
		rep  protocol.StatsReportPayload
	}
	reportsCh := make(chan receivedReport, 8)
	doneAcked := make(chan struct{}, 1)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, err := upgrader.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		defer conn.Close()
		snum := sessNum.Add(1)

		for {
			var env protocol.Envelope
			if err := conn.ReadJSON(&env); err != nil {
				return
			}
			switch env.Type {
			case protocol.TypeAgentRegister:
				rp, _ := protocol.DecodePayload[protocol.AgentRegisterPayload](env)
				regHash.Store(rp.ConfigHash)
				ack, _ := protocol.NewEnvelope("ack", protocol.TypeAgentRegisterAck, 7, 1, env.ID, protocol.AgentRegisterAckPayload{
					ServerID:             7,
					Role:                 protocol.RoleFull,
					HeartbeatIntervalSec: 1,
					StatsIntervalSec:     1,
				})
				_ = conn.WriteJSON(ack)
			case protocol.TypeAgentHeartbeat:
				hp, _ := protocol.DecodePayload[protocol.AgentHeartbeatPayload](env)
				hbHash.Store(hp.ConfigHash)
			case protocol.TypeStatsReport:
				sp, _ := protocol.DecodePayload[protocol.StatsReportPayload](env)
				reportsCh <- receivedReport{sess: snum, rep: sp}
				if snum == 1 {
					// Disconnect immediately WITHOUT sending stats.report_ack!
					return
				}
				ack, _ := protocol.NewEnvelope("sack", protocol.TypeStatsReportAck, 7, 2, env.ID, protocol.StatsReportAckPayload{
					ReportID: sp.ReportID,
					OK:       true,
				})
				_ = conn.WriteJSON(ack)
				select {
				case doneAcked <- struct{}{}:
				default:
				}
			}
		}
	}))
	defer srv.Close()

	var statsCalls atomic.Int32
	cli, err := NewClient(ClientConfig{
		ServerID:          7,
		Token:             token,
		Secret:            secret,
		Mode:              "ws",
		MasterURL:         srv.URL,
		HeartbeatInterval: 40 * time.Millisecond,
		StatsInterval:     40 * time.Millisecond,
		ConfigHashFn:      func() string { return "cfg-sha-abc" },
		StatsProvider: func() *protocol.StatsReportPayload {
			if statsCalls.Add(1) == 1 {
				now := time.Now().UTC().Unix()
				return &protocol.StatsReportPayload{
					WindowStart: now - 15,
					WindowEnd:   now,
					UserDeltas:  []protocol.UserTrafficDelta{{Email: "alice", UpBytes: 512, DownBytes: 1024}},
				}
			}
			return nil
		},
		Handler: func(_ context.Context, env protocol.Envelope) (*protocol.Envelope, error) {
			if env.Type == protocol.TypeStatsReportAck {
				handlerSawAck.Store(true)
			}
			return nil, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	runDone := make(chan error, 1)
	go func() { runDone <- cli.Run(ctx) }()

	var r1, r2 receivedReport
	select {
	case r1 = <-reportsCh:
	case <-time.After(3 * time.Second):
		t.Fatal("timeout waiting for initial stats.report")
	}
	if r1.rep.ReportID == "" {
		t.Fatalf("expected non-empty ReportID on stats.report, got %+v", r1.rep)
	}

	select {
	case r2 = <-reportsCh:
	case <-time.After(5 * time.Second):
		t.Fatal("timeout waiting for redelivered stats.report after reconnect")
	}
	if r2.sess <= r1.sess {
		t.Fatalf("expected redelivery on new WS session, got sess1=%d sess2=%d", r1.sess, r2.sess)
	}
	if r2.rep.ReportID != r1.rep.ReportID || len(r2.rep.UserDeltas) != 1 || r2.rep.UserDeltas[0].DownBytes != 1024 {
		t.Fatalf("redelivered report mismatch: first=%+v second=%+v", r1.rep, r2.rep)
	}

	select {
	case <-doneAcked:
	case <-time.After(2 * time.Second):
		t.Fatal("timeout waiting for ack")
	}
	// Wait briefly for ACK processing.
	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		if cli.PendingStatsCount() == 0 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if got := cli.PendingStatsCount(); got != 0 {
		t.Fatalf("expected pending stats cleared after ACK, got %d", got)
	}
	if handlerSawAck.Load() {
		t.Fatal("stats.report_ack must not be forwarded to CommandHandler")
	}
	if regHash.Load() != "cfg-sha-abc" {
		t.Fatalf("expected register ConfigHash=cfg-sha-abc, got %v", regHash.Load())
	}
	if hbHash.Load() != "cfg-sha-abc" {
		t.Fatalf("expected heartbeat ConfigHash=cfg-sha-abc, got %v", hbHash.Load())
	}
	cancel()
	<-runDone
}

func TestHTTPStatsReportRetryPreservesReportID(t *testing.T) {
	var mu sync.Mutex
	var attempts []protocol.StatsReportPayload
	var failFirst atomic.Bool
	failFirst.Store(true)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/agent/report" {
			w.WriteHeader(http.StatusOK)
			return
		}
		body, _ := io.ReadAll(r.Body)
		var env protocol.Envelope
		if err := json.Unmarshal(body, &env); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		sp, err := protocol.DecodePayload[protocol.StatsReportPayload](env)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		mu.Lock()
		attempts = append(attempts, sp)
		mu.Unlock()
		if failFirst.CompareAndSwap(true, false) {
			http.Error(w, "temporary outage", http.StatusInternalServerError)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	var statsCalls atomic.Int32
	cli, err := NewClient(ClientConfig{
		ServerID:          9,
		Token:             "t",
		Secret:            "s",
		Mode:              "http",
		MasterURL:         srv.URL,
		HeartbeatInterval: time.Second,
		StatsInterval:     40 * time.Millisecond,
		StatsProvider: func() *protocol.StatsReportPayload {
			if statsCalls.Add(1) == 1 {
				now := time.Now().UTC().Unix()
				return &protocol.StatsReportPayload{
					WindowStart: now - 15,
					WindowEnd:   now,
					UserDeltas:  []protocol.UserTrafficDelta{{Email: "bob", UpBytes: 2048}},
				}
			}
			return nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = cli.Run(ctx) }()

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		mu.Lock()
		n := len(attempts)
		mu.Unlock()
		if n >= 2 && cli.PendingStatsCount() == 0 {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	cancel()

	mu.Lock()
	got := append([]protocol.StatsReportPayload(nil), attempts...)
	mu.Unlock()
	if len(got) < 2 {
		t.Fatalf("expected retry after HTTP 500, got %d attempts", len(got))
	}
	if got[0].ReportID == "" || got[0].ReportID != got[1].ReportID || got[1].UserDeltas[0].UpBytes != 2048 {
		t.Fatalf("expected identical ReportID & payload on retry, got %+v", got)
	}
	if cli.PendingStatsCount() != 0 {
		t.Fatalf("expected queue empty after HTTP 200, got %d", cli.PendingStatsCount())
	}
}

func TestStatsQueuePersistenceToDisk(t *testing.T) {
	qPath := filepath.Join(t.TempDir(), "stats-queue.json")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "down", http.StatusInternalServerError)
	}))
	defer srv.Close()

	cli1, err := NewClient(ClientConfig{
		ServerID:       3,
		Token:          "t",
		Secret:         "s",
		Mode:           "http",
		MasterURL:      srv.URL,
		StatsQueuePath: qPath,
		StatsProvider: func() *protocol.StatsReportPayload {
			now := time.Now().UTC().Unix()
			return &protocol.StatsReportPayload{
				WindowStart: now - 10,
				WindowEnd:   now,
				UserDeltas:  []protocol.UserTrafficDelta{{Email: "persist", UpBytes: 999}},
			}
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	cli1.pushStats(context.Background(), "/api/agent/report")
	if cli1.PendingStatsCount() != 1 {
		t.Fatalf("expected 1 queued report, got %d", cli1.PendingStatsCount())
	}

	cli2, err := NewClient(ClientConfig{
		ServerID:       3,
		Token:          "t",
		Secret:         "s",
		Mode:           "http",
		MasterURL:      srv.URL,
		StatsQueuePath: qPath,
	})
	if err != nil {
		t.Fatal(err)
	}
	if cli2.PendingStatsCount() != 1 {
		t.Fatalf("expected reloaded pending queue len=1, got %d", cli2.PendingStatsCount())
	}
}
