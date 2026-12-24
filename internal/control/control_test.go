package control

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/AoiTrace/subseek-agent/internal/protocol"
	"github.com/gorilla/websocket"
)

func TestEndpointFailoverAndPrimaryRecovery(t *testing.T) {
	now := time.Unix(1700000000, 0)
	em := NewEndpointManager(
		"https://master.example.com",
		"agent.example.com",
		[]string{"https://b1", "https://b2", "https://b3", "https://b4", "https://b5", "https://b6-ignored"},
	)
	em.nowFn = func() time.Time { return now }
	em.primaryProbeInterval = 60 * time.Second

	eps := em.Endpoints()
	if len(eps) != 7 { // agent_domain + master_url + 5 backups (6th ignored)
		t.Fatalf("got %d endpoints (%v), want 7", len(eps), eps)
	}
	if eps[0] != "https://agent.example.com" {
		t.Fatalf("expected agent_domain first, got %s", eps[0])
	}

	// 2 failures stay on primary.
	if rot, _ := em.RecordFailure(); rot {
		t.Fatal("should not rotate after 1st failure")
	}
	if rot, _ := em.RecordFailure(); rot {
		t.Fatal("should not rotate after 2nd failure")
	}
	// 3rd failure rotates to master.example.com.
	if rot, next := em.RecordFailure(); !rot || next != "https://master.example.com" {
		t.Fatalf("expected rotation to master.example.com, got rot=%v next=%s", rot, next)
	}
	// After PrimaryProbeInterval, Current() probes primary again.
	now = now.Add(61 * time.Second)
	if cur := em.Current(); cur != "https://agent.example.com" {
		t.Fatalf("expected failback probe to primary, got %s", cur)
	}
	em.RecordSuccess()
	if em.ActiveIndex() != 0 {
		t.Fatalf("expected ActiveIndex 0 after recovery")
	}
}

func TestBackoffBoundsAndJitter(t *testing.T) {
	b := NewBackoff()
	b.randFn = func() float64 { return 0.0 } // -20%
	if d := b.Next(); d != 800*time.Millisecond {
		t.Fatalf("got %v want 800ms", d)
	}
	b.randFn = func() float64 { return 1.0 } // +20%
	if d := b.Next(); d != 2400*time.Millisecond {
		t.Fatalf("got %v want 2.4s", d)
	}
	b.randFn = func() float64 { return 0.5 } // 0% jitter
	var last time.Duration
	for i := 0; i < 10; i++ {
		last = b.Next()
	}
	if last != 60*time.Second {
		t.Fatalf("expected capped 60s backoff, got %v", last)
	}
	b.Reset()
	if d := b.Next(); d != 1*time.Second {
		t.Fatalf("expected reset to 1s, got %v", d)
	}
}

func TestWSModeEndToEnd(t *testing.T) {
	const secret = "ws-secret"
	const token = "ws-token"
	cache := protocol.NewNonceCache(time.Minute)
	upgrader := websocket.Upgrader{}

	gotReg := make(chan protocol.Envelope, 1)
	gotReply := make(chan protocol.Envelope, 1)
	gotStats := make(chan protocol.Envelope, 1)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if err := protocol.VerifyRequest(secret, r.Header, r.Method, r.URL.Path, nil, time.Now(), cache); err != nil {
			http.Error(w, err.Error(), http.StatusUnauthorized)
			return
		}
		conn, err := upgrader.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		defer conn.Close()

		var reg protocol.Envelope
		if err := conn.ReadJSON(&reg); err != nil {
			return
		}
		gotReg <- reg

		ack, _ := protocol.NewEnvelope("ack-1", protocol.TypeAgentRegisterAck, "srv-1", 1, reg.ID, protocol.AgentRegisterAckPayload{Accepted: true})
		_ = conn.WriteJSON(ack)

		cmd, _ := protocol.NewEnvelope("cmd-1", protocol.TypeRateLimitPush, "srv-1", 2, "", protocol.RateLimitPushPayload{ReplaceAll: true})
		_ = conn.WriteJSON(cmd)

		for {
			var env protocol.Envelope
			if err := conn.ReadJSON(&env); err != nil {
				return
			}
			switch env.Type {
			case protocol.TypeRateLimitAck:
				gotReply <- env
			case protocol.TypeStatsReport:
				gotStats <- env
			}
		}
	}))
	defer srv.Close()

	cli, err := NewClient(ClientConfig{
		ServerID:          "srv-1",
		Token:             token,
		Secret:            secret,
		Version:           "test",
		Role:              protocol.RoleFull,
		Mode:              "ws",
		MasterURL:         srv.URL,
		HeartbeatInterval: 100 * time.Millisecond,
		StatsInterval:     80 * time.Millisecond,
		StatsProvider: func() *protocol.StatsReportPayload {
			return &protocol.StatsReportPayload{WindowSec: 1, Users: []protocol.UserTrafficDelta{{Email: "alice", UpBytes: 100}}}
		},
		Handler: func(ctx context.Context, env protocol.Envelope) (*protocol.Envelope, error) {
			rep, err := protocol.NewEnvelope("r1", protocol.TypeRateLimitAck, "srv-1", 0, env.ID, protocol.RateLimitAckPayload{OK: true, Applied: 1})
			return &rep, err
		},
	})
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- cli.Run(ctx) }()

	select {
	case reg := <-gotReg:
		if reg.Type != protocol.TypeAgentRegister {
			t.Fatalf("expected agent.register, got %s", reg.Type)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timeout waiting for agent.register")
	}
	select {
	case rep := <-gotReply:
		if rep.ReplyTo != "cmd-1" {
			t.Fatalf("expected reply_to cmd-1, got %s", rep.ReplyTo)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timeout waiting for command reply")
	}
	select {
	case st := <-gotStats:
		if st.Type != protocol.TypeStatsReport {
			t.Fatalf("unexpected stats envelope: %s", st.Type)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timeout waiting for stats.report")
	}
	cancel()
	<-done
}

func TestHTTPModeFailoverAndPullMode(t *testing.T) {
	const secret = "s"
	const token = "t"
	var hbCount, cmdReplyCount atomic.Int32

	failingSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "down", http.StatusInternalServerError)
	}))
	defer failingSrv.Close()

	healthySrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		if err := protocol.VerifyRequest(secret, r.Header, r.Method, r.URL.Path, body, time.Now(), nil); err != nil {
			http.Error(w, err.Error(), http.StatusUnauthorized)
			return
		}
		switch r.URL.Path {
		case "/api/agent/heartbeat":
			hbCount.Add(1)
			w.WriteHeader(http.StatusOK)
		case "/api/agent/commands":
			if cmdReplyCount.Load() == 0 {
				cmd, _ := protocol.NewEnvelope("hc-1", protocol.TypeRateLimitPush, "srv-1", 1, "", protocol.RateLimitPushPayload{})
				_ = json.NewEncoder(w).Encode([]protocol.Envelope{cmd})
			} else {
				w.WriteHeader(http.StatusNoContent)
			}
		case "/api/agent/report":
			cmdReplyCount.Add(1)
			w.WriteHeader(http.StatusOK)
		}
	}))
	defer healthySrv.Close()

	cli, err := NewClient(ClientConfig{
		ServerID:          "srv-1",
		Token:             token,
		Secret:            secret,
		Mode:              "http",
		MasterURL:         failingSrv.URL,
		BackupMasterURLs:  []string{healthySrv.URL},
		HeartbeatInterval: 30 * time.Millisecond,
		StatsInterval:     time.Second,
		Handler: func(ctx context.Context, env protocol.Envelope) (*protocol.Envelope, error) {
			rep, _ := protocol.NewEnvelope("hr-1", protocol.TypeRateLimitAck, "srv-1", 0, env.ID, protocol.RateLimitAckPayload{OK: true})
			return &rep, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	go func() { _ = cli.Run(ctx) }()

	deadline := time.Now().Add(1500 * time.Millisecond)
	for time.Now().Before(deadline) {
		if hbCount.Load() > 0 && cmdReplyCount.Load() > 0 {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	cancel()
	if hbCount.Load() == 0 || cmdReplyCount.Load() == 0 {
		t.Fatalf("expected HTTP failover to healthy backup (hb=%d reply=%d)", hbCount.Load(), cmdReplyCount.Load())
	}

	// Pull mode test (ETag + 304).
	var syncHits atomic.Int32
	pullSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("If-None-Match") == `"v1"` {
			w.WriteHeader(http.StatusNotModified)
			return
		}
		w.Header().Set("ETag", `"v1"`)
		_ = json.NewEncoder(w).Encode(PullResponse{
			Version:    "v1",
			ConfigJSON: json.RawMessage(`{"inbounds":[]}`),
			RateLimits: &protocol.RateLimitPushPayload{ReplaceAll: true},
		})
	}))
	defer pullSrv.Close()

	pcli, err := NewClient(ClientConfig{
		ServerID:     "srv-1",
		Token:        token,
		Secret:       secret,
		Mode:         "pull",
		MasterURL:    pullSrv.URL,
		PullInterval: 30 * time.Millisecond,
		Handler: func(ctx context.Context, env protocol.Envelope) (*protocol.Envelope, error) {
			syncHits.Add(1)
			return nil, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	pctx, pcancel := context.WithTimeout(context.Background(), 180*time.Millisecond)
	defer pcancel()
	_ = pcli.Run(pctx)
	if syncHits.Load() != 2 {
		t.Fatalf("expected exactly 2 dispatches (config + ratelimits) with ETag 304 skipping repeats, got %d", syncHits.Load())
	}
}
