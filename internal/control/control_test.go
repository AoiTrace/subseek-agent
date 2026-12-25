package control

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"sync"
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
	if len(eps) != 7 {
		t.Fatalf("got %d endpoints (%v), want 7", len(eps), eps)
	}
	if eps[0] != "https://agent.example.com" {
		t.Fatalf("expected agent_domain first, got %s", eps[0])
	}
	if rot, _ := em.RecordFailure(); rot {
		t.Fatal("should not rotate after 1st failure")
	}
	if rot, _ := em.RecordFailure(); rot {
		t.Fatal("should not rotate after 2nd failure")
	}
	if rot, next := em.RecordFailure(); !rot || next != "https://master.example.com" {
		t.Fatalf("expected rotation to master.example.com, got rot=%v next=%s", rot, next)
	}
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
	b.randFn = func() float64 { return 0.0 }
	if d := b.Next(); d != 800*time.Millisecond {
		t.Fatalf("got %v want 800ms", d)
	}
	b.randFn = func() float64 { return 1.0 }
	if d := b.Next(); d != 2400*time.Millisecond {
		t.Fatalf("got %v want 2.4s", d)
	}
	b.randFn = func() float64 { return 0.5 }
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
	gotHB := make(chan protocol.Envelope, 1)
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

		ack, _ := protocol.NewEnvelope("ack-1", protocol.TypeAgentRegisterAck, 12, 1, reg.ID, protocol.AgentRegisterAckPayload{
			ServerID:             12,
			Role:                 protocol.RoleFull,
			HeartbeatIntervalSec: 1,
			StatsIntervalSec:     1,
			BackupMasterURLs:     []string{"https://b-ack.example.com"},
		})
		_ = conn.WriteJSON(ack)

		cmd, _ := protocol.NewEnvelope("cmd-1", protocol.TypeRateLimitPush, 12, 2, "", protocol.RateLimitPushPayload{Version: 3})
		_ = conn.WriteJSON(cmd)

		for {
			var env protocol.Envelope
			if err := conn.ReadJSON(&env); err != nil {
				return
			}
			switch env.Type {
			case protocol.TypeAgentHeartbeat:
				select {
				case gotHB <- env:
				default:
				}
			case protocol.TypeRateLimitAck:
				gotReply <- env
			case protocol.TypeStatsReport:
				select {
				case gotStats <- env:
				default:
				}
			}
		}
	}))
	defer srv.Close()

	var ackServerID atomic.Int64
	cli, err := NewClient(ClientConfig{
		ServerID:          0,
		Token:             token,
		Secret:            secret,
		Version:           "0.2.0",
		Role:              protocol.RoleFull,
		Mode:              "ws",
		MasterURL:         srv.URL,
		XrayVersion:       "embedded-xray/25.1.1",
		HeartbeatInterval: 60 * time.Millisecond,
		StatsInterval:     60 * time.Millisecond,
		OnRegisterAck: func(info RegisterAckInfo) {
			ackServerID.Store(info.ServerID)
		},
		StatsProvider: func() *protocol.StatsReportPayload {
			now := time.Now().UTC().Unix()
			return &protocol.StatsReportPayload{
				WindowStart: now - 15,
				WindowEnd:   now,
				UserDeltas:  []protocol.UserTrafficDelta{{Email: "alice", UpBytes: 100, OnlineIPs: []string{"1.2.3.4"}}},
				NICDelta:    protocol.NICDelta{Rx: 50, Tx: 60},
			}
		},
		Handler: func(ctx context.Context, env protocol.Envelope) (*protocol.Envelope, error) {
			rep, err := protocol.NewEnvelope("r1", protocol.TypeRateLimitAck, 0, 0, env.ID, protocol.RateLimitAckPayload{OK: true, Version: 3, Applied: 1})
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
		rp, err := protocol.DecodePayload[protocol.AgentRegisterPayload](reg)
		if err != nil || rp.AgentVersion != "0.2.0" || rp.XrayVersion != "embedded-xray/25.1.1" {
			t.Fatalf("unexpected register payload: %+v err=%v", rp, err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timeout waiting for agent.register")
	}
	select {
	case rep := <-gotReply:
		if rep.ReplyTo != "cmd-1" || rep.ServerID != 12 {
			t.Fatalf("expected reply_to cmd-1 with acked server_id=12, got %+v", rep)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timeout waiting for command reply")
	}
	select {
	case hb := <-gotHB:
		hp, err := protocol.DecodePayload[protocol.AgentHeartbeatPayload](hb)
		if err != nil || hb.ServerID != 12 {
			t.Fatalf("unexpected heartbeat: %+v err=%v", hp, err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timeout waiting for heartbeat")
	}
	select {
	case st := <-gotStats:
		sp, err := protocol.DecodePayload[protocol.StatsReportPayload](st)
		if err != nil || len(sp.UserDeltas) != 1 || sp.UserDeltas[0].OnlineIPs[0] != "1.2.3.4" {
			t.Fatalf("unexpected stats.report: %+v err=%v", sp, err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timeout waiting for stats.report")
	}
	if ackServerID.Load() != 12 {
		t.Fatalf("expected OnRegisterAck server_id=12, got %d", ackServerID.Load())
	}
	cancel()
	<-done
}

func TestHTTPCommandsObjectAndPullModeContract(t *testing.T) {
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
				cmd, _ := protocol.NewEnvelope("hc-1", protocol.TypeRateLimitPush, 12, 1, "", protocol.RateLimitPushPayload{Version: 1})
				// Master returns {"commands": [...]}.
				_ = json.NewEncoder(w).Encode(map[string]any{"commands": []protocol.Envelope{cmd}})
			} else {
				_ = json.NewEncoder(w).Encode(map[string]any{"commands": []protocol.Envelope{}})
			}
		case "/api/agent/report":
			cmdReplyCount.Add(1)
			w.WriteHeader(http.StatusOK)
		}
	}))
	defer healthySrv.Close()

	cli, err := NewClient(ClientConfig{
		ServerID:          12,
		Token:             token,
		Secret:            secret,
		Mode:              "http",
		MasterURL:         failingSrv.URL,
		BackupMasterURLs:  []string{healthySrv.URL},
		HeartbeatInterval: 30 * time.Millisecond,
		StatsInterval:     time.Second,
		Handler: func(ctx context.Context, env protocol.Envelope) (*protocol.Envelope, error) {
			rep, _ := protocol.NewEnvelope("hr-1", protocol.TypeRateLimitAck, 12, 0, env.ID, protocol.RateLimitAckPayload{OK: true})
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
		t.Fatalf("expected HTTP failover + {\"commands\":[...]} parse (hb=%d reply=%d)", hbCount.Load(), cmdReplyCount.Load())
	}

	// Pull mode: ?version=<v>, canonical signature path "/api/agent/config", POST replies to /api/agent/pull-report.
	var mu sync.Mutex
	var pullQueries []string
	var pullReports atomic.Int32
	var syncHits atomic.Int32

	pullSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		if err := protocol.VerifyRequest(secret, r.Header, r.Method, r.URL.Path, body, time.Now(), nil); err != nil {
			http.Error(w, err.Error(), http.StatusUnauthorized)
			return
		}
		if r.URL.Path == "/api/agent/pull-report" {
			pullReports.Add(1)
			w.WriteHeader(http.StatusOK)
			return
		}
		mu.Lock()
		pullQueries = append(pullQueries, r.URL.Query().Get("version"))
		mu.Unlock()
		if r.URL.Query().Get("version") == "5" {
			_ = json.NewEncoder(w).Encode(PullConfigResponse{UpToDate: true, Version: 5})
			return
		}
		pending, _ := protocol.NewEnvelope("pc-1", protocol.TypeXrayInboundsScan, 12, 1, "", protocol.XrayInboundsScanPayload{IncludeUsers: true})
		_ = json.NewEncoder(w).Encode(PullConfigResponse{
			UpToDate:        false,
			Version:         5,
			Config:          json.RawMessage(`{"inbounds":[]}`),
			RateLimits:      &protocol.RateLimitPushPayload{Version: 2},
			PendingCommands: []protocol.Envelope{pending},
		})
	}))
	defer pullSrv.Close()

	pcli, err := NewClient(ClientConfig{
		ServerID:      12,
		Token:         token,
		Secret:        secret,
		Mode:          "pull",
		MasterURL:     pullSrv.URL,
		PullInterval:  30 * time.Millisecond,
		StatsInterval: 50 * time.Millisecond,
		StatsProvider: func() *protocol.StatsReportPayload {
			now := time.Now().UTC().Unix()
			return &protocol.StatsReportPayload{WindowStart: now - 15, WindowEnd: now}
		},
		Handler: func(ctx context.Context, env protocol.Envelope) (*protocol.Envelope, error) {
			syncHits.Add(1)
			rep, _ := protocol.NewEnvelope("pr", protocol.TypeRateLimitAck, 12, 0, env.ID, protocol.RateLimitAckPayload{OK: true})
			return &rep, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	pctx, pcancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer pcancel()
	_ = pcli.Run(pctx)

	mu.Lock()
	qs := append([]string(nil), pullQueries...)
	mu.Unlock()
	if len(qs) < 2 || qs[0] != "0" || qs[1] != "5" {
		t.Fatalf("expected pull query versions [0, 5, ...], got %v", qs)
	}
	if syncHits.Load() != 3 || pullReports.Load() < 3 {
		t.Fatalf("expected 3 dispatches (config+ratelimit+pending) & >=3 pull-reports, got hits=%d reports=%d", syncHits.Load(), pullReports.Load())
	}
}
