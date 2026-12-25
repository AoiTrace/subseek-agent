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
)

func TestHeartbeatAndRegisterCarryAgentAndDynamicXrayVersion(t *testing.T) {
	const secret = "ver-secret"
	const token = "ver-token"

	cases := []struct {
		name     string
		static   string
		fn       func() string
		wantXray string
	}{
		{
			name:     "dynamic_embedded",
			static:   "embedded-xray/fallback",
			fn:       func() string { return " embedded-xray/26.10.21 " },
			wantXray: "embedded-xray/26.10.21",
		},
		{
			name:     "dynamic_external",
			static:   "embedded-xray/fallback",
			fn:       func() string { return "external-xray/26.10.21" },
			wantXray: "external-xray/26.10.21",
		},
		{
			name:     "dynamic_disabled_empty",
			static:   "embedded-xray/fallback",
			fn:       func() string { return "" },
			wantXray: "",
		},
		{
			name:     "static_fallback_when_fn_nil",
			static:   " embedded-xray/25.1.1 ",
			fn:       nil,
			wantXray: "embedded-xray/25.1.1",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cli, err := NewClient(ClientConfig{
				ServerID:      10,
				Token:         token,
				Secret:        secret,
				Version:       " 0.9.0 ",
				Mode:          "http",
				MasterURL:     "https://panel.example.com",
				XrayMode:      "external",
				XrayVersion:   tc.static,
				XrayVersionFn: tc.fn,
			})
			if err != nil {
				t.Fatal(err)
			}

			regEnv, err := cli.buildRegisterEnvelope()
			if err != nil {
				t.Fatal(err)
			}
			reg, err := protocol.DecodePayload[protocol.AgentRegisterPayload](regEnv)
			if err != nil {
				t.Fatal(err)
			}
			if reg.XrayVersion != tc.wantXray {
				t.Fatalf("register xray_version = %q, want %q", reg.XrayVersion, tc.wantXray)
			}

			hbEnv, err := cli.buildHeartbeatEnvelope()
			if err != nil {
				t.Fatal(err)
			}
			hb, err := protocol.DecodePayload[protocol.AgentHeartbeatPayload](hbEnv)
			if err != nil {
				t.Fatal(err)
			}
			if hb.AgentVersion != "0.9.0" {
				t.Fatalf("heartbeat agent_version = %q, want 0.9.0", hb.AgentVersion)
			}
			if hb.XrayVersion != tc.wantXray {
				t.Fatalf("heartbeat xray_version = %q, want %q", hb.XrayVersion, tc.wantXray)
			}
		})
	}

	// Verify HTTP /api/agent/heartbeat transmits the version fields over the wire.
	gotHB := make(chan protocol.AgentHeartbeatPayload, 1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		if err := protocol.VerifyRequest(secret, r.Header, r.Method, r.URL.Path, body, time.Now(), nil); err != nil {
			http.Error(w, err.Error(), http.StatusUnauthorized)
			return
		}
		switch r.URL.Path {
		case "/api/agent/heartbeat":
			var env protocol.Envelope
			if err := json.Unmarshal(body, &env); err == nil {
				if hb, derr := protocol.DecodePayload[protocol.AgentHeartbeatPayload](env); derr == nil {
					select {
					case gotHB <- hb:
					default:
					}
				}
			}
			w.WriteHeader(http.StatusOK)
		case "/api/agent/commands":
			_ = json.NewEncoder(w).Encode(map[string]any{"commands": []protocol.Envelope{}})
		}
	}))
	defer srv.Close()

	cli, err := NewClient(ClientConfig{
		ServerID:          11,
		Token:             token,
		Secret:            secret,
		Version:           "0.9.1",
		Mode:              "http",
		MasterURL:         srv.URL,
		XrayMode:          "external",
		XrayVersion:       "embedded-xray/should-not-use",
		XrayVersionFn:     func() string { return "external-xray/26.10.21" },
		HeartbeatInterval: 40 * time.Millisecond,
		StatsInterval:     time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	go func() { _ = cli.Run(ctx) }()

	select {
	case hb := <-gotHB:
		if hb.AgentVersion != "0.9.1" || hb.XrayVersion != "external-xray/26.10.21" {
			t.Fatalf("HTTP heartbeat payload = %+v, want agent_version=0.9.1 xray_version=external-xray/26.10.21", hb)
		}
	case <-time.After(1500 * time.Millisecond):
		t.Fatal("timeout waiting for HTTP heartbeat")
	}
}

func TestPullModeConfigQueryMetadataAndHMAC(t *testing.T) {
	const secret = "pull-meta-secret"
	const token = "pull-meta-token"

	var mu sync.Mutex
	var gotQueries []map[string]string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		if err := protocol.VerifyRequest(secret, r.Header, r.Method, r.URL.Path, body, time.Now(), nil); err != nil {
			http.Error(w, err.Error(), http.StatusUnauthorized)
			return
		}
		if r.URL.Path != "/api/agent/config" {
			http.NotFound(w, r)
			return
		}
		q := r.URL.Query()
		entry := map[string]string{
			"version":       q.Get("version"),
			"agent_version": q.Get("agent_version"),
			"xray_version":  q.Get("xray_version"),
			"xray_mode":     q.Get("xray_mode"),
		}
		if _, has := q["xray_version"]; has {
			entry["has_xray_version"] = "true"
		}
		mu.Lock()
		gotQueries = append(gotQueries, entry)
		mu.Unlock()
		_ = json.NewEncoder(w).Encode(PullConfigResponse{UpToDate: true, Version: 7})
	}))
	defer srv.Close()

	activeMode := "external"
	activeVer := "external-xray/26.10.21"
	cli, err := NewClient(ClientConfig{
		ServerID:      12,
		Token:         token,
		Secret:        secret,
		Version:       "0.9.2",
		Mode:          "pull",
		MasterURL:     srv.URL,
		XrayMode:      "embedded",
		XrayStatusFn:  func() (string, bool, int, int) { return activeMode, true, 0, 0 },
		XrayVersionFn: func() string { return activeVer },
		ConfigVersion: 7,
	})
	if err != nil {
		t.Fatal(err)
	}

	if err := cli.pullOnce(context.Background()); err != nil {
		t.Fatalf("pullOnce(external) failed: %v", err)
	}

	activeMode = "disabled"
	activeVer = "embedded-xray/26.10.21"
	if err := cli.pullOnce(context.Background()); err != nil {
		t.Fatalf("pullOnce(disabled-with-core) failed: %v", err)
	}

	activeMode = "disabled"
	activeVer = ""
	if err := cli.pullOnce(context.Background()); err != nil {
		t.Fatalf("pullOnce(disabled-empty) failed: %v", err)
	}

	mu.Lock()
	defer mu.Unlock()
	if len(gotQueries) != 3 {
		t.Fatalf("got %d pull requests, want 3", len(gotQueries))
	}
	q0 := gotQueries[0]
	if q0["version"] != "7" || q0["agent_version"] != "0.9.2" || q0["xray_version"] != "external-xray/26.10.21" || q0["xray_mode"] != "external" {
		t.Fatalf("first pull query = %+v", q0)
	}
	q1 := gotQueries[1]
	if q1["version"] != "7" || q1["agent_version"] != "0.9.2" || q1["xray_version"] != "embedded-xray/26.10.21" || q1["xray_mode"] != "disabled" {
		t.Fatalf("second pull query = %+v", q1)
	}
	q2 := gotQueries[2]
	if q2["version"] != "7" || q2["agent_version"] != "0.9.2" || q2["xray_mode"] != "disabled" || q2["has_xray_version"] == "true" {
		t.Fatalf("third pull query = %+v (expected xray_version omitted when empty)", q2)
	}
}

func TestPullLoopPostsPeriodicHeartbeatToPullReport(t *testing.T) {
	const secret = "pull-hb-secret"
	const token = "pull-hb-token"

	gotHB := make(chan protocol.AgentHeartbeatPayload, 1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		if err := protocol.VerifyRequest(secret, r.Header, r.Method, r.URL.Path, body, time.Now(), nil); err != nil {
			http.Error(w, err.Error(), http.StatusUnauthorized)
			return
		}
		switch r.URL.Path {
		case "/api/agent/config":
			_ = json.NewEncoder(w).Encode(PullConfigResponse{UpToDate: true, Version: 4})
		case "/api/agent/pull-report":
			var env protocol.Envelope
			if err := json.Unmarshal(body, &env); err == nil && env.Type == protocol.TypeAgentHeartbeat {
				if hb, derr := protocol.DecodePayload[protocol.AgentHeartbeatPayload](env); derr == nil {
					select {
					case gotHB <- hb:
					default:
					}
				}
			}
			w.WriteHeader(http.StatusOK)
		}
	}))
	defer srv.Close()

	cli, err := NewClient(ClientConfig{
		ServerID:          13,
		Token:             token,
		Secret:            secret,
		Version:           "0.9.3",
		Mode:              "pull",
		MasterURL:         srv.URL,
		XrayMode:          "embedded",
		XrayStatusFn:      func() (string, bool, int, int) { return "embedded", true, 3, 2 },
		XrayVersionFn:     func() string { return "embedded-xray/26.10.21" },
		ConfigVersion:     4,
		HeartbeatInterval: 40 * time.Millisecond,
		PullInterval:      500 * time.Millisecond,
		StatsInterval:     500 * time.Millisecond,
	})
	if err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	go func() { _ = cli.Run(ctx) }()

	select {
	case hb := <-gotHB:
		if hb.AgentVersion != "0.9.3" || hb.XrayVersion != "embedded-xray/26.10.21" ||
			hb.XrayMode != "embedded" || !hb.XrayRunning || hb.ActiveConns != 3 || hb.OnlineUsers != 2 || hb.ConfigVersion != 4 {
			t.Fatalf("unexpected pull heartbeat payload: %+v", hb)
		}
	case <-time.After(1500 * time.Millisecond):
		t.Fatal("timeout waiting for agent.heartbeat posted to /api/agent/pull-report")
	}
}

func TestPullHeartbeatFailureRecordsFailureAndReportsError(t *testing.T) {
	var errCount atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "boom", http.StatusInternalServerError)
	}))
	defer srv.Close()

	backup := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer backup.Close()

	cli, err := NewClient(ClientConfig{
		ServerID:         14,
		Token:            "t",
		Secret:           "s",
		Mode:             "pull",
		MasterURL:        srv.URL,
		BackupMasterURLs: []string{backup.URL},
		OnError:          func(error) { errCount.Add(1) },
	})
	if err != nil {
		t.Fatal(err)
	}

	for i := 0; i < 3; i++ {
		cli.pushPullHeartbeat(context.Background())
	}
	if errCount.Load() != 3 {
		t.Fatalf("expected 3 reported errors, got %d", errCount.Load())
	}
	if got := cli.Endpoints().Current(); got != backup.URL {
		t.Fatalf("expected failover to backup %s after 3 heartbeat failures, got %s", backup.URL, got)
	}
}
