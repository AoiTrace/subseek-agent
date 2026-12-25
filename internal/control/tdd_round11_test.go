package control

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/AoiTrace/subseek-agent/internal/protocol"
)

func decodeJSONPayloadMap(t *testing.T, env protocol.Envelope) map[string]any {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal(env.Payload, &m); err != nil {
		t.Fatalf("unmarshal payload for %s: %v", env.Type, err)
	}
	return m
}

func TestBootIDPropagationAcrossRegisterHeartbeatCommandsAndConfig(t *testing.T) {
	const secret = "bootid-secret"
	const token = "bootid-token"

	var (
		mu             sync.Mutex
		commandsBootID string
		configBootID   string
		hbBootID       string
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		if err := protocol.VerifyRequest(secret, r.Header, r.Method, r.URL.Path, body, time.Now(), nil); err != nil {
			http.Error(w, "hmac mismatch: "+err.Error(), http.StatusUnauthorized)
			return
		}
		mu.Lock()
		defer mu.Unlock()
		switch r.URL.Path {
		case "/api/agent/heartbeat":
			var env protocol.Envelope
			if err := json.Unmarshal(body, &env); err == nil {
				var m map[string]any
				if json.Unmarshal(env.Payload, &m) == nil {
					if v, ok := m["boot_id"].(string); ok {
						hbBootID = v
					}
				}
			}
			w.WriteHeader(http.StatusOK)
		case "/api/agent/commands":
			commandsBootID = r.URL.Query().Get("boot_id")
			_ = json.NewEncoder(w).Encode(map[string]any{"commands": []protocol.Envelope{}})
		case "/api/agent/config":
			configBootID = r.URL.Query().Get("boot_id")
			_ = json.NewEncoder(w).Encode(PullConfigResponse{UpToDate: true, Version: 1})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	cli1, err := NewClient(ClientConfig{
		ServerID:  21,
		Token:     token,
		Secret:    secret,
		Version:   "0.9.5",
		Mode:      "http",
		MasterURL: srv.URL,
		XrayMode:  "embedded",
	})
	if err != nil {
		t.Fatal(err)
	}

	regEnv1, err := cli1.buildRegisterEnvelope()
	if err != nil {
		t.Fatal(err)
	}
	regMap1 := decodeJSONPayloadMap(t, regEnv1)
	regBootID1, _ := regMap1["boot_id"].(string)
	if regBootID1 == "" {
		t.Fatalf("register payload missing non-empty boot_id: %s", string(regEnv1.Payload))
	}

	if err := cli1.httpTick(context.Background()); err != nil {
		t.Fatalf("httpTick failed: %v", err)
	}
	if err := cli1.pullOnce(context.Background()); err != nil {
		t.Fatalf("pullOnce failed: %v", err)
	}

	mu.Lock()
	gotHB, gotCmd, gotCfg := hbBootID, commandsBootID, configBootID
	mu.Unlock()

	if gotHB != regBootID1 {
		t.Fatalf("heartbeat boot_id = %q, want %q", gotHB, regBootID1)
	}
	if gotCmd != regBootID1 {
		t.Fatalf("GET /api/agent/commands boot_id = %q, want %q", gotCmd, regBootID1)
	}
	if gotCfg != regBootID1 {
		t.Fatalf("GET /api/agent/config boot_id = %q, want %q", gotCfg, regBootID1)
	}

	// Simulate process restart via a new Client instance.
	cli2, err := NewClient(ClientConfig{
		ServerID:  21,
		Token:     token,
		Secret:    secret,
		Version:   "0.9.5",
		Mode:      "http",
		MasterURL: srv.URL,
		XrayMode:  "embedded",
	})
	if err != nil {
		t.Fatal(err)
	}
	regEnv2, err := cli2.buildRegisterEnvelope()
	if err != nil {
		t.Fatal(err)
	}
	regMap2 := decodeJSONPayloadMap(t, regEnv2)
	regBootID2, _ := regMap2["boot_id"].(string)
	if regBootID2 == "" {
		t.Fatalf("second register payload missing non-empty boot_id: %s", string(regEnv2.Payload))
	}
	if regBootID2 == regBootID1 {
		t.Fatalf("expected distinct boot_id across NewClient instances, both got %q", regBootID1)
	}
}

func TestPullOnceSkipsXraySynthesisWhenDisallowed(t *testing.T) {
	const secret = "pull-role-secret"
	const token = "pull-role-token"

	cases := []struct {
		name           string
		initRole       string
		initXrayMode   string
		statusMode     string
		respRole       string
		respXrayMode   string
		useConfigJSON  bool
		expectDispatch bool
	}{
		{
			name:           "lite_landing_skips_synthesis",
			initRole:       protocol.RoleLiteLanding,
			initXrayMode:   "embedded",
			expectDispatch: false,
		},
		{
			name:           "monitor_only_skips_synthesis",
			initRole:       protocol.RoleMonitorOnly,
			initXrayMode:   "embedded",
			useConfigJSON:  true,
			expectDispatch: false,
		},
		{
			name:           "full_with_resp_xray_disabled_skips_synthesis",
			initRole:       protocol.RoleFull,
			initXrayMode:   "embedded",
			respXrayMode:   "disabled",
			expectDispatch: false,
		},
		{
			name:           "full_with_status_xray_disabled_skips_synthesis",
			initRole:       protocol.RoleFull,
			initXrayMode:   "embedded",
			statusMode:     "disabled",
			expectDispatch: false,
		},
		{
			name:           "full_with_config_xray_disabled_skips_synthesis",
			initRole:       protocol.RoleFull,
			initXrayMode:   "disabled",
			expectDispatch: false,
		},
		{
			name:           "dynamic_role_downgrade_skips_synthesis",
			initRole:       protocol.RoleFull,
			initXrayMode:   "embedded",
			respRole:       protocol.RoleLiteLanding,
			expectDispatch: false,
		},
		{
			name:           "full_embedded_dispatches_synthesis",
			initRole:       protocol.RoleFull,
			initXrayMode:   "embedded",
			expectDispatch: true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var (
				mu             sync.Mutex
				postedTypes    []string
				handledTypes   []string
				handledFwdRule string
			)

			fwdCmd, err := protocol.NewEnvelope("cmd-fwd-1", protocol.TypeForwardSync, 30, 1, "", protocol.ForwardSyncPayload{
				Version: 3,
				Rules: []protocol.ForwardRule{
					{ID: "rule-1", Protocol: "tcp", ListenPort: 8080, TargetHost: "127.0.0.1", TargetPort: 9090, Enabled: true},
				},
			})
			if err != nil {
				t.Fatal(err)
			}

			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				body, _ := io.ReadAll(r.Body)
				if err := protocol.VerifyRequest(secret, r.Header, r.Method, r.URL.Path, body, time.Now(), nil); err != nil {
					http.Error(w, err.Error(), http.StatusUnauthorized)
					return
				}
				switch r.URL.Path {
				case "/api/agent/config":
					pr := PullConfigResponse{
						UpToDate: false,
						Version:  9,
						Role:     tc.respRole,
						XrayMode: tc.respXrayMode,
						RateLimits: &protocol.RateLimitPushPayload{
							Version: 4,
							Users:   []protocol.UserRateLimitPolicy{{Email: "u@example.com", SpeedLimitBPS: 1024}},
						},
						PendingCommands: []protocol.Envelope{fwdCmd},
					}
					if tc.useConfigJSON {
						pr.ConfigJSON = json.RawMessage(`{"inbounds":[]}`)
					} else {
						pr.Config = json.RawMessage(`{"inbounds":[]}`)
					}
					_ = json.NewEncoder(w).Encode(pr)
				case "/api/agent/pull-report":
					var env protocol.Envelope
					if err := json.Unmarshal(body, &env); err == nil {
						mu.Lock()
						postedTypes = append(postedTypes, env.Type)
						mu.Unlock()
					}
					w.WriteHeader(http.StatusOK)
				default:
					http.NotFound(w, r)
				}
			}))
			defer srv.Close()

			var statusFn func() (string, bool, int, int)
			if tc.statusMode != "" {
				sm := tc.statusMode
				statusFn = func() (string, bool, int, int) { return sm, false, 0, 0 }
			}

			cli, err := NewClient(ClientConfig{
				ServerID:      30,
				Token:         token,
				Secret:        secret,
				Mode:          "pull",
				MasterURL:     srv.URL,
				Role:          tc.initRole,
				XrayMode:      tc.initXrayMode,
				XrayStatusFn:  statusFn,
				ConfigVersion: 1,
				Handler: func(ctx context.Context, env protocol.Envelope) (*protocol.Envelope, error) {
					mu.Lock()
					handledTypes = append(handledTypes, env.Type)
					mu.Unlock()
					switch env.Type {
					case protocol.TypeXrayConfigSync:
						rep, _ := protocol.NewEnvelope("", protocol.TypeXrayConfigSyncResult, 30, 0, env.ID, protocol.XrayConfigSyncResultPayload{
							OK:    false,
							Error: "xray disabled for role",
						})
						return &rep, nil
					case protocol.TypeRateLimitPush:
						rep, _ := protocol.NewEnvelope("", protocol.TypeRateLimitAck, 30, 0, env.ID, protocol.RateLimitAckPayload{
							OK:    false,
							Error: "xray disabled for role",
						})
						return &rep, nil
					case protocol.TypeForwardSync:
						p, _ := protocol.DecodePayload[protocol.ForwardSyncPayload](env)
						if len(p.Rules) > 0 {
							mu.Lock()
							handledFwdRule = p.Rules[0].ID
							mu.Unlock()
						}
						rep, _ := protocol.NewEnvelope("", protocol.TypeForwardStatus, 30, 0, env.ID, protocol.ForwardStatusPayload{
							OK:           true,
							Version:      p.Version,
							ActiveEngine: "userspace",
						})
						return &rep, nil
					default:
						return nil, nil
					}
				},
			})
			if err != nil {
				t.Fatal(err)
			}

			if err := cli.pullOnce(context.Background()); err != nil {
				t.Fatalf("pullOnce failed: %v", err)
			}

			mu.Lock()
			gotHandled := append([]string(nil), handledTypes...)
			gotPosted := append([]string(nil), postedTypes...)
			gotFwd := handledFwdRule
			mu.Unlock()

			if gotFwd != "rule-1" {
				t.Fatalf("expected forward.sync pending command rule-1 dispatched, got %q (handled=%v)", gotFwd, gotHandled)
			}

			if tc.expectDispatch {
				if len(gotHandled) != 3 || gotHandled[0] != protocol.TypeXrayConfigSync || gotHandled[1] != protocol.TypeRateLimitPush || gotHandled[2] != protocol.TypeForwardSync {
					t.Fatalf("expected xray+ratelimit+forward dispatched, got handled=%v", gotHandled)
				}
				return
			}

			if len(gotHandled) != 1 || gotHandled[0] != protocol.TypeForwardSync {
				t.Fatalf("expected only forward.sync dispatched when xray disallowed, got handled=%v", gotHandled)
			}
			for _, pt := range gotPosted {
				if pt == protocol.TypeXrayConfigSyncResult || pt == protocol.TypeRateLimitAck {
					t.Fatalf("unexpected report %q posted to pull-report (all=%v)", pt, gotPosted)
				}
			}
			if len(gotPosted) != 1 || gotPosted[0] != protocol.TypeForwardStatus {
				t.Fatalf("expected only forward.status posted, got %v", gotPosted)
			}
			if cli.ConfigVersion() != 1 {
				t.Fatalf("expected ConfigVersion unchanged at 1, got %d", cli.ConfigVersion())
			}
		})
	}
}

func TestPullOnceXrayRunningQueryParam(t *testing.T) {
	const secret = "pull-running-secret"
	const token = "pull-running-token"

	var (
		mu      sync.Mutex
		hasKey  bool
		gotVal  string
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		if err := protocol.VerifyRequest(secret, r.Header, r.Method, r.URL.Path, body, time.Now(), nil); err != nil {
			http.Error(w, "hmac mismatch: "+err.Error(), http.StatusUnauthorized)
			return
		}
		if r.URL.Path != "/api/agent/config" {
			http.NotFound(w, r)
			return
		}
		q := r.URL.Query()
		mu.Lock()
		gotVal, hasKey = q.Get("xray_running"), q.Has("xray_running")
		mu.Unlock()
		_ = json.NewEncoder(w).Encode(PullConfigResponse{UpToDate: true, Version: 5})
	}))
	defer srv.Close()

	// 1. XrayStatusFn == nil -> xray_running omitted.
	cliNil, err := NewClient(ClientConfig{
		ServerID:      41,
		Token:         token,
		Secret:        secret,
		Mode:          "pull",
		MasterURL:     srv.URL,
		XrayMode:      "embedded",
		ConfigVersion: 5,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := cliNil.pullOnce(context.Background()); err != nil {
		t.Fatalf("pullOnce(nil XrayStatusFn) failed: %v", err)
	}
	mu.Lock()
	if hasKey {
		mu.Unlock()
		t.Fatalf("expected xray_running omitted when XrayStatusFn is nil, got %q", gotVal)
	}
	mu.Unlock()

	// 2. XrayStatusFn != nil -> xray_running=true and xray_running=false transmitted.
	running := true
	cli, err := NewClient(ClientConfig{
		ServerID:      42,
		Token:         token,
		Secret:        secret,
		Mode:          "pull",
		MasterURL:     srv.URL,
		XrayMode:      "embedded",
		XrayStatusFn:  func() (string, bool, int, int) { return "embedded", running, 0, 0 },
		ConfigVersion: 5,
	})
	if err != nil {
		t.Fatal(err)
	}

	if err := cli.pullOnce(context.Background()); err != nil {
		t.Fatalf("pullOnce(running=true) failed: %v", err)
	}
	mu.Lock()
	if !hasKey || gotVal != "true" {
		mu.Unlock()
		t.Fatalf("expected xray_running=true, got present=%v val=%q", hasKey, gotVal)
	}
	mu.Unlock()

	running = false
	if err := cli.pullOnce(context.Background()); err != nil {
		t.Fatalf("pullOnce(running=false) failed: %v", err)
	}
	mu.Lock()
	if !hasKey || gotVal != "false" {
		mu.Unlock()
		t.Fatalf("expected xray_running=false, got present=%v val=%q", hasKey, gotVal)
	}
	mu.Unlock()
}
