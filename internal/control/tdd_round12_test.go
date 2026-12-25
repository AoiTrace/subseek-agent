package control

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/AoiTrace/subseek-agent/internal/protocol"
)

func readClientRole(c *Client) string {
	c.cfgMu.RLock()
	defer c.cfgMu.RUnlock()
	return c.role
}

func TestHTTPTickHandlesInBandRegisterAckBeforeHandler(t *testing.T) {
	const secret = "http-inband-ack-secret"
	const token = "http-inband-ack-token"

	ackEnv, err := protocol.NewEnvelope("ack-1", protocol.TypeAgentRegisterAck, 55, 1, "", protocol.AgentRegisterAckPayload{
		ServerID: 55,
		Role:     protocol.RoleFull,
		XrayMode: "embedded",
	})
	if err != nil {
		t.Fatal(err)
	}
	syncEnv, err := protocol.NewEnvelope("sync-1", protocol.TypeXrayConfigSync, 55, 2, "", protocol.XrayConfigSyncPayload{
		Mode:       "full",
		Version:    1,
		FullConfig: json.RawMessage(`{"inbounds":[]}`),
	})
	if err != nil {
		t.Fatal(err)
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		if err := protocol.VerifyRequest(secret, r.Header, r.Method, r.URL.Path, body, time.Now(), nil); err != nil {
			http.Error(w, "hmac mismatch: "+err.Error(), http.StatusUnauthorized)
			return
		}
		switch r.URL.Path {
		case "/api/agent/heartbeat":
			w.WriteHeader(http.StatusOK)
		case "/api/agent/commands":
			_ = json.NewEncoder(w).Encode(map[string]any{"commands": []protocol.Envelope{ackEnv, syncEnv}})
		case "/api/agent/report":
			w.WriteHeader(http.StatusOK)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	var (
		mu     sync.Mutex
		events []string
	)
	var cli *Client
	cli, err = NewClient(ClientConfig{
		ServerID:  55,
		Token:     token,
		Secret:    secret,
		Mode:      "http",
		MasterURL: srv.URL,
		Role:      protocol.RoleLiteLanding,
		XrayMode:  "disabled",
		OnDynamicAck: func(info RegisterAckInfo) {
			mu.Lock()
			events = append(events, "dynamic_ack:"+info.Role+":"+info.XrayMode+":"+readClientRole(cli))
			mu.Unlock()
		},
		Handler: func(ctx context.Context, env protocol.Envelope) (*protocol.Envelope, error) {
			mu.Lock()
			events = append(events, "handler:"+env.Type+":"+readClientRole(cli))
			mu.Unlock()
			return nil, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	if err := cli.httpTick(context.Background()); err != nil {
		t.Fatalf("httpTick failed: %v", err)
	}

	mu.Lock()
	gotEvents := append([]string(nil), events...)
	mu.Unlock()

	want := []string{
		"dynamic_ack:full:embedded:full",
		"handler:xray.config.sync:full",
	}
	if !reflect.DeepEqual(gotEvents, want) {
		t.Fatalf("events = %v, want %v", gotEvents, want)
	}
	if gotRole := readClientRole(cli); gotRole != protocol.RoleFull {
		t.Fatalf("cli.role = %q, want %q", gotRole, protocol.RoleFull)
	}
}

func TestPullOnceHandlesInBandRegisterAckBeforeSubsequentCommands(t *testing.T) {
	const secret = "pull-inband-ack-secret"
	const token = "pull-inband-ack-token"

	ackEnv, err := protocol.NewEnvelope("ack-pull-1", protocol.TypeAgentRegisterAck, 56, 1, "", protocol.AgentRegisterAckPayload{
		ServerID: 56,
		Role:     protocol.RoleFull,
		XrayMode: "embedded",
	})
	if err != nil {
		t.Fatal(err)
	}
	syncEnv, err := protocol.NewEnvelope("sync-pull-1", protocol.TypeXrayConfigSync, 56, 2, "", protocol.XrayConfigSyncPayload{
		Mode:       "full",
		Version:    2,
		FullConfig: json.RawMessage(`{"inbounds":[]}`),
	})
	if err != nil {
		t.Fatal(err)
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		if err := protocol.VerifyRequest(secret, r.Header, r.Method, r.URL.Path, body, time.Now(), nil); err != nil {
			http.Error(w, "hmac mismatch: "+err.Error(), http.StatusUnauthorized)
			return
		}
		switch r.URL.Path {
		case "/api/agent/config":
			_ = json.NewEncoder(w).Encode(PullConfigResponse{
				UpToDate:        true,
				Version:         1,
				PendingCommands: []protocol.Envelope{ackEnv, syncEnv},
			})
		case "/api/agent/pull-report":
			w.WriteHeader(http.StatusOK)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	var (
		mu     sync.Mutex
		events []string
	)
	var cli *Client
	cli, err = NewClient(ClientConfig{
		ServerID:  56,
		Token:     token,
		Secret:    secret,
		Mode:      "pull",
		MasterURL: srv.URL,
		Role:      protocol.RoleLiteLanding,
		XrayMode:  "disabled",
		OnDynamicAck: func(info RegisterAckInfo) {
			mu.Lock()
			events = append(events, "dynamic_ack:"+info.Role+":"+info.XrayMode+":"+readClientRole(cli))
			mu.Unlock()
		},
		Handler: func(ctx context.Context, env protocol.Envelope) (*protocol.Envelope, error) {
			mu.Lock()
			events = append(events, "handler:"+env.Type+":"+readClientRole(cli))
			mu.Unlock()
			return nil, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	if err := cli.pullOnce(context.Background()); err != nil {
		t.Fatalf("pullOnce failed: %v", err)
	}

	mu.Lock()
	gotEvents := append([]string(nil), events...)
	mu.Unlock()

	want := []string{
		"dynamic_ack:::lite_landing",
		"dynamic_ack:full:embedded:full",
		"handler:xray.config.sync:full",
	}
	if !reflect.DeepEqual(gotEvents, want) {
		t.Fatalf("events = %v, want %v", gotEvents, want)
	}
	if gotRole := readClientRole(cli); gotRole != protocol.RoleFull {
		t.Fatalf("cli.role = %q, want %q", gotRole, protocol.RoleFull)
	}
}

func TestHTTPTickReportsErrorOnInvalidInBandRegisterAckAndContinues(t *testing.T) {
	const secret = "http-bad-ack-secret"
	const token = "http-bad-ack-token"

	badAck := protocol.Envelope{
		ID:      "bad-ack-1",
		Type:    protocol.TypeAgentRegisterAck,
		Payload: json.RawMessage(`"not-an-object"`),
	}
	syncEnv, err := protocol.NewEnvelope("sync-2", protocol.TypeXrayConfigSync, 57, 2, "", protocol.XrayConfigSyncPayload{
		Mode:    "full",
		Version: 1,
	})
	if err != nil {
		t.Fatal(err)
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		if err := protocol.VerifyRequest(secret, r.Header, r.Method, r.URL.Path, body, time.Now(), nil); err != nil {
			http.Error(w, "hmac mismatch: "+err.Error(), http.StatusUnauthorized)
			return
		}
		switch r.URL.Path {
		case "/api/agent/heartbeat":
			w.WriteHeader(http.StatusOK)
		case "/api/agent/commands":
			_ = json.NewEncoder(w).Encode(map[string]any{"commands": []protocol.Envelope{badAck, syncEnv}})
		case "/api/agent/report":
			w.WriteHeader(http.StatusOK)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	var (
		mu      sync.Mutex
		errs    []string
		handled []string
	)
	cli, err := NewClient(ClientConfig{
		ServerID:  57,
		Token:     token,
		Secret:    secret,
		Mode:      "http",
		MasterURL: srv.URL,
		Role:      protocol.RoleFull,
		XrayMode:  "embedded",
		OnError: func(e error) {
			mu.Lock()
			errs = append(errs, e.Error())
			mu.Unlock()
		},
		Handler: func(ctx context.Context, env protocol.Envelope) (*protocol.Envelope, error) {
			mu.Lock()
			handled = append(handled, env.Type)
			mu.Unlock()
			return nil, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	if err := cli.httpTick(context.Background()); err != nil {
		t.Fatalf("httpTick failed: %v", err)
	}

	mu.Lock()
	gotErrs := append([]string(nil), errs...)
	gotHandled := append([]string(nil), handled...)
	mu.Unlock()

	if len(gotErrs) != 1 || !strings.Contains(gotErrs[0], "invalid register_ack") {
		t.Fatalf("errs = %v, want single invalid register_ack error", gotErrs)
	}
	wantHandled := []string{protocol.TypeXrayConfigSync}
	if !reflect.DeepEqual(gotHandled, wantHandled) {
		t.Fatalf("handled = %v, want %v", gotHandled, wantHandled)
	}
}
