package control

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/AoiTrace/subseek-agent/internal/protocol"
	"github.com/gorilla/websocket"
)

func TestClientOnDynamicAckWSAndPullAndHTTPHeartbeat(t *testing.T) {
	const secret = "dyn-secret"
	const token = "dyn-token"

	t.Run("ws_register_ack", func(t *testing.T) {
		upgrader := websocket.Upgrader{}
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			conn, err := upgrader.Upgrade(w, r, nil)
			if err != nil {
				return
			}
			defer conn.Close()
			var reg protocol.Envelope
			if err := conn.ReadJSON(&reg); err != nil {
				return
			}
			ack, _ := protocol.NewEnvelope("ack-1", protocol.TypeAgentRegisterAck, 21, 1, reg.ID, protocol.AgentRegisterAckPayload{
				ServerID: 21,
				Role:     protocol.RoleMonitorOnly,
				XrayMode: "disabled",
			})
			_ = conn.WriteJSON(ack)
			time.Sleep(100 * time.Millisecond)
		}))
		defer srv.Close()

		got := make(chan RegisterAckInfo, 1)
		cli, err := NewClient(ClientConfig{
			Token:             token,
			Secret:            secret,
			Mode:              "ws",
			MasterURL:         srv.URL,
			HeartbeatInterval: time.Second,
			StatsInterval:     time.Second,
			OnDynamicAck: func(info RegisterAckInfo) {
				select {
				case got <- info:
				default:
				}
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		go func() { _ = cli.Run(ctx) }()

		select {
		case info := <-got:
			if info.ServerID != 21 || info.Role != protocol.RoleMonitorOnly || info.XrayMode != "disabled" {
				t.Fatalf("unexpected WS dynamic ack: %+v", info)
			}
		case <-time.After(1500 * time.Millisecond):
			t.Fatal("timeout waiting for WS OnDynamicAck")
		}
	})

	t.Run("http_heartbeat_response", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/api/agent/heartbeat":
				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(map[string]any{
					"ok":        true,
					"role":      protocol.RoleLiteLanding,
					"xray_mode": "disabled",
				})
			case "/api/agent/commands":
				_ = json.NewEncoder(w).Encode(map[string]any{"commands": []protocol.Envelope{}})
			}
		}))
		defer srv.Close()

		got := make(chan RegisterAckInfo, 1)
		cli, err := NewClient(ClientConfig{
			ServerID:          22,
			Token:             token,
			Secret:            secret,
			Mode:              "http",
			MasterURL:         srv.URL,
			HeartbeatInterval: 40 * time.Millisecond,
			StatsInterval:     time.Second,
			OnDynamicAck: func(info RegisterAckInfo) {
				select {
				case got <- info:
				default:
				}
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		go func() { _ = cli.Run(ctx) }()

		select {
		case info := <-got:
			if info.Role != protocol.RoleLiteLanding || info.XrayMode != "disabled" {
				t.Fatalf("unexpected HTTP heartbeat dynamic ack: %+v", info)
			}
		case <-time.After(1500 * time.Millisecond):
			t.Fatal("timeout waiting for HTTP heartbeat OnDynamicAck")
		}
	})

	t.Run("pull_config_response", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_ = json.NewEncoder(w).Encode(PullConfigResponse{
				UpToDate: true,
				Version:  0,
				Role:     protocol.RoleFull,
				XrayMode: "disabled",
			})
		}))
		defer srv.Close()

		got := make(chan RegisterAckInfo, 1)
		cli, err := NewClient(ClientConfig{
			ServerID:      23,
			Token:         token,
			Secret:        secret,
			Mode:          "pull",
			MasterURL:     srv.URL,
			PullInterval:  40 * time.Millisecond,
			StatsInterval: time.Second,
			OnDynamicAck: func(info RegisterAckInfo) {
				select {
				case got <- info:
				default:
				}
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		go func() { _ = cli.Run(ctx) }()

		select {
		case info := <-got:
			if info.Role != protocol.RoleFull || info.XrayMode != "disabled" {
				t.Fatalf("unexpected Pull OnDynamicAck: %+v", info)
			}
		case <-time.After(1500 * time.Millisecond):
			t.Fatal("timeout waiting for Pull OnDynamicAck")
		}
	})
}
