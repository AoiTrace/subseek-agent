package control

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/AoiTrace/subseek-agent/internal/protocol"
	"github.com/gorilla/websocket"
)

// CommandHandler handles an incoming downlink envelope and optionally returns a reply envelope.
type CommandHandler func(ctx context.Context, env protocol.Envelope) (*protocol.Envelope, error)

// ClientConfig configures the three-mode (ws/http/pull) Master communication client.
type ClientConfig struct {
	ServerID              string
	Token                 string
	Secret                string
	Version               string
	Role                  string
	Mode                  string // "ws" | "http" | "pull"
	MasterURL             string
	AgentDomain           string
	BackupMasterURLs      []string
	XrayMode              string
	HeartbeatInterval     time.Duration
	StatsInterval         time.Duration
	PullInterval          time.Duration
	HTTPTimeout           time.Duration
	TLSInsecureSkipVerify bool
	Capabilities          []string

	MetricsProvider func() protocol.SystemMetrics
	StatsProvider   func() *protocol.StatsReportPayload
	XrayStatusFn    func() (mode string, running bool, activeConns int64)
	Handler         CommandHandler
	OnError         func(error)
}

// Client manages resilient control-plane connectivity in ws, http, or pull mode.
type Client struct {
	cfg       ClientConfig
	endpoints *EndpointManager
	backoff   *Backoff
	httpCli   *http.Client
	wsDialer  *websocket.Dialer

	seq    atomic.Uint64
	lastMu sync.Mutex
	etag   string

	wsMu   sync.Mutex
	wsConn *websocket.Conn

	outCh chan protocol.Envelope
}

// NewClient validates defaults and constructs a control plane Client.
func NewClient(cfg ClientConfig) (*Client, error) {
	if cfg.Mode == "" {
		cfg.Mode = "ws"
	}
	switch cfg.Mode {
	case "ws", "http", "pull":
	default:
		return nil, fmt.Errorf("unsupported control mode %q (want ws, http, or pull)", cfg.Mode)
	}
	if cfg.Role == "" {
		cfg.Role = protocol.RoleFull
	}
	if cfg.HeartbeatInterval <= 0 {
		cfg.HeartbeatInterval = 15 * time.Second
	}
	if cfg.StatsInterval <= 0 {
		cfg.StatsInterval = 15 * time.Second
	}
	if cfg.PullInterval <= 0 {
		cfg.PullInterval = 30 * time.Second
	}
	if cfg.HTTPTimeout <= 0 {
		cfg.HTTPTimeout = 15 * time.Second
	}
	eps := NewEndpointManager(cfg.MasterURL, cfg.AgentDomain, cfg.BackupMasterURLs)
	if len(eps.Endpoints()) == 0 {
		return nil, errors.New("at least one master_url or agent_domain is required")
	}

	tlsCfg := &tls.Config{
		MinVersion:         tls.VersionTLS12,
		InsecureSkipVerify: cfg.TLSInsecureSkipVerify,
	}
	transport := &http.Transport{
		TLSClientConfig: tlsCfg,
	}
	return &Client{
		cfg:       cfg,
		endpoints: eps,
		backoff:   NewBackoff(),
		httpCli: &http.Client{
			Timeout:   cfg.HTTPTimeout,
			Transport: transport,
		},
		wsDialer: &websocket.Dialer{
			TLSClientConfig:  tlsCfg,
			HandshakeTimeout: cfg.HTTPTimeout,
		},
		outCh: make(chan protocol.Envelope, 128),
	}, nil
}

// Endpoints exposes the ordered endpoint manager (useful for inspection and testing).
func (c *Client) Endpoints() *EndpointManager {
	return c.endpoints
}

// Send queues an uplink envelope for delivery (WS immediate queue, HTTP POST /api/agent/report).
func (c *Client) Send(ctx context.Context, env protocol.Envelope) error {
	if env.ServerID == "" {
		env.ServerID = c.cfg.ServerID
	}
	if env.Seq == 0 {
		env.Seq = c.seq.Add(1)
	}
	if env.Timestamp == 0 {
		env.Timestamp = time.Now().UTC().Unix()
	}
	if env.ID == "" {
		nonce, _ := protocol.GenerateNonce()
		env.ID = nonce
	}
	if c.cfg.Mode == "ws" {
		select {
		case c.outCh <- env:
			return nil
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	return c.postEnvelope(ctx, c.endpoints.Current(), "/api/agent/report", env)
}

// Run blocks until ctx is cancelled, continuously maintaining the configured control mode.
func (c *Client) Run(ctx context.Context) error {
	switch c.cfg.Mode {
	case "ws":
		return c.runWSLoop(ctx)
	case "http":
		return c.runHTTPLoop(ctx)
	case "pull":
		return c.runPullLoop(ctx)
	default:
		return fmt.Errorf("unknown mode %q", c.cfg.Mode)
	}
}

func (c *Client) reportErr(err error) {
	if err != nil && c.cfg.OnError != nil {
		c.cfg.OnError(err)
	}
}

func (c *Client) buildRegisterEnvelope() (protocol.Envelope, error) {
	host, _ := os.Hostname()
	xrayMode := c.cfg.XrayMode
	if c.cfg.XrayStatusFn != nil {
		m, _, _ := c.cfg.XrayStatusFn()
		if m != "" {
			xrayMode = m
		}
	}
	id, err := protocol.GenerateNonce()
	if err != nil {
		return protocol.Envelope{}, err
	}
	return protocol.NewEnvelope(id, protocol.TypeAgentRegister, c.cfg.ServerID, c.seq.Add(1), "", protocol.AgentRegisterPayload{
		Version:      c.cfg.Version,
		Role:         c.cfg.Role,
		XrayMode:     xrayMode,
		Hostname:     host,
		OS:           runtime.GOOS,
		Arch:         runtime.GOARCH,
		Capabilities: c.cfg.Capabilities,
	})
}

func (c *Client) buildHeartbeatEnvelope() (protocol.Envelope, error) {
	var metrics protocol.SystemMetrics
	if c.cfg.MetricsProvider != nil {
		metrics = c.cfg.MetricsProvider()
	}
	mode := c.cfg.XrayMode
	var running bool
	var activeConns int64
	if c.cfg.XrayStatusFn != nil {
		mode, running, activeConns = c.cfg.XrayStatusFn()
	}
	id, err := protocol.GenerateNonce()
	if err != nil {
		return protocol.Envelope{}, err
	}
	return protocol.NewEnvelope(id, protocol.TypeAgentHeartbeat, c.cfg.ServerID, c.seq.Add(1), "", protocol.AgentHeartbeatPayload{
		Role:        c.cfg.Role,
		XrayMode:    mode,
		XrayRunning: running,
		ActiveConns: activeConns,
		Metrics:     metrics,
	})
}

func wsURLFromHTTP(base, path string) (string, error) {
	u, err := url.Parse(base)
	if err != nil {
		return "", err
	}
	switch strings.ToLower(u.Scheme) {
	case "http":
		u.Scheme = "ws"
	case "https":
		u.Scheme = "wss"
	case "ws", "wss":
	default:
		return "", fmt.Errorf("unsupported scheme %q in endpoint %q", u.Scheme, base)
	}
	u.Path = strings.TrimRight(u.Path, "/") + path
	return u.String(), nil
}

func (c *Client) runWSLoop(ctx context.Context) error {
	for {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		endpoint := c.endpoints.Current()
		err := c.runWSSession(ctx, endpoint)
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if err != nil {
			c.reportErr(fmt.Errorf("ws session (%s): %w", endpoint, err))
			c.endpoints.RecordFailure()
		}
		delay := c.backoff.Next()
		timer := time.NewTimer(delay)
		select {
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		case <-timer.C:
		}
	}
}

func (c *Client) runWSSession(ctx context.Context, endpoint string) error {
	const wsPath = "/api/agent/ws"
	wsURL, err := wsURLFromHTTP(endpoint, wsPath)
	if err != nil {
		return err
	}
	headers, err := protocol.SignRequest(c.cfg.Secret, c.cfg.Token, http.MethodGet, wsPath, nil, time.Now(), "")
	if err != nil {
		return err
	}

	conn, _, err := c.wsDialer.DialContext(ctx, wsURL, headers)
	if err != nil {
		return err
	}
	c.wsMu.Lock()
	c.wsConn = conn
	c.wsMu.Unlock()
	defer func() {
		c.wsMu.Lock()
		c.wsConn = nil
		c.wsMu.Unlock()
		_ = conn.Close()
	}()

	c.endpoints.RecordSuccess()
	c.backoff.Reset()

	sessCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	var writeMu sync.Mutex
	writeEnv := func(env protocol.Envelope) error {
		writeMu.Lock()
		defer writeMu.Unlock()
		_ = conn.SetWriteDeadline(time.Now().Add(c.cfg.HTTPTimeout))
		return conn.WriteJSON(env)
	}

	regEnv, err := c.buildRegisterEnvelope()
	if err != nil {
		return err
	}
	if err := writeEnv(regEnv); err != nil {
		return err
	}

	errCh := make(chan error, 2)

	// Writer goroutine: handles heartbeats, stats reports, and queued envelopes.
	go func() {
		hbTicker := time.NewTicker(c.cfg.HeartbeatInterval)
		defer hbTicker.Stop()
		stTicker := time.NewTicker(c.cfg.StatsInterval)
		defer stTicker.Stop()
		for {
			select {
			case <-sessCtx.Done():
				errCh <- nil
				return
			case env := <-c.outCh:
				if err := writeEnv(env); err != nil {
					errCh <- err
					return
				}
			case <-hbTicker.C:
				env, err := c.buildHeartbeatEnvelope()
				if err == nil {
					if err := writeEnv(env); err != nil {
						errCh <- err
						return
					}
				}
			case <-stTicker.C:
				if c.cfg.StatsProvider == nil {
					continue
				}
				payload := c.cfg.StatsProvider()
				if payload == nil {
					continue
				}
				id, _ := protocol.GenerateNonce()
				env, err := protocol.NewEnvelope(id, protocol.TypeStatsReport, c.cfg.ServerID, c.seq.Add(1), "", payload)
				if err == nil {
					if err := writeEnv(env); err != nil {
						errCh <- err
						return
					}
				}
			}
		}
	}()

	// Reader goroutine: dispatches downlink envelopes to CommandHandler.
	go func() {
		for {
			var env protocol.Envelope
			if err := conn.ReadJSON(&env); err != nil {
				errCh <- err
				return
			}
			if env.Type == protocol.TypeAgentRegisterAck {
				if ack, err := protocol.DecodePayload[protocol.AgentRegisterAckPayload](env); err == nil && !ack.Accepted {
					errCh <- fmt.Errorf("registration rejected: %s", ack.Message)
					return
				}
				continue
			}
			if c.cfg.Handler != nil {
				reply, err := c.cfg.Handler(sessCtx, env)
				if err != nil {
					c.reportErr(fmt.Errorf("handle %s: %w", env.Type, err))
				}
				if reply != nil {
					if reply.ReplyTo == "" {
						reply.ReplyTo = env.ID
					}
					if reply.ServerID == "" {
						reply.ServerID = c.cfg.ServerID
					}
					if reply.Seq == 0 {
						reply.Seq = c.seq.Add(1)
					}
					if reply.ID == "" {
						reply.ID, _ = protocol.GenerateNonce()
					}
					if reply.Timestamp == 0 {
						reply.Timestamp = time.Now().UTC().Unix()
					}
					if err := writeEnv(*reply); err != nil {
						errCh <- err
						return
					}
				}
			}
		}
	}()

	select {
	case <-ctx.Done():
		_ = conn.WriteControl(websocket.CloseMessage, websocket.FormatCloseMessage(websocket.CloseNormalClosure, "shutdown"), time.Now().Add(time.Second))
		return ctx.Err()
	case err := <-errCh:
		return err
	}
}

func (c *Client) runHTTPLoop(ctx context.Context) error {
	hbTicker := time.NewTicker(c.cfg.HeartbeatInterval)
	defer hbTicker.Stop()
	stTicker := time.NewTicker(c.cfg.StatsInterval)
	defer stTicker.Stop()

	// Run one immediate heartbeat/command cycle on startup.
	if err := c.httpTick(ctx); err != nil {
		c.reportErr(err)
	}

	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-hbTicker.C:
			if err := c.httpTick(ctx); err != nil {
				c.reportErr(err)
			}
		case <-stTicker.C:
			if c.cfg.StatsProvider == nil {
				continue
			}
			payload := c.cfg.StatsProvider()
			if payload == nil {
				continue
			}
			id, _ := protocol.GenerateNonce()
			env, err := protocol.NewEnvelope(id, protocol.TypeStatsReport, c.cfg.ServerID, c.seq.Add(1), "", payload)
			if err != nil {
				continue
			}
			if err := c.postEnvelope(ctx, c.endpoints.Current(), "/api/agent/report", env); err != nil {
				c.endpoints.RecordFailure()
				c.reportErr(err)
			} else {
				c.endpoints.RecordSuccess()
			}
		}
	}
}

func (c *Client) httpTick(ctx context.Context) error {
	endpoint := c.endpoints.Current()
	hbEnv, err := c.buildHeartbeatEnvelope()
	if err != nil {
		return err
	}
	if err := c.postEnvelope(ctx, endpoint, "/api/agent/heartbeat", hbEnv); err != nil {
		c.endpoints.RecordFailure()
		return err
	}
	c.endpoints.RecordSuccess()

	cmds, err := c.getCommands(ctx, endpoint)
	if err != nil {
		c.endpoints.RecordFailure()
		return err
	}
	c.endpoints.RecordSuccess()

	for _, cmd := range cmds {
		if c.cfg.Handler == nil {
			continue
		}
		reply, err := c.cfg.Handler(ctx, cmd)
		if err != nil {
			c.reportErr(fmt.Errorf("handle %s: %w", cmd.Type, err))
		}
		if reply != nil {
			if reply.ReplyTo == "" {
				reply.ReplyTo = cmd.ID
			}
			if reply.ServerID == "" {
				reply.ServerID = c.cfg.ServerID
			}
			if err := c.postEnvelope(ctx, endpoint, "/api/agent/report", *reply); err != nil {
				c.reportErr(err)
			}
		}
	}
	return nil
}

func (c *Client) runPullLoop(ctx context.Context) error {
	ticker := time.NewTicker(c.cfg.PullInterval)
	defer ticker.Stop()

	if err := c.pullOnce(ctx); err != nil {
		c.reportErr(err)
	}

	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C:
			if err := c.pullOnce(ctx); err != nil {
				c.reportErr(err)
			}
		}
	}
}

// PullResponse mirrors the JSON payload returned by GET /api/agent/config in pull mode.
type PullResponse struct {
	Version    string                     `json:"version"`
	ConfigJSON json.RawMessage            `json:"config_json,omitempty"`
	RateLimits *protocol.RateLimitPushPayload `json:"rate_limits,omitempty"`
}

func (c *Client) pullOnce(ctx context.Context) error {
	const path = "/api/agent/config"
	endpoint := c.endpoints.Current()
	headers, err := protocol.SignRequest(c.cfg.Secret, c.cfg.Token, http.MethodGet, path, nil, time.Now(), "")
	if err != nil {
		return err
	}
	c.lastMu.Lock()
	etag := c.etag
	c.lastMu.Unlock()
	if etag != "" {
		headers.Set("If-None-Match", etag)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint+path, nil)
	if err != nil {
		return err
	}
	req.Header = headers

	resp, err := c.httpCli.Do(req)
	if err != nil {
		c.endpoints.RecordFailure()
		return err
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusNotModified {
		c.endpoints.RecordSuccess()
		return nil
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		c.endpoints.RecordFailure()
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 1024))
		return fmt.Errorf("pull config HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		c.endpoints.RecordFailure()
		return err
	}
	c.endpoints.RecordSuccess()

	if newTag := resp.Header.Get("ETag"); newTag != "" {
		c.lastMu.Lock()
		c.etag = newTag
		c.lastMu.Unlock()
	}

	if c.cfg.Handler == nil {
		return nil
	}
	var pr PullResponse
	if err := json.Unmarshal(body, &pr); err != nil {
		return fmt.Errorf("decode pull response: %w", err)
	}
	if len(pr.ConfigJSON) > 0 {
		id, _ := protocol.GenerateNonce()
		env, err := protocol.NewEnvelope(id, protocol.TypeXrayConfigSync, c.cfg.ServerID, c.seq.Add(1), "", protocol.XrayConfigSyncPayload{
			Mode:       "full",
			Version:    pr.Version,
			ConfigJSON: pr.ConfigJSON,
		})
		if err == nil {
			if _, err := c.cfg.Handler(ctx, env); err != nil {
				c.reportErr(err)
			}
		}
	}
	if pr.RateLimits != nil {
		id, _ := protocol.GenerateNonce()
		env, err := protocol.NewEnvelope(id, protocol.TypeRateLimitPush, c.cfg.ServerID, c.seq.Add(1), "", pr.RateLimits)
		if err == nil {
			if _, err := c.cfg.Handler(ctx, env); err != nil {
				c.reportErr(err)
			}
		}
	}
	return nil
}

func (c *Client) postEnvelope(ctx context.Context, endpoint, path string, env protocol.Envelope) error {
	body, err := json.Marshal(env)
	if err != nil {
		return err
	}
	headers, err := protocol.SignRequest(c.cfg.Secret, c.cfg.Token, http.MethodPost, path, body, time.Now(), "")
	if err != nil {
		return err
	}
	headers.Set("Content-Type", "application/json")

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint+path, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header = headers

	resp, err := c.httpCli.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("POST %s HTTP %d", path, resp.StatusCode)
	}
	return nil
}

func (c *Client) getCommands(ctx context.Context, endpoint string) ([]protocol.Envelope, error) {
	const path = "/api/agent/commands"
	headers, err := protocol.SignRequest(c.cfg.Secret, c.cfg.Token, http.MethodGet, path, nil, time.Now(), "")
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint+path, nil)
	if err != nil {
		return nil, err
	}
	req.Header = headers

	resp, err := c.httpCli.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNoContent {
		return nil, nil
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("GET %s HTTP %d", path, resp.StatusCode)
	}
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, err
	}
	if len(bytes.TrimSpace(body)) == 0 {
		return nil, nil
	}
	var cmds []protocol.Envelope
	if err := json.Unmarshal(body, &cmds); err != nil {
		return nil, fmt.Errorf("decode commands: %w", err)
	}
	return cmds, nil
}
