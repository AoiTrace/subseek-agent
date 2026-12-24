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
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/AoiTrace/subseek-agent/internal/protocol"
	"github.com/gorilla/websocket"
)

// CommandHandler handles an incoming downlink envelope and optionally returns a reply envelope.
type CommandHandler func(ctx context.Context, env protocol.Envelope) (*protocol.Envelope, error)

// RegisterAckInfo captures dynamic runtime config received via register_ack or pull response.
type RegisterAckInfo struct {
	ServerID             int64
	Role                 string
	CommMode             string
	XrayMode             string
	AgentDomain          string
	BackupMasterURLs     []string
	ConfigVersion        int64
	HeartbeatIntervalSec int
	StatsIntervalSec     int
	PullIntervalSec      int
	TrafficLimitBytes    int64
	NeedConfigSync       bool
}

// ClientConfig configures the three-mode (ws/http/pull) Master communication client.
type ClientConfig struct {
	ServerID              int64
	Token                 string
	Secret                string
	Version               string
	Role                  string
	Mode                  string // "ws" | "http" | "pull"
	MasterURL             string
	AgentDomain           string
	BackupMasterURLs      []string
	XrayMode              string
	XrayVersion           string
	ConfigVersion         int64
	HeartbeatInterval     time.Duration
	StatsInterval         time.Duration
	PullInterval          time.Duration
	HTTPTimeout           time.Duration
	TLSInsecureSkipVerify bool
	Capabilities          []string

	MetricsProvider func() protocol.SystemMetrics
	StatsProvider   func() *protocol.StatsReportPayload
	StatsQueuePath  string
	XrayStatusFn    func() (mode string, running bool, activeConns int, onlineUsers int)
	ConfigVersionFn func() int64
	ConfigHashFn    func() string
	OnRegisterAck   func(RegisterAckInfo)
	Handler         CommandHandler
	OnError         func(error)
}

const maxPendingStats = 512

// Client manages resilient control-plane connectivity in ws, http, or pull mode.
type Client struct {
	cfg       ClientConfig
	endpoints *EndpointManager
	backoff   *Backoff
	httpCli   *http.Client
	wsDialer  *websocket.Dialer

	cfgMu         sync.RWMutex
	serverID      int64
	role          string
	masterURL     string
	agentDomain   string
	configVersion int64
	hbInterval    time.Duration
	statsInterval time.Duration
	pullInterval  time.Duration

	instanceID   string
	reportSeq    atomic.Uint64
	statsMu      sync.Mutex
	pendingStats []*protocol.StatsReportPayload

	seq    atomic.Uint64
	wsMu   sync.Mutex
	wsConn *websocket.Conn
	outCh  chan protocol.Envelope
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
	transport := &http.Transport{TLSClientConfig: tlsCfg}
	instanceID, err := protocol.GenerateNonce()
	if err != nil {
		instanceID = strconv.FormatInt(time.Now().UnixNano(), 36)
	}
	cli := &Client{
		cfg:           cfg,
		endpoints:     eps,
		backoff:       NewBackoff(),
		serverID:      cfg.ServerID,
		role:          cfg.Role,
		masterURL:     cfg.MasterURL,
		agentDomain:   cfg.AgentDomain,
		configVersion: cfg.ConfigVersion,
		hbInterval:    cfg.HeartbeatInterval,
		statsInterval: cfg.StatsInterval,
		pullInterval:  cfg.PullInterval,
		instanceID:    instanceID,
		httpCli: &http.Client{
			Timeout:   cfg.HTTPTimeout,
			Transport: transport,
		},
		wsDialer: &websocket.Dialer{
			TLSClientConfig:  tlsCfg,
			HandshakeTimeout: cfg.HTTPTimeout,
		},
		outCh: make(chan protocol.Envelope, 128),
	}
	cli.loadStatsQueue()
	return cli, nil
}

// Endpoints exposes the ordered endpoint manager.
func (c *Client) Endpoints() *EndpointManager {
	return c.endpoints
}

// ServerID returns the current server_id (may be updated by register_ack).
func (c *Client) ServerID() int64 {
	c.cfgMu.RLock()
	defer c.cfgMu.RUnlock()
	return c.serverID
}

// ConfigVersion returns the current tracked config version.
func (c *Client) ConfigVersion() int64 {
	if c.cfg.ConfigVersionFn != nil {
		return c.cfg.ConfigVersionFn()
	}
	c.cfgMu.RLock()
	defer c.cfgMu.RUnlock()
	return c.configVersion
}

// ConfigHash returns the current tracked config hash if provided.
func (c *Client) ConfigHash() string {
	if c.cfg.ConfigHashFn != nil {
		return c.cfg.ConfigHashFn()
	}
	return ""
}

// PendingStatsCount returns the number of unacknowledged stats reports in the delivery queue.
func (c *Client) PendingStatsCount() int {
	c.statsMu.Lock()
	defer c.statsMu.Unlock()
	return len(c.pendingStats)
}

func (c *Client) enqueueStats(p *protocol.StatsReportPayload) *protocol.StatsReportPayload {
	if p == nil {
		return nil
	}
	cp := *p
	if cp.ReportID == "" {
		cp.ReportID = fmt.Sprintf("%s-%d", c.instanceID, c.reportSeq.Add(1))
	}
	c.statsMu.Lock()
	if len(c.pendingStats) >= maxPendingStats {
		drop := len(c.pendingStats) - maxPendingStats + 1
		c.pendingStats = append([]*protocol.StatsReportPayload(nil), c.pendingStats[drop:]...)
	}
	c.pendingStats = append(c.pendingStats, &cp)
	c.saveStatsQueueLocked()
	c.statsMu.Unlock()
	return &cp
}

func (c *Client) ackStats(reportID string) {
	if reportID == "" {
		return
	}
	c.statsMu.Lock()
	defer c.statsMu.Unlock()
	idx := -1
	for i, item := range c.pendingStats {
		if item.ReportID == reportID {
			idx = i
			break
		}
	}
	if idx < 0 {
		return
	}
	c.pendingStats = append(c.pendingStats[:idx], c.pendingStats[idx+1:]...)
	c.saveStatsQueueLocked()
}

func (c *Client) snapshotPendingStats() []*protocol.StatsReportPayload {
	c.statsMu.Lock()
	defer c.statsMu.Unlock()
	if len(c.pendingStats) == 0 {
		return nil
	}
	out := make([]*protocol.StatsReportPayload, len(c.pendingStats))
	copy(out, c.pendingStats)
	return out
}

func (c *Client) loadStatsQueue() {
	path := strings.TrimSpace(c.cfg.StatsQueuePath)
	if path == "" {
		return
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return
	}
	var items []*protocol.StatsReportPayload
	if err := json.Unmarshal(data, &items); err != nil {
		return
	}
	if len(items) > maxPendingStats {
		items = items[len(items)-maxPendingStats:]
	}
	c.statsMu.Lock()
	c.pendingStats = items
	c.statsMu.Unlock()
}

func (c *Client) saveStatsQueueLocked() {
	path := strings.TrimSpace(c.cfg.StatsQueuePath)
	if path == "" {
		return
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return
	}
	data, err := json.Marshal(c.pendingStats)
	if err != nil {
		return
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
	}
}

func (c *Client) newStatsEnvelope(payload *protocol.StatsReportPayload) (protocol.Envelope, error) {
	id, err := protocol.GenerateNonce()
	if err != nil {
		return protocol.Envelope{}, err
	}
	return protocol.NewEnvelope(id, protocol.TypeStatsReport, c.ServerID(), c.seq.Add(1), "", payload)
}

// SetConfigVersion updates the locally stored config version.
func (c *Client) SetConfigVersion(v int64) {
	c.cfgMu.Lock()
	c.configVersion = v
	c.cfgMu.Unlock()
}

func (c *Client) applyDynamicAck(info RegisterAckInfo) {
	c.cfgMu.Lock()
	if info.ServerID > 0 {
		c.serverID = info.ServerID
	}
	if info.Role != "" {
		c.role = info.Role
	}
	if info.AgentDomain != "" {
		c.agentDomain = info.AgentDomain
	}
	if info.HeartbeatIntervalSec > 0 {
		c.hbInterval = time.Duration(info.HeartbeatIntervalSec) * time.Second
	}
	if info.StatsIntervalSec > 0 {
		c.statsInterval = time.Duration(info.StatsIntervalSec) * time.Second
	}
	if info.PullIntervalSec > 0 {
		c.pullInterval = time.Duration(info.PullIntervalSec) * time.Second
	}
	masterURL := c.masterURL
	agentDomain := c.agentDomain
	backups := info.BackupMasterURLs
	c.cfgMu.Unlock()

	if info.AgentDomain != "" || len(backups) > 0 {
		if len(backups) == 0 {
			backups = c.cfg.BackupMasterURLs
		}
		c.endpoints.Update(masterURL, agentDomain, backups)
	}
	if c.cfg.OnRegisterAck != nil {
		c.cfg.OnRegisterAck(info)
	}
}

// Send queues an uplink envelope for delivery (WS immediate queue, HTTP /api/agent/report, Pull /api/agent/pull-report).
func (c *Client) Send(ctx context.Context, env protocol.Envelope) error {
	if env.ServerID == 0 {
		env.ServerID = c.ServerID()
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
	reportPath := "/api/agent/report"
	if c.cfg.Mode == "pull" {
		reportPath = "/api/agent/pull-report"
	}
	return c.postEnvelope(ctx, c.endpoints.Current(), reportPath, env)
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
		m, _, _, _ := c.cfg.XrayStatusFn()
		if m != "" {
			xrayMode = m
		}
	}
	c.cfgMu.RLock()
	role := c.role
	serverID := c.serverID
	c.cfgMu.RUnlock()

	id, err := protocol.GenerateNonce()
	if err != nil {
		return protocol.Envelope{}, err
	}
	return protocol.NewEnvelope(id, protocol.TypeAgentRegister, serverID, c.seq.Add(1), "", protocol.AgentRegisterPayload{
		AgentVersion:  c.cfg.Version,
		Role:          role,
		XrayMode:      xrayMode,
		XrayVersion:   c.cfg.XrayVersion,
		OS:            runtime.GOOS,
		Arch:          runtime.GOARCH,
		Hostname:      host,
		Capabilities:  c.cfg.Capabilities,
		ConfigVersion: c.ConfigVersion(),
		ConfigHash:    c.ConfigHash(),
	})
}

func (c *Client) buildHeartbeatEnvelope() (protocol.Envelope, error) {
	var metrics protocol.SystemMetrics
	if c.cfg.MetricsProvider != nil {
		metrics = c.cfg.MetricsProvider()
	}
	mode := c.cfg.XrayMode
	var running bool
	var activeConns, onlineUsers int
	if c.cfg.XrayStatusFn != nil {
		mode, running, activeConns, onlineUsers = c.cfg.XrayStatusFn()
	}
	id, err := protocol.GenerateNonce()
	if err != nil {
		return protocol.Envelope{}, err
	}
	return protocol.NewEnvelope(id, protocol.TypeAgentHeartbeat, c.ServerID(), c.seq.Add(1), "", protocol.AgentHeartbeatPayload{
		UptimeSec:     int64(metrics.UptimeSec),
		CPUPct:        metrics.CPUPercent,
		MemUsed:       metrics.MemUsedB,
		MemTotal:      metrics.MemTotalB,
		DiskUsed:      metrics.DiskUsedB,
		DiskTotal:     metrics.DiskTotalB,
		Load1:         metrics.Load1,
		NICRxBytes:    metrics.NetRxBytes,
		NICTxBytes:    metrics.NetTxBytes,
		XrayRunning:   running,
		XrayMode:      mode,
		ConfigVersion: c.ConfigVersion(),
		ConfigHash:    c.ConfigHash(),
		ActiveConns:   activeConns,
		OnlineUsers:   onlineUsers,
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

	c.cfgMu.RLock()
	hbDur := c.hbInterval
	stDur := c.statsInterval
	c.cfgMu.RUnlock()

	go func() {
		hbTicker := time.NewTicker(hbDur)
		defer hbTicker.Stop()
		stTicker := time.NewTicker(stDur)
		defer stTicker.Stop()
		for _, pending := range c.snapshotPendingStats() {
			env, err := c.newStatsEnvelope(pending)
			if err != nil {
				continue
			}
			if err := writeEnv(env); err != nil {
				errCh <- err
				return
			}
		}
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
				queued := c.enqueueStats(payload)
				env, err := c.newStatsEnvelope(queued)
				if err == nil {
					if err := writeEnv(env); err != nil {
						errCh <- err
						return
					}
				}
			}
		}
	}()

	go func() {
		for {
			var env protocol.Envelope
			if err := conn.ReadJSON(&env); err != nil {
				errCh <- err
				return
			}
			if env.Type == protocol.TypeAgentRegisterAck {
				ack, err := protocol.DecodePayload[protocol.AgentRegisterAckPayload](env)
				if err != nil {
					errCh <- fmt.Errorf("invalid register_ack: %w", err)
					return
				}
				if ack.Accepted != nil && !*ack.Accepted {
					errCh <- fmt.Errorf("registration rejected: %s", ack.Message)
					return
				}
				c.applyDynamicAck(RegisterAckInfo{
					ServerID:             ack.ServerID,
					Role:                 ack.Role,
					CommMode:             ack.CommMode,
					XrayMode:             ack.XrayMode,
					AgentDomain:          ack.AgentDomain,
					BackupMasterURLs:     ack.BackupMasterURLs,
					ConfigVersion:        ack.ConfigVersion,
					HeartbeatIntervalSec: ack.HeartbeatIntervalSec,
					StatsIntervalSec:     ack.StatsIntervalSec,
					PullIntervalSec:      ack.PullIntervalSec,
					TrafficLimitBytes:    ack.TrafficLimitBytes,
					NeedConfigSync:       ack.NeedConfigSync,
				})
				continue
			}
			if env.Type == protocol.TypeStatsReportAck {
				ack, err := protocol.DecodePayload[protocol.StatsReportAckPayload](env)
				if err != nil {
					c.reportErr(fmt.Errorf("invalid stats.report_ack: %w", err))
					continue
				}
				rid := strings.TrimSpace(ack.ReportID)
				if rid == "" {
					rid = strings.TrimSpace(env.ReplyTo)
				}
				if ack.OK && rid != "" {
					c.ackStats(rid)
				}
				continue
			}
			if c.cfg.Handler != nil {
				reply, err := c.cfg.Handler(sessCtx, env)
				if err != nil {
					c.reportErr(fmt.Errorf("handle %s: %w", env.Type, err))
				}
				if reply != nil {
					c.fillReplyMeta(reply, env.ID)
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

func (c *Client) fillReplyMeta(reply *protocol.Envelope, replyTo string) {
	if reply.ReplyTo == "" {
		reply.ReplyTo = replyTo
	}
	if reply.ServerID == 0 {
		reply.ServerID = c.ServerID()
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
}

func (c *Client) runHTTPLoop(ctx context.Context) error {
	c.cfgMu.RLock()
	hbDur := c.hbInterval
	stDur := c.statsInterval
	c.cfgMu.RUnlock()

	hbTicker := time.NewTicker(hbDur)
	defer hbTicker.Stop()
	stTicker := time.NewTicker(stDur)
	defer stTicker.Stop()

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
			c.pushStats(ctx, "/api/agent/report")
		}
	}
}

func (c *Client) pushStats(ctx context.Context, path string) {
	if c.cfg.StatsProvider != nil {
		if payload := c.cfg.StatsProvider(); payload != nil {
			c.enqueueStats(payload)
		}
	}
	for _, pending := range c.snapshotPendingStats() {
		env, err := c.newStatsEnvelope(pending)
		if err != nil {
			return
		}
		if err := c.postEnvelope(ctx, c.endpoints.Current(), path, env); err != nil {
			c.endpoints.RecordFailure()
			c.reportErr(err)
			return
		}
		c.endpoints.RecordSuccess()
		c.ackStats(pending.ReportID)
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
			c.fillReplyMeta(reply, cmd.ID)
			if err := c.postEnvelope(ctx, endpoint, "/api/agent/report", *reply); err != nil {
				c.reportErr(err)
			}
		}
	}
	return nil
}

// PullConfigResponse matches Master GET /api/agent/config?version=<v> response.
type PullConfigResponse struct {
	UpToDate             bool                           `json:"up_to_date"`
	Version              int64                          `json:"version"`
	Role                 string                         `json:"role,omitempty"`
	XrayMode             string                         `json:"xray_mode,omitempty"`
	AgentDomain          string                         `json:"agent_domain,omitempty"`
	BackupMasterURLs     []string                       `json:"backup_master_urls,omitempty"`
	HeartbeatIntervalSec int                            `json:"heartbeat_interval_sec,omitempty"`
	StatsIntervalSec     int                            `json:"stats_interval_sec,omitempty"`
	PullIntervalSec      int                            `json:"pull_interval_sec,omitempty"`
	Config               json.RawMessage                `json:"config,omitempty"`
	ConfigJSON           json.RawMessage                `json:"config_json,omitempty"`
	RateLimits           *protocol.RateLimitPushPayload `json:"rate_limits,omitempty"`
	PendingCommands      []protocol.Envelope            `json:"pending_commands,omitempty"`
}

func (c *Client) runPullLoop(ctx context.Context) error {
	c.cfgMu.RLock()
	pullDur := c.pullInterval
	stDur := c.statsInterval
	c.cfgMu.RUnlock()

	ticker := time.NewTicker(pullDur)
	defer ticker.Stop()
	stTicker := time.NewTicker(stDur)
	defer stTicker.Stop()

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
		case <-stTicker.C:
			c.pushStats(ctx, "/api/agent/pull-report")
		}
	}
}

func (c *Client) pullOnce(ctx context.Context) error {
	const signPath = "/api/agent/config"
	const reportPath = "/api/agent/pull-report"
	endpoint := c.endpoints.Current()
	ver := c.ConfigVersion()
	reqURL := endpoint + signPath + "?version=" + strconv.FormatInt(ver, 10)

	// Sign canonical path without query string to match Master r.URL.Path.
	headers, err := protocol.SignRequest(c.cfg.Secret, c.cfg.Token, http.MethodGet, signPath, nil, time.Now(), "")
	if err != nil {
		return err
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, reqURL, nil)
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

	var pr PullConfigResponse
	if err := json.Unmarshal(body, &pr); err != nil {
		return fmt.Errorf("decode pull response: %w", err)
	}
	c.applyDynamicAck(RegisterAckInfo{
		Role:                 pr.Role,
		XrayMode:             pr.XrayMode,
		AgentDomain:          pr.AgentDomain,
		BackupMasterURLs:     pr.BackupMasterURLs,
		ConfigVersion:        pr.Version,
		HeartbeatIntervalSec: pr.HeartbeatIntervalSec,
		StatsIntervalSec:     pr.StatsIntervalSec,
		PullIntervalSec:      pr.PullIntervalSec,
	})

	if c.cfg.Handler == nil {
		return nil
	}

	fullCfg := pr.Config
	if len(fullCfg) == 0 {
		fullCfg = pr.ConfigJSON
	}
	if !pr.UpToDate && len(fullCfg) > 0 {
		id, _ := protocol.GenerateNonce()
		env, err := protocol.NewEnvelope(id, protocol.TypeXrayConfigSync, c.ServerID(), c.seq.Add(1), "", protocol.XrayConfigSyncPayload{
			Mode:       "full",
			Version:    protocol.FlexInt64(pr.Version),
			FullConfig: fullCfg,
		})
		if err == nil {
			reply, herr := c.cfg.Handler(ctx, env)
			if herr != nil {
				c.reportErr(herr)
			}
			if pr.Version > 0 {
				c.SetConfigVersion(pr.Version)
			}
			if reply != nil {
				c.fillReplyMeta(reply, env.ID)
				_ = c.postEnvelope(ctx, endpoint, reportPath, *reply)
			}
		}
	}
	if pr.RateLimits != nil {
		id, _ := protocol.GenerateNonce()
		env, err := protocol.NewEnvelope(id, protocol.TypeRateLimitPush, c.ServerID(), c.seq.Add(1), "", pr.RateLimits)
		if err == nil {
			reply, herr := c.cfg.Handler(ctx, env)
			if herr != nil {
				c.reportErr(herr)
			}
			if reply != nil {
				c.fillReplyMeta(reply, env.ID)
				_ = c.postEnvelope(ctx, endpoint, reportPath, *reply)
			}
		}
	}
	for _, cmd := range pr.PendingCommands {
		reply, herr := c.cfg.Handler(ctx, cmd)
		if herr != nil {
			c.reportErr(herr)
		}
		if reply != nil {
			c.fillReplyMeta(reply, cmd.ID)
			_ = c.postEnvelope(ctx, endpoint, reportPath, *reply)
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
	trimmed := bytes.TrimSpace(body)
	if len(trimmed) == 0 {
		return nil, nil
	}
	// Support both {"commands": [...]} (Master wire format) and bare [...].
	if trimmed[0] == '{' {
		var wrapper struct {
			Commands []protocol.Envelope `json:"commands"`
		}
		if err := json.Unmarshal(trimmed, &wrapper); err != nil {
			return nil, fmt.Errorf("decode commands object: %w", err)
		}
		return wrapper.Commands, nil
	}
	var cmds []protocol.Envelope
	if err := json.Unmarshal(trimmed, &cmds); err != nil {
		return nil, fmt.Errorf("decode commands array: %w", err)
	}
	return cmds, nil
}
