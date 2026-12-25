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
	"sort"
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

	MetricsProvider     func() protocol.SystemMetrics
	StatsProvider       func() *protocol.StatsReportPayload
	StatsCommitProvider func(enqueue func(*protocol.StatsReportPayload) (*protocol.StatsReportPayload, error)) error
	StatsQueuePath      string
	MaxPendingStats     int
	MaxPendingStatsBytes int
	MaxStatsInFlight    int
	StatsAckTimeout     time.Duration
	StatsRetention      time.Duration
	NowFn               func() time.Time
	XrayStatusFn        func() (mode string, running bool, activeConns int, onlineUsers int)
	ConfigVersionFn func() int64
	ConfigHashFn    func() string
	OnRegisterAck   func(RegisterAckInfo)
	Handler         CommandHandler
	OnError         func(error)
}

const (
	defaultMaxPendingStats      = 512
	defaultMaxPendingStatsBytes = 16 * 1024 * 1024
	defaultMaxStatsInFlight     = 4
	maxAllowedStatsInFlight     = 8
	defaultStatsAckTimeout      = 10 * time.Second
	defaultStatsRetention       = 30 * 24 * time.Hour
)

type wsInFlightEntry struct {
	sentAt      time.Time
	nextRetryAt time.Time
	retryCount  int
}

// Client manages resilient control-plane connectivity in ws, http, or pull mode.
type Client struct {
	cfg       ClientConfig
	endpoints *EndpointManager
	backoff   *Backoff
	httpCli   *http.Client
	wsDialer  *websocket.Dialer

	maxPendingStats      int
	maxPendingStatsBytes int
	maxInFlight          int
	ackTimeout           time.Duration
	statsRetention       time.Duration
	nowFn                func() time.Time

	cfgMu         sync.RWMutex
	serverID      int64
	role          string
	masterURL     string
	agentDomain   string
	configVersion int64
	hbInterval    time.Duration
	statsInterval time.Duration
	pullInterval  time.Duration

	instanceID         string
	reportSeq          atomic.Uint64
	statsMu            sync.Mutex
	pendingStats       []*protocol.StatsReportPayload
	pendingStatsBytes  int
	lastSavedStatsJSON []byte
	inFlight           map[string]*wsInFlightEntry
	wsFlushCh          chan struct{}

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
	maxCount := cfg.MaxPendingStats
	if maxCount <= 0 {
		maxCount = defaultMaxPendingStats
	}
	maxBytes := cfg.MaxPendingStatsBytes
	if maxBytes <= 0 {
		maxBytes = defaultMaxPendingStatsBytes
	}
	maxInFlight := cfg.MaxStatsInFlight
	if maxInFlight <= 0 {
		maxInFlight = defaultMaxStatsInFlight
	}
	if maxInFlight > maxAllowedStatsInFlight {
		maxInFlight = maxAllowedStatsInFlight
	}
	ackTimeout := cfg.StatsAckTimeout
	if ackTimeout <= 0 {
		ackTimeout = defaultStatsAckTimeout
	}
	retention := cfg.StatsRetention
	if retention <= 0 {
		retention = defaultStatsRetention
	}
	nowFn := cfg.NowFn
	if nowFn == nil {
		nowFn = time.Now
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
		cfg:                  cfg,
		endpoints:            eps,
		backoff:              NewBackoff(),
		maxPendingStats:      maxCount,
		maxPendingStatsBytes: maxBytes,
		maxInFlight:          maxInFlight,
		ackTimeout:           ackTimeout,
		statsRetention:       retention,
		nowFn:                nowFn,
		serverID:             cfg.ServerID,
		role:                 cfg.Role,
		masterURL:            cfg.MasterURL,
		agentDomain:          cfg.AgentDomain,
		configVersion:        cfg.ConfigVersion,
		hbInterval:           cfg.HeartbeatInterval,
		statsInterval:        cfg.StatsInterval,
		pullInterval:         cfg.PullInterval,
		instanceID:           instanceID,
		inFlight:             make(map[string]*wsInFlightEntry),
		wsFlushCh:            make(chan struct{}, 1),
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

func cloneStatsPayload(p *protocol.StatsReportPayload) *protocol.StatsReportPayload {
	if p == nil {
		return nil
	}
	cp := *p
	if len(p.UserDeltas) > 0 {
		cp.UserDeltas = make([]protocol.UserTrafficDelta, len(p.UserDeltas))
		for i, d := range p.UserDeltas {
			if len(d.OnlineIPs) > 0 {
				d.OnlineIPs = append([]string(nil), d.OnlineIPs...)
			}
			if len(d.OnlineIPDetails) > 0 {
				d.OnlineIPDetails = append([]protocol.OnlineIPInfo(nil), d.OnlineIPDetails...)
			}
			cp.UserDeltas[i] = d
		}
	}
	if len(p.InboundDeltas) > 0 {
		cp.InboundDeltas = append([]protocol.InboundTrafficDelta(nil), p.InboundDeltas...)
	}
	if len(p.ForwardDeltas) > 0 {
		cp.ForwardDeltas = make([]protocol.ForwardTrafficDelta, len(p.ForwardDeltas))
		for i, d := range p.ForwardDeltas {
			if len(d.ClientIPs) > 0 {
				d.ClientIPs = append([]string(nil), d.ClientIPs...)
			}
			cp.ForwardDeltas[i] = d
		}
	}
	return &cp
}

func statsReportByteSize(p *protocol.StatsReportPayload) int {
	if p == nil {
		return 0
	}
	b, err := json.Marshal(p)
	if err != nil {
		return 0
	}
	return len(b)
}

func mergeSortedUniqueStrings(a, b []string) []string {
	if len(b) == 0 {
		return a
	}
	seen := make(map[string]struct{}, len(a)+len(b))
	out := make([]string, 0, len(a)+len(b))
	for _, s := range a {
		if _, ok := seen[s]; !ok {
			seen[s] = struct{}{}
			out = append(out, s)
		}
	}
	for _, s := range b {
		if _, ok := seen[s]; !ok {
			seen[s] = struct{}{}
			out = append(out, s)
		}
	}
	sort.Strings(out)
	return out
}

func mergeStatsPayload(dst, src *protocol.StatsReportPayload) {
	if dst == nil || src == nil {
		return
	}
	if src.WindowStart > 0 && (dst.WindowStart == 0 || src.WindowStart < dst.WindowStart) {
		dst.WindowStart = src.WindowStart
	}
	if src.WindowEnd > dst.WindowEnd {
		dst.WindowEnd = src.WindowEnd
	}
	dst.NICDelta.Rx += src.NICDelta.Rx
	dst.NICDelta.Tx += src.NICDelta.Tx

	type userKey struct {
		email string
		tag   string
	}
	uIdx := make(map[userKey]int, len(dst.UserDeltas))
	for i, d := range dst.UserDeltas {
		uIdx[userKey{email: d.Email, tag: d.InboundTag}] = i
	}
	for _, s := range src.UserDeltas {
		k := userKey{email: s.Email, tag: s.InboundTag}
		if i, ok := uIdx[k]; ok {
			dst.UserDeltas[i].UpBytes += s.UpBytes
			dst.UserDeltas[i].DownBytes += s.DownBytes
			if s.PeakUpBPS > dst.UserDeltas[i].PeakUpBPS {
				dst.UserDeltas[i].PeakUpBPS = s.PeakUpBPS
			}
			if s.PeakDownBPS > dst.UserDeltas[i].PeakDownBPS {
				dst.UserDeltas[i].PeakDownBPS = s.PeakDownBPS
			}
			dst.UserDeltas[i].ActiveConns = s.ActiveConns
			if s.OnlineIPs != nil {
				dst.UserDeltas[i].OnlineIPs = append([]string(nil), s.OnlineIPs...)
			}
			if s.OnlineIPDetails != nil {
				dst.UserDeltas[i].OnlineIPDetails = append([]protocol.OnlineIPInfo(nil), s.OnlineIPDetails...)
			}
			continue
		}
		sc := s
		if len(s.OnlineIPs) > 0 {
			sc.OnlineIPs = append([]string(nil), s.OnlineIPs...)
		}
		if len(s.OnlineIPDetails) > 0 {
			sc.OnlineIPDetails = append([]protocol.OnlineIPInfo(nil), s.OnlineIPDetails...)
		}
		uIdx[k] = len(dst.UserDeltas)
		dst.UserDeltas = append(dst.UserDeltas, sc)
	}

	iIdx := make(map[string]int, len(dst.InboundDeltas))
	for i, d := range dst.InboundDeltas {
		iIdx[d.Tag] = i
	}
	for _, s := range src.InboundDeltas {
		if i, ok := iIdx[s.Tag]; ok {
			dst.InboundDeltas[i].UpBytes += s.UpBytes
			dst.InboundDeltas[i].DownBytes += s.DownBytes
			continue
		}
		iIdx[s.Tag] = len(dst.InboundDeltas)
		dst.InboundDeltas = append(dst.InboundDeltas, s)
	}

	type fwdKey struct {
		ruleID        string
		chainID       string
		hopIndex      int
		userPackageID int64
	}
	fIdx := make(map[fwdKey]int, len(dst.ForwardDeltas))
	for i, d := range dst.ForwardDeltas {
		fIdx[fwdKey{ruleID: d.RuleID, chainID: d.ChainID, hopIndex: d.HopIndex, userPackageID: d.UserPackageID}] = i
	}
	for _, s := range src.ForwardDeltas {
		k := fwdKey{ruleID: s.RuleID, chainID: s.ChainID, hopIndex: s.HopIndex, userPackageID: s.UserPackageID}
		if i, ok := fIdx[k]; ok {
			dst.ForwardDeltas[i].UpBytes += s.UpBytes
			dst.ForwardDeltas[i].DownBytes += s.DownBytes
			dst.ForwardDeltas[i].ActiveConns = s.ActiveConns
			dst.ForwardDeltas[i].ClientIPs = mergeSortedUniqueStrings(dst.ForwardDeltas[i].ClientIPs, s.ClientIPs)
			continue
		}
		sc := s
		if len(s.ClientIPs) > 0 {
			sc.ClientIPs = append([]string(nil), s.ClientIPs...)
		}
		fIdx[k] = len(dst.ForwardDeltas)
		dst.ForwardDeltas = append(dst.ForwardDeltas, sc)
	}
}

func (c *Client) recomputeStatsBytesLocked() int {
	total := 0
	for _, item := range c.pendingStats {
		total += statsReportByteSize(item)
	}
	c.pendingStatsBytes = total
	return total
}

func (c *Client) signalWSFlush() {
	select {
	case c.wsFlushCh <- struct{}{}:
	default:
	}
}

// PendingStatsBytes returns the total serialized JSON size of queued stats reports.
func (c *Client) PendingStatsBytes() int {
	c.statsMu.Lock()
	defer c.statsMu.Unlock()
	return c.pendingStatsBytes
}

// EnqueueStats durably appends (or coalesces on count/byte backpressure without
// dropping oldest unacked traffic) a stats report into the delivery queue.
// If disk persistence fails, the in-memory mutation is rolled back and an error is returned.
func (c *Client) EnqueueStats(p *protocol.StatsReportPayload) (*protocol.StatsReportPayload, error) {
	if p == nil {
		return nil, nil
	}
	cp := cloneStatsPayload(p)
	if cp.ReportID == "" {
		cp.ReportID = fmt.Sprintf("%s-%d", c.instanceID, c.reportSeq.Add(1))
	}
	cpSize := statsReportByteSize(cp)

	c.statsMu.Lock()
	now := c.nowFn().UTC()
	var backpressureErr error

	prevLen := len(c.pendingStats)
	prevBytes := c.pendingStatsBytes
	prevSlice := append([]*protocol.StatsReportPayload(nil), c.pendingStats...)
	var prevTailCopy *protocol.StatsReportPayload
	var result *protocol.StatsReportPayload

	expired := c.purgeExpiredStatsLocked(now)
	if len(c.pendingStats) > 0 {
		tailIdx := len(c.pendingStats) - 1
		tail := c.pendingStats[tailIdx]
		_, tailInFlight := c.inFlight[tail.ReportID]
		overCount := len(c.pendingStats) >= c.maxPendingStats
		overBytes := c.pendingStatsBytes+cpSize > c.maxPendingStatsBytes
		if overCount || overBytes {
			if !tailInFlight {
				prevTailCopy = cloneStatsPayload(tail)
				mergeStatsPayload(tail, cp)
				result = cloneStatsPayload(tail)
				c.recomputeStatsBytesLocked()
			} else {
				// All queued tail reports are currently in-flight: create a single unsent
				// overflow tail slot so older unacked reports are never dropped and future
				// overflows coalesce into this slot.
				c.pendingStats = append(c.pendingStats, cp)
				c.pendingStatsBytes += cpSize
				result = cloneStatsPayload(cp)
			}
			backpressureErr = fmt.Errorf("stats queue backpressure: coalesced report (count=%d/%d bytes=%d/%d)",
				len(c.pendingStats), c.maxPendingStats, c.pendingStatsBytes, c.maxPendingStatsBytes)
		} else {
			c.pendingStats = append(c.pendingStats, cp)
			c.pendingStatsBytes += cpSize
			result = cloneStatsPayload(cp)
		}
	} else {
		c.pendingStats = append(c.pendingStats, cp)
		c.pendingStatsBytes += cpSize
		result = cloneStatsPayload(cp)
	}

	if err := c.saveStatsQueueLocked(); err != nil {
		// Roll back in-memory enqueue so callers (e.g. external stats baseline) stay consistent.
		if prevTailCopy != nil && len(c.pendingStats) > 0 {
			c.pendingStats[len(c.pendingStats)-1] = prevTailCopy
		} else if len(prevSlice) == prevLen {
			c.pendingStats = prevSlice
		}
		c.pendingStatsBytes = prevBytes
		c.statsMu.Unlock()
		c.reportErr(fmt.Errorf("persist stats queue: %w", err))
		return nil, err
	}
	c.statsMu.Unlock()

	for _, expErr := range expired {
		c.reportErr(expErr)
	}
	if backpressureErr != nil {
		c.reportErr(backpressureErr)
	}
	c.signalWSFlush()
	return result, nil
}

func (c *Client) enqueueStats(p *protocol.StatsReportPayload) *protocol.StatsReportPayload {
	queued, err := c.EnqueueStats(p)
	if err != nil {
		return nil
	}
	return queued
}

func (c *Client) ackStats(reportID string) {
	if reportID == "" {
		return
	}
	c.statsMu.Lock()
	delete(c.inFlight, reportID)
	idx := -1
	for i, item := range c.pendingStats {
		if item.ReportID == reportID {
			idx = i
			break
		}
	}
	if idx < 0 {
		c.statsMu.Unlock()
		return
	}
	removedSize := statsReportByteSize(c.pendingStats[idx])
	c.pendingStats = append(c.pendingStats[:idx], c.pendingStats[idx+1:]...)
	c.pendingStatsBytes -= removedSize
	if c.pendingStatsBytes < 0 || len(c.pendingStats) == 0 {
		c.recomputeStatsBytesLocked()
	}
	err := c.saveStatsQueueLocked()
	c.statsMu.Unlock()
	if err != nil {
		c.reportErr(fmt.Errorf("persist stats queue after ack %s: %w", reportID, err))
	}
	c.signalWSFlush()
}

func (c *Client) purgeExpiredStatsLocked(now time.Time) []error {
	if c.statsRetention <= 0 || len(c.pendingStats) == 0 {
		return nil
	}
	maxAgeSec := int64(c.statsRetention.Seconds())
	if maxAgeSec <= 0 {
		return nil
	}
	nowUnix := now.UTC().Unix()
	var kept []*protocol.StatsReportPayload
	var auditErrs []error
	for _, item := range c.pendingStats {
		ts := item.WindowEnd
		if ts <= 0 {
			ts = item.WindowStart
		}
		if ts > 0 && nowUnix-ts > maxAgeSec {
			delete(c.inFlight, item.ReportID)
			age := time.Duration(nowUnix-ts) * time.Second
			auditErrs = append(auditErrs, fmt.Errorf(
				"AUDIT: purged expired stats report id=%s window_end=%d age=%s retention=%s",
				item.ReportID, ts, age, c.statsRetention,
			))
			continue
		}
		kept = append(kept, item)
	}
	if len(auditErrs) > 0 {
		c.pendingStats = kept
		c.recomputeStatsBytesLocked()
	}
	return auditErrs
}

func (c *Client) snapshotPendingStats() []*protocol.StatsReportPayload {
	c.statsMu.Lock()
	defer c.statsMu.Unlock()
	if len(c.pendingStats) == 0 {
		return nil
	}
	out := make([]*protocol.StatsReportPayload, len(c.pendingStats))
	for i, item := range c.pendingStats {
		out[i] = cloneStatsPayload(item)
	}
	return out
}

func (c *Client) loadStatsQueue() {
	path := strings.TrimSpace(c.cfg.StatsQueuePath)
	if path == "" {
		return
	}
	data, err := os.ReadFile(path)
	if err != nil {
		if !os.IsNotExist(err) {
			c.reportErr(fmt.Errorf("read stats queue %s: %w", path, err))
		}
		return
	}
	var items []*protocol.StatsReportPayload
	if err := json.Unmarshal(data, &items); err != nil {
		c.reportErr(fmt.Errorf("decode stats queue %s: %w", path, err))
		return
	}

	c.statsMu.Lock()
	c.pendingStats = items
	c.recomputeStatsBytesLocked()
	expired := c.purgeExpiredStatsLocked(c.nowFn().UTC())
	var saveErr error
	if len(expired) > 0 {
		saveErr = c.saveStatsQueueLocked()
	} else if encoded, merr := json.Marshal(c.pendingStats); merr == nil {
		c.lastSavedStatsJSON = encoded
	}
	c.statsMu.Unlock()

	for _, expErr := range expired {
		c.reportErr(expErr)
	}
	if saveErr != nil {
		c.reportErr(fmt.Errorf("persist stats queue after expiry purge: %w", saveErr))
	}
}

func (c *Client) saveStatsQueueLocked() error {
	path := strings.TrimSpace(c.cfg.StatsQueuePath)
	if path == "" {
		return nil
	}
	data, err := json.Marshal(c.pendingStats)
	if err != nil {
		return fmt.Errorf("marshal stats queue: %w", err)
	}
	if bytes.Equal(data, c.lastSavedStatsJSON) {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return fmt.Errorf("mkdir stats queue dir: %w", err)
	}
	tmp := path + ".tmp"
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return fmt.Errorf("open temp stats queue: %w", err)
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return fmt.Errorf("write temp stats queue: %w", err)
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return fmt.Errorf("sync temp stats queue: %w", err)
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmp)
		return fmt.Errorf("close temp stats queue: %w", err)
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return fmt.Errorf("rename stats queue: %w", err)
	}
	c.lastSavedStatsJSON = data
	return nil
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

	// Reset in-flight tracking for the new WebSocket connection so all unacked
	// reports are immediately eligible for redelivery up to maxInFlight.
	c.statsMu.Lock()
	c.inFlight = make(map[string]*wsInFlightEntry)
	c.statsMu.Unlock()

	retryTick := c.ackTimeout / 4
	if retryTick < 10*time.Millisecond {
		retryTick = 10 * time.Millisecond
	}
	if retryTick > time.Second {
		retryTick = time.Second
	}

	go func() {
		hbTicker := time.NewTicker(hbDur)
		defer hbTicker.Stop()
		stTicker := time.NewTicker(stDur)
		defer stTicker.Stop()
		rtTicker := time.NewTicker(retryTick)
		defer rtTicker.Stop()

		if err := c.flushWSStats(writeEnv); err != nil {
			errCh <- err
			return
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
				c.collectAndEnqueueStats()
				if err := c.flushWSStats(writeEnv); err != nil {
					errCh <- err
					return
				}
			case <-rtTicker.C:
				if err := c.flushWSStats(writeEnv); err != nil {
					errCh <- err
					return
				}
			case <-c.wsFlushCh:
				if err := c.flushWSStats(writeEnv); err != nil {
					errCh <- err
					return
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

func (c *Client) collectAndEnqueueStats() {
	if c.cfg.StatsCommitProvider != nil {
		if err := c.cfg.StatsCommitProvider(c.EnqueueStats); err != nil {
			c.reportErr(fmt.Errorf("collect/enqueue stats: %w", err))
		}
		return
	}
	if c.cfg.StatsProvider == nil {
		return
	}
	payload := c.cfg.StatsProvider()
	if payload == nil {
		return
	}
	c.enqueueStats(payload)
}

func (c *Client) retryBackoff(retryCount int) time.Duration {
	shift := retryCount
	if shift > 5 {
		shift = 5
	}
	d := c.ackTimeout << shift
	maxBackoff := 5 * time.Minute
	if c.ackTimeout*32 < maxBackoff && c.ackTimeout > 0 {
		maxBackoff = c.ackTimeout * 32
	}
	if d > maxBackoff {
		return maxBackoff
	}
	return d
}

func (c *Client) flushWSStats(writeEnv func(protocol.Envelope) error) error {
	now := c.nowFn().UTC()
	c.statsMu.Lock()
	expired := c.purgeExpiredStatsLocked(now)
	var saveErr error
	if len(expired) > 0 {
		saveErr = c.saveStatsQueueLocked()
	}

	var toSend []*protocol.StatsReportPayload
	// 1. Retransmit timed-out in-flight reports oldest-first on the same connection.
	for _, item := range c.pendingStats {
		inf, ok := c.inFlight[item.ReportID]
		if !ok {
			continue
		}
		if !now.Before(inf.nextRetryAt) {
			inf.retryCount++
			inf.sentAt = now
			inf.nextRetryAt = now.Add(c.retryBackoff(inf.retryCount))
			toSend = append(toSend, cloneStatsPayload(item))
		}
	}
	// 2. Fill remaining in-flight window with oldest unsent reports.
	for _, item := range c.pendingStats {
		if len(c.inFlight) >= c.maxInFlight {
			break
		}
		if _, ok := c.inFlight[item.ReportID]; ok {
			continue
		}
		c.inFlight[item.ReportID] = &wsInFlightEntry{
			sentAt:      now,
			nextRetryAt: now.Add(c.ackTimeout),
			retryCount:  0,
		}
		toSend = append(toSend, cloneStatsPayload(item))
	}
	c.statsMu.Unlock()

	for _, expErr := range expired {
		c.reportErr(expErr)
	}
	if saveErr != nil {
		c.reportErr(fmt.Errorf("persist stats queue after expiry purge: %w", saveErr))
	}

	for _, rep := range toSend {
		env, err := c.newStatsEnvelope(rep)
		if err != nil {
			continue
		}
		if err := writeEnv(env); err != nil {
			return err
		}
	}
	return nil
}

func (c *Client) pushStats(ctx context.Context, path string) {
	c.collectAndEnqueueStats()
	c.statsMu.Lock()
	expired := c.purgeExpiredStatsLocked(c.nowFn().UTC())
	var saveErr error
	if len(expired) > 0 {
		saveErr = c.saveStatsQueueLocked()
	}
	c.statsMu.Unlock()
	for _, expErr := range expired {
		c.reportErr(expErr)
	}
	if saveErr != nil {
		c.reportErr(fmt.Errorf("persist stats queue after expiry purge: %w", saveErr))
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
	appliedFullVer := int64(0)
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
			fullOK := herr == nil
			if reply != nil {
				if res, derr := protocol.DecodePayload[protocol.XrayConfigSyncResultPayload](*reply); derr == nil {
					fullOK = fullOK && res.OK
					if res.OK {
						appliedVer := res.Version
						if appliedVer <= 0 {
							appliedVer = pr.Version
						}
						if appliedVer > 0 {
							c.SetConfigVersion(appliedVer)
						}
					}
				}
			} else if fullOK && pr.Version > 0 {
				c.SetConfigVersion(pr.Version)
			}
			if fullOK && pr.Version > 0 {
				appliedFullVer = pr.Version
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
		if appliedFullVer > 0 && cmd.Type == protocol.TypeXrayConfigSync {
			if p, derr := protocol.DecodePayload[protocol.XrayConfigSyncPayload](cmd); derr == nil && int64(p.Version) <= appliedFullVer {
				c.reportErr(fmt.Errorf("skipped stale pending xray.config.sync v%d <= applied full config v%d", int64(p.Version), appliedFullVer))
				continue
			}
		}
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
