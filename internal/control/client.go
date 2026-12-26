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
	XrayVersionFn         func() string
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
	StatsQueuePath       string
	MaxPendingStats      int
	MaxPendingStatsBytes int
	MaxSingleReportBytes int
	MaxStatsInFlight     int
	StatsAckTimeout     time.Duration
	StatsRetention      time.Duration
	NowFn               func() time.Time
	XrayStatusFn       func() (mode string, running bool, activeConns int, onlineUsers int)
	ConfigVersionFn    func() int64
	ConfigHashFn       func() string
	RateLimitVersionFn func() int64
	OnRegisterAck      func(RegisterAckInfo)
	OnDynamicAck    func(RegisterAckInfo)
	Handler         CommandHandler
	OnError         func(error)
}

const (
	defaultMaxPendingStats      = 512
	defaultMaxPendingStatsBytes = 16 * 1024 * 1024
	defaultMaxSingleReportBytes = 2 * 1024 * 1024
	defaultMaxStatsInFlight     = 4
	maxAllowedStatsInFlight     = 8
	defaultStatsAckTimeout      = 10 * time.Second
	defaultStatsRetention       = 30 * 24 * time.Hour
	telemetryCheckpointVersion  = 1
	maxSlimIPs                  = 64
)

// ErrStatsQueueFull indicates the pending stats queue has reached its strict
// count or serialized byte budget and callers must leave unaccepted deltas in
// their source counters until ACKs free capacity.
var ErrStatsQueueFull = errors.New("stats queue full (backpressure)")

// QueuedStatsItem is one report slot inside the unified atomic telemetry checkpoint.
// Once EverSent or Frozen becomes true, Report and its ReportID are permanently immutable.
type QueuedStatsItem struct {
	Report   *protocol.StatsReportPayload `json:"report"`
	EverSent bool                         `json:"ever_sent"`
	Frozen   bool                         `json:"frozen"`
}

// TelemetryCheckpoint combines the pending stats queue, aggregated backpressure
// staging slot, and external Xray monotonic baseline into a single atomically
// replaced JSON file.
type TelemetryCheckpoint struct {
	Version          int                          `json:"version"`
	Items            []QueuedStatsItem            `json:"items"`
	StagedReport     *protocol.StatsReportPayload `json:"staged_report,omitempty"`
	ExternalBaseline json.RawMessage              `json:"external_baseline,omitempty"`
}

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
	maxSingleReportBytes int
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
	pendingItems       []QueuedStatsItem
	stagedReport       *protocol.StatsReportPayload
	externalBaseline   json.RawMessage
	checkpointDirty    bool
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
	maxSingle := cfg.MaxSingleReportBytes
	if maxSingle <= 0 {
		maxSingle = defaultMaxSingleReportBytes
	}
	if maxSingle > maxBytes {
		maxSingle = maxBytes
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
		maxSingleReportBytes: maxSingle,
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
	return len(c.pendingItems)
}

// ExternalBaseline returns a copy of the persisted external Xray baseline JSON blob.
func (c *Client) ExternalBaseline() json.RawMessage {
	c.statsMu.Lock()
	defer c.statsMu.Unlock()
	return append(json.RawMessage(nil), c.externalBaseline...)
}

// CheckpointDirty reports whether in-memory checkpoint changes have not yet been durably written.
func (c *Client) CheckpointDirty() bool {
	c.statsMu.Lock()
	defer c.statsMu.Unlock()
	return c.checkpointDirty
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
		revision      int64
		chainID       string
		hopIndex      int
		userPackageID int64
	}
	fIdx := make(map[fwdKey]int, len(dst.ForwardDeltas))
	for i, d := range dst.ForwardDeltas {
		fIdx[fwdKey{ruleID: d.RuleID, revision: d.Revision, chainID: d.ChainID, hopIndex: d.HopIndex, userPackageID: d.UserPackageID}] = i
	}
	for _, s := range src.ForwardDeltas {
		k := fwdKey{ruleID: s.RuleID, revision: s.Revision, chainID: s.ChainID, hopIndex: s.HopIndex, userPackageID: s.UserPackageID}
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
	for _, item := range c.pendingItems {
		total += statsReportByteSize(item.Report)
	}
	c.pendingStatsBytes = total
	return total
}

func (c *Client) nextReportID() string {
	return fmt.Sprintf("%s-%d", c.instanceID, c.reportSeq.Add(1))
}

func hasStatsContent(p *protocol.StatsReportPayload) bool {
	if p == nil {
		return false
	}
	return len(p.UserDeltas) > 0 ||
		len(p.InboundDeltas) > 0 ||
		len(p.ForwardDeltas) > 0 ||
		p.NICDelta.Rx != 0 ||
		p.NICDelta.Tx != 0
}

func slimSingleEntry(rep *protocol.StatsReportPayload, maxSingle int) bool {
	if rep == nil {
		return false
	}
	hardLimit := maxSingle
	if hardLimit <= 0 || hardLimit > defaultMaxSingleReportBytes {
		hardLimit = defaultMaxSingleReportBytes
	}
	if statsReportByteSize(rep) <= hardLimit {
		return false
	}
	slimmed := false
	for i := range rep.UserDeltas {
		if len(rep.UserDeltas[i].OnlineIPDetails) > 0 {
			rep.UserDeltas[i].OnlineIPDetails = nil
			slimmed = true
		}
	}
	if statsReportByteSize(rep) <= hardLimit {
		return slimmed
	}
	for _, capIPs := range []int{maxSlimIPs, 16, 0} {
		for i := range rep.UserDeltas {
			if len(rep.UserDeltas[i].OnlineIPs) > capIPs {
				if capIPs == 0 {
					rep.UserDeltas[i].OnlineIPs = nil
				} else {
					rep.UserDeltas[i].OnlineIPs = append([]string(nil), rep.UserDeltas[i].OnlineIPs[:capIPs]...)
				}
				slimmed = true
			}
		}
		for i := range rep.ForwardDeltas {
			if len(rep.ForwardDeltas[i].ClientIPs) > capIPs {
				if capIPs == 0 {
					rep.ForwardDeltas[i].ClientIPs = nil
				} else {
					rep.ForwardDeltas[i].ClientIPs = append([]string(nil), rep.ForwardDeltas[i].ClientIPs[:capIPs]...)
				}
				slimmed = true
			}
		}
		if statsReportByteSize(rep) <= hardLimit {
			return slimmed
		}
	}
	return slimmed
}

type statsChunk struct {
	report  *protocol.StatsReportPayload
	slimmed bool
}

func splitStatsReport(p *protocol.StatsReportPayload, maxSingle int, nextID func() string) []*protocol.StatsReportPayload {
	meta := splitStatsReportMeta(p, maxSingle, nextID)
	out := make([]*protocol.StatsReportPayload, len(meta))
	for i, ch := range meta {
		out[i] = ch.report
	}
	return out
}

func splitStatsReportMeta(p *protocol.StatsReportPayload, maxSingle int, nextID func() string) []statsChunk {
	if p == nil {
		return nil
	}
	base := cloneStatsPayload(p)
	if base.ReportID == "" {
		base.ReportID = nextID()
	}
	totalEntries := len(base.UserDeltas) + len(base.InboundDeltas) + len(base.ForwardDeltas)
	if maxSingle <= 0 || totalEntries <= 1 || statsReportByteSize(base) <= maxSingle {
		slimmed := slimSingleEntry(base, maxSingle)
		return []statsChunk{{report: base, slimmed: slimmed}}
	}

	var chunks []statsChunk
	cur := &protocol.StatsReportPayload{
		ReportID:    base.ReportID,
		WindowStart: base.WindowStart,
		WindowEnd:   base.WindowEnd,
		NICDelta:    base.NICDelta,
	}
	curEntries := 0
	flushChunk := func(slimmed bool) {
		chunks = append(chunks, statsChunk{report: cur, slimmed: slimmed})
		cur = &protocol.StatsReportPayload{
			ReportID:    nextID(),
			WindowStart: base.WindowStart,
			WindowEnd:   base.WindowEnd,
		}
		curEntries = 0
	}
	flushIfOversized := func(pop func(), push func()) {
		if statsReportByteSize(cur) <= maxSingle {
			return
		}
		if curEntries == 1 && (cur.NICDelta.Rx != 0 || cur.NICDelta.Tx != 0) {
			// Emit NICDelta separately so the single entry stays strictly minimal.
			pop()
			curEntries = 0
			flushChunk(false)
			push()
			curEntries = 1
			if slimSingleEntry(cur, maxSingle) {
				flushChunk(true)
			}
			return
		}
		if curEntries > 1 {
			pop()
			curEntries--
			flushChunk(false)
			push()
			curEntries = 1
		}
		if slimSingleEntry(cur, maxSingle) {
			flushChunk(true)
		}
	}

	for _, d := range base.UserDeltas {
		cur.UserDeltas = append(cur.UserDeltas, d)
		curEntries++
		flushIfOversized(
			func() { cur.UserDeltas = cur.UserDeltas[:len(cur.UserDeltas)-1] },
			func() { cur.UserDeltas = append(cur.UserDeltas, d) },
		)
	}
	for _, d := range base.InboundDeltas {
		cur.InboundDeltas = append(cur.InboundDeltas, d)
		curEntries++
		flushIfOversized(
			func() { cur.InboundDeltas = cur.InboundDeltas[:len(cur.InboundDeltas)-1] },
			func() { cur.InboundDeltas = append(cur.InboundDeltas, d) },
		)
	}
	for _, d := range base.ForwardDeltas {
		cur.ForwardDeltas = append(cur.ForwardDeltas, d)
		curEntries++
		flushIfOversized(
			func() { cur.ForwardDeltas = cur.ForwardDeltas[:len(cur.ForwardDeltas)-1] },
			func() { cur.ForwardDeltas = append(cur.ForwardDeltas, d) },
		)
	}
	if curEntries > 0 || cur.NICDelta.Rx != 0 || cur.NICDelta.Tx != 0 {
		chunks = append(chunks, statsChunk{report: cur})
	}
	return chunks
}

func combineStatsReports(items []*protocol.StatsReportPayload) *protocol.StatsReportPayload {
	if len(items) == 0 {
		return nil
	}
	out := cloneStatsPayload(items[0])
	for i := 1; i < len(items); i++ {
		src := items[i]
		if src == nil {
			continue
		}
		if src.WindowStart > 0 && (out.WindowStart == 0 || src.WindowStart < out.WindowStart) {
			out.WindowStart = src.WindowStart
		}
		if src.WindowEnd > out.WindowEnd {
			out.WindowEnd = src.WindowEnd
		}
		out.NICDelta.Rx += src.NICDelta.Rx
		out.NICDelta.Tx += src.NICDelta.Tx
		out.UserDeltas = append(out.UserDeltas, src.UserDeltas...)
		out.InboundDeltas = append(out.InboundDeltas, src.InboundDeltas...)
		out.ForwardDeltas = append(out.ForwardDeltas, src.ForwardDeltas...)
	}
	return out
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

// FlushCheckpoint retries saving any dirty in-memory telemetry checkpoint to disk.
func (c *Client) FlushCheckpoint() error {
	c.statsMu.Lock()
	defer c.statsMu.Unlock()
	if !c.checkpointDirty {
		return nil
	}
	return c.saveStatsQueueLocked()
}

func (c *Client) effectiveMaxSingle() int {
	m := c.maxSingleReportBytes
	if c.maxPendingStatsBytes > 0 && (m <= 0 || m > c.maxPendingStatsBytes) {
		m = c.maxPendingStatsBytes
	}
	return m
}

const queuedItemEnvelopeOverhead = len(`{"report":,"ever_sent":false,"frozen":false}`)

// effectiveCheckpointByteCap returns the unified checkpoint byte limit. When no
// external baseline is persisted it strictly enforces maxPendingStatsBytes; when a
// large external baseline is persisted it guarantees at least one QueuedStatsItem
// carrying payloadFloor bytes of headroom so chunk batching and anti-starvation
// cannot livelock.
func (c *Client) effectiveCheckpointByteCap(extCompact json.RawMessage) int {
	if len(extCompact) == 0 {
		return c.maxPendingStatsBytes
	}
	payloadFloor := c.effectiveMaxSingle()
	if payloadFloor > c.maxPendingStatsBytes {
		payloadFloor = c.maxPendingStatsBytes
	}
	minCap := checkpointWrapperLen(false, true) + len(extCompact) + queuedItemEnvelopeOverhead + payloadFloor
	if minCap > c.maxPendingStatsBytes {
		return minCap
	}
	return c.maxPendingStatsBytes
}

func compactRawJSON(raw json.RawMessage) json.RawMessage {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return nil
	}
	var buf bytes.Buffer
	if err := json.Compact(&buf, trimmed); err != nil {
		return append(json.RawMessage(nil), trimmed...)
	}
	return buf.Bytes()
}

func queuedItemByteSize(item QueuedStatsItem) int {
	b, err := json.Marshal(item)
	if err != nil {
		return 0
	}
	return len(b)
}

func checkpointEncodedSize(items []QueuedStatsItem, staged *protocol.StatsReportPayload, extBase json.RawMessage) int {
	if items == nil {
		items = []QueuedStatsItem{}
	}
	var st *protocol.StatsReportPayload
	if hasStatsContent(staged) {
		st = staged
	}
	ck := TelemetryCheckpoint{
		Version:          telemetryCheckpointVersion,
		Items:            items,
		StagedReport:     st,
		ExternalBaseline: extBase,
	}
	data, err := json.Marshal(ck)
	if err != nil {
		return 0
	}
	return len(data)
}

func checkpointWrapperLen(hasStaged, hasExtBase bool) int {
	// {"version":1,"items":[]} = 24 bytes.
	n := 24
	if hasStaged {
		n += len(`,"staged_report":`)
	}
	if hasExtBase {
		n += len(`,"external_baseline":`)
	}
	return n
}

func itemsSliceJSONLen(items []QueuedStatsItem) int {
	if len(items) == 0 {
		return 0
	}
	total := len(items) - 1 // commas
	for _, it := range items {
		total += queuedItemByteSize(it)
	}
	return total
}

func (c *Client) itemsJSONLenLocked() int {
	return itemsSliceJSONLen(c.pendingItems)
}

func (c *Client) checkpointSizeWithLocked(itemsJSONLen int, staged *protocol.StatsReportPayload, extBase json.RawMessage) int {
	hasStaged := hasStatsContent(staged)
	stagedLen := 0
	if hasStaged {
		stagedLen = statsReportByteSize(staged)
	}
	hasExt := len(extBase) > 0
	return checkpointWrapperLen(hasStaged, hasExt) + itemsJSONLen + stagedLen + len(extBase)
}

func statsReportEntryCount(p *protocol.StatsReportPayload) int {
	if p == nil {
		return 0
	}
	return len(p.UserDeltas) + len(p.InboundDeltas) + len(p.ForwardDeltas)
}

func (c *Client) checkpointFits(items []QueuedStatsItem, staged *protocol.StatsReportPayload, extCompact json.RawMessage) bool {
	if checkpointEncodedSize(items, staged, extCompact) <= c.effectiveCheckpointByteCap(extCompact) {
		return true
	}
	// Allow a single unslimmable entry whose size exceeds effectiveMaxSingle
	// yet fits standalone within maxPendingStatsBytes so an attached external
	// baseline cannot livelock an empty queue.
	return len(extCompact) > 0 &&
		len(items) == 1 &&
		!hasStatsContent(staged) &&
		statsReportByteSize(items[0].Report) > c.effectiveMaxSingle() &&
		statsReportEntryCount(items[0].Report) <= 1 &&
		checkpointEncodedSize(items, nil, nil) <= c.maxPendingStatsBytes
}

// CheckpointFull reports whether the unified telemetry checkpoint has reached its
// configured count or serialized byte budget (with no space for an additional item).
func (c *Client) CheckpointFull() bool {
	c.statsMu.Lock()
	defer c.statsMu.Unlock()
	if len(c.pendingItems) >= c.maxPendingStats {
		return true
	}
	extCompact := compactRawJSON(c.externalBaseline)
	return checkpointEncodedSize(c.pendingItems, c.stagedReport, extCompact) >= c.effectiveCheckpointByteCap(extCompact)
}

func (c *Client) admitChunksInto(
	items *[]QueuedStatsItem,
	pendingBytes *int,
	itemsJSONLen *int,
	staged *protocol.StatsReportPayload,
	extBase json.RawMessage,
	chunks []statsChunk,
) (accepted []*protocol.StatsReportPayload, rejectedIdx int) {
	effMaxSingle := c.effectiveMaxSingle()
	multiChunk := len(chunks) > 1
	rejectedIdx = len(chunks)
	extCompact := compactRawJSON(extBase)
	byteCap := c.effectiveCheckpointByteCap(extCompact)
	stagedLen := 0
	hasStaged := hasStatsContent(staged)
	if hasStaged {
		stagedLen = statsReportByteSize(staged)
	}
	baseOverhead := checkpointWrapperLen(hasStaged, len(extCompact) > 0) + stagedLen + len(extCompact)

	for i, ch := range chunks {
		chunk := ch.report
		chunkSize := statsReportByteSize(chunk)
		freeze := ch.slimmed || chunkSize >= effMaxSingle || (multiChunk && i < len(chunks)-1)
		newItem := QueuedStatsItem{
			Report: cloneStatsPayload(chunk),
			Frozen: freeze,
		}
		newItemLen := queuedItemByteSize(newItem)
		comma := 0
		if len(*items) > 0 {
			comma = 1
		}
		// Fast path: fits directly as a new queue item within strict count and unified checkpoint byte budgets.
		standaloneSingleFits := len(*items) == 0 && !hasStaged &&
			len(extCompact) > 0 &&
			chunkSize > effMaxSingle &&
			statsReportEntryCount(chunk) <= 1 &&
			checkpointWrapperLen(false, false)+newItemLen <= c.maxPendingStatsBytes
		if len(*items) < c.maxPendingStats &&
			*pendingBytes+chunkSize <= c.maxPendingStatsBytes &&
			(baseOverhead+*itemsJSONLen+comma+newItemLen <= byteCap || standaloneSingleFits) {
			*items = append(*items, newItem)
			*pendingBytes += chunkSize
			*itemsJSONLen += comma + newItemLen
			accepted = append(accepted, cloneStatsPayload(chunk))
			continue
		}

		// Backpressure path: may merge ONLY into an unfrozen, never-sent tail while
		// strictly staying inside both effectiveMaxSingle and effective checkpoint byte budget.
		if len(*items) > 0 {
			tailIdx := len(*items) - 1
			tail := &(*items)[tailIdx]
			if !tail.Frozen && !tail.EverSent {
				oldTailSize := statsReportByteSize(tail.Report)
				oldTailItemLen := queuedItemByteSize(*tail)
				candidate := cloneStatsPayload(tail.Report)
				mergeStatsPayload(candidate, chunk)
				newTailSize := statsReportByteSize(candidate)
				newTailFrozen := ch.slimmed || newTailSize >= effMaxSingle
				newTailItem := QueuedStatsItem{
					Report: candidate,
					Frozen: newTailFrozen,
				}
				newTailItemLen := queuedItemByteSize(newTailItem)
				newTotal := *pendingBytes - oldTailSize + newTailSize
				newItemsLen := *itemsJSONLen - oldTailItemLen + newTailItemLen
				if newTailSize <= effMaxSingle && newTotal <= c.maxPendingStatsBytes &&
					baseOverhead+newItemsLen <= byteCap {
					*tail = newTailItem
					*pendingBytes = newTotal
					*itemsJSONLen = newItemsLen
					accepted = append(accepted, cloneStatsPayload(chunk))
					continue
				}
			}
		}

		rejectedIdx = i
		break
	}
	return accepted, rejectedIdx
}

func (c *Client) admitChunksLocked(chunks []*protocol.StatsReportPayload) (accepted []*protocol.StatsReportPayload, rejectedIdx int) {
	meta := make([]statsChunk, len(chunks))
	for i, ch := range chunks {
		meta[i] = statsChunk{report: ch}
	}
	itemsJSONLen := c.itemsJSONLenLocked()
	return c.admitChunksInto(&c.pendingItems, &c.pendingStatsBytes, &itemsJSONLen, c.stagedReport, c.externalBaseline, meta)
}

func hasUserDeltaKey(rep *protocol.StatsReportPayload, email, tag string) bool {
	if rep == nil {
		return false
	}
	for _, d := range rep.UserDeltas {
		if d.Email == email && d.InboundTag == tag {
			return true
		}
	}
	return false
}

func hasInboundDeltaKey(rep *protocol.StatsReportPayload, tag string) bool {
	if rep == nil {
		return false
	}
	for _, d := range rep.InboundDeltas {
		if d.Tag == tag {
			return true
		}
	}
	return false
}

func hasForwardDeltaKey(rep *protocol.StatsReportPayload, s protocol.ForwardTrafficDelta) bool {
	if rep == nil {
		return false
	}
	for _, d := range rep.ForwardDeltas {
		if d.RuleID == s.RuleID && d.Revision == s.Revision &&
			d.ChainID == s.ChainID && d.HopIndex == s.HopIndex &&
			d.UserPackageID == s.UserPackageID {
			return true
		}
	}
	return false
}

func appendRemainder(rem **protocol.StatsReportPayload, ws, we int64, fn func(*protocol.StatsReportPayload)) {
	if *rem == nil {
		*rem = &protocol.StatsReportPayload{WindowStart: ws, WindowEnd: we}
	}
	fn(*rem)
}

// canCommitStagedCandidate verifies both that the checkpoint with cand fits within
// byteCap AND that every chunk produced when later draining cand from stagedReport
// can be admitted standalone into an empty pendingItems queue, preventing oversized
// entries from wedging stagedReport or prematurely advancing ExternalBaseline.
func (c *Client) canCommitStagedCandidate(itemsJSONLen int, cand *protocol.StatsReportPayload, extCompact json.RawMessage, byteCap int) bool {
	if c.checkpointSizeWithLocked(itemsJSONLen, cand, extCompact) > byteCap {
		return false
	}
	sampleSeq := c.reportSeq.Load()
	nextSampleID := func() string {
		sampleSeq++
		return fmt.Sprintf("%s-%d", c.instanceID, sampleSeq)
	}
	for _, ch := range splitStatsReportMeta(cand, c.effectiveMaxSingle(), nextSampleID) {
		var emptyItems []QueuedStatsItem
		var emptyBytes, emptyLen int
		if acc, rej := c.admitChunksInto(&emptyItems, &emptyBytes, &emptyLen, nil, extCompact, []statsChunk{ch}); len(acc) == 0 || rej != 1 {
			return false
		}
	}
	return true
}

func (c *Client) tryStageNewEntryInto(
	items *[]QueuedStatsItem,
	pendingBytes *int,
	itemsJSONLen *int,
	staged **protocol.StatsReportPayload,
	extCompact json.RawMessage,
	entry *protocol.StatsReportPayload,
) bool {
	// 1. Try admitting directly into pendingItems within the unified checkpoint budget.
	chunks := splitStatsReportMeta(entry, c.effectiveMaxSingle(), c.nextReportID)
	if acc, rej := c.admitChunksInto(items, pendingBytes, itemsJSONLen, *staged, extCompact, chunks); rej == len(chunks) && len(acc) > 0 {
		return true
	}
	// 2. Otherwise try staging into stagedReport ONLY if full checkpoint stays <= effective checkpoint byte cap.
	byteCap := c.effectiveCheckpointByteCap(extCompact)
	cand := cloneStatsPayload(*staged)
	if cand == nil {
		cand = &protocol.StatsReportPayload{WindowStart: entry.WindowStart, WindowEnd: entry.WindowEnd}
	}
	mergeStatsPayload(cand, entry)
	cand.ReportID = ""
	if c.canCommitStagedCandidate(*itemsJSONLen, cand, extCompact, byteCap) {
		*staged = cand
		return true
	}
	// Slim oversized single-entry IP lists and retry staging if still over budget.
	slimmedCand := cloneStatsPayload(entry)
	slimmedCand.ReportID = ""
	if slimSingleEntry(slimmedCand, c.maxPendingStatsBytes) {
		cand2 := cloneStatsPayload(*staged)
		if cand2 == nil {
			cand2 = &protocol.StatsReportPayload{WindowStart: entry.WindowStart, WindowEnd: entry.WindowEnd}
		}
		mergeStatsPayload(cand2, slimmedCand)
		cand2.ReportID = ""
		if c.canCommitStagedCandidate(*itemsJSONLen, cand2, extCompact, byteCap) {
			*staged = cand2
			return true
		}
	}
	return false
}

func (c *Client) stageReportInto(
	items *[]QueuedStatsItem,
	pendingBytes *int,
	itemsJSONLen *int,
	staged **protocol.StatsReportPayload,
	extBase json.RawMessage,
	p *protocol.StatsReportPayload,
) (remaining *protocol.StatsReportPayload, acceptedCount int, mutated bool) {
	if p == nil || !hasStatsContent(p) {
		return nil, 0, false
	}
	extCompact := compactRawJSON(extBase)
	byteCap := c.effectiveCheckpointByteCap(extCompact)

	// Separate entries whose keys already live in stagedReport (allowed to update in-place
	// without growing key cardinality, still strictly bounded by byteCap) from
	// new keys subject to the strict unified budget.
	var newOnly protocol.StatsReportPayload
	newOnly.WindowStart = p.WindowStart
	newOnly.WindowEnd = p.WindowEnd

	tryMergeInPlace := func(entry *protocol.StatsReportPayload) bool {
		cand := cloneStatsPayload(*staged)
		mergeStatsPayload(cand, entry)
		if c.canCommitStagedCandidate(*itemsJSONLen, cand, extCompact, byteCap) {
			*staged = cand
			return true
		}
		slimEntry := cloneStatsPayload(entry)
		strippedDetails := false
		for i := range slimEntry.UserDeltas {
			if len(slimEntry.UserDeltas[i].OnlineIPDetails) > 0 {
				slimEntry.UserDeltas[i].OnlineIPDetails = nil
				strippedDetails = true
			}
		}
		if strippedDetails {
			candNoDetails := cloneStatsPayload(*staged)
			mergeStatsPayload(candNoDetails, slimEntry)
			if c.canCommitStagedCandidate(*itemsJSONLen, candNoDetails, extCompact, byteCap) {
				*staged = candNoDetails
				return true
			}
		}
		strippedIPs := false
		for i := range slimEntry.UserDeltas {
			if len(slimEntry.UserDeltas[i].OnlineIPs) > 0 {
				slimEntry.UserDeltas[i].OnlineIPs = nil
				strippedIPs = true
			}
		}
		for i := range slimEntry.ForwardDeltas {
			if len(slimEntry.ForwardDeltas[i].ClientIPs) > 0 {
				slimEntry.ForwardDeltas[i].ClientIPs = nil
				strippedIPs = true
			}
		}
		if strippedIPs {
			candSlim := cloneStatsPayload(*staged)
			mergeStatsPayload(candSlim, slimEntry)
			if c.canCommitStagedCandidate(*itemsJSONLen, candSlim, extCompact, byteCap) {
				*staged = candSlim
				return true
			}
		}
		return false
	}

	for _, u := range p.UserDeltas {
		if *staged != nil && hasUserDeltaKey(*staged, u.Email, u.InboundTag) {
			entry := &protocol.StatsReportPayload{
				WindowStart: p.WindowStart, WindowEnd: p.WindowEnd,
				UserDeltas: []protocol.UserTrafficDelta{u},
			}
			if tryMergeInPlace(entry) {
				mutated = true
				acceptedCount++
			} else {
				appendRemainder(&remaining, p.WindowStart, p.WindowEnd, func(dst *protocol.StatsReportPayload) {
					dst.UserDeltas = append(dst.UserDeltas, u)
				})
			}
			continue
		}
		newOnly.UserDeltas = append(newOnly.UserDeltas, u)
	}
	for _, ib := range p.InboundDeltas {
		if *staged != nil && hasInboundDeltaKey(*staged, ib.Tag) {
			entry := &protocol.StatsReportPayload{
				WindowStart: p.WindowStart, WindowEnd: p.WindowEnd,
				InboundDeltas: []protocol.InboundTrafficDelta{ib},
			}
			if tryMergeInPlace(entry) {
				mutated = true
				acceptedCount++
			} else {
				appendRemainder(&remaining, p.WindowStart, p.WindowEnd, func(dst *protocol.StatsReportPayload) {
					dst.InboundDeltas = append(dst.InboundDeltas, ib)
				})
			}
			continue
		}
		newOnly.InboundDeltas = append(newOnly.InboundDeltas, ib)
	}
	for _, fd := range p.ForwardDeltas {
		if *staged != nil && hasForwardDeltaKey(*staged, fd) {
			entry := &protocol.StatsReportPayload{
				WindowStart: p.WindowStart, WindowEnd: p.WindowEnd,
				ForwardDeltas: []protocol.ForwardTrafficDelta{fd},
			}
			if tryMergeInPlace(entry) {
				mutated = true
				acceptedCount++
			} else {
				appendRemainder(&remaining, p.WindowStart, p.WindowEnd, func(dst *protocol.StatsReportPayload) {
					dst.ForwardDeltas = append(dst.ForwardDeltas, fd)
				})
			}
			continue
		}
		newOnly.ForwardDeltas = append(newOnly.ForwardDeltas, fd)
	}
	if p.NICDelta.Rx != 0 || p.NICDelta.Tx != 0 {
		if *staged != nil && ((*staged).NICDelta.Rx != 0 || (*staged).NICDelta.Tx != 0) {
			entry := &protocol.StatsReportPayload{
				WindowStart: p.WindowStart, WindowEnd: p.WindowEnd,
				NICDelta: p.NICDelta,
			}
			if tryMergeInPlace(entry) {
				mutated = true
				acceptedCount++
			} else {
				appendRemainder(&remaining, p.WindowStart, p.WindowEnd, func(dst *protocol.StatsReportPayload) {
					dst.NICDelta.Rx += p.NICDelta.Rx
					dst.NICDelta.Tx += p.NICDelta.Tx
				})
			}
		} else {
			newOnly.NICDelta = p.NICDelta
		}
	}

	if !hasStatsContent(&newOnly) {
		return remaining, acceptedCount, mutated
	}

	// Fast batch path: chunk newOnly up to effMaxSingle and admit into pendingItems.
	chunks := splitStatsReportMeta(&newOnly, c.effectiveMaxSingle(), c.nextReportID)
	acc, rej := c.admitChunksInto(items, pendingBytes, itemsJSONLen, *staged, extCompact, chunks)
	if len(acc) > 0 {
		acceptedCount += len(acc)
		mutated = true
	}
	if rej == len(chunks) {
		return remaining, acceptedCount, mutated
	}

	// Per-entry fallback for the rejected tail so every byte that fits inside the
	// unified budget is admitted and the rest is returned losslessly in remaining.
	for _, ch := range chunks[rej:] {
		r := ch.report
		if r == nil {
			continue
		}
		for _, u := range r.UserDeltas {
			entry := &protocol.StatsReportPayload{WindowStart: r.WindowStart, WindowEnd: r.WindowEnd, UserDeltas: []protocol.UserTrafficDelta{u}}
			if c.tryStageNewEntryInto(items, pendingBytes, itemsJSONLen, staged, extCompact, entry) {
				acceptedCount++
				mutated = true
			} else {
				appendRemainder(&remaining, r.WindowStart, r.WindowEnd, func(dst *protocol.StatsReportPayload) {
					dst.UserDeltas = append(dst.UserDeltas, u)
				})
			}
		}
		for _, ib := range r.InboundDeltas {
			entry := &protocol.StatsReportPayload{WindowStart: r.WindowStart, WindowEnd: r.WindowEnd, InboundDeltas: []protocol.InboundTrafficDelta{ib}}
			if c.tryStageNewEntryInto(items, pendingBytes, itemsJSONLen, staged, extCompact, entry) {
				acceptedCount++
				mutated = true
			} else {
				appendRemainder(&remaining, r.WindowStart, r.WindowEnd, func(dst *protocol.StatsReportPayload) {
					dst.InboundDeltas = append(dst.InboundDeltas, ib)
				})
			}
		}
		for _, fd := range r.ForwardDeltas {
			entry := &protocol.StatsReportPayload{WindowStart: r.WindowStart, WindowEnd: r.WindowEnd, ForwardDeltas: []protocol.ForwardTrafficDelta{fd}}
			if c.tryStageNewEntryInto(items, pendingBytes, itemsJSONLen, staged, extCompact, entry) {
				acceptedCount++
				mutated = true
			} else {
				appendRemainder(&remaining, r.WindowStart, r.WindowEnd, func(dst *protocol.StatsReportPayload) {
					dst.ForwardDeltas = append(dst.ForwardDeltas, fd)
				})
			}
		}
		if r.NICDelta.Rx != 0 || r.NICDelta.Tx != 0 {
			entry := &protocol.StatsReportPayload{WindowStart: r.WindowStart, WindowEnd: r.WindowEnd, NICDelta: r.NICDelta}
			if c.tryStageNewEntryInto(items, pendingBytes, itemsJSONLen, staged, extCompact, entry) {
				acceptedCount++
				mutated = true
			} else {
				appendRemainder(&remaining, r.WindowStart, r.WindowEnd, func(dst *protocol.StatsReportPayload) {
					dst.NICDelta.Rx += r.NICDelta.Rx
					dst.NICDelta.Tx += r.NICDelta.Tx
				})
			}
		}
	}
	return remaining, acceptedCount, mutated
}

func (c *Client) drainStagedLocked() (accepted []*protocol.StatsReportPayload, hasRemaining bool) {
	return c.drainStagedWithExtBaseLocked(c.externalBaseline)
}

func (c *Client) drainStagedWithExtBaseLocked(extBase json.RawMessage) (accepted []*protocol.StatsReportPayload, hasRemaining bool) {
	if c.stagedReport == nil || !hasStatsContent(c.stagedReport) {
		c.stagedReport = nil
		return nil, false
	}
	extCompact := compactRawJSON(extBase)
	itemsJSONLen := c.itemsJSONLenLocked()
	chunks := splitStatsReportMeta(c.stagedReport, c.effectiveMaxSingle(), c.nextReportID)
	accepted, rejectedIdx := c.admitChunksInto(&c.pendingItems, &c.pendingStatsBytes, &itemsJSONLen, nil, extCompact, chunks)
	if rejectedIdx < len(chunks) {
		rem := &protocol.StatsReportPayload{}
		for _, ch := range chunks[rejectedIdx:] {
			mergeStatsPayload(rem, ch.report)
		}
		rem.ReportID = ""
		c.stagedReport = rem
		return accepted, true
	}
	c.stagedReport = nil
	return accepted, false
}

// StageAndCommitStats merges new stats deltas within the unified TelemetryCheckpoint
// byte budget (pendingItems + stagedReport + externalBaseline + JSON overhead),
// optionally updates ExternalBaseline, and persists atomically.
func (c *Client) StageAndCommitStats(p *protocol.StatsReportPayload, extBase json.RawMessage, hasExtBase bool) error {
	_, err := c.StageAndCommitStatsWithRemainder(p, extBase, hasExtBase)
	return err
}

// StageAndCommitStatsWithRemainder works like StageAndCommitStats and additionally
// returns any new-key entries that could not fit inside the unified MaxPendingStatsBytes
// budget so callers can losslessly restore them to source counters.
func (c *Client) StageAndCommitStatsWithRemainder(p *protocol.StatsReportPayload, extBase json.RawMessage, hasExtBase bool) (remaining *protocol.StatsReportPayload, err error) {
	return c.StageAndCommitStatsWithBaseline(p, extBase, hasExtBase, func(rem *protocol.StatsReportPayload, _ bool) (bool, json.RawMessage) {
		if !hasExtBase {
			return false, nil
		}
		return true, extBase
	})
}

func flattenStatsEntries(p *protocol.StatsReportPayload) []*protocol.StatsReportPayload {
	if p == nil || !hasStatsContent(p) {
		return nil
	}
	entries := make([]*protocol.StatsReportPayload, 0, len(p.UserDeltas)+len(p.InboundDeltas)+len(p.ForwardDeltas)+1)
	for _, u := range p.UserDeltas {
		uc := u
		if len(u.OnlineIPs) > 0 {
			uc.OnlineIPs = append([]string(nil), u.OnlineIPs...)
		}
		if len(u.OnlineIPDetails) > 0 {
			uc.OnlineIPDetails = append([]protocol.OnlineIPInfo(nil), u.OnlineIPDetails...)
		}
		entries = append(entries, &protocol.StatsReportPayload{
			WindowStart: p.WindowStart,
			WindowEnd:   p.WindowEnd,
			UserDeltas:  []protocol.UserTrafficDelta{uc},
		})
	}
	for _, ib := range p.InboundDeltas {
		entries = append(entries, &protocol.StatsReportPayload{
			WindowStart:   p.WindowStart,
			WindowEnd:     p.WindowEnd,
			InboundDeltas: []protocol.InboundTrafficDelta{ib},
		})
	}
	for _, fd := range p.ForwardDeltas {
		fc := fd
		if len(fd.ClientIPs) > 0 {
			fc.ClientIPs = append([]string(nil), fd.ClientIPs...)
		}
		entries = append(entries, &protocol.StatsReportPayload{
			WindowStart:   p.WindowStart,
			WindowEnd:     p.WindowEnd,
			ForwardDeltas: []protocol.ForwardTrafficDelta{fc},
		})
	}
	if p.NICDelta.Rx != 0 || p.NICDelta.Tx != 0 {
		entries = append(entries, &protocol.StatsReportPayload{
			WindowStart: p.WindowStart,
			WindowEnd:   p.WindowEnd,
			NICDelta:    p.NICDelta,
		})
	}
	return entries
}

func combineEntriesRange(base *protocol.StatsReportPayload, entries []*protocol.StatsReportPayload) *protocol.StatsReportPayload {
	if len(entries) == 0 {
		return nil
	}
	out := &protocol.StatsReportPayload{
		WindowStart: base.WindowStart,
		WindowEnd:   base.WindowEnd,
	}
	for _, e := range entries {
		mergeStatsPayload(out, e)
	}
	if !hasStatsContent(out) {
		return nil
	}
	return out
}

func combineRemainders(a, b *protocol.StatsReportPayload) *protocol.StatsReportPayload {
	if a == nil {
		return b
	}
	if b == nil {
		return a
	}
	out := cloneStatsPayload(a)
	mergeStatsPayload(out, b)
	return out
}

// StageAndCommitStatsWithBaseline merges new stats deltas within the unified
// TelemetryCheckpoint byte budget, dynamically invokes buildExtBase once
// accepted vs unaccepted keys are known, rolls back newly accepted tail entries
// whenever adding the resulting safe external baseline would exceed the budget,
// and persists the accepted items, staged report, and safe external baseline
// atomically.
func (c *Client) StageAndCommitStatsWithBaseline(
	p *protocol.StatsReportPayload,
	reserveExtBase json.RawMessage,
	hasReserve bool,
	buildExtBase func(remaining *protocol.StatsReportPayload, acceptedAny bool) (bool, json.RawMessage),
) (remaining *protocol.StatsReportPayload, err error) {
	c.statsMu.Lock()
	now := c.nowFn().UTC()
	expired := c.purgeExpiredStatsLocked(now)

	var retryErr error
	if c.checkpointDirty {
		retryErr = c.saveStatsQueueLocked()
	}

	mutated := len(expired) > 0
	origItems := append([]QueuedStatsItem(nil), c.pendingItems...)
	origPendingBytes := c.pendingStatsBytes
	origStaged := cloneStatsPayload(c.stagedReport)
	origExt := append(json.RawMessage(nil), c.externalBaseline...)

	targetExt := c.externalBaseline
	if buildExtBase == nil && hasReserve {
		targetExt = compactRawJSON(reserveExtBase)
	}

	drained, _ := c.drainStagedWithExtBaseLocked(targetExt)
	if len(drained) > 0 {
		mutated = true
	}

	itemsJSONLen := c.itemsJSONLenLocked()
	acceptedCount := 0
	var stagedMutated bool
	remaining, acceptedCount, stagedMutated = c.stageReportInto(
		&c.pendingItems, &c.pendingStatsBytes, &itemsJSONLen, &c.stagedReport, targetExt, p,
	)
	if stagedMutated {
		mutated = true
	}

	shouldUpdateExt := false
	var compactExt json.RawMessage
	if buildExtBase != nil {
		var rawExt json.RawMessage
		shouldUpdateExt, rawExt = buildExtBase(remaining, acceptedCount > 0 || len(drained) > 0)
		if shouldUpdateExt {
			compactExt = compactRawJSON(rawExt)
		}
	}

	if shouldUpdateExt && !c.checkpointFits(c.pendingItems, c.stagedReport, compactExt) {
		entries := flattenStatsEntries(p)
		if len(entries) > 0 {
			type candidateResult struct {
				items         []QueuedStatsItem
				pendingBytes  int
				staged        *protocol.StatsReportPayload
				rem           *protocol.StatsReportPayload
				acceptedCount int
				drainedCount  int
				stagedMutated bool
				updateExt     bool
				ext           json.RawMessage
			}
			eval := func(k int) candidateResult {
				candItems := append([]QueuedStatsItem(nil), origItems...)
				candBytes := origPendingBytes
				candStaged := cloneStatsPayload(origStaged)
				origExtCompact := compactRawJSON(origExt)
				var candDrained []*protocol.StatsReportPayload
				if candStaged != nil && hasStatsContent(candStaged) {
					candItemsLen := itemsSliceJSONLen(candItems)
					chunks := splitStatsReportMeta(candStaged, c.effectiveMaxSingle(), c.nextReportID)
					acc, rej := c.admitChunksInto(&candItems, &candBytes, &candItemsLen, nil, origExtCompact, chunks)
					candDrained = acc
					if rej < len(chunks) {
						remSt := &protocol.StatsReportPayload{}
						for _, ch := range chunks[rej:] {
							mergeStatsPayload(remSt, ch.report)
						}
						remSt.ReportID = ""
						candStaged = remSt
					} else {
						candStaged = nil
					}
				}
				candItemsLen := itemsSliceJSONLen(candItems)
				prefix := combineEntriesRange(p, entries[:k])
				tail := combineEntriesRange(p, entries[k:])
				stageRem, accCnt, stMut := c.stageReportInto(&candItems, &candBytes, &candItemsLen, &candStaged, origExt, prefix)
				fullRem := combineRemainders(stageRem, tail)
				up, rawE := buildExtBase(fullRem, accCnt > 0 || len(candDrained) > 0)
				ext := origExt
				if up {
					ext = compactRawJSON(rawE)
				}
				return candidateResult{
					items:         candItems,
					pendingBytes:  candBytes,
					staged:        candStaged,
					rem:           fullRem,
					acceptedCount: accCnt,
					drainedCount:  len(candDrained),
					stagedMutated: stMut,
					updateExt:     up,
					ext:           ext,
				}
			}

			lo, hi := 0, len(entries)-1
			bestK := -1
			var best candidateResult
			for lo <= hi {
				mid := lo + (hi-lo)/2
				res := eval(mid)
				if c.checkpointFits(res.items, res.staged, res.ext) {
					bestK = mid
					best = res
					lo = mid + 1
				} else {
					hi = mid - 1
				}
			}
			if bestK >= 0 {
				c.pendingItems = best.items
				c.pendingStatsBytes = best.pendingBytes
				c.stagedReport = best.staged
				remaining = best.rem
				acceptedCount = best.acceptedCount
				drained = nil
				shouldUpdateExt = best.updateExt
				compactExt = best.ext
				mutated = len(expired) > 0 || best.drainedCount > 0 || best.stagedMutated
			} else {
				c.pendingItems = origItems
				c.pendingStatsBytes = origPendingBytes
				c.stagedReport = origStaged
				remaining = cloneStatsPayload(p)
				acceptedCount = 0
				drained = nil
				shouldUpdateExt = false
				compactExt = nil
				mutated = len(expired) > 0
			}
		} else if remaining != nil {
			shouldUpdateExt = false
			compactExt = nil
		}
	}

	if shouldUpdateExt {
		c.externalBaseline = append(json.RawMessage(nil), compactExt...)
		mutated = true
	}

	var saveErr error
	if mutated {
		c.checkpointDirty = true
		saveErr = c.saveStatsQueueLocked()
	} else if retryErr != nil {
		saveErr = retryErr
	}
	pendingCount := len(c.pendingItems)
	pendingBytes := c.pendingStatsBytes
	hasRemaining := remaining != nil
	c.statsMu.Unlock()

	for _, expErr := range expired {
		c.reportErr(expErr)
	}
	var bpErr error
	if hasRemaining {
		bpErr = fmt.Errorf("%w: pending=%d/%d bytes=%d/%d", ErrStatsQueueFull, pendingCount, c.maxPendingStats, pendingBytes, c.maxPendingStatsBytes)
		c.reportErr(bpErr)
	}
	if saveErr != nil {
		c.reportErr(fmt.Errorf("persist stats checkpoint: %w", saveErr))
		return remaining, saveErr
	}
	if acceptedCount > 0 {
		c.signalWSFlush()
	}
	return remaining, bpErr
}

// CommitStatsCheckpoint atomically commits accepted report chunks (strictly obeying
// MaxPendingStats, MaxPendingStatsBytes, MaxSingleReportBytes, and Frozen/EverSent
// immutability) together with the caller's updated external baseline JSON in a single
// atomic checkpoint file write.
//
// Disk persistence failures keep accepted chunks and the updated baseline in memory
// (checkpointDirty=true) and block network sends until a subsequent write succeeds,
// preventing both lost traffic (C3-02) and duplicate ReportIDs (C3-01).
//
// When queue capacity is exhausted, any unaccepted tail chunks are returned in remaining
// so callers can retain them without violating MaxPendingStatsBytes (C3-03).
func (c *Client) CommitStatsCheckpoint(
	p *protocol.StatsReportPayload,
	buildBaseline func(accepted []*protocol.StatsReportPayload, remaining *protocol.StatsReportPayload) (bool, json.RawMessage),
) (accepted []*protocol.StatsReportPayload, remaining *protocol.StatsReportPayload, err error) {
	c.statsMu.Lock()
	now := c.nowFn().UTC()
	expired := c.purgeExpiredStatsLocked(now)

	var retryErr error
	if c.checkpointDirty {
		retryErr = c.saveStatsQueueLocked()
	}

	var chunks []statsChunk
	if p != nil {
		chunks = splitStatsReportMeta(p, c.effectiveMaxSingle(), c.nextReportID)
	}

	itemsJSONLen := c.itemsJSONLenLocked()
	accepted, rejectedIdx := c.admitChunksInto(&c.pendingItems, &c.pendingStatsBytes, &itemsJSONLen, c.stagedReport, c.externalBaseline, chunks)
	mutated := len(expired) > 0 || len(accepted) > 0

	if rejectedIdx < len(chunks) {
		tailReports := make([]*protocol.StatsReportPayload, 0, len(chunks)-rejectedIdx)
		for _, ch := range chunks[rejectedIdx:] {
			tailReports = append(tailReports, ch.report)
		}
		remaining = combineStatsReports(tailReports)
	}

	if buildBaseline != nil {
		if updateBase, rawBase := buildBaseline(accepted, remaining); updateBase {
			c.externalBaseline = append(json.RawMessage(nil), rawBase...)
			mutated = true
		}
	}

	var saveErr error
	if mutated {
		c.checkpointDirty = true
		saveErr = c.saveStatsQueueLocked()
	} else if retryErr != nil {
		saveErr = retryErr
	}
	c.statsMu.Unlock()

	for _, expErr := range expired {
		c.reportErr(expErr)
	}
	var bpErr error
	if remaining != nil {
		bpErr = fmt.Errorf("%w: pending=%d/%d bytes=%d/%d", ErrStatsQueueFull, c.PendingStatsCount(), c.maxPendingStats, c.PendingStatsBytes(), c.maxPendingStatsBytes)
		c.reportErr(bpErr)
	}
	if saveErr != nil {
		c.reportErr(fmt.Errorf("persist stats checkpoint: %w", saveErr))
		err = saveErr
	} else if bpErr != nil {
		err = bpErr
	}
	if len(accepted) > 0 && saveErr == nil {
		c.signalWSFlush()
	}
	return accepted, remaining, err
}

// EnqueueStats durably appends (or merges into an unfrozen, never-sent tail within
// strict MaxSingleReportBytes and MaxPendingStatsBytes limits) a stats report.
// On disk failure, the report stays in memory (dirty=true) and sending pauses until persisted.
// On queue budget exhaustion, ErrStatsQueueFull is returned without exceeding budgets.
func (c *Client) EnqueueStats(p *protocol.StatsReportPayload) (*protocol.StatsReportPayload, error) {
	if p == nil {
		return nil, nil
	}
	accepted, _, err := c.CommitStatsCheckpoint(p, nil)
	if len(accepted) == 0 {
		return nil, err
	}
	return accepted[0], err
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
	for i, item := range c.pendingItems {
		if item.Report != nil && item.Report.ReportID == reportID {
			idx = i
			break
		}
	}
	if idx < 0 {
		c.statsMu.Unlock()
		return
	}
	removedSize := statsReportByteSize(c.pendingItems[idx].Report)
	c.pendingItems = append(c.pendingItems[:idx], c.pendingItems[idx+1:]...)
	c.pendingStatsBytes -= removedSize
	if c.pendingStatsBytes < 0 || len(c.pendingItems) == 0 {
		c.recomputeStatsBytesLocked()
	}
	c.drainStagedLocked()
	c.checkpointDirty = true
	err := c.saveStatsQueueLocked()
	c.statsMu.Unlock()
	if err != nil {
		c.reportErr(fmt.Errorf("persist stats checkpoint after ack %s: %w", reportID, err))
	}
	c.signalWSFlush()
}

func (c *Client) purgeExpiredStatsLocked(now time.Time) []error {
	if c.statsRetention <= 0 || len(c.pendingItems) == 0 {
		return nil
	}
	maxAgeSec := int64(c.statsRetention.Seconds())
	if maxAgeSec <= 0 {
		return nil
	}
	nowUnix := now.UTC().Unix()
	var kept []QueuedStatsItem
	var auditErrs []error
	for _, item := range c.pendingItems {
		if item.Report == nil {
			continue
		}
		ts := item.Report.WindowEnd
		if ts <= 0 {
			ts = item.Report.WindowStart
		}
		if ts > 0 && nowUnix-ts > maxAgeSec {
			delete(c.inFlight, item.Report.ReportID)
			age := time.Duration(nowUnix-ts) * time.Second
			auditErrs = append(auditErrs, fmt.Errorf(
				"AUDIT: purged expired stats report id=%s window_end=%d age=%s retention=%s",
				item.Report.ReportID, ts, age, c.statsRetention,
			))
			continue
		}
		kept = append(kept, item)
	}
	if len(auditErrs) > 0 {
		c.pendingItems = kept
		c.recomputeStatsBytesLocked()
	}
	return auditErrs
}

func (c *Client) snapshotPendingStats() []*protocol.StatsReportPayload {
	c.statsMu.Lock()
	defer c.statsMu.Unlock()
	if len(c.pendingItems) == 0 {
		return nil
	}
	out := make([]*protocol.StatsReportPayload, 0, len(c.pendingItems))
	for _, item := range c.pendingItems {
		if item.Report != nil {
			out = append(out, cloneStatsPayload(item.Report))
		}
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
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 {
		return
	}

	var items []QueuedStatsItem
	var staged *protocol.StatsReportPayload
	var extBase json.RawMessage
	migrated := false

	if trimmed[0] == '{' {
		var ck TelemetryCheckpoint
		if err := json.Unmarshal(trimmed, &ck); err != nil {
			c.reportErr(fmt.Errorf("decode telemetry checkpoint %s: %w", path, err))
			return
		}
		items = ck.Items
		if hasStatsContent(ck.StagedReport) {
			staged = ck.StagedReport
		}
		extBase = ck.ExternalBaseline
	} else {
		var legacy []*protocol.StatsReportPayload
		if err := json.Unmarshal(trimmed, &legacy); err != nil {
			c.reportErr(fmt.Errorf("decode legacy stats queue %s: %w", path, err))
			return
		}
		items = make([]QueuedStatsItem, 0, len(legacy))
		for _, rep := range legacy {
			if rep != nil {
				items = append(items, QueuedStatsItem{Report: rep})
			}
		}
		migrated = true
	}

	c.statsMu.Lock()
	c.pendingItems = items
	c.stagedReport = staged
	c.externalBaseline = append(json.RawMessage(nil), extBase...)
	c.recomputeStatsBytesLocked()
	expired := c.purgeExpiredStatsLocked(c.nowFn().UTC())
	var saveErr error
	if len(expired) > 0 || migrated {
		c.checkpointDirty = true
		saveErr = c.saveStatsQueueLocked()
	} else {
		ck := TelemetryCheckpoint{
			Version:          telemetryCheckpointVersion,
			Items:            c.pendingItems,
			StagedReport:     c.stagedReport,
			ExternalBaseline: c.externalBaseline,
		}
		if encoded, merr := json.Marshal(ck); merr == nil {
			c.lastSavedStatsJSON = encoded
		}
	}
	c.statsMu.Unlock()

	for _, expErr := range expired {
		c.reportErr(expErr)
	}
	if saveErr != nil {
		c.reportErr(fmt.Errorf("persist stats checkpoint after load: %w", saveErr))
	}
}

func (c *Client) saveStatsQueueLocked() error {
	path := strings.TrimSpace(c.cfg.StatsQueuePath)
	if path == "" {
		c.checkpointDirty = false
		return nil
	}
	items := c.pendingItems
	if items == nil {
		items = []QueuedStatsItem{}
	}
	var staged *protocol.StatsReportPayload
	if hasStatsContent(c.stagedReport) {
		staged = c.stagedReport
	}
	ck := TelemetryCheckpoint{
		Version:          telemetryCheckpointVersion,
		Items:            items,
		StagedReport:     staged,
		ExternalBaseline: c.externalBaseline,
	}
	data, err := json.Marshal(ck)
	if err != nil {
		return fmt.Errorf("marshal telemetry checkpoint: %w", err)
	}
	if bytes.Equal(data, c.lastSavedStatsJSON) {
		c.checkpointDirty = false
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return fmt.Errorf("mkdir telemetry checkpoint dir: %w", err)
	}
	tmp := path + ".tmp"
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return fmt.Errorf("open temp telemetry checkpoint: %w", err)
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return fmt.Errorf("write temp telemetry checkpoint: %w", err)
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return fmt.Errorf("sync temp telemetry checkpoint: %w", err)
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmp)
		return fmt.Errorf("close temp telemetry checkpoint: %w", err)
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return fmt.Errorf("rename telemetry checkpoint: %w", err)
	}
	c.lastSavedStatsJSON = data
	c.checkpointDirty = false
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
	if c.cfg.OnDynamicAck != nil {
		c.cfg.OnDynamicAck(info)
	}
}

func hasDynamicAckFields(info RegisterAckInfo) bool {
	return info.ServerID > 0 ||
		info.Role != "" ||
		info.CommMode != "" ||
		info.XrayMode != "" ||
		info.AgentDomain != "" ||
		len(info.BackupMasterURLs) > 0 ||
		info.ConfigVersion > 0 ||
		info.HeartbeatIntervalSec > 0 ||
		info.StatsIntervalSec > 0 ||
		info.PullIntervalSec > 0 ||
		info.TrafficLimitBytes > 0 ||
		info.NeedConfigSync
}

func registerAckInfoFromPayload(ack protocol.AgentRegisterAckPayload) RegisterAckInfo {
	return RegisterAckInfo{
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
	}
}

func (c *Client) handleRegisterAckEnvelope(env protocol.Envelope) error {
	ack, err := protocol.DecodePayload[protocol.AgentRegisterAckPayload](env)
	if err != nil {
		return fmt.Errorf("invalid register_ack: %w", err)
	}
	if ack.Accepted != nil && !*ack.Accepted {
		return fmt.Errorf("registration rejected: %s", ack.Message)
	}
	c.applyDynamicAck(registerAckInfoFromPayload(ack))
	return nil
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

func (c *Client) xrayVersion() string {
	if c.cfg.XrayVersionFn != nil {
		return strings.TrimSpace(c.cfg.XrayVersionFn())
	}
	return strings.TrimSpace(c.cfg.XrayVersion)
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
		BootID:        c.instanceID,
		Role:          role,
		XrayMode:      xrayMode,
		XrayVersion:   c.xrayVersion(),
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
		BootID:        c.instanceID,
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
		AgentVersion:  strings.TrimSpace(c.cfg.Version),
		XrayVersion:   c.xrayVersion(),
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
				if err := c.handleRegisterAckEnvelope(env); err != nil {
					errCh <- err
					return
				}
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
	if c.checkpointDirty || len(expired) > 0 {
		if len(expired) > 0 {
			c.checkpointDirty = true
		}
		if err := c.saveStatsQueueLocked(); err != nil {
			c.statsMu.Unlock()
			for _, expErr := range expired {
				c.reportErr(expErr)
			}
			c.reportErr(fmt.Errorf("persist dirty checkpoint before ws send: %w", err))
			// Local disk errors MUST NOT kill the WS control session (CA1-C05).
			return nil
		}
	}

	type savedItemFlags struct {
		idx      int
		everSent bool
		frozen   bool
	}
	type savedInFlight struct {
		id    string
		entry wsInFlightEntry
	}

	var toSend []*protocol.StatsReportPayload
	var newlyMarked []string
	var prevFlags []savedItemFlags
	var prevInFlight []savedInFlight
	prevDirty := c.checkpointDirty
	frozenChanged := false

	// 1. Retransmit timed-out in-flight reports oldest-first on the same connection.
	for i := range c.pendingItems {
		item := &c.pendingItems[i]
		if item.Report == nil {
			continue
		}
		inf, ok := c.inFlight[item.Report.ReportID]
		if !ok {
			continue
		}
		if !now.Before(inf.nextRetryAt) {
			if !item.EverSent || !item.Frozen {
				prevFlags = append(prevFlags, savedItemFlags{idx: i, everSent: item.EverSent, frozen: item.Frozen})
				item.EverSent = true
				item.Frozen = true
				frozenChanged = true
			}
			prevInFlight = append(prevInFlight, savedInFlight{id: item.Report.ReportID, entry: *inf})
			inf.retryCount++
			inf.sentAt = now
			inf.nextRetryAt = now.Add(c.retryBackoff(inf.retryCount))
			toSend = append(toSend, cloneStatsPayload(item.Report))
		}
	}
	// 2. Fill remaining in-flight window with oldest unsent reports.
	for i := range c.pendingItems {
		if len(c.inFlight) >= c.maxInFlight {
			break
		}
		item := &c.pendingItems[i]
		if item.Report == nil {
			continue
		}
		if _, ok := c.inFlight[item.Report.ReportID]; ok {
			continue
		}
		if !item.EverSent || !item.Frozen {
			prevFlags = append(prevFlags, savedItemFlags{idx: i, everSent: item.EverSent, frozen: item.Frozen})
			item.EverSent = true
			item.Frozen = true
			frozenChanged = true
		}
		c.inFlight[item.Report.ReportID] = &wsInFlightEntry{
			sentAt:      now,
			nextRetryAt: now.Add(c.ackTimeout),
			retryCount:  0,
		}
		newlyMarked = append(newlyMarked, item.Report.ReportID)
		toSend = append(toSend, cloneStatsPayload(item.Report))
	}

	// Persist EverSent/Frozen BEFORE transmitting any bytes on the wire.
	if frozenChanged {
		c.checkpointDirty = true
		if err := c.saveStatsQueueLocked(); err != nil {
			for _, sf := range prevFlags {
				c.pendingItems[sf.idx].EverSent = sf.everSent
				c.pendingItems[sf.idx].Frozen = sf.frozen
			}
			for _, si := range prevInFlight {
				cp := si.entry
				c.inFlight[si.id] = &cp
			}
			for _, id := range newlyMarked {
				delete(c.inFlight, id)
			}
			c.checkpointDirty = prevDirty
			c.statsMu.Unlock()
			for _, expErr := range expired {
				c.reportErr(expErr)
			}
			c.reportErr(fmt.Errorf("persist frozen checkpoint before ws send: %w", err))
			// Local disk errors MUST NOT kill the WS control session (CA1-C05).
			return nil
		}
	}
	c.statsMu.Unlock()

	for _, expErr := range expired {
		c.reportErr(expErr)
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
	if c.checkpointDirty || len(expired) > 0 {
		if len(expired) > 0 {
			c.checkpointDirty = true
		}
		if err := c.saveStatsQueueLocked(); err != nil {
			c.statsMu.Unlock()
			for _, expErr := range expired {
				c.reportErr(expErr)
			}
			c.reportErr(fmt.Errorf("persist dirty checkpoint before http/pull send: %w", err))
			return
		}
	}
	ids := make([]string, 0, len(c.pendingItems))
	for _, item := range c.pendingItems {
		if item.Report != nil && item.Report.ReportID != "" {
			ids = append(ids, item.Report.ReportID)
		}
	}
	c.statsMu.Unlock()
	for _, expErr := range expired {
		c.reportErr(expErr)
	}

	for _, id := range ids {
		c.statsMu.Lock()
		if c.checkpointDirty {
			if err := c.saveStatsQueueLocked(); err != nil {
				c.statsMu.Unlock()
				c.reportErr(fmt.Errorf("persist dirty checkpoint before send: %w", err))
				return
			}
		}
		var rep *protocol.StatsReportPayload
		frozenChanged := false
		for i := range c.pendingItems {
			item := &c.pendingItems[i]
			if item.Report != nil && item.Report.ReportID == id {
				if !item.EverSent || !item.Frozen {
					item.EverSent = true
					item.Frozen = true
					frozenChanged = true
				}
				rep = cloneStatsPayload(item.Report)
				break
			}
		}
		if frozenChanged {
			c.checkpointDirty = true
			if err := c.saveStatsQueueLocked(); err != nil {
				c.statsMu.Unlock()
				c.reportErr(fmt.Errorf("persist frozen checkpoint before http/pull send: %w", err))
				return
			}
		}
		c.statsMu.Unlock()
		if rep == nil {
			continue
		}

		env, err := c.newStatsEnvelope(rep)
		if err != nil {
			return
		}
		if err := c.postEnvelope(ctx, c.endpoints.Current(), path, env); err != nil {
			c.endpoints.RecordFailure()
			c.reportErr(err)
			return
		}
		c.endpoints.RecordSuccess()
		c.ackStats(rep.ReportID)
	}
}

func (c *Client) httpTick(ctx context.Context) error {
	endpoint := c.endpoints.Current()
	hbEnv, err := c.buildHeartbeatEnvelope()
	if err != nil {
		return err
	}
	respBody, err := c.postEnvelopeResponse(ctx, endpoint, "/api/agent/heartbeat", hbEnv)
	if err != nil {
		c.endpoints.RecordFailure()
		return err
	}
	c.endpoints.RecordSuccess()
	if trimmed := bytes.TrimSpace(respBody); len(trimmed) > 0 && trimmed[0] == '{' {
		var ack protocol.AgentRegisterAckPayload
		if err := json.Unmarshal(trimmed, &ack); err == nil {
			info := registerAckInfoFromPayload(ack)
			if hasDynamicAckFields(info) {
				c.applyDynamicAck(info)
			}
		}
	}

	cmds, err := c.getCommands(ctx, endpoint)
	if err != nil {
		c.endpoints.RecordFailure()
		return err
	}
	c.endpoints.RecordSuccess()

	for _, cmd := range cmds {
		if cmd.Type == protocol.TypeAgentRegisterAck {
			if err := c.handleRegisterAckEnvelope(cmd); err != nil {
				c.reportErr(err)
			}
			continue
		}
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
	hbDur := c.hbInterval
	pullDur := c.pullInterval
	stDur := c.statsInterval
	c.cfgMu.RUnlock()

	hbTicker := time.NewTicker(hbDur)
	defer hbTicker.Stop()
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
		case <-hbTicker.C:
			c.pushPullHeartbeat(ctx)
		case <-ticker.C:
			if err := c.pullOnce(ctx); err != nil {
				c.reportErr(err)
			}
		case <-stTicker.C:
			c.pushStats(ctx, "/api/agent/pull-report")
		}
	}
}

func (c *Client) pushPullHeartbeat(ctx context.Context) {
	hbEnv, err := c.buildHeartbeatEnvelope()
	if err != nil {
		c.reportErr(err)
		return
	}
	if err := c.postEnvelope(ctx, c.endpoints.Current(), "/api/agent/pull-report", hbEnv); err != nil {
		c.endpoints.RecordFailure()
		c.reportErr(err)
		return
	}
	c.endpoints.RecordSuccess()
}

func (c *Client) pullOnce(ctx context.Context) error {
	const signPath = "/api/agent/config"
	const reportPath = "/api/agent/pull-report"
	endpoint := c.endpoints.Current()
	ver := c.ConfigVersion()
	q := url.Values{}
	q.Set("version", strconv.FormatInt(ver, 10))
	if c.cfg.RateLimitVersionFn != nil {
		q.Set("ratelimit_version", strconv.FormatInt(c.cfg.RateLimitVersionFn(), 10))
	}
	if av := strings.TrimSpace(c.cfg.Version); av != "" {
		q.Set("agent_version", av)
	}
	if xv := c.xrayVersion(); xv != "" {
		q.Set("xray_version", xv)
	}
	mode := strings.TrimSpace(c.cfg.XrayMode)
	if c.cfg.XrayStatusFn != nil {
		m, running, _, _ := c.cfg.XrayStatusFn()
		if strings.TrimSpace(m) != "" {
			mode = strings.TrimSpace(m)
		}
		q.Set("xray_running", strconv.FormatBool(running))
	}
	if mode != "" {
		q.Set("xray_mode", mode)
	}
	if c.instanceID != "" {
		q.Set("boot_id", c.instanceID)
	}
	reqURL := endpoint + signPath + "?" + q.Encode()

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

	c.cfgMu.RLock()
	role := c.role
	c.cfgMu.RUnlock()
	xrayMode := strings.TrimSpace(pr.XrayMode)
	if xrayMode == "" && c.cfg.XrayStatusFn != nil {
		if m, _, _, _ := c.cfg.XrayStatusFn(); strings.TrimSpace(m) != "" {
			xrayMode = strings.TrimSpace(m)
		}
	}
	if xrayMode == "" {
		xrayMode = strings.TrimSpace(c.cfg.XrayMode)
	}
	xrayAllowed := protocol.AllowsXray(role) && !strings.EqualFold(xrayMode, "disabled")

	fullCfg := pr.Config
	if len(fullCfg) == 0 {
		fullCfg = pr.ConfigJSON
	}
	appliedFullVer := int64(0)
	if xrayAllowed && !pr.UpToDate && len(fullCfg) > 0 {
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
	appliedRateLimitVer := int64(0)
	if xrayAllowed && pr.RateLimits != nil {
		id, _ := protocol.GenerateNonce()
		env, err := protocol.NewEnvelope(id, protocol.TypeRateLimitPush, c.ServerID(), c.seq.Add(1), "", pr.RateLimits)
		if err == nil {
			reply, herr := c.cfg.Handler(ctx, env)
			if herr != nil {
				c.reportErr(herr)
			}
			rlOK := herr == nil
			if reply != nil {
				if res, derr := protocol.DecodePayload[protocol.RateLimitAckPayload](*reply); derr == nil {
					rlOK = rlOK && res.OK
				}
				c.fillReplyMeta(reply, env.ID)
				_ = c.postEnvelope(ctx, endpoint, reportPath, *reply)
			}
			if rlOK && pr.RateLimits.Version > 0 {
				appliedRateLimitVer = pr.RateLimits.Version
			}
		}
	}
	for _, cmd := range pr.PendingCommands {
		if cmd.Type == protocol.TypeAgentRegisterAck {
			if err := c.handleRegisterAckEnvelope(cmd); err != nil {
				c.reportErr(err)
			}
			continue
		}
		if appliedFullVer > 0 && cmd.Type == protocol.TypeXrayConfigSync {
			if p, derr := protocol.DecodePayload[protocol.XrayConfigSyncPayload](cmd); derr == nil && int64(p.Version) <= appliedFullVer {
				c.reportErr(fmt.Errorf("skipped stale pending xray.config.sync v%d <= applied full config v%d", int64(p.Version), appliedFullVer))
				continue
			}
		}
		if appliedRateLimitVer > 0 && cmd.Type == protocol.TypeRateLimitPush {
			if p, derr := protocol.DecodePayload[protocol.RateLimitPushPayload](cmd); derr == nil && p.Version > 0 && p.Version <= appliedRateLimitVer {
				c.reportErr(fmt.Errorf("skipped stale pending ratelimit.push v%d <= applied snapshot v%d", p.Version, appliedRateLimitVer))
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
	_, err := c.postEnvelopeResponse(ctx, endpoint, path, env)
	return err
}

func (c *Client) postEnvelopeResponse(ctx context.Context, endpoint, path string, env protocol.Envelope) ([]byte, error) {
	body, err := json.Marshal(env)
	if err != nil {
		return nil, err
	}
	headers, err := protocol.SignRequest(c.cfg.Secret, c.cfg.Token, http.MethodPost, path, body, time.Now(), "")
	if err != nil {
		return nil, err
	}
	headers.Set("Content-Type", "application/json")

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint+path, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header = headers

	resp, err := c.httpCli.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	respBody, _ := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("POST %s HTTP %d", path, resp.StatusCode)
	}
	return respBody, nil
}

func (c *Client) getCommands(ctx context.Context, endpoint string) ([]protocol.Envelope, error) {
	const path = "/api/agent/commands"
	reqURL := endpoint + path
	if c.instanceID != "" {
		reqURL += "?boot_id=" + url.QueryEscape(c.instanceID)
	}
	// Sign canonical path without query string to match Master r.URL.Path.
	headers, err := protocol.SignRequest(c.cfg.Secret, c.cfg.Token, http.MethodGet, path, nil, time.Now(), "")
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, reqURL, nil)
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
