package protocol

import (
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"time"
)

// Server roles enforced by the agent runtime guard.
const (
	RoleFull        = "full"
	RoleMonitorOnly = "monitor_only"
	RoleLiteLanding = "lite_landing"
)

// AllowsXray reports whether the role permits installing, starting, or managing Xray.
func AllowsXray(role string) bool {
	return role == "" || role == RoleFull
}

// AllowsNginx reports whether the role permits managing Nginx site configs.
func AllowsNginx(role string) bool {
	return role == "" || role == RoleFull
}

// MaxProbeConcurrency returns the max Reality SNI probe concurrency allowed for the role.
func MaxProbeConcurrency(role string) int {
	if role == RoleLiteLanding {
		return 4
	}
	return 16
}

// Control plane message types (uplink and downlink).
const (
	TypeAgentRegister        = "agent.register"
	TypeAgentHeartbeat       = "agent.heartbeat"
	TypeStatsReport          = "stats.report"
	TypeOpsStream            = "ops.stream"
	TypeXrayModeSwitchResult = "xray.mode.switch_result"
	TypeXrayConfigSyncResult = "xray.config.sync_result"
	TypeXrayInboundsScanRes  = "xray.inbounds.scan_result"
	TypeRateLimitAck         = "ratelimit.ack"
	TypeRealityProbeResult   = "reality.probe_result"
	TypeNginxDeployResult    = "nginx.deploy_result"
	TypeForwardSyncResult    = "forward.sync_result"
	TypeForwardStatus        = "forward.status"

	TypeAgentRegisterAck = "agent.register_ack"
	TypeXrayModeSwitch   = "xray.mode.switch"
	TypeXrayConfigSync   = "xray.config.sync"
	TypeXrayInboundsScan = "xray.inbounds.scan"
	TypeRateLimitPush    = "ratelimit.push"
	TypeOpsExec          = "ops.exec"
	TypeRealityProbe     = "reality.probe"
	TypeNginxDeploy      = "nginx.deploy"
	TypeForwardSync      = "forward.sync"
)

// FlexInt64 decodes either a JSON integer (e.g. 42) or numeric string (e.g. "42").
type FlexInt64 int64

func (f *FlexInt64) UnmarshalJSON(data []byte) error {
	s := strings.TrimSpace(string(data))
	if s == "" || s == "null" {
		*f = 0
		return nil
	}
	if strings.HasPrefix(s, `"`) {
		var str string
		if err := json.Unmarshal(data, &str); err != nil {
			return err
		}
		str = strings.TrimSpace(str)
		if str == "" {
			*f = 0
			return nil
		}
		v, err := strconv.ParseInt(str, 10, 64)
		if err != nil {
			return fmt.Errorf("invalid FlexInt64 string %q: %w", str, err)
		}
		*f = FlexInt64(v)
		return nil
	}
	v, err := strconv.ParseInt(s, 10, 64)
	if err != nil {
		return fmt.Errorf("invalid FlexInt64 %q: %w", s, err)
	}
	*f = FlexInt64(v)
	return nil
}

func (f FlexInt64) MarshalJSON() ([]byte, error) {
	return strconv.AppendInt(nil, int64(f), 10), nil
}

// ProxyProtocolMode decodes JSON bool (true->"v2", false->"") or string ("v1"/"v2"/"").
type ProxyProtocolMode string

func (p *ProxyProtocolMode) UnmarshalJSON(data []byte) error {
	s := strings.TrimSpace(string(data))
	if s == "" || s == "null" || s == "false" {
		*p = ""
		return nil
	}
	if s == "true" {
		*p = "v2"
		return nil
	}
	var str string
	if err := json.Unmarshal(data, &str); err != nil {
		return fmt.Errorf("invalid proxy_protocol value %q: %w", s, err)
	}
	switch strings.ToLower(strings.TrimSpace(str)) {
	case "", "none", "false":
		*p = ""
	case "true", "v2":
		*p = "v2"
	case "v1":
		*p = "v1"
	default:
		return fmt.Errorf("unsupported proxy_protocol %q", str)
	}
	return nil
}

// Envelope is the unified JSON frame exchanged between Master and Agent.
type Envelope struct {
	ID        string          `json:"id"`
	Type      string          `json:"type"`
	Seq       uint64          `json:"seq"`
	Timestamp int64           `json:"timestamp"`
	ServerID  int64           `json:"server_id"`
	ReplyTo   string          `json:"reply_to,omitempty"`
	Payload   json.RawMessage `json:"payload,omitempty"`
}

// NewEnvelope builds a JSON-encoded Envelope with int64 ServerID.
func NewEnvelope(id, msgType string, serverID int64, seq uint64, replyTo string, payload any) (Envelope, error) {
	var raw json.RawMessage
	if payload != nil {
		data, err := json.Marshal(payload)
		if err != nil {
			return Envelope{}, fmt.Errorf("marshal payload for %s: %w", msgType, err)
		}
		raw = data
	}
	return Envelope{
		ID:        id,
		Type:      msgType,
		Seq:       seq,
		Timestamp: time.Now().UTC().Unix(),
		ServerID:  serverID,
		ReplyTo:   replyTo,
		Payload:   raw,
	}, nil
}

// DecodePayload unmarshals an envelope's Payload field into T.
func DecodePayload[T any](env Envelope) (T, error) {
	var v T
	if len(env.Payload) == 0 {
		return v, nil
	}
	if err := json.Unmarshal(env.Payload, &v); err != nil {
		return v, fmt.Errorf("decode payload for %s: %w", env.Type, err)
	}
	return v, nil
}

// AgentRegisterPayload matches Master agent.register schema.
type AgentRegisterPayload struct {
	AgentVersion  string   `json:"agent_version"`
	Role          string   `json:"role"`
	XrayMode      string   `json:"xray_mode"`
	XrayVersion   string   `json:"xray_version"`
	OS            string   `json:"os"`
	Arch          string   `json:"arch"`
	Hostname      string   `json:"hostname"`
	Capabilities  []string `json:"capabilities"`
	ConfigVersion int64    `json:"config_version"`
}

// AgentRegisterAckPayload matches Master agent.register_ack schema.
type AgentRegisterAckPayload struct {
	Accepted             *bool    `json:"accepted,omitempty"`
	Message              string   `json:"message,omitempty"`
	ServerID             int64    `json:"server_id"`
	Role                 string   `json:"role,omitempty"`
	CommMode             string   `json:"comm_mode,omitempty"`
	XrayMode             string   `json:"xray_mode,omitempty"`
	AgentDomain          string   `json:"agent_domain,omitempty"`
	BackupMasterURLs     []string `json:"backup_master_urls,omitempty"`
	ConfigVersion        int64    `json:"config_version,omitempty"`
	HeartbeatIntervalSec int      `json:"heartbeat_interval_sec,omitempty"`
	StatsIntervalSec     int      `json:"stats_interval_sec,omitempty"`
	PullIntervalSec      int      `json:"pull_interval_sec,omitempty"`
	TrafficLimitBytes    int64    `json:"traffic_limit_bytes,omitempty"`
	NeedConfigSync       bool     `json:"need_config_sync,omitempty"`
}

// NICDelta holds physical NIC RX/TX byte increments for a stats window.
type NICDelta struct {
	Rx int64 `json:"rx"`
	Tx int64 `json:"tx"`
}

// SystemMetrics is the internal /proc snapshot structure.
type SystemMetrics struct {
	CPUPercent  float64
	MemTotalB   uint64
	MemUsedB    uint64
	MemPercent  float64
	Load1       float64
	Load5       float64
	Load15      float64
	DiskTotalB  uint64
	DiskUsedB   uint64
	DiskPercent float64
	NetRxBytes  uint64
	NetTxBytes  uint64
	NICDeltaRx  int64
	NICDeltaTx  int64
	UptimeSec   uint64
}

// AgentHeartbeatPayload matches Master's flat HeartbeatPayload schema.
type AgentHeartbeatPayload struct {
	UptimeSec     int64   `json:"uptime_sec"`
	CPUPct        float64 `json:"cpu_pct"`
	MemUsed       uint64  `json:"mem_used"`
	MemTotal      uint64  `json:"mem_total"`
	DiskUsed      uint64  `json:"disk_used"`
	DiskTotal     uint64  `json:"disk_total"`
	Load1         float64 `json:"load1"`
	NICRxBytes    uint64  `json:"nic_rx_bytes"`
	NICTxBytes    uint64  `json:"nic_tx_bytes"`
	XrayRunning   bool    `json:"xray_running"`
	XrayMode      string  `json:"xray_mode"`
	ConfigVersion int64   `json:"config_version"`
	ActiveConns   int     `json:"active_conns"`
	OnlineUsers   int     `json:"online_users"`
}

// OnlineIPInfo provides optional detailed metadata for an online client IP.
type OnlineIPInfo struct {
	IP          string `json:"ip"`
	ConnCount   int    `json:"conn_count"`
	FirstSeenAt int64  `json:"first_seen_at"`
}

// UserTrafficDelta holds per-user traffic increments, peaks, and online IPs ([]string).
type UserTrafficDelta struct {
	Email           string         `json:"email"`
	UpBytes         int64          `json:"up_bytes"`
	DownBytes       int64          `json:"down_bytes"`
	PeakUpBPS       int64          `json:"peak_up_bps"`
	PeakDownBPS     int64          `json:"peak_down_bps"`
	ActiveConns     int            `json:"active_conns"`
	OnlineIPs       []string       `json:"online_ips,omitempty"`
	OnlineIPDetails []OnlineIPInfo `json:"online_ip_details,omitempty"`
}

// InboundTrafficDelta holds per-inbound traffic increments for 8-dim accounting.
type InboundTrafficDelta struct {
	Tag       string `json:"tag"`
	UpBytes   int64  `json:"up_bytes"`
	DownBytes int64  `json:"down_bytes"`
}

// StatsReportPayload matches Master StatsReportPayload schema.
type StatsReportPayload struct {
	WindowStart   int64                 `json:"window_start"`
	WindowEnd     int64                 `json:"window_end"`
	UserDeltas    []UserTrafficDelta    `json:"user_deltas"`
	InboundDeltas []InboundTrafficDelta `json:"inbound_deltas,omitempty"`
	NICDelta      NICDelta              `json:"nic_delta"`
}

// XrayModeSwitchPayload switches runtime between "embedded" and "external".
type XrayModeSwitchPayload struct {
	TargetMode    string            `json:"target_mode"`
	MergeConfDir  bool              `json:"merge_confdir,omitempty"`
	EnsureGeoData bool              `json:"ensure_geodata"`
	GeoDataURLs   map[string]string `json:"geodata_urls,omitempty"`
	GeoDataDir    string            `json:"geo_data_dir,omitempty"`
	GeoIPURL      string            `json:"geoip_url,omitempty"`
	GeoSiteURL    string            `json:"geosite_url,omitempty"`
	ConfDir       string            `json:"conf_dir,omitempty"`
	ConfigJSON    json.RawMessage   `json:"config_json,omitempty"`
}

func (p XrayModeSwitchPayload) EffectiveGeoIPURL() string {
	if p.GeoDataURLs != nil && strings.TrimSpace(p.GeoDataURLs["geoip"]) != "" {
		return strings.TrimSpace(p.GeoDataURLs["geoip"])
	}
	return strings.TrimSpace(p.GeoIPURL)
}

func (p XrayModeSwitchPayload) EffectiveGeoSiteURL() string {
	if p.GeoDataURLs != nil && strings.TrimSpace(p.GeoDataURLs["geosite"]) != "" {
		return strings.TrimSpace(p.GeoDataURLs["geosite"])
	}
	return strings.TrimSpace(p.GeoSiteURL)
}

// XrayModeSwitchResultPayload reports the outcome of a mode switch.
type XrayModeSwitchResultPayload struct {
	OK           bool   `json:"ok"`
	ActiveMode   string `json:"active_mode"`
	MergedFiles  int    `json:"merged_files,omitempty"`
	GeoDataReady bool   `json:"geodata_ready"`
	Error        string `json:"error,omitempty"`
}

// UserCredential describes a dynamic user addition/update/removal for an inbound tag.
type UserCredential struct {
	InboundTag string          `json:"inbound_tag,omitempty"`
	Tag        string          `json:"tag,omitempty"`
	Email      string          `json:"email"`
	Level      uint32          `json:"level,omitempty"`
	Protocol   string          `json:"protocol,omitempty"`
	Account    json.RawMessage `json:"account,omitempty"`
}

func (u UserCredential) EffectiveTag() string {
	if strings.TrimSpace(u.InboundTag) != "" {
		return strings.TrimSpace(u.InboundTag)
	}
	return strings.TrimSpace(u.Tag)
}

// XrayConfigDelta holds nested incremental Xray configuration updates.
type XrayConfigDelta struct {
	UpsertInbounds     []json.RawMessage `json:"upsert_inbounds,omitempty"`
	RemoveInboundTags  []string          `json:"remove_inbound_tags,omitempty"`
	UpsertOutbounds    []json.RawMessage `json:"upsert_outbounds,omitempty"`
	RemoveOutboundTags []string          `json:"remove_outbound_tags,omitempty"`
	UpsertUsers        []UserCredential  `json:"upsert_users,omitempty"`
	RemoveUsers        []UserCredential  `json:"remove_users,omitempty"`
	RoutingRules       []json.RawMessage `json:"routing_rules,omitempty"`
}

// XrayConfigSyncPayload synchronizes full config or incremental deltas.
type XrayConfigSyncPayload struct {
	Mode       string           `json:"mode"` // "full" | "delta"
	Version    FlexInt64        `json:"version,omitempty"`
	FullConfig json.RawMessage  `json:"full_config,omitempty"`
	ConfigJSON json.RawMessage  `json:"config_json,omitempty"`
	Delta      *XrayConfigDelta `json:"delta,omitempty"`
}

func (p XrayConfigSyncPayload) EffectiveFullConfig() json.RawMessage {
	if len(p.FullConfig) > 0 {
		return p.FullConfig
	}
	return p.ConfigJSON
}

// XrayConfigSyncResultPayload reports config sync application status.
type XrayConfigSyncResultPayload struct {
	OK      bool   `json:"ok"`
	Version int64  `json:"version,omitempty"`
	Applied int    `json:"applied"`
	Error   string `json:"error,omitempty"`
}

// XrayInboundsScanPayload triggers a live inbound scan for lossless adoption.
type XrayInboundsScanPayload struct {
	IncludeUsers   bool `json:"include_users"`
	IncludeConfDir bool `json:"include_conf_dir,omitempty"`
}

// ScannedUser summarizes a user discovered in an inbound (credential hashed).
type ScannedUser struct {
	Email    string `json:"email"`
	UUIDHash string `json:"uuid_hash,omitempty"`
	Level    uint32 `json:"level"`
}

// ScannedInbound summarizes an active or configured inbound handler.
type ScannedInbound struct {
	Tag       string        `json:"tag"`
	Protocol  string        `json:"protocol"`
	Port      int           `json:"port"`
	Listen    string        `json:"listen,omitempty"`
	Transport string        `json:"transport,omitempty"`
	Security  string        `json:"security,omitempty"`
	Users     []ScannedUser `json:"users,omitempty"`
}

// XrayInboundsScanResultPayload returns discovered inbounds.
type XrayInboundsScanResultPayload struct {
	OK       bool             `json:"ok"`
	Mode     string           `json:"mode"`
	Inbounds []ScannedInbound `json:"inbounds"`
	Error    string           `json:"error,omitempty"`
}

// UserRateLimitPolicy defines dynamic rate/device/IP limits for one user.
type UserRateLimitPolicy struct {
	Email             string `json:"email"`
	SpeedLimitBPS     int64  `json:"speed_limit_bps"`
	DeviceLimit       int    `json:"device_limit"`
	OnlineIPLimit     int    `json:"online_ip_limit"`
	IPExceedAction    string `json:"ip_exceed_action"` // "reject" | "kick_oldest"
	TempUntilUnix     int64  `json:"temp_until_unix,omitempty"`
	TempSpeedLimitBPS int64  `json:"temp_speed_limit_bps,omitempty"`
}

// RateLimitPushPayload matches Master ratelimit.push schema.
type RateLimitPushPayload struct {
	Version      int64                 `json:"version,omitempty"`
	ReplaceAll   bool                  `json:"replace_all,omitempty"`
	Users        []UserRateLimitPolicy `json:"users,omitempty"`
	RemoveEmails []string              `json:"remove_emails,omitempty"`
	Policies     []UserRateLimitPolicy `json:"policies,omitempty"`
	Remove       []string              `json:"remove,omitempty"`
}

func (p RateLimitPushPayload) EffectiveUsers() []UserRateLimitPolicy {
	if len(p.Users) > 0 {
		return p.Users
	}
	return p.Policies
}

func (p RateLimitPushPayload) EffectiveRemove() []string {
	if len(p.RemoveEmails) > 0 {
		return p.RemoveEmails
	}
	return p.Remove
}

// RateLimitAckPayload confirms rate limit policy application.
type RateLimitAckPayload struct {
	OK      bool   `json:"ok"`
	Version int64  `json:"version,omitempty"`
	Applied int    `json:"applied"`
	Error   string `json:"error,omitempty"`
}

// OpsExecPayload matches Master ops.exec schema.
type OpsExecPayload struct {
	TaskID     string            `json:"task_id"`
	Op         string            `json:"op"`
	Action     string            `json:"action,omitempty"`
	Params     map[string]string `json:"params,omitempty"`
	Args       map[string]string `json:"args,omitempty"`
	TimeoutSec int               `json:"timeout_sec,omitempty"`
}

func (p OpsExecPayload) EffectiveOp() string {
	if strings.TrimSpace(p.Op) != "" {
		return strings.TrimSpace(p.Op)
	}
	return strings.TrimSpace(p.Action)
}

func (p OpsExecPayload) EffectiveParams() map[string]string {
	if len(p.Params) > 0 {
		return p.Params
	}
	return p.Args
}

// OpsStreamPayload emits one ordered incremental output frame for SSE streaming.
type OpsStreamPayload struct {
	TaskID   string `json:"task_id"`
	Seq      uint64 `json:"seq"`
	Stream   string `json:"stream"` // "stdout" | "stderr" | "status"
	Line     string `json:"line,omitempty"`
	Progress int    `json:"progress"`
	Done     bool   `json:"done"`
	ExitCode int    `json:"exit_code,omitempty"`
	Error    string `json:"error,omitempty"`
}

// RealityProbePayload requests concurrent SNI probing against target domains.
type RealityProbePayload struct {
	TaskID      string   `json:"task_id"`
	Domains     []string `json:"domains"`
	Port        int      `json:"port,omitempty"`
	Concurrency int      `json:"concurrency,omitempty"`
	TimeoutMs   int      `json:"timeout_ms,omitempty"`
}

// ProbeTargetResult captures TLS/ALPN/latency results for a single domain.
type ProbeTargetResult struct {
	Domain     string  `json:"domain"`
	IP         string  `json:"ip,omitempty"`
	OK         bool    `json:"ok"`
	LatencyMs  int64   `json:"latency_ms"`
	TCPRTTMs   float64 `json:"tcp_rtt_ms"`
	TLSRTTMs   float64 `json:"tls_rtt_ms"`
	TotalRTTMs float64 `json:"total_rtt_ms"`
	TLSVersion string  `json:"tls_version,omitempty"`
	TLS13      bool    `json:"tls13"`
	ALPN       string  `json:"alpn,omitempty"`
	H2         bool    `json:"h2"`
	CertValid  bool    `json:"cert_valid"`
	CertExpiry int64   `json:"cert_expiry,omitempty"`
	CertIssuer string  `json:"cert_issuer,omitempty"`
	Error      string  `json:"error,omitempty"`
}

// RealityProbeResultPayload returns sorted probe results.
type RealityProbeResultPayload struct {
	TaskID  string              `json:"task_id"`
	Results []ProbeTargetResult `json:"results"`
	Error   string              `json:"error,omitempty"`
}

// NginxFileSpec represents a single file deployed atomically into Nginx dirs.
type NginxFileSpec struct {
	Kind    string `json:"kind"` // "conf" | "cert" | "key"
	Name    string `json:"name"`
	Content string `json:"content"`
}

// NginxDeployPayload matches Master nginx.deploy schema.
type NginxDeployPayload struct {
	SiteID          int64           `json:"site_id,omitempty"`
	Domain          string          `json:"domain"`
	ConfigContent   string          `json:"config_content,omitempty"`
	CertPEM         string          `json:"cert_pem,omitempty"`
	KeyPEM          string          `json:"key_pem,omitempty"`
	UnixSockPath    string          `json:"unix_sock_path,omitempty"`
	PathCert        string          `json:"path_cert,omitempty"`
	PathKey         string          `json:"path_key,omitempty"`
	Files           []NginxFileSpec `json:"files,omitempty"`
	GenerateReality bool            `json:"generate_reality,omitempty"`
	RealitySocket   string          `json:"reality_socket,omitempty"`
	RealityCertPath string          `json:"reality_cert_path,omitempty"`
	RealityKeyPath  string          `json:"reality_key_path,omitempty"`
	Reload          bool            `json:"reload"`
}

// NginxDeployResultPayload reports deploy/rollback status.
type NginxDeployResultPayload struct {
	OK         bool   `json:"ok"`
	SiteID     int64  `json:"site_id,omitempty"`
	RolledBack bool   `json:"rolled_back,omitempty"`
	Output     string `json:"output,omitempty"`
	Error      string `json:"error,omitempty"`
}

// ForwardRule specifies a single port-forwarding rule or port range mapping.
type ForwardRule struct {
	ID            string            `json:"id"`
	Protocol      string            `json:"protocol"` // "tcp" | "udp" | "both"
	ListenAddr    string            `json:"listen_addr,omitempty"`
	ListenPort    int               `json:"listen_port"`
	PortEnd       int               `json:"port_end,omitempty"`
	ListenPortEnd int               `json:"listen_port_end,omitempty"`
	TargetHost    string            `json:"target_host,omitempty"`
	Targets       []string          `json:"targets,omitempty"`
	TargetPort    int               `json:"target_port"`
	TargetPortEnd int               `json:"target_port_end,omitempty"`
	SpeedLimitBPS int64             `json:"speed_limit_bps,omitempty"`
	ProxyProtocol ProxyProtocolMode `json:"proxy_protocol,omitempty"`
	StickyIP      bool              `json:"sticky_ip,omitempty"`
	StickyTTLSec  int               `json:"sticky_ttl_sec,omitempty"`
	Enabled       bool              `json:"enabled"`
}

func (r ForwardRule) EffectiveListenPortEnd() int {
	if r.PortEnd > 0 {
		return r.PortEnd
	}
	if r.ListenPortEnd > 0 {
		return r.ListenPortEnd
	}
	return r.ListenPort
}

// ForwardSyncPayload matches Master forward.sync schema.
type ForwardSyncPayload struct {
	Version         int64         `json:"version,omitempty"`
	PreferredEngine string        `json:"preferred_engine,omitempty"`
	Engine          string        `json:"engine,omitempty"`
	Rules           []ForwardRule `json:"rules"`
}

func (p ForwardSyncPayload) EffectiveEngine() string {
	if strings.TrimSpace(p.PreferredEngine) != "" {
		return strings.TrimSpace(p.PreferredEngine)
	}
	return strings.TrimSpace(p.Engine)
}

// ForwardRuleStatus summarizes runtime counters for one rule.
type ForwardRuleStatus struct {
	ID          string `json:"id"`
	Active      bool   `json:"active"`
	ActiveConns int64  `json:"active_conns"`
	BytesUp     int64  `json:"bytes_up"`
	BytesDown   int64  `json:"bytes_down"`
	Error       string `json:"error,omitempty"`
}

// ForwardStatusPayload matches Master forward.status schema.
type ForwardStatusPayload struct {
	OK           bool                `json:"ok"`
	Version      int64               `json:"version,omitempty"`
	ActiveEngine string              `json:"active_engine"`
	Engine       string              `json:"engine,omitempty"`
	RuleBytes    map[string]int64    `json:"rule_bytes,omitempty"`
	Rules        []ForwardRuleStatus `json:"rules,omitempty"`
	Error        string              `json:"error,omitempty"`
}
