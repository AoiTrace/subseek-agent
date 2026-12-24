package protocol

import (
	"encoding/json"
	"fmt"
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
	// Uplink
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

	// Downlink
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

// Envelope is the unified JSON frame exchanged between Master and Agent.
type Envelope struct {
	ID        string          `json:"id"`
	Type      string          `json:"type"`
	Seq       uint64          `json:"seq"`
	Timestamp int64           `json:"timestamp"`
	ServerID  string          `json:"server_id"`
	ReplyTo   string          `json:"reply_to,omitempty"`
	Payload   json.RawMessage `json:"payload,omitempty"`
}

// NewEnvelope builds a signed-ready Envelope with a JSON-encoded payload.
func NewEnvelope(id, msgType, serverID string, seq uint64, replyTo string, payload any) (Envelope, error) {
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

// AgentRegisterPayload is sent upon connecting to Master.
type AgentRegisterPayload struct {
	Version      string   `json:"version"`
	Role         string   `json:"role"`
	XrayMode     string   `json:"xray_mode"`
	Hostname     string   `json:"hostname"`
	OS           string   `json:"os"`
	Arch         string   `json:"arch"`
	Capabilities []string `json:"capabilities"`
}

// AgentRegisterAckPayload is returned by Master after registration.
type AgentRegisterAckPayload struct {
	Accepted           bool   `json:"accepted"`
	Message            string `json:"message,omitempty"`
	ServerID           string `json:"server_id,omitempty"`
	HeartbeatIntervalS int    `json:"heartbeat_interval_s,omitempty"`
	StatsIntervalS     int    `json:"stats_interval_s,omitempty"`
}

// SystemMetrics carries host resource telemetry collected from /proc.
type SystemMetrics struct {
	CPUPercent  float64 `json:"cpu_percent"`
	MemTotalB   uint64  `json:"mem_total_b"`
	MemUsedB    uint64  `json:"mem_used_b"`
	MemPercent  float64 `json:"mem_percent"`
	Load1       float64 `json:"load1"`
	Load5       float64 `json:"load5"`
	Load15      float64 `json:"load15"`
	DiskTotalB  uint64  `json:"disk_total_b"`
	DiskUsedB   uint64  `json:"disk_used_b"`
	DiskPercent float64 `json:"disk_percent"`
	NetRxBytes  uint64  `json:"net_rx_bytes"`
	NetTxBytes  uint64  `json:"net_tx_bytes"`
	UptimeSec   uint64  `json:"uptime_sec"`
}

// AgentHeartbeatPayload reports liveness, mode, and host metrics.
type AgentHeartbeatPayload struct {
	Role        string        `json:"role"`
	XrayMode    string        `json:"xray_mode"`
	XrayRunning bool          `json:"xray_running"`
	ActiveConns int64         `json:"active_conns"`
	Metrics     SystemMetrics `json:"metrics"`
}

// OnlineIPInfo describes a single client IP currently connected for a user.
type OnlineIPInfo struct {
	IP          string `json:"ip"`
	ConnCount   int    `json:"conn_count"`
	FirstSeenAt int64  `json:"first_seen_at"`
}

// UserTrafficDelta holds per-user traffic increments, peaks, and live sessions.
type UserTrafficDelta struct {
	Email       string         `json:"email"`
	UpBytes     int64          `json:"up_bytes"`
	DownBytes   int64          `json:"down_bytes"`
	PeakUpBPS   int64          `json:"peak_up_bps"`
	PeakDownBPS int64          `json:"peak_down_bps"`
	ActiveConns int64          `json:"active_conns"`
	OnlineIPs   []OnlineIPInfo `json:"online_ips,omitempty"`
}

// StatsReportPayload delivers periodic per-user and system counters.
type StatsReportPayload struct {
	WindowSec int64              `json:"window_sec"`
	Users     []UserTrafficDelta `json:"users"`
	Metrics   *SystemMetrics     `json:"metrics,omitempty"`
}

// XrayModeSwitchPayload switches runtime between "embedded" and "external".
type XrayModeSwitchPayload struct {
	TargetMode    string          `json:"target_mode"` // "embedded" | "external"
	EnsureGeoData bool            `json:"ensure_geodata"`
	GeoDataDir    string          `json:"geo_data_dir,omitempty"`
	GeoIPURL      string          `json:"geoip_url,omitempty"`
	GeoSiteURL    string          `json:"geosite_url,omitempty"`
	ConfDir       string          `json:"conf_dir,omitempty"`
	ConfigJSON    json.RawMessage `json:"config_json,omitempty"`
}

// XrayModeSwitchResultPayload reports the outcome of a mode switch.
type XrayModeSwitchResultPayload struct {
	OK           bool   `json:"ok"`
	ActiveMode   string `json:"active_mode"`
	MergedFiles  int    `json:"merged_files,omitempty"`
	GeoDataReady bool   `json:"geodata_ready"`
	Error        string `json:"error,omitempty"`
}

// UserCredential describes a dynamic user addition/update for an inbound tag.
type UserCredential struct {
	Tag      string          `json:"tag"`
	Email    string          `json:"email"`
	Level    uint32          `json:"level"`
	Protocol string          `json:"protocol"`
	Account  json.RawMessage `json:"account"`
}

// XrayConfigSyncPayload synchronizes full config or incremental deltas.
type XrayConfigSyncPayload struct {
	Mode            string            `json:"mode"` // "full" | "delta"
	Version         string            `json:"version,omitempty"`
	ConfigJSON      json.RawMessage   `json:"config_json,omitempty"`
	AddInbounds     []json.RawMessage `json:"add_inbounds,omitempty"`
	RemoveInbounds  []string          `json:"remove_inbounds,omitempty"`
	AddOutbounds    []json.RawMessage `json:"add_outbounds,omitempty"`
	RemoveOutbounds []string          `json:"remove_outbounds,omitempty"`
	UpsertUsers     []UserCredential  `json:"upsert_users,omitempty"`
	RemoveUsers     []UserCredential  `json:"remove_users,omitempty"`
}

// XrayConfigSyncResultPayload reports config sync application status.
type XrayConfigSyncResultPayload struct {
	OK      bool   `json:"ok"`
	Version string `json:"version,omitempty"`
	Applied int    `json:"applied"`
	Error   string `json:"error,omitempty"`
}

// XrayInboundsScanPayload triggers a live inbound scan for lossless adoption.
type XrayInboundsScanPayload struct {
	IncludeConfDir bool `json:"include_conf_dir"`
}

// ScannedUser summarizes a user discovered in an inbound.
type ScannedUser struct {
	Email string `json:"email"`
	Level uint32 `json:"level"`
}

// ScannedInbound summarizes an active or configured inbound handler.
type ScannedInbound struct {
	Tag       string        `json:"tag"`
	Protocol  string        `json:"protocol"`
	Listen    string        `json:"listen,omitempty"`
	Port      uint32        `json:"port,omitempty"`
	Network   string        `json:"network,omitempty"`
	Security  string        `json:"security,omitempty"`
	UserCount int           `json:"user_count"`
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

// RateLimitPushPayload updates per-user rate limit policies without restarts.
type RateLimitPushPayload struct {
	ReplaceAll bool                  `json:"replace_all"`
	Policies   []UserRateLimitPolicy `json:"policies"`
	Remove     []string              `json:"remove,omitempty"`
}

// RateLimitAckPayload confirms rate limit policy application.
type RateLimitAckPayload struct {
	OK      bool   `json:"ok"`
	Applied int    `json:"applied"`
	Error   string `json:"error,omitempty"`
}

// OpsExecPayload invokes a whitelisted operational command (no arbitrary shell).
type OpsExecPayload struct {
	TaskID     string            `json:"task_id"`
	Action     string            `json:"action"`
	Args       map[string]string `json:"args,omitempty"`
	TimeoutSec int               `json:"timeout_sec,omitempty"`
}

// OpsStreamPayload emits one incremental output line for an ops task.
type OpsStreamPayload struct {
	TaskID   string `json:"task_id"`
	Stream   string `json:"stream"` // "stdout" | "stderr" | "system"
	Line     string `json:"line"`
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

// ProbeTargetResult captures TLS/ALPN/RTT results for a single domain.
type ProbeTargetResult struct {
	Domain     string  `json:"domain"`
	IP         string  `json:"ip,omitempty"`
	OK         bool    `json:"ok"`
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

// NginxDeployPayload requests atomic Nginx site/cert/socket deployment.
type NginxDeployPayload struct {
	Domain           string          `json:"domain"`
	Files            []NginxFileSpec `json:"files,omitempty"`
	GenerateReality  bool            `json:"generate_reality,omitempty"`
	RealitySocket    string          `json:"reality_socket,omitempty"`
	RealityCertPath  string          `json:"reality_cert_path,omitempty"`
	RealityKeyPath   string          `json:"reality_key_path,omitempty"`
	Reload           bool            `json:"reload"`
}

// NginxDeployResultPayload reports deploy/rollback status.
type NginxDeployResultPayload struct {
	OK         bool   `json:"ok"`
	RolledBack bool   `json:"rolled_back,omitempty"`
	Output     string `json:"output,omitempty"`
	Error      string `json:"error,omitempty"`
}

// ForwardRule specifies a single port-forwarding rule or port range mapping.
type ForwardRule struct {
	ID             string   `json:"id"`
	Protocol       string   `json:"protocol"` // "tcp" | "udp" | "both"
	ListenAddr     string   `json:"listen_addr,omitempty"`
	ListenPort     int      `json:"listen_port"`
	ListenPortEnd  int      `json:"listen_port_end,omitempty"`
	TargetHost     string   `json:"target_host,omitempty"`
	Targets        []string `json:"targets,omitempty"`
	TargetPort     int      `json:"target_port"`
	TargetPortEnd  int      `json:"target_port_end,omitempty"`
	SpeedLimitBPS  int64    `json:"speed_limit_bps,omitempty"`
	ProxyProtocol  string   `json:"proxy_protocol,omitempty"` // "" | "v1" | "v2"
	StickyIP       bool     `json:"sticky_ip,omitempty"`
	StickyTTLSec   int      `json:"sticky_ttl_sec,omitempty"`
	Enabled        bool     `json:"enabled"`
}

// ForwardSyncPayload pushes the desired forwarding ruleset.
type ForwardSyncPayload struct {
	Engine string        `json:"engine,omitempty"` // "auto" | "nftables" | "iptables" | "relay"
	Rules  []ForwardRule `json:"rules"`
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

// ForwardStatusPayload reports the active forwarding engine and rule counters.
type ForwardStatusPayload struct {
	OK     bool                `json:"ok"`
	Engine string              `json:"engine"`
	Rules  []ForwardRuleStatus `json:"rules"`
	Error  string              `json:"error,omitempty"`
}
