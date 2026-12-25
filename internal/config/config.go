package config

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/AoiTrace/subseek-agent/internal/control"
	"github.com/AoiTrace/subseek-agent/internal/protocol"
	"gopkg.in/yaml.v3"
)

// Config defines all runtime options for subseek-agent (YAML or JSON).
type Config struct {
	ServerID              int64    `yaml:"server_id" json:"server_id"`
	Token                 string   `yaml:"token" json:"token"`
	Secret                string   `yaml:"secret" json:"secret"`
	Role                  string   `yaml:"role" json:"role"` // full | monitor_only | lite_landing
	Mode                  string   `yaml:"mode" json:"mode"` // ws | http | pull
	MasterURL             string   `yaml:"master_url" json:"master_url"`
	AgentDomain           string   `yaml:"agent_domain" json:"agent_domain"`
	BackupMasterURLs      []string `yaml:"backup_master_urls" json:"backup_master_urls"`
	HeartbeatIntervalSec  int      `yaml:"heartbeat_interval_sec" json:"heartbeat_interval_sec"`
	StatsIntervalSec      int      `yaml:"stats_interval_sec" json:"stats_interval_sec"`
	PullIntervalSec       int      `yaml:"pull_interval_sec" json:"pull_interval_sec"`
	XrayMode              string   `yaml:"xray_mode" json:"xray_mode"` // embedded | external | disabled
	XrayConfigPath        string   `yaml:"xray_config_path" json:"xray_config_path"`
	XrayConfDir           string   `yaml:"xray_conf_dir" json:"xray_conf_dir"`
	XrayBinary            string   `yaml:"xray_binary" json:"xray_binary"`
	XrayServiceName       string   `yaml:"xray_service_name" json:"xray_service_name"`
	XrayAPIAddr           string   `yaml:"xray_api_addr" json:"xray_api_addr"`
	GeoDataDir            string   `yaml:"geodata_dir" json:"geodata_dir"`
	GeoIPURL              string   `yaml:"geoip_url" json:"geoip_url"`
	GeoSiteURL            string   `yaml:"geosite_url" json:"geosite_url"`
	NginxConfDir          string   `yaml:"nginx_conf_dir" json:"nginx_conf_dir"`
	NginxCertDir          string   `yaml:"nginx_cert_dir" json:"nginx_cert_dir"`
	NginxBin              string   `yaml:"nginx_bin" json:"nginx_bin"`
	ForwardEngine         string   `yaml:"forward_engine" json:"forward_engine"` // auto | nftables | iptables | relay
	TLSInsecureSkipVerify bool     `yaml:"tls_insecure_skip_verify" json:"tls_insecure_skip_verify"`
	StateFile             string   `yaml:"state_file" json:"state_file"`
	StatsQueuePath        string   `yaml:"stats_queue_path" json:"stats_queue_path"`
	StatsBaselinePath     string   `yaml:"stats_baseline_path" json:"stats_baseline_path"`
	LogLevel              string   `yaml:"log_level" json:"log_level"`
	LogFile               string   `yaml:"log_file" json:"log_file"`
}

// DefaultConfig returns sensible production defaults.
func DefaultConfig() *Config {
	return &Config{
		Role:                 protocol.RoleFull,
		Mode:                 "ws",
		HeartbeatIntervalSec: 15,
		StatsIntervalSec:     15,
		PullIntervalSec:      30,
		XrayMode:             "embedded",
		XrayConfigPath:       "/etc/subseek-agent/xray.json",
		XrayConfDir:          "/usr/local/etc/xray/confdir",
		XrayBinary:           "/usr/local/bin/xray",
		XrayServiceName:      "xray",
		XrayAPIAddr:          "127.0.0.1:10085",
		GeoDataDir:           "/var/lib/subseek-agent/geodata",
		NginxConfDir:         "/etc/nginx/conf.d",
		NginxCertDir:         "/etc/nginx/ssl",
		NginxBin:             "nginx",
		ForwardEngine:        "auto",
		StateFile:            "/var/lib/subseek-agent/state.json",
		LogLevel:             "info",
	}
}

// Load reads a YAML or JSON configuration file, applies defaults and env overrides.
func Load(path string) (*Config, error) {
	cfg := DefaultConfig()
	if path != "" {
		data, err := os.ReadFile(path)
		if err != nil {
			return nil, fmt.Errorf("read config %s: %w", path, err)
		}
		ext := strings.ToLower(filepath.Ext(path))
		if ext == ".json" {
			if err := json.Unmarshal(data, cfg); err != nil {
				return nil, fmt.Errorf("parse JSON config %s: %w", path, err)
			}
		} else {
			if err := yaml.Unmarshal(data, cfg); err != nil {
				return nil, fmt.Errorf("parse YAML config %s: %w", path, err)
			}
		}
	}
	cfg.ApplyEnv()
	return cfg, nil
}

// ApplyEnv overrides selected fields from SUBSEEK_AGENT_* environment variables.
func (c *Config) ApplyEnv() {
	setStr := func(dst *string, key string) {
		if v := os.Getenv(key); v != "" {
			*dst = v
		}
	}
	if v := os.Getenv("SUBSEEK_AGENT_SERVER_ID"); v != "" {
		if id, err := strconv.ParseInt(strings.TrimSpace(v), 10, 64); err == nil {
			c.ServerID = id
		}
	}
	setStr(&c.Token, "SUBSEEK_AGENT_TOKEN")
	setStr(&c.Secret, "SUBSEEK_AGENT_SECRET")
	setStr(&c.Role, "SUBSEEK_AGENT_ROLE")
	setStr(&c.Mode, "SUBSEEK_AGENT_MODE")
	setStr(&c.MasterURL, "SUBSEEK_AGENT_MASTER_URL")
	setStr(&c.AgentDomain, "SUBSEEK_AGENT_DOMAIN")
	setStr(&c.XrayMode, "SUBSEEK_AGENT_XRAY_MODE")
	setStr(&c.XrayConfigPath, "SUBSEEK_AGENT_XRAY_CONFIG")
	setStr(&c.XrayConfDir, "SUBSEEK_AGENT_XRAY_CONFDIR")
	setStr(&c.GeoDataDir, "SUBSEEK_AGENT_GEODATA_DIR")
	setStr(&c.ForwardEngine, "SUBSEEK_AGENT_FORWARD_ENGINE")
	setStr(&c.StateFile, "SUBSEEK_AGENT_STATE_FILE")
	setStr(&c.StatsQueuePath, "SUBSEEK_AGENT_STATS_QUEUE")
	setStr(&c.StatsBaselinePath, "SUBSEEK_AGENT_STATS_BASELINE")
	setStr(&c.LogFile, "SUBSEEK_AGENT_LOG_FILE")
	if v := os.Getenv("SUBSEEK_AGENT_BACKUP_URLS"); v != "" {
		parts := strings.Split(v, ",")
		out := make([]string, 0, len(parts))
		for _, p := range parts {
			if s := strings.TrimSpace(p); s != "" {
				out = append(out, s)
			}
		}
		c.BackupMasterURLs = out
	}
	if v := os.Getenv("SUBSEEK_AGENT_HEARTBEAT_SEC"); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 {
			c.HeartbeatIntervalSec = n
		}
	}
}

// EffectiveStatsQueuePath returns the configured stats queue persistence path,
// defaulting to stats_queue.json alongside StateFile when unset.
func (c *Config) EffectiveStatsQueuePath() string {
	if q := strings.TrimSpace(c.StatsQueuePath); q != "" {
		return q
	}
	if s := strings.TrimSpace(c.StateFile); s != "" {
		return filepath.Join(filepath.Dir(s), "stats_queue.json")
	}
	return ""
}

// EffectiveStatsBaselinePath returns the configured external Xray stats baseline path,
// defaulting to external_stats_baseline.json alongside the stats queue when unset.
func (c *Config) EffectiveStatsBaselinePath() string {
	if p := strings.TrimSpace(c.StatsBaselinePath); p != "" {
		return p
	}
	if q := c.EffectiveStatsQueuePath(); q != "" {
		return filepath.Join(filepath.Dir(q), "external_stats_baseline.json")
	}
	return ""
}

// Validate checks configuration invariants before startup.
func (c *Config) Validate() error {
	if c.Role == "" {
		c.Role = protocol.RoleFull
	}
	switch c.Role {
	case protocol.RoleFull, protocol.RoleMonitorOnly, protocol.RoleLiteLanding:
	default:
		return fmt.Errorf("invalid role %q", c.Role)
	}
	if c.Mode == "" {
		c.Mode = "ws"
	}
	switch c.Mode {
	case "ws", "http", "pull":
	default:
		return fmt.Errorf("invalid mode %q", c.Mode)
	}
	if strings.TrimSpace(c.MasterURL) == "" && strings.TrimSpace(c.AgentDomain) == "" {
		return errors.New("master_url or agent_domain is required")
	}
	if len(c.BackupMasterURLs) > control.MaxBackupMasterURLs {
		return fmt.Errorf("backup_master_urls exceeds maximum of %d", control.MaxBackupMasterURLs)
	}
	if c.XrayMode == "" {
		if !protocol.AllowsXray(c.Role) {
			c.XrayMode = "disabled"
		} else {
			c.XrayMode = "embedded"
		}
	}
	switch c.XrayMode {
	case "embedded", "external", "disabled":
	default:
		return fmt.Errorf("invalid xray_mode %q", c.XrayMode)
	}
	if c.ForwardEngine == "" {
		c.ForwardEngine = "auto"
	}
	switch c.ForwardEngine {
	case "auto", "nftables", "iptables", "relay":
	default:
		return fmt.Errorf("invalid forward_engine %q", c.ForwardEngine)
	}
	if strings.TrimSpace(c.Token) == "" {
		return errors.New("token is required")
	}
	if strings.TrimSpace(c.Secret) == "" {
		return errors.New("secret is required")
	}
	return nil
}

// SaveAtomic writes the configuration atomically to path (0600 permissions).
func SaveAtomic(path string, cfg *Config) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("mkdir %s: %w", dir, err)
	}
	var data []byte
	var err error
	if strings.ToLower(filepath.Ext(path)) == ".json" {
		data, err = json.MarshalIndent(cfg, "", "  ")
	} else {
		data, err = yaml.Marshal(cfg)
	}
	if err != nil {
		return fmt.Errorf("marshal config: %w", err)
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return fmt.Errorf("write temp config: %w", err)
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return fmt.Errorf("rename config: %w", err)
	}
	return nil
}

// CheckRoleGuard verifies whether the configured server role allows an action.
func CheckRoleGuard(role, action string) error {
	switch role {
	case "", protocol.RoleFull:
		return nil
	case protocol.RoleMonitorOnly:
		if strings.HasPrefix(action, "xray.") {
			return fmt.Errorf("action %q is forbidden for role %q", action, role)
		}
		switch action {
		case protocol.TypeRateLimitPush,
			protocol.TypeForwardSync,
			protocol.TypeTunnelSync,
			protocol.TypeForwardIperf3:
			return fmt.Errorf("action %q is forbidden for role %q", action, role)
		}
		return nil
	case protocol.RoleLiteLanding:
		if strings.HasPrefix(action, "xray.") || strings.HasPrefix(action, "nginx.") {
			return fmt.Errorf("action %q is forbidden for role %q", action, role)
		}
		switch action {
		case protocol.TypeRateLimitPush, "geodata.update":
			return fmt.Errorf("action %q is forbidden for role %q", action, role)
		}
		return nil
	default:
		if strings.HasPrefix(action, "xray.") || strings.HasPrefix(action, "nginx.") {
			return fmt.Errorf("action %q is forbidden for role %q", action, role)
		}
		switch action {
		case protocol.TypeRateLimitPush,
			protocol.TypeForwardSync,
			protocol.TypeTunnelSync,
			protocol.TypeForwardIperf3,
			"geodata.update":
			return fmt.Errorf("action %q is forbidden for role %q", action, role)
		}
		return nil
	}
}
