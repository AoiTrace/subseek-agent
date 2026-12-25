package xray

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"

	"github.com/AoiTrace/subseek-agent/internal/limiter"
	wproto "github.com/AoiTrace/subseek-agent/internal/protocol"
	"github.com/xtls/xray-core/infra/conf/serial"
)

const (
	ModeEmbedded = "embedded"
	ModeExternal = "external"
)

// Controller coordinates embedded Xray-core-mmwx and external Xray gRPC runtimes,
// including lossless online mode switching (external <-> embedded).
// All mutating lifecycle operations (SyncConfig, SwitchMode, StartLast, Stop) are
// serialized end-to-end under opMu; mu protects only short in-memory state reads/writes.
type Controller struct {
	opMu          sync.Mutex
	mu            sync.Mutex
	mode          string
	configVersion int64
	configHash    string
	embedded      *EmbeddedManager
	external      *ExternalManager
	registry      *limiter.Registry
	geoDir        string
	geoIPURL      string
	geoSiteURL    string
	lastJSON      []byte
	allowInsecure bool // tests only
}

// NewController constructs a unified Xray controller.
func NewController(initialMode string, reg *limiter.Registry, ext *ExternalManager, geoDir, geoIPURL, geoSiteURL string) *Controller {
	if initialMode != ModeExternal {
		initialMode = ModeEmbedded
	}
	if reg == nil {
		reg = limiter.NewRegistry()
	}
	return &Controller{
		mode:       initialMode,
		embedded:   NewEmbeddedManager(reg, geoDir),
		external:   ext,
		registry:   reg,
		geoDir:     geoDir,
		geoIPURL:   geoIPURL,
		geoSiteURL: geoSiteURL,
	}
}

// SetAllowInsecureGeoDataDownload allows local http:// servers in unit tests only.
func (c *Controller) SetAllowInsecureGeoDataDownload(allow bool) {
	c.mu.Lock()
	c.allowInsecure = allow
	c.mu.Unlock()
}

// Mode returns the currently active mode ("embedded" or "external").
func (c *Controller) Mode() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.mode
}

// ConfigVersion returns the latest successfully applied config version.
func (c *Controller) ConfigVersion() int64 {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.configVersion
}

// ConfigHash returns the latest successfully applied config SHA-256 hash.
func (c *Controller) ConfigHash() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.configHash
}

// Status reports mode, running state, active connections, and distinct online users.
func (c *Controller) Status(ctx context.Context) (mode string, running bool, activeConns int, onlineUsers int) {
	c.mu.Lock()
	mode = c.mode
	emb := c.embedded
	ext := c.external
	c.mu.Unlock()

	if mode == ModeEmbedded {
		running = emb.IsRunning()
	} else if ext != nil {
		running = ext.IsRunning(ctx)
	}
	return mode, running, int(c.registry.TotalActiveConns()), c.registry.OnlineUsersCount()
}

// StartLast starts embedded Xray using lastJSON or external service.
func (c *Controller) StartLast(ctx context.Context) error {
	c.opMu.Lock()
	defer c.opMu.Unlock()
	c.mu.Lock()
	mode := c.mode
	emb := c.embedded
	ext := c.external
	last := append([]byte(nil), c.lastJSON...)
	c.mu.Unlock()
	if mode == ModeExternal {
		if ext == nil {
			return fmt.Errorf("external xray manager unavailable")
		}
		return ext.Start(ctx)
	}
	if len(last) == 0 {
		return fmt.Errorf("no embedded xray config loaded")
	}
	return emb.StartJSON(last)
}

// Stop stops the active runtime (embedded or external).
func (c *Controller) Stop(ctx context.Context) error {
	c.opMu.Lock()
	defer c.opMu.Unlock()
	c.mu.Lock()
	mode := c.mode
	emb := c.embedded
	ext := c.external
	c.mu.Unlock()
	if mode == ModeExternal {
		if ext != nil {
			return ext.Stop(ctx)
		}
		return nil
	}
	return emb.Stop()
}

// Registry exposes the shared rate-limiter registry.
func (c *Controller) Registry() *limiter.Registry { return c.registry }

// Embedded exposes the embedded Xray-core-mmwx manager.
func (c *Controller) Embedded() *EmbeddedManager { return c.embedded }

// External exposes the external Xray manager.
func (c *Controller) External() *ExternalManager { return c.external }

// Close shuts down the embedded instance if running.
func (c *Controller) Close() error { return c.embedded.Close() }

// SwitchMode performs online switching between "embedded" and "external" modes,
// automatically restoring backed-up external configs and previously active runtimes on error.
func (c *Controller) SwitchMode(ctx context.Context, req wproto.XrayModeSwitchPayload) wproto.XrayModeSwitchResultPayload {
	target := req.TargetMode
	if target != ModeEmbedded && target != ModeExternal {
		return wproto.XrayModeSwitchResultPayload{
			OK:         false,
			ActiveMode: c.Mode(),
			Error:      fmt.Sprintf("unsupported target_mode %q", target),
		}
	}

	c.opMu.Lock()
	defer c.opMu.Unlock()

	c.mu.Lock()
	prevMode := c.mode
	lastJSON := append([]byte(nil), c.lastJSON...)
	geoDirDefault := c.geoDir
	geoIPDefault := c.geoIPURL
	geoSiteDefault := c.geoSiteURL
	allowInsecure := c.allowInsecure
	emb := c.embedded
	ext := c.external
	c.mu.Unlock()

	if target == ModeEmbedded {
		confDir := req.ConfDir
		if confDir == "" && ext != nil {
			confDir = ext.ConfDir
		}
		var cfgBytes []byte
		mergedCount := 0
		if len(req.ConfigJSON) > 0 {
			cfgBytes = req.ConfigJSON
		} else if confDir != "" && (req.MergeConfDir || len(lastJSON) == 0) {
			merged, n, err := MergeConfDir(confDir)
			if err != nil {
				return wproto.XrayModeSwitchResultPayload{OK: false, ActiveMode: prevMode, Error: err.Error()}
			}
			if len(merged) > 0 {
				cfgBytes = merged
				mergedCount = n
			}
		}
		if len(cfgBytes) == 0 {
			cfgBytes = lastJSON
		}
		if len(cfgBytes) == 0 {
			return wproto.XrayModeSwitchResultPayload{OK: false, ActiveMode: prevMode, Error: "no xray config available to start embedded mode"}
		}

		// Preflight validate candidate config BEFORE stopping external Xray.
		if _, err := serial.LoadJSONConfig(bytes.NewReader(cfgBytes)); err != nil {
			return wproto.XrayModeSwitchResultPayload{OK: false, ActiveMode: prevMode, Error: fmt.Sprintf("preflight embedded config validation failed: %v", err)}
		}

		geoDir := req.GeoDataDir
		if geoDir == "" {
			geoDir = geoDirDefault
		}
		geoIPURL := req.EffectiveGeoIPURL()
		if geoIPURL == "" {
			geoIPURL = geoIPDefault
		}
		geoSiteURL := req.EffectiveGeoSiteURL()
		if geoSiteURL == "" {
			geoSiteURL = geoSiteDefault
		}
		geoReady := false
		if req.EnsureGeoData {
			if err := EnsureGeoDataWithOptions(ctx, geoDir, geoIPURL, geoSiteURL, true, allowInsecure); err != nil {
				return wproto.XrayModeSwitchResultPayload{OK: false, ActiveMode: prevMode, Error: err.Error()}
			}
			geoReady = true
		} else if geoDir != "" {
			if err := EnsureGeoDataWithOptions(ctx, geoDir, "", "", false, false); err == nil {
				geoReady = true
			}
		}

		stoppedExt := false
		if prevMode == ModeExternal && ext != nil {
			_ = ext.Stop(ctx)
			stoppedExt = true
		}
		if geoReady && req.EnsureGeoData {
			emb.mu.Lock()
			emb.geoDataDir = geoDir
			emb.mu.Unlock()
		}

		if err := emb.StartJSON(cfgBytes); err != nil {
			errs := []error{err}
			if stoppedExt && ext != nil {
				if rerr := ext.Start(ctx); rerr != nil {
					errs = append(errs, fmt.Errorf("rollback restart external xray failed: %w", rerr))
				}
			}
			return wproto.XrayModeSwitchResultPayload{
				OK:           false,
				ActiveMode:   prevMode,
				GeoDataReady: geoReady,
				Error:        errors.Join(errs...).Error(),
			}
		}
		c.mu.Lock()
		c.mode = ModeEmbedded
		c.lastJSON = append([]byte(nil), cfgBytes...)
		c.mu.Unlock()
		return wproto.XrayModeSwitchResultPayload{
			OK:           true,
			ActiveMode:   ModeEmbedded,
			MergedFiles:  mergedCount,
			GeoDataReady: geoReady,
		}
	}

	// Switching to external mode.
	cfgBytes := req.ConfigJSON
	if len(cfgBytes) == 0 {
		cfgBytes = emb.RawConfig()
	}
	if len(cfgBytes) == 0 {
		cfgBytes = lastJSON
	}

	prevEmbRunning := emb.IsRunning()
	prevEmbRaw := emb.RawConfig()

	var (
		prevConfDir string
		backup      *ConfBackup
	)
	if ext != nil {
		prevConfDir = ext.ConfDir
		if req.ConfDir != "" {
			ext.ConfDir = req.ConfDir
		}
		if len(cfgBytes) > 0 {
			if _, err := serial.LoadJSONConfig(bytes.NewReader(cfgBytes)); err != nil {
				ext.ConfDir = prevConfDir
				return wproto.XrayModeSwitchResultPayload{OK: false, ActiveMode: prevMode, Error: fmt.Sprintf("preflight external config validation failed: %v", err)}
			}
			extCfgBytes, err := ext.EnsureExternalAPIConfig(cfgBytes)
			if err != nil {
				ext.ConfDir = prevConfDir
				return wproto.XrayModeSwitchResultPayload{OK: false, ActiveMode: prevMode, Error: err.Error()}
			}
			if _, err := serial.LoadJSONConfig(bytes.NewReader(extCfgBytes)); err != nil {
				ext.ConfDir = prevConfDir
				return wproto.XrayModeSwitchResultPayload{OK: false, ActiveMode: prevMode, Error: fmt.Sprintf("preflight external config validation failed: %v", err)}
			}
			var berr error
			backup, berr = ext.BackupConfDir()
			if berr != nil {
				ext.ConfDir = prevConfDir
				return wproto.XrayModeSwitchResultPayload{OK: false, ActiveMode: prevMode, Error: berr.Error()}
			}
			dst, err := ext.WriteConfigAtomic(extCfgBytes)
			if err != nil {
				_ = backup.Restore()
				ext.ConfDir = prevConfDir
				return wproto.XrayModeSwitchResultPayload{OK: false, ActiveMode: prevMode, Error: err.Error()}
			}
			if err := ext.ValidateConfig(ctx, dst); err != nil {
				errs := []error{err}
				if rerr := backup.Restore(); rerr != nil {
					errs = append(errs, fmt.Errorf("rollback restore confdir failed: %w", rerr))
				}
				ext.ConfDir = prevConfDir
				return wproto.XrayModeSwitchResultPayload{OK: false, ActiveMode: prevMode, Error: errors.Join(errs...).Error()}
			}
		}
	}

	if err := emb.Stop(); err != nil {
		errs := []error{err}
		if backup != nil {
			if rerr := backup.Restore(); rerr != nil {
				errs = append(errs, fmt.Errorf("rollback restore confdir failed: %w", rerr))
			}
		}
		if ext != nil {
			ext.ConfDir = prevConfDir
		}
		return wproto.XrayModeSwitchResultPayload{OK: false, ActiveMode: prevMode, Error: errors.Join(errs...).Error()}
	}

	if ext != nil {
		if err := ext.Start(ctx); err != nil {
			errs := []error{err}
			if backup != nil {
				if rerr := backup.Restore(); rerr != nil {
					errs = append(errs, fmt.Errorf("rollback restore confdir failed: %w", rerr))
				}
			}
			ext.ConfDir = prevConfDir
			if prevEmbRunning && len(prevEmbRaw) > 0 {
				if rerr := emb.StartJSON(prevEmbRaw); rerr != nil {
					errs = append(errs, fmt.Errorf("rollback restart embedded xray failed: %w", rerr))
				}
			}
			return wproto.XrayModeSwitchResultPayload{OK: false, ActiveMode: prevMode, Error: errors.Join(errs...).Error()}
		}
	}

	c.mu.Lock()
	c.mode = ModeExternal
	if len(cfgBytes) > 0 {
		c.lastJSON = append([]byte(nil), cfgBytes...)
	}
	c.mu.Unlock()
	return wproto.XrayModeSwitchResultPayload{OK: true, ActiveMode: ModeExternal}
}

// SyncConfig applies full or nested delta config syncs against the active runtime
// under opMu with strict monotonic version guards and external auto-rollback.
func (c *Controller) SyncConfig(ctx context.Context, req wproto.XrayConfigSyncPayload) wproto.XrayConfigSyncResultPayload {
	c.opMu.Lock()
	defer c.opMu.Unlock()

	ver := int64(req.Version)
	c.mu.Lock()
	mode := c.mode
	haveVer := c.configVersion
	haveHash := c.configHash
	emb := c.embedded
	ext := c.external
	c.mu.Unlock()

	if req.Mode == "full" {
		rawCfg := req.EffectiveFullConfig()
		if len(rawCfg) == 0 {
			return wproto.XrayConfigSyncResultPayload{OK: false, Version: haveVer, ConfigHash: haveHash, ActiveMode: mode, Error: "empty full_config for full sync"}
		}
		hash := strings.TrimSpace(req.ConfigHash)
		if hash == "" {
			sum := sha256.Sum256(rawCfg)
			hash = hex.EncodeToString(sum[:])
		}
		if ver > 0 && haveVer > 0 {
			if ver < haveVer {
				return wproto.XrayConfigSyncResultPayload{
					OK:         false,
					Version:    haveVer,
					ConfigHash: haveHash,
					ActiveMode: mode,
					Error:      fmt.Sprintf("stale full config version: got=%d current=%d", ver, haveVer),
				}
			}
			if ver == haveVer {
				if haveHash != "" && hash != haveHash {
					return wproto.XrayConfigSyncResultPayload{
						OK:         false,
						Version:    haveVer,
						ConfigHash: haveHash,
						ActiveMode: mode,
						Error:      fmt.Sprintf("config hash mismatch for version %d: got=%s current=%s", ver, hash, haveHash),
					}
				}
				return wproto.XrayConfigSyncResultPayload{OK: true, Version: haveVer, ConfigHash: haveHash, ActiveMode: mode, Applied: 0}
			}
		}

		var err error
		if mode == ModeEmbedded {
			err = emb.StartJSON(rawCfg)
		} else if ext != nil {
			err = applyExternalFullConfigWithRollback(ctx, ext, rawCfg)
		}
		if err != nil {
			return wproto.XrayConfigSyncResultPayload{OK: false, Version: haveVer, ConfigHash: haveHash, ActiveMode: mode, Error: err.Error()}
		}
		c.mu.Lock()
		c.lastJSON = append([]byte(nil), rawCfg...)
		if ver > 0 {
			c.configVersion = ver
		}
		c.configHash = hash
		c.mu.Unlock()
		return wproto.XrayConfigSyncResultPayload{OK: true, Version: ver, ConfigHash: hash, ActiveMode: mode, Applied: 1}
	}

	running := mode != ModeEmbedded || emb.IsRunning()
	if !running || (req.BaseVersion > 0 && haveVer != req.BaseVersion) || (req.BaseVersion == 0 && ver > 0 && haveVer > 0 && ver <= haveVer) {
		return wproto.XrayConfigSyncResultPayload{
			OK:           false,
			Version:      haveVer,
			ConfigHash:   haveHash,
			ActiveMode:   mode,
			NeedFullSync: true,
			Error:        fmt.Sprintf("baseline mismatch: have=%d want=%d req_ver=%d running=%v", haveVer, req.BaseVersion, ver, running),
		}
	}

	d := req.Delta
	if d == nil {
		return wproto.XrayConfigSyncResultPayload{OK: true, Version: ver, ConfigHash: haveHash, ActiveMode: mode, Applied: 0}
	}

	applied := 0
	for _, tag := range d.RemoveInboundTags {
		if mode == ModeEmbedded {
			if err := emb.RemoveInbound(ctx, tag); err != nil {
				return wproto.XrayConfigSyncResultPayload{OK: false, Version: haveVer, ConfigHash: haveHash, ActiveMode: mode, Applied: applied, Error: err.Error()}
			}
			applied++
		}
	}
	for _, raw := range d.UpsertInbounds {
		if mode == ModeEmbedded {
			var meta struct {
				Tag string `json:"tag"`
			}
			if json.Unmarshal(raw, &meta) == nil && meta.Tag != "" {
				_ = emb.RemoveInbound(ctx, meta.Tag)
			}
			if err := emb.AddInboundJSON(raw); err != nil {
				return wproto.XrayConfigSyncResultPayload{OK: false, Version: haveVer, ConfigHash: haveHash, ActiveMode: mode, Applied: applied, Error: err.Error()}
			}
			applied++
		}
	}
	for _, tag := range d.RemoveOutboundTags {
		if mode == ModeEmbedded {
			if err := emb.RemoveOutbound(ctx, tag); err != nil {
				return wproto.XrayConfigSyncResultPayload{OK: false, Version: haveVer, ConfigHash: haveHash, ActiveMode: mode, Applied: applied, Error: err.Error()}
			}
			applied++
		}
	}
	for _, raw := range d.UpsertOutbounds {
		if mode == ModeEmbedded {
			var meta struct {
				Tag string `json:"tag"`
			}
			if json.Unmarshal(raw, &meta) == nil && meta.Tag != "" {
				_ = emb.RemoveOutbound(ctx, meta.Tag)
			}
			if err := emb.AddOutboundJSON(raw); err != nil {
				return wproto.XrayConfigSyncResultPayload{OK: false, Version: haveVer, ConfigHash: haveHash, ActiveMode: mode, Applied: applied, Error: err.Error()}
			}
			applied++
		}
	}
	for _, u := range d.UpsertUsers {
		var err error
		if mode == ModeEmbedded {
			err = emb.UpsertUser(ctx, u)
		} else if ext != nil {
			err = ext.AddUser(ctx, u)
		}
		if err != nil {
			return wproto.XrayConfigSyncResultPayload{
				OK:           false,
				Version:      haveVer,
				ConfigHash:   haveHash,
				ActiveMode:   mode,
				NeedFullSync: errors.Is(err, ErrNeedFullSync),
				Applied:      applied,
				Error:        err.Error(),
			}
		}
		applied++
	}
	for _, u := range d.RemoveUsers {
		var err error
		if mode == ModeEmbedded {
			err = emb.RemoveUser(ctx, u.EffectiveTag(), u.Email)
		} else if ext != nil {
			err = ext.RemoveUser(ctx, u.EffectiveTag(), u.Email)
		}
		if err != nil {
			return wproto.XrayConfigSyncResultPayload{
				OK:           false,
				Version:      haveVer,
				ConfigHash:   haveHash,
				ActiveMode:   mode,
				NeedFullSync: errors.Is(err, ErrNeedFullSync),
				Applied:      applied,
				Error:        err.Error(),
			}
		}
		applied++
	}
	if len(d.RoutingRules) > 0 && mode == ModeEmbedded {
		c.mu.Lock()
		base := append([]byte(nil), c.lastJSON...)
		c.mu.Unlock()
		if len(base) > 0 {
			var doc map[string]any
			if err := json.Unmarshal(base, &doc); err == nil {
				routing, _ := doc["routing"].(map[string]any)
				if routing == nil {
					routing = make(map[string]any)
				}
				rules := make([]any, 0, len(d.RoutingRules))
				for _, rr := range d.RoutingRules {
					var parsed any
					if json.Unmarshal(rr, &parsed) == nil {
						rules = append(rules, parsed)
					}
				}
				routing["rules"] = rules
				doc["routing"] = routing
				if updated, err := json.Marshal(doc); err == nil {
					if err := emb.StartJSON(updated); err != nil {
						return wproto.XrayConfigSyncResultPayload{OK: false, Version: haveVer, ConfigHash: haveHash, ActiveMode: mode, Applied: applied, Error: err.Error()}
					}
					c.mu.Lock()
					c.lastJSON = updated
					c.mu.Unlock()
					applied += len(rules)
				}
			}
		}
	}
	c.mu.Lock()
	if ver > 0 {
		c.configVersion = ver
	}
	if h := strings.TrimSpace(req.ConfigHash); h != "" {
		c.configHash = h
	}
	curHash := c.configHash
	c.mu.Unlock()
	return wproto.XrayConfigSyncResultPayload{OK: true, Version: ver, ConfigHash: curHash, ActiveMode: mode, Applied: applied}
}

func applyExternalFullConfigWithRollback(ctx context.Context, ext *ExternalManager, rawCfg []byte) error {
	if _, err := serial.LoadJSONConfig(bytes.NewReader(rawCfg)); err != nil {
		return fmt.Errorf("preflight external config validation failed: %w", err)
	}
	extCfg, err := ext.EnsureExternalAPIConfig(rawCfg)
	if err != nil {
		return err
	}
	if _, err := serial.LoadJSONConfig(bytes.NewReader(extCfg)); err != nil {
		return fmt.Errorf("preflight external config validation failed: %w", err)
	}
	backup, err := ext.BackupConfDir()
	if err != nil {
		return err
	}
	dst, err := ext.WriteConfigAtomic(extCfg)
	if err != nil {
		if rerr := backup.Restore(); rerr != nil {
			return errors.Join(err, fmt.Errorf("rollback restore confdir failed: %w", rerr))
		}
		return err
	}
	if err := ext.ValidateConfig(ctx, dst); err != nil {
		if rerr := backup.Restore(); rerr != nil {
			return errors.Join(err, fmt.Errorf("rollback restore confdir failed: %w", rerr))
		}
		return err
	}
	_ = ext.Stop(ctx)
	if err := ext.Start(ctx); err != nil {
		errs := []error{err}
		if rerr := backup.Restore(); rerr != nil {
			errs = append(errs, fmt.Errorf("rollback restore confdir failed: %w", rerr))
		}
		if rerr := ext.Start(ctx); rerr != nil {
			errs = append(errs, fmt.Errorf("rollback restart external xray failed: %w", rerr))
		}
		return errors.Join(errs...)
	}
	return nil
}

// ScanInbounds returns active inbounds for lossless migration/adoption.
func (c *Controller) ScanInbounds(ctx context.Context, req wproto.XrayInboundsScanPayload) wproto.XrayInboundsScanResultPayload {
	c.mu.Lock()
	mode := c.mode
	emb := c.embedded
	ext := c.external
	c.mu.Unlock()

	var list []wproto.ScannedInbound
	var err error
	if mode == ModeEmbedded {
		list, err = emb.ScanInbounds(ctx, req.IncludeUsers)
	} else if ext != nil {
		list, err = ext.ListInbounds(ctx, req.IncludeUsers)
	}
	if err != nil && req.IncludeConfDir && ext != nil && ext.ConfDir != "" {
		if merged, _, merr := MergeConfDir(ext.ConfDir); merr == nil && len(merged) > 0 {
			var doc struct {
				Inbounds []struct {
					Tag      string `json:"tag"`
					Protocol string `json:"protocol"`
					Listen   string `json:"listen"`
					Port     int    `json:"port"`
				} `json:"inbounds"`
			}
			if jerr := json.Unmarshal(merged, &doc); jerr == nil {
				for _, inb := range doc.Inbounds {
					list = append(list, wproto.ScannedInbound{
						Tag:      inb.Tag,
						Protocol: inb.Protocol,
						Listen:   inb.Listen,
						Port:     inb.Port,
					})
				}
				err = nil
			}
		}
	}
	if err != nil {
		return wproto.XrayInboundsScanResultPayload{OK: false, Mode: mode, Error: err.Error()}
	}
	return wproto.XrayInboundsScanResultPayload{OK: true, Mode: mode, Inbounds: list}
}
