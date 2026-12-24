package xray

import (
	"context"
	"encoding/json"
	"fmt"
	"sync"

	"github.com/AoiTrace/subseek-agent/internal/limiter"
	wproto "github.com/AoiTrace/subseek-agent/internal/protocol"
)

const (
	ModeEmbedded = "embedded"
	ModeExternal = "external"
)

// Controller coordinates embedded Xray-core-mmwx and external Xray gRPC runtimes,
// including lossless online mode switching (external <-> embedded).
type Controller struct {
	mu         sync.Mutex
	mode       string
	embedded   *EmbeddedManager
	external   *ExternalManager
	registry   *limiter.Registry
	geoDir     string
	geoIPURL   string
	geoSiteURL string
	lastJSON   []byte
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

// Mode returns the currently active mode ("embedded" or "external").
func (c *Controller) Mode() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.mode
}

// Status reports mode, running state, and active tracked connections.
func (c *Controller) Status(ctx context.Context) (mode string, running bool, activeConns int64) {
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
	return mode, running, c.registry.TotalActiveConns()
}

// Registry exposes the shared rate-limiter registry (preserved across mode switches).
func (c *Controller) Registry() *limiter.Registry {
	return c.registry
}

// Embedded exposes the embedded Xray-core-mmwx manager.
func (c *Controller) Embedded() *EmbeddedManager {
	return c.embedded
}

// External exposes the external Xray manager.
func (c *Controller) External() *ExternalManager {
	return c.external
}

// Close shuts down the embedded instance if running.
func (c *Controller) Close() error {
	return c.embedded.Close()
}

// SwitchMode performs online switching between "embedded" and "external" modes.
func (c *Controller) SwitchMode(ctx context.Context, req wproto.XrayModeSwitchPayload) wproto.XrayModeSwitchResultPayload {
	target := req.TargetMode
	if target != ModeEmbedded && target != ModeExternal {
		return wproto.XrayModeSwitchResultPayload{
			OK:         false,
			ActiveMode: c.Mode(),
			Error:      fmt.Sprintf("unsupported target_mode %q", target),
		}
	}

	c.mu.Lock()
	defer c.mu.Unlock()

	if target == ModeEmbedded {
		if c.external != nil {
			_ = c.external.Stop(ctx)
		}

		confDir := req.ConfDir
		if confDir == "" && c.external != nil {
			confDir = c.external.ConfDir
		}
		var cfgBytes []byte
		mergedCount := 0
		if len(req.ConfigJSON) > 0 {
			cfgBytes = req.ConfigJSON
		} else if confDir != "" {
			merged, n, err := MergeConfDir(confDir)
			if err != nil {
				return wproto.XrayModeSwitchResultPayload{OK: false, ActiveMode: c.mode, Error: err.Error()}
			}
			if len(merged) > 0 {
				cfgBytes = merged
				mergedCount = n
			}
		}
		if len(cfgBytes) == 0 {
			cfgBytes = c.lastJSON
		}
		if len(cfgBytes) == 0 {
			return wproto.XrayModeSwitchResultPayload{OK: false, ActiveMode: c.mode, Error: "no xray config available to start embedded mode"}
		}

		geoDir := req.GeoDataDir
		if geoDir == "" {
			geoDir = c.geoDir
		}
		geoIPURL := req.GeoIPURL
		if geoIPURL == "" {
			geoIPURL = c.geoIPURL
		}
		geoSiteURL := req.GeoSiteURL
		if geoSiteURL == "" {
			geoSiteURL = c.geoSiteURL
		}
		geoReady := false
		if req.EnsureGeoData {
			if err := EnsureGeoData(ctx, geoDir, geoIPURL, geoSiteURL, true); err != nil {
				return wproto.XrayModeSwitchResultPayload{OK: false, ActiveMode: c.mode, Error: err.Error()}
			}
			geoReady = true
			c.embedded.geoDataDir = geoDir
		} else if geoDir != "" {
			if err := EnsureGeoData(ctx, geoDir, "", "", false); err == nil {
				geoReady = true
			}
		}

		if err := c.embedded.StartJSON(cfgBytes); err != nil {
			return wproto.XrayModeSwitchResultPayload{OK: false, ActiveMode: c.mode, GeoDataReady: geoReady, Error: err.Error()}
		}
		c.mode = ModeEmbedded
		c.lastJSON = append([]byte(nil), cfgBytes...)
		return wproto.XrayModeSwitchResultPayload{
			OK:           true,
			ActiveMode:   ModeEmbedded,
			MergedFiles:  mergedCount,
			GeoDataReady: geoReady,
		}
	}

	// Switch to external mode.
	cfgBytes := req.ConfigJSON
	if len(cfgBytes) == 0 {
		cfgBytes = c.embedded.RawConfig()
	}
	if len(cfgBytes) == 0 {
		cfgBytes = c.lastJSON
	}

	if err := c.embedded.Stop(); err != nil {
		return wproto.XrayModeSwitchResultPayload{OK: false, ActiveMode: c.mode, Error: err.Error()}
	}

	if c.external != nil {
		if req.ConfDir != "" {
			c.external.ConfDir = req.ConfDir
		}
		if len(cfgBytes) > 0 {
			if _, err := c.external.WriteConfigAtomic(cfgBytes); err != nil {
				return wproto.XrayModeSwitchResultPayload{OK: false, ActiveMode: c.mode, Error: err.Error()}
			}
			c.lastJSON = append([]byte(nil), cfgBytes...)
		}
		if err := c.external.Start(ctx); err != nil {
			return wproto.XrayModeSwitchResultPayload{OK: false, ActiveMode: c.mode, Error: err.Error()}
		}
	}

	c.mode = ModeExternal
	return wproto.XrayModeSwitchResultPayload{
		OK:         true,
		ActiveMode: ModeExternal,
	}
}

// SyncConfig applies full or delta config syncs against the active runtime.
func (c *Controller) SyncConfig(ctx context.Context, req wproto.XrayConfigSyncPayload) wproto.XrayConfigSyncResultPayload {
	c.mu.Lock()
	mode := c.mode
	emb := c.embedded
	ext := c.external
	c.mu.Unlock()

	if req.Mode == "full" {
		if len(req.ConfigJSON) == 0 {
			return wproto.XrayConfigSyncResultPayload{OK: false, Version: req.Version, Error: "empty config_json for full sync"}
		}
		var err error
		if mode == ModeEmbedded {
			err = emb.StartJSON(req.ConfigJSON)
		} else if ext != nil {
			_, err = ext.WriteConfigAtomic(req.ConfigJSON)
			if err == nil {
				_ = ext.Stop(ctx)
				err = ext.Start(ctx)
			}
		}
		if err != nil {
			return wproto.XrayConfigSyncResultPayload{OK: false, Version: req.Version, Error: err.Error()}
		}
		c.mu.Lock()
		c.lastJSON = append([]byte(nil), req.ConfigJSON...)
		c.mu.Unlock()
		return wproto.XrayConfigSyncResultPayload{OK: true, Version: req.Version, Applied: 1}
	}

	applied := 0
	for _, tag := range req.RemoveInbounds {
		if mode == ModeEmbedded {
			if err := emb.RemoveInbound(ctx, tag); err != nil {
				return wproto.XrayConfigSyncResultPayload{OK: false, Version: req.Version, Applied: applied, Error: err.Error()}
			}
			applied++
		}
	}
	for _, raw := range req.AddInbounds {
		if mode == ModeEmbedded {
			if err := emb.AddInboundJSON(raw); err != nil {
				return wproto.XrayConfigSyncResultPayload{OK: false, Version: req.Version, Applied: applied, Error: err.Error()}
			}
			applied++
		}
	}
	for _, tag := range req.RemoveOutbounds {
		if mode == ModeEmbedded {
			if err := emb.RemoveOutbound(ctx, tag); err != nil {
				return wproto.XrayConfigSyncResultPayload{OK: false, Version: req.Version, Applied: applied, Error: err.Error()}
			}
			applied++
		}
	}
	for _, raw := range req.AddOutbounds {
		if mode == ModeEmbedded {
			if err := emb.AddOutboundJSON(raw); err != nil {
				return wproto.XrayConfigSyncResultPayload{OK: false, Version: req.Version, Applied: applied, Error: err.Error()}
			}
			applied++
		}
	}
	for _, u := range req.UpsertUsers {
		var err error
		if mode == ModeEmbedded {
			err = emb.UpsertUser(ctx, u)
		} else if ext != nil {
			err = ext.AddUser(ctx, u)
		}
		if err != nil {
			return wproto.XrayConfigSyncResultPayload{OK: false, Version: req.Version, Applied: applied, Error: err.Error()}
		}
		applied++
	}
	for _, u := range req.RemoveUsers {
		var err error
		if mode == ModeEmbedded {
			err = emb.RemoveUser(ctx, u.Tag, u.Email)
		} else if ext != nil {
			err = ext.RemoveUser(ctx, u.Tag, u.Email)
		}
		if err != nil {
			return wproto.XrayConfigSyncResultPayload{OK: false, Version: req.Version, Applied: applied, Error: err.Error()}
		}
		applied++
	}
	return wproto.XrayConfigSyncResultPayload{OK: true, Version: req.Version, Applied: applied}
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
		list, err = emb.ScanInbounds(ctx)
	} else if ext != nil {
		list, err = ext.ListInbounds(ctx)
	}
	if err != nil && req.IncludeConfDir && ext != nil && ext.ConfDir != "" {
		if merged, _, merr := MergeConfDir(ext.ConfDir); merr == nil && len(merged) > 0 {
			var doc struct {
				Inbounds []struct {
					Tag      string `json:"tag"`
					Protocol string `json:"protocol"`
					Listen   string `json:"listen"`
					Port     uint32 `json:"port"`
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
