package xray

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"

	"github.com/AoiTrace/subseek-agent/internal/limiter"
	wproto "github.com/AoiTrace/subseek-agent/internal/protocol"
	"github.com/xtls/xray-core/infra/conf"
	"github.com/xtls/xray-core/infra/conf/serial"
)

const (
	ModeEmbedded = "embedded"
	ModeExternal = "external"
	ModeDisabled = "disabled"
)

func normalizeMode(mode string) string {
	switch strings.ToLower(strings.TrimSpace(mode)) {
	case ModeExternal:
		return ModeExternal
	case ModeDisabled:
		return ModeDisabled
	default:
		return ModeEmbedded
	}
}

// Controller coordinates embedded Xray-core-mmwx and external Xray gRPC runtimes,
// including lossless online mode switching (external <-> embedded).
// All mutating lifecycle operations (SyncConfig, SwitchMode, StartLast, Stop) are
// serialized end-to-end under opMu; mu protects only short in-memory state reads/writes.
type Controller struct {
	opMu              sync.Mutex
	mu                sync.Mutex
	mode              string
	configVersion     int64
	configHash        string
	embedded          *EmbeddedManager
	external          *ExternalManager
	registry          *limiter.Registry
	geoDir            string
	geoIPURL          string
	geoSiteURL        string
	lastJSON          []byte
	beforeRuntimeStop func()
	allowInsecure     bool // tests only
}

// NewController constructs a unified Xray controller.
func NewController(initialMode string, reg *limiter.Registry, ext *ExternalManager, geoDir, geoIPURL, geoSiteURL string) *Controller {
	initialMode = normalizeMode(initialMode)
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

// SetBeforeRuntimeStop registers a callback invoked immediately before the controller
// stops or replaces an active embedded or external Xray instance so unflushed counters
// can be drained into StagedReport before reset.
func (c *Controller) SetBeforeRuntimeStop(fn func()) {
	c.mu.Lock()
	c.beforeRuntimeStop = fn
	c.mu.Unlock()
}

func (c *Controller) invokeBeforeRuntimeStop() {
	c.mu.Lock()
	fn := c.beforeRuntimeStop
	c.mu.Unlock()
	if fn != nil {
		fn()
	}
}

// Mode returns the currently active mode ("embedded", "external", or "disabled").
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

	switch mode {
	case ModeEmbedded:
		running = emb.IsRunning()
	case ModeExternal:
		if ext != nil {
			running = ext.IsRunning(ctx)
		}
	case ModeDisabled:
		return ModeDisabled, false, 0, 0
	}
	return mode, running, int(c.registry.TotalActiveConns()), c.registry.OnlineUsersCount()
}

// RuntimeVersion returns the available Xray core/binary version: external-xray/<ver>
// when in external mode, and the compiled-in EmbeddedCoreVersion() otherwise.
func (c *Controller) RuntimeVersion(ctx context.Context) string {
	c.mu.Lock()
	mode := c.mode
	ext := c.external
	c.mu.Unlock()

	if mode == ModeExternal {
		if ext != nil {
			return ext.RuntimeVersion(ctx)
		}
		return "external-xray"
	}
	return EmbeddedCoreVersion()
}

// StartLast starts embedded Xray using emb.RawConfig() (or lastJSON fallback) or external service.
func (c *Controller) StartLast(ctx context.Context) error {
	c.opMu.Lock()
	defer c.opMu.Unlock()
	c.mu.Lock()
	mode := c.mode
	emb := c.embedded
	ext := c.external
	last := append([]byte(nil), c.lastJSON...)
	c.mu.Unlock()
	if mode == ModeDisabled {
		return fmt.Errorf("xray_mode is disabled")
	}
	if mode == ModeExternal {
		if ext == nil {
			return fmt.Errorf("external xray manager unavailable")
		}
		return ext.Start(ctx)
	}
	if raw := emb.RawConfig(); len(raw) > 0 {
		last = raw
	}
	if len(last) == 0 {
		return fmt.Errorf("no embedded xray config loaded")
	}
	if emb.IsRunning() {
		c.invokeBeforeRuntimeStop()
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
	if mode == ModeDisabled {
		if emb != nil && emb.IsRunning() {
			c.invokeBeforeRuntimeStop()
			return emb.Stop()
		}
		return nil
	}
	if mode == ModeExternal {
		if ext != nil {
			c.invokeBeforeRuntimeStop()
			return ext.Stop(ctx)
		}
		return nil
	}
	if emb.IsRunning() {
		c.invokeBeforeRuntimeStop()
	}
	return emb.Stop()
}

// Disable stops any active Xray runtime (invoking beforeRuntimeStop so unflushed
// counters are drained) and transitions the controller into ModeDisabled.
// External systemd is touched only when the active mode is ModeExternal and running.
func (c *Controller) Disable(ctx context.Context) error {
	c.opMu.Lock()
	defer c.opMu.Unlock()
	return c.disableLocked(ctx)
}

func (c *Controller) stopExternalIfNeeded(ctx context.Context, ext *ExternalManager) (bool, error) {
	if ext == nil {
		return false, nil
	}
	st, stateErr := ext.CheckRunState(ctx)
	switch st {
	case ExternalStateStopped:
		return false, nil
	case ExternalStateRunning:
		c.invokeBeforeRuntimeStop()
		if err := ext.Stop(ctx); err != nil {
			return false, err
		}
		return true, nil
	default:
		if ctx != nil && ctx.Err() != nil {
			return false, stateErr
		}
		c.invokeBeforeRuntimeStop()
		if err := ext.Stop(ctx); err != nil {
			return false, err
		}
		return true, nil
	}
}

func (c *Controller) disableLocked(ctx context.Context) error {
	c.mu.Lock()
	prevMode := c.mode
	emb := c.embedded
	ext := c.external
	c.mu.Unlock()

	var stopErr error
	if prevMode == ModeExternal {
		_, stopErr = c.stopExternalIfNeeded(ctx, ext)
	} else if emb != nil && emb.IsRunning() {
		c.invokeBeforeRuntimeStop()
		stopErr = emb.Stop()
	}

	if stopErr != nil {
		return stopErr
	}

	c.mu.Lock()
	c.mode = ModeDisabled
	c.configVersion = 0
	c.configHash = ""
	c.mu.Unlock()
	return nil
}

// ConvergeMode reconciles the controller mode to targetMode ("embedded", "external",
// or "disabled"). When switching between active modes, the previous runtime is drained
// via beforeRuntimeStop and stopped, and cached config version/hash are reset to 0 so
// the next heartbeat or pull fetches a fresh full config for the target runtime.
func (c *Controller) ConvergeMode(ctx context.Context, targetMode string) (bool, error) {
	if targetMode != ModeDisabled && targetMode != ModeEmbedded && targetMode != ModeExternal {
		return false, nil
	}
	c.opMu.Lock()
	defer c.opMu.Unlock()

	if targetMode == ModeDisabled {
		c.mu.Lock()
		wasActive := c.mode != ModeDisabled
		c.mu.Unlock()
		if err := c.disableLocked(ctx); err != nil {
			return false, err
		}
		return wasActive, nil
	}

	c.mu.Lock()
	prevMode := c.mode
	emb := c.embedded
	ext := c.external
	c.mu.Unlock()

	if prevMode == targetMode {
		return false, nil
	}

	var stopErr error
	if prevMode == ModeExternal {
		_, stopErr = c.stopExternalIfNeeded(ctx, ext)
	} else if prevMode == ModeEmbedded {
		if emb != nil && emb.IsRunning() {
			c.invokeBeforeRuntimeStop()
			stopErr = emb.Stop()
		}
	}

	if stopErr != nil {
		return false, stopErr
	}

	c.mu.Lock()
	c.mode = targetMode
	c.configVersion = 0
	c.configHash = ""
	c.mu.Unlock()
	return true, nil
}

// EnsureActiveMode transitions the controller out of ModeDisabled into targetMode
// ("embedded" or "external") and resets cached config version/hash so the next
// heartbeat or pull triggers a full config sync. It is a no-op if already active.
func (c *Controller) EnsureActiveMode(targetMode string) bool {
	if targetMode != ModeEmbedded && targetMode != ModeExternal {
		return false
	}
	c.opMu.Lock()
	defer c.opMu.Unlock()
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.mode != ModeDisabled {
		return false
	}
	c.mode = targetMode
	c.configVersion = 0
	c.configHash = ""
	return true
}

// Registry exposes the shared rate-limiter registry.
func (c *Controller) Registry() *limiter.Registry { return c.registry }

// Embedded exposes the embedded Xray-core-mmwx manager.
func (c *Controller) Embedded() *EmbeddedManager { return c.embedded }

// External exposes the external Xray manager.
func (c *Controller) External() *ExternalManager { return c.external }

// InvalidateVersionCache clears cached external Xray version metadata if an
// external manager is attached.
func (c *Controller) InvalidateVersionCache() {
	if c == nil {
		return
	}
	c.mu.Lock()
	ext := c.external
	c.mu.Unlock()
	if ext != nil {
		ext.InvalidateVersionCache()
	}
}

// Close shuts down the embedded instance if running.
func (c *Controller) Close() error { return c.embedded.Close() }

// SwitchMode performs online switching between "embedded", "external", and "disabled" modes,
// automatically restoring backed-up external configs and previously active runtimes on error.
func (c *Controller) SwitchMode(ctx context.Context, req wproto.XrayModeSwitchPayload) wproto.XrayModeSwitchResultPayload {
	target := req.TargetMode
	if target != ModeEmbedded && target != ModeExternal && target != ModeDisabled {
		return wproto.XrayModeSwitchResultPayload{
			OK:         false,
			ActiveMode: c.Mode(),
			Error:      fmt.Sprintf("unsupported target_mode %q", target),
		}
	}

	c.opMu.Lock()
	defer c.opMu.Unlock()

	if target == ModeDisabled {
		err := c.disableLocked(ctx)
		errMsg := ""
		if err != nil {
			errMsg = err.Error()
		}
		return wproto.XrayModeSwitchResultPayload{
			OK:         err == nil,
			ActiveMode: c.Mode(),
			Error:      errMsg,
		}
	}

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
			confDir = ext.GetConfDir()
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
		if prevMode == ModeExternal {
			var err error
			stoppedExt, err = c.stopExternalIfNeeded(ctx, ext)
			if err != nil {
				return wproto.XrayModeSwitchResultPayload{
					OK:           false,
					ActiveMode:   prevMode,
					GeoDataReady: geoReady,
					Error:        err.Error(),
				}
			}
		} else if emb.IsRunning() {
			c.invokeBeforeRuntimeStop()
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
		c.configVersion = 0
		c.configHash = ""
		c.lastJSON = append([]byte(nil), cfgBytes...)
		c.mu.Unlock()
		return wproto.XrayModeSwitchResultPayload{
			OK:           true,
			ActiveMode:   ModeEmbedded,
			MergedFiles:  mergedCount,
			GeoDataReady: geoReady,
			NeedFullSync: true,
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
	prevEmbDesynced := emb.ConfigDesynced()

	var (
		prevConfDir string
		backup      *ConfBackup
	)
	if ext != nil {
		prevConfDir = ext.GetConfDir()
		activeConfDir := prevConfDir
		if req.ConfDir != "" {
			ext.SetConfDir(req.ConfDir)
			activeConfDir = req.ConfDir
		}
		if len(cfgBytes) > 0 {
			if _, err := serial.LoadJSONConfig(bytes.NewReader(cfgBytes)); err != nil {
				ext.SetConfDir(prevConfDir)
				return wproto.XrayModeSwitchResultPayload{OK: false, ActiveMode: prevMode, Error: fmt.Sprintf("preflight external config validation failed: %v", err)}
			}
			extCfgBytes, apiOverride, err := ext.EnsureExternalAPIConfigWithOverride(cfgBytes)
			if err != nil {
				ext.SetConfDir(prevConfDir)
				return wproto.XrayModeSwitchResultPayload{OK: false, ActiveMode: prevMode, Error: err.Error()}
			}
			if _, err := serial.LoadJSONConfig(bytes.NewReader(extCfgBytes)); err != nil {
				ext.SetConfDir(prevConfDir)
				return wproto.XrayModeSwitchResultPayload{OK: false, ActiveMode: prevMode, Error: fmt.Sprintf("preflight external config validation failed: %v", err)}
			}
			var berr error
			backup, berr = ext.BackupConfDir()
			if berr != nil {
				ext.SetConfDir(prevConfDir)
				return wproto.XrayModeSwitchResultPayload{OK: false, ActiveMode: prevMode, Error: berr.Error()}
			}
			dst, err := ext.WriteConfigFilesAtomic(extCfgBytes, apiOverride)
			if err != nil {
				_ = backup.Restore()
				ext.SetConfDir(prevConfDir)
				return wproto.XrayModeSwitchResultPayload{OK: false, ActiveMode: prevMode, Error: err.Error()}
			}
			if err := validateMergedConfDirWithAPI(activeConfDir, ext.APIAddr); err != nil {
				errs := []error{err}
				if rerr := backup.Restore(); rerr != nil {
					errs = append(errs, fmt.Errorf("rollback restore confdir failed: %w", rerr))
				}
				ext.SetConfDir(prevConfDir)
				return wproto.XrayModeSwitchResultPayload{OK: false, ActiveMode: prevMode, Error: errors.Join(errs...).Error()}
			}
			if err := ext.ValidateConfig(ctx, dst); err != nil {
				errs := []error{err}
				if rerr := backup.Restore(); rerr != nil {
					errs = append(errs, fmt.Errorf("rollback restore confdir failed: %w", rerr))
				}
				ext.SetConfDir(prevConfDir)
				return wproto.XrayModeSwitchResultPayload{OK: false, ActiveMode: prevMode, Error: errors.Join(errs...).Error()}
			}
		}
	}

	if emb.IsRunning() {
		c.invokeBeforeRuntimeStop()
	}
	if err := emb.Stop(); err != nil {
		errs := []error{err}
		if backup != nil {
			if rerr := backup.Restore(); rerr != nil {
				errs = append(errs, fmt.Errorf("rollback restore confdir failed: %w", rerr))
			}
		}
		if ext != nil {
			ext.SetConfDir(prevConfDir)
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
			ext.SetConfDir(prevConfDir)
			needFullSync := false
			if prevEmbRunning {
				if prevEmbDesynced || len(prevEmbRaw) == 0 {
					needFullSync = true
					errs = append(errs, errors.New("embedded effectiveRawConfig desynced; requesting full sync"))
				} else if rerr := emb.StartJSON(prevEmbRaw); rerr != nil || !emb.IsRunning() {
					needFullSync = true
					if rerr != nil {
						errs = append(errs, fmt.Errorf("rollback restart embedded xray failed: %w", rerr))
					} else {
						errs = append(errs, errors.New("rollback restart embedded xray left instance stopped"))
					}
				} else {
					c.mu.Lock()
					c.lastJSON = append([]byte(nil), prevEmbRaw...)
					c.mu.Unlock()
				}
			}
			if needFullSync {
				c.mu.Lock()
				c.configVersion = 0
				c.configHash = ""
				c.mu.Unlock()
			}
			return wproto.XrayModeSwitchResultPayload{
				OK:           false,
				ActiveMode:   prevMode,
				NeedFullSync: needFullSync,
				Error:        errors.Join(errs...).Error(),
			}
		}
	}

	c.mu.Lock()
	c.mode = ModeExternal
	c.configVersion = 0
	c.configHash = ""
	if len(cfgBytes) > 0 {
		c.lastJSON = append([]byte(nil), cfgBytes...)
	}
	c.mu.Unlock()
	return wproto.XrayModeSwitchResultPayload{
		OK:           true,
		ActiveMode:   ModeExternal,
		NeedFullSync: true,
	}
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

	if mode == ModeDisabled {
		return wproto.XrayConfigSyncResultPayload{
			OK:         false,
			Version:    haveVer,
			ConfigHash: haveHash,
			ActiveMode: ModeDisabled,
			Error:      "xray_mode is disabled",
		}
	}

	isRunning := false
	if mode == ModeEmbedded {
		isRunning = emb.IsRunning()
	} else if ext != nil {
		isRunning = ext.IsRunning(ctx)
	}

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
				embClean := mode != ModeEmbedded || !emb.ConfigDesynced()
				if haveHash != "" && hash == haveHash && isRunning && embClean {
					return wproto.XrayConfigSyncResultPayload{OK: true, Version: haveVer, ConfigHash: haveHash, ActiveMode: mode, Applied: 0}
				}
			}
		}

		var err error
		if mode == ModeEmbedded {
			if emb.IsRunning() {
				c.invokeBeforeRuntimeStop()
			}
			err = emb.StartJSON(rawCfg)
		} else if ext != nil {
			err = applyExternalFullConfigWithRollback(ctx, ext, rawCfg, c.invokeBeforeRuntimeStop)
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

	embClean := mode != ModeEmbedded || !emb.ConfigDesynced()
	if !isRunning || !embClean || haveVer <= 0 || req.BaseVersion != haveVer || ver <= haveVer {
		return wproto.XrayConfigSyncResultPayload{
			OK:           false,
			Version:      haveVer,
			ConfigHash:   haveHash,
			ActiveMode:   mode,
			NeedFullSync: true,
			Error:        fmt.Sprintf("baseline mismatch: have=%d want=%d req_ver=%d running=%v desynced=%v", haveVer, req.BaseVersion, ver, isRunning, !embClean),
		}
	}

	d := req.Delta
	if d == nil {
		return wproto.XrayConfigSyncResultPayload{OK: true, Version: ver, ConfigHash: haveHash, ActiveMode: mode, Applied: 0}
	}

	applied := 0
	mutated := false
	failDelta := func(err error, forceNeedFull bool) wproto.XrayConfigSyncResultPayload {
		if mutated || applied > 0 || (mode == ModeEmbedded && emb.ConfigDesynced()) {
			if mode == ModeEmbedded {
				emb.markDesynced()
			}
			c.mu.Lock()
			c.configVersion = 0
			c.configHash = ""
			c.mu.Unlock()
			return wproto.XrayConfigSyncResultPayload{
				OK:           false,
				Version:      0,
				ConfigHash:   "",
				ActiveMode:   mode,
				NeedFullSync: true,
				Applied:      applied,
				Error:        err.Error(),
			}
		}
		return wproto.XrayConfigSyncResultPayload{
			OK:           false,
			Version:      haveVer,
			ConfigHash:   haveHash,
			ActiveMode:   mode,
			NeedFullSync: forceNeedFull || errors.Is(err, ErrNeedFullSync),
			Applied:      applied,
			Error:        err.Error(),
		}
	}

	for _, tag := range d.RemoveInboundTags {
		if mode == ModeEmbedded {
			if err := emb.RemoveInbound(ctx, tag); err != nil {
				return failDelta(err, false)
			}
			mutated = true
			applied++
		}
	}
	for _, raw := range d.UpsertInbounds {
		if mode == ModeEmbedded {
			var meta struct {
				Tag string `json:"tag"`
			}
			if json.Unmarshal(raw, &meta) == nil && meta.Tag != "" {
				if err := emb.RemoveInbound(ctx, meta.Tag); err == nil {
					mutated = true
				}
			}
			if err := emb.AddInboundJSON(raw); err != nil {
				return failDelta(err, false)
			}
			mutated = true
			applied++
		}
	}
	for _, tag := range d.RemoveOutboundTags {
		if mode == ModeEmbedded {
			existed := emb.HasOutbound(ctx, tag)
			if err := emb.RemoveOutbound(ctx, tag); err != nil {
				return failDelta(err, false)
			}
			if existed {
				mutated = true
			}
			applied++
		}
	}
	for _, raw := range d.UpsertOutbounds {
		if mode == ModeEmbedded {
			var meta struct {
				Tag string `json:"tag"`
			}
			if json.Unmarshal(raw, &meta) == nil && meta.Tag != "" && emb.HasOutbound(ctx, meta.Tag) {
				if err := emb.RemoveOutbound(ctx, meta.Tag); err == nil {
					mutated = true
				}
			}
			if err := emb.AddOutboundJSON(raw); err != nil {
				return failDelta(err, false)
			}
			mutated = true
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
			return failDelta(err, false)
		}
		mutated = true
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
			return failDelta(err, false)
		}
		mutated = true
		applied++
	}
	if len(d.RoutingRules) > 0 && mode == ModeEmbedded {
		if emb.ConfigDesynced() {
			return failDelta(errors.New("embedded effectiveRawConfig desynced before routing_rules reload"), true)
		}
		// Always evolve from emb.RawConfig() (never stale c.lastJSON) so removals/additions
		// applied earlier in the same delta are preserved across restart (CA1-C01).
		base := emb.RawConfig()
		if len(base) == 0 {
			return failDelta(errors.New("embedded effectiveRawConfig unavailable for routing_rules reload"), true)
		}
		var doc map[string]any
		if err := json.Unmarshal(base, &doc); err != nil {
			return failDelta(fmt.Errorf("decode embedded config for routing_rules: %w", err), true)
		}
		routing, _ := doc["routing"].(map[string]any)
		if routing == nil {
			routing = make(map[string]any)
		}
		rules := make([]any, 0, len(d.RoutingRules))
		for _, rr := range d.RoutingRules {
			var parsed any
			if err := json.Unmarshal(rr, &parsed); err != nil {
				return failDelta(fmt.Errorf("decode routing rule json: %w", err), true)
			}
			rules = append(rules, parsed)
		}
		routing["rules"] = rules
		doc["routing"] = routing
		updated, err := json.Marshal(doc)
		if err != nil {
			return failDelta(fmt.Errorf("encode updated config for routing_rules: %w", err), true)
		}
		if emb.IsRunning() {
			c.invokeBeforeRuntimeStop()
		}
		err = emb.StartJSON(updated)
		mutated = true
		if err != nil {
			return failDelta(err, true)
		}
		c.mu.Lock()
		c.lastJSON = updated
		c.mu.Unlock()
		applied += len(rules)
	}
	if mode == ModeEmbedded && emb.ConfigDesynced() {
		c.mu.Lock()
		c.configVersion = 0
		c.configHash = ""
		c.mu.Unlock()
		return wproto.XrayConfigSyncResultPayload{
			OK:           false,
			Version:      0,
			ConfigHash:   "",
			ActiveMode:   mode,
			NeedFullSync: true,
			Applied:      applied,
			Error:        "embedded effectiveRawConfig desynced after delta; requesting full sync",
		}
	}
	c.mu.Lock()
	if mode == ModeEmbedded {
		c.lastJSON = emb.RawConfig()
	}
	if ver > 0 {
		c.configVersion = ver
	}
	if h := strings.TrimSpace(req.ConfigHash); h != "" {
		c.configHash = h
	} else {
		// Clear stale full-config hash so future same-version checks cannot falsely match.
		c.configHash = ""
	}
	curHash := c.configHash
	c.mu.Unlock()
	return wproto.XrayConfigSyncResultPayload{OK: true, Version: ver, ConfigHash: curHash, ActiveMode: mode, Applied: applied}
}

func loadConfDirWithOverride(dir string) (*conf.Config, error) {
	if strings.TrimSpace(dir) == "" {
		return nil, nil
	}
	if err := checkConfDirLateOverrideConflicts(dir); err != nil {
		return nil, err
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, fmt.Errorf("preflight read confdir %s failed: %w", dir, err)
	}
	var files []string
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		if strings.HasSuffix(strings.ToLower(e.Name()), ".json") {
			files = append(files, filepath.Join(dir, e.Name()))
		}
	}
	sort.Strings(files)
	if len(files) == 0 {
		return nil, nil
	}
	var merged *conf.Config
	for i, f := range files {
		raw, err := os.ReadFile(f)
		if err != nil {
			return nil, fmt.Errorf("preflight read %s failed: %w", f, err)
		}
		c, err := serial.DecodeJSONConfig(bytes.NewReader(raw))
		if err != nil {
			return nil, fmt.Errorf("preflight decode %s failed: %w", f, err)
		}
		if i == 0 {
			merged = c
			continue
		}
		merged.Override(c, f)
	}
	if _, err := merged.Build(); err != nil {
		return nil, fmt.Errorf("preflight merged confdir validation failed: %w", err)
	}
	return merged, nil
}

func validateConfDirSemantics(merged *conf.Config, apiAddr string) error {
	if merged == nil {
		return nil
	}
	validTargets := make(map[string]bool)
	for _, ob := range merged.OutboundConfigs {
		if t := strings.TrimSpace(ob.Tag); t != "" {
			validTargets[t] = true
		}
	}
	apiTag := ""
	if merged.API != nil {
		apiTag = strings.TrimSpace(merged.API.Tag)
		if apiTag != "" {
			validTargets[apiTag] = true
		}
	}
	if merged.Metrics != nil {
		if t := strings.TrimSpace(merged.Metrics.Tag); t != "" {
			validTargets[t] = true
		}
	}
	if merged.Reverse != nil {
		for _, b := range merged.Reverse.Bridges {
			if t := strings.TrimSpace(b.Tag); t != "" {
				validTargets[t] = true
			}
		}
		for _, p := range merged.Reverse.Portals {
			if t := strings.TrimSpace(p.Tag); t != "" {
				validTargets[t] = true
			}
		}
	}

	var rules []any
	if merged.RouterConfig != nil {
		for i, rawRule := range merged.RouterConfig.RuleList {
			var m map[string]any
			if err := json.Unmarshal(rawRule, &m); err != nil {
				return fmt.Errorf("preflight decode routing rule[%d] failed: %w", i, err)
			}
			rules = append(rules, m)
			if ob, _ := m["outboundTag"].(string); strings.TrimSpace(ob) != "" && !validTargets[strings.TrimSpace(ob)] {
				return fmt.Errorf("preflight merged confdir has dangling outboundTag %q in routing rule[%d]", strings.TrimSpace(ob), i)
			}
		}
	}

	if apiTag != "" {
		hasAPIRule := false
		for _, rawRule := range rules {
			if m, ok := rawRule.(map[string]any); ok {
				if ob, _ := m["outboundTag"].(string); strings.TrimSpace(ob) == apiTag {
					hasAPIRule = true
					break
				}
			}
		}
		if !hasAPIRule {
			return fmt.Errorf("preflight merged confdir missing routing rule targeting api.tag %q", apiTag)
		}
	}

	if strings.TrimSpace(apiAddr) == "" {
		return nil
	}
	_, portStr, err := net.SplitHostPort(strings.TrimSpace(apiAddr))
	if err != nil {
		return fmt.Errorf("invalid xray_api_addr %q: %w", apiAddr, err)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port <= 0 {
		return nil
	}
	if merged.API == nil || apiTag == "" {
		return fmt.Errorf("preflight merged confdir missing api.tag after override")
	}
	svcSet := make(map[string]bool)
	for _, s := range merged.API.Services {
		svcSet[strings.TrimSpace(s)] = true
	}
	if !svcSet["HandlerService"] || !svcSet["StatsService"] {
		return fmt.Errorf("preflight merged confdir missing required api services (got %v)", merged.API.Services)
	}
	if merged.Stats == nil {
		return fmt.Errorf("preflight merged confdir missing stats block after override")
	}
	apiInTag := ""
	for _, inb := range merged.InboundConfigs {
		if inb.Protocol == "dokodemo-door" && inb.PortList != nil {
			for _, r := range inb.PortList.Range {
				if int(r.From) <= port && port <= int(r.To) {
					apiInTag = strings.TrimSpace(inb.Tag)
					break
				}
			}
		}
		if apiInTag != "" {
			break
		}
	}
	if apiInTag == "" {
		return fmt.Errorf("preflight merged confdir missing dokodemo-door API inbound on port %d", port)
	}
	if !rulesHaveAPI(rules, apiInTag, apiTag) {
		return fmt.Errorf("preflight merged confdir missing routing rule (%s -> %s) after override", apiInTag, apiTag)
	}
	return nil
}

func validateMergedConfDir(dir string) error {
	return validateMergedConfDirWithAPI(dir, "")
}

func validateMergedConfDirWithAPI(dir, apiAddr string) error {
	merged, err := loadConfDirWithOverride(dir)
	if err != nil {
		return err
	}
	return validateConfDirSemantics(merged, apiAddr)
}

func applyExternalFullConfigWithRollback(ctx context.Context, ext *ExternalManager, rawCfg []byte, beforeStop ...func()) error {
	if _, err := serial.LoadJSONConfig(bytes.NewReader(rawCfg)); err != nil {
		return fmt.Errorf("preflight external config validation failed: %w", err)
	}
	extCfg, apiOverride, err := ext.EnsureExternalAPIConfigWithOverride(rawCfg)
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
	dst, err := ext.WriteConfigFilesAtomic(extCfg, apiOverride)
	if err != nil {
		if rerr := backup.Restore(); rerr != nil {
			return errors.Join(err, fmt.Errorf("rollback restore confdir failed: %w", rerr))
		}
		return err
	}
	if err := validateMergedConfDirWithAPI(ext.GetConfDir(), ext.APIAddr); err != nil {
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
	for _, fn := range beforeStop {
		if fn != nil {
			fn()
		}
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

	if mode == ModeDisabled {
		return wproto.XrayInboundsScanResultPayload{OK: true, Mode: ModeDisabled, Inbounds: []wproto.ScannedInbound{}}
	}

	var list []wproto.ScannedInbound
	var err error
	if mode == ModeEmbedded {
		list, err = emb.ScanInbounds(ctx, req.IncludeUsers)
	} else if ext != nil {
		list, err = ext.ListInbounds(ctx, req.IncludeUsers)
	}
	if err != nil && req.IncludeConfDir && ext != nil {
		if confDir := ext.GetConfDir(); confDir != "" {
			if merged, _, merr := MergeConfDir(confDir); merr == nil && len(merged) > 0 {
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
	}
	if err != nil {
		return wproto.XrayInboundsScanResultPayload{OK: false, Mode: mode, Error: err.Error()}
	}
	return wproto.XrayInboundsScanResultPayload{OK: true, Mode: mode, Inbounds: list}
}
