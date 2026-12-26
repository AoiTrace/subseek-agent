package xray

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	wproto "github.com/AoiTrace/subseek-agent/internal/protocol"
	proxymancmd "github.com/xtls/xray-core/app/proxyman/command"
	statscmd "github.com/xtls/xray-core/app/stats/command"
	xprot "github.com/xtls/xray-core/common/protocol"
	xserial "github.com/xtls/xray-core/common/serial"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/status"
)

// CmdRunner abstracts external service control commands for testing.
type CmdRunner func(ctx context.Context, name string, args ...string) ([]byte, error)

func defaultCmdRunner(ctx context.Context, name string, args ...string) ([]byte, error) {
	return exec.CommandContext(ctx, name, args...).CombinedOutput()
}

// ExternalManager manages an external Xray process/systemd service, confdir JSON files,
// and gRPC HandlerService/StatsService calls.
type ExternalManager struct {
	mu              sync.RWMutex
	ServiceName     string
	BinaryPath      string
	ConfDir         string
	APIAddr         string
	RunCmd          CmdRunner
	InstanceEpochFn func(ctx context.Context) string
	cachedVersion   string
}

// GetConfDir returns the configured external Xray confdir in a race-free way.
func (e *ExternalManager) GetConfDir() string {
	if e == nil {
		return ""
	}
	e.mu.RLock()
	defer e.mu.RUnlock()
	return e.ConfDir
}

// SetConfDir updates the configured external Xray confdir in a race-free way.
func (e *ExternalManager) SetConfDir(dir string) {
	if e == nil {
		return
	}
	e.mu.Lock()
	e.ConfDir = dir
	e.mu.Unlock()
}

// NewExternalManager builds an ExternalManager with safe defaults.
func NewExternalManager(serviceName, binaryPath, confDir, apiAddr string) *ExternalManager {
	if serviceName == "" {
		serviceName = "xray"
	}
	if apiAddr == "" {
		apiAddr = "127.0.0.1:10085"
	}
	return &ExternalManager{
		ServiceName: serviceName,
		BinaryPath:  binaryPath,
		ConfDir:     confDir,
		APIAddr:     apiAddr,
		RunCmd:      defaultCmdRunner,
	}
}

func (e *ExternalManager) runner() CmdRunner {
	if e.RunCmd != nil {
		return e.RunCmd
	}
	return defaultCmdRunner
}

func isValidXrayVersionToken(ver string) bool {
	if ver == "" || ver[0] < '0' || ver[0] > '9' {
		return false
	}
	for i := 0; i < len(ver); i++ {
		c := ver[i]
		if (c >= '0' && c <= '9') || (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || c == '.' || c == '_' || c == '-' {
			continue
		}
		return false
	}
	return true
}

func parseExternalXrayVersion(out []byte) string {
	for _, line := range strings.Split(string(out), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		if !strings.HasPrefix(line, "Xray ") {
			return ""
		}
		fields := strings.Fields(line)
		if len(fields) < 2 {
			return ""
		}
		if isValidXrayVersionToken(fields[1]) {
			return fields[1]
		}
		return ""
	}
	return ""
}

// RuntimeVersion resolves and caches the external Xray runtime version.
// Failed or invalid lookups return "external-xray" without caching.
func (e *ExternalManager) RuntimeVersion(ctx context.Context) string {
	const fallback = "external-xray"
	if e == nil {
		return fallback
	}
	e.mu.RLock()
	cached := e.cachedVersion
	bin := strings.TrimSpace(e.BinaryPath)
	e.mu.RUnlock()
	if cached != "" {
		return cached
	}
	if bin == "" {
		bin = "xray"
	}
	verCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	out, err := e.runner()(verCtx, bin, "version")
	if err != nil {
		return fallback
	}
	ver := parseExternalXrayVersion(out)
	if ver == "" {
		return fallback
	}
	full := fallback + "/" + ver
	e.mu.Lock()
	e.cachedVersion = full
	e.mu.Unlock()
	return full
}

// InvalidateVersionCache clears any cached external Xray version string so the
// next RuntimeVersion lookup re-queries the binary.
func (e *ExternalManager) InvalidateVersionCache() {
	if e == nil {
		return
	}
	e.mu.Lock()
	e.cachedVersion = ""
	e.mu.Unlock()
}

// ExternalRunState represents the verified lifecycle state of the external Xray service.
type ExternalRunState int

const (
	ExternalStateUnknown ExternalRunState = iota
	ExternalStateRunning
	ExternalStateStopped
)

// CheckRunState queries `systemctl is-active` and distinguishes confirmed stopped
// ("inactive", "failed", "dead", "not-found") from confirmed running ("active")
// and unknown/transitional states (timeout, D-Bus error, "activating", "deactivating", etc.).
func (e *ExternalManager) CheckRunState(ctx context.Context) (ExternalRunState, error) {
	out, err := e.runner()(ctx, "systemctl", "is-active", e.ServiceName)
	if ctx != nil && ctx.Err() != nil {
		if err != nil {
			return ExternalStateUnknown, err
		}
		return ExternalStateUnknown, ctx.Err()
	}
	if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) {
		return ExternalStateUnknown, err
	}
	state := strings.ToLower(strings.TrimSpace(string(out)))
	switch state {
	case "active":
		if err != nil {
			return ExternalStateUnknown, fmt.Errorf("systemctl is-active %s returned active with error: %w", e.ServiceName, err)
		}
		return ExternalStateRunning, nil
	case "inactive", "failed", "dead", "not-found":
		return ExternalStateStopped, nil
	case "activating", "reloading", "deactivating":
		return ExternalStateUnknown, fmt.Errorf("external xray %s is in transitional state %q", e.ServiceName, state)
	default:
		if err != nil {
			return ExternalStateUnknown, fmt.Errorf("query external xray %s state failed: %w (%s)", e.ServiceName, err, strings.TrimSpace(string(out)))
		}
		return ExternalStateUnknown, fmt.Errorf("query external xray %s returned unknown state %q", e.ServiceName, strings.TrimSpace(string(out)))
	}
}

// Stop stops the external Xray systemd service (or falls back to pkill binary name safely).
// Returns a non-nil error if the process remains active, stop cannot be confirmed, or stop commands fail.
func (e *ExternalManager) Stop(ctx context.Context) error {
	defer e.InvalidateVersionCache()
	stopOut, stopErr := e.runner()(ctx, "systemctl", "stop", e.ServiceName)
	var pkillOut []byte
	var pkillErr error
	if stopErr != nil && e.BinaryPath != "" {
		pkillOut, pkillErr = e.runner()(ctx, "pkill", "-x", filepath.Base(e.BinaryPath))
	}
	postState, postErr := e.CheckRunState(ctx)
	if postState == ExternalStateRunning {
		if stopErr != nil {
			if pkillErr != nil {
				return fmt.Errorf("external xray %s still running after stop (%v: %s) and pkill (%v: %s)",
					e.ServiceName, stopErr, strings.TrimSpace(string(stopOut)), pkillErr, strings.TrimSpace(string(pkillOut)))
			}
			return fmt.Errorf("external xray %s still running after stop (%v: %s)",
				e.ServiceName, stopErr, strings.TrimSpace(string(stopOut)))
		}
		return fmt.Errorf("external xray %s still running after systemctl stop", e.ServiceName)
	}
	if postState != ExternalStateStopped {
		if stopErr != nil {
			if pkillErr != nil {
				return fmt.Errorf("cannot confirm external xray %s stopped (%v) after stop (%v: %s) and pkill (%v: %s)",
					e.ServiceName, postErr, stopErr, strings.TrimSpace(string(stopOut)), pkillErr, strings.TrimSpace(string(pkillOut)))
			}
			return fmt.Errorf("cannot confirm external xray %s stopped (%v) after stop (%v: %s)",
				e.ServiceName, postErr, stopErr, strings.TrimSpace(string(stopOut)))
		}
		return fmt.Errorf("cannot confirm external xray %s stopped: %w", e.ServiceName, postErr)
	}
	if stopErr != nil && (e.BinaryPath == "" || pkillErr != nil) {
		if pkillErr != nil {
			return fmt.Errorf("stop external xray %s failed: systemctl (%v: %s), pkill (%v: %s)",
				e.ServiceName, stopErr, strings.TrimSpace(string(stopOut)), pkillErr, strings.TrimSpace(string(pkillOut)))
		}
		return fmt.Errorf("systemctl stop %s failed: %w (%s)", e.ServiceName, stopErr, strings.TrimSpace(string(stopOut)))
	}
	return nil
}

// Start starts the external Xray systemd service.
func (e *ExternalManager) Start(ctx context.Context) error {
	defer e.InvalidateVersionCache()
	out, err := e.runner()(ctx, "systemctl", "start", e.ServiceName)
	if err != nil {
		return fmt.Errorf("systemctl start %s: %w (%s)", e.ServiceName, err, strings.TrimSpace(string(out)))
	}
	return nil
}

// IsRunning checks whether the external Xray service reports confirmed active.
func (e *ExternalManager) IsRunning(ctx context.Context) bool {
	st, err := e.CheckRunState(ctx)
	return err == nil && st == ExternalStateRunning
}

const (
	mainConfigFileName  = "00-subseek.json"
	overrideAPIFileName = "zz-subseek-api.json"
)

func matchProcCandidate(wantBin, exeLink string, exeErr error, comm string, cmdline []byte) bool {
	wantBin = strings.TrimSpace(wantBin)
	wantBase := ""
	if wantBin != "" {
		wantBase = filepath.Base(wantBin)
	}
	if exeErr == nil {
		cleanedExe := strings.TrimSuffix(strings.TrimSpace(exeLink), " (deleted)")
		if cleanedExe != "" {
			if wantBin != "" && (cleanedExe == wantBin || filepath.Base(cleanedExe) == wantBase) {
				return true
			}
			if wantBin == "" && filepath.Base(cleanedExe) == "xray" {
				return true
			}
		}
	}
	trimmedComm := strings.TrimSpace(comm)
	if trimmedComm != "" {
		if (wantBase != "" && trimmedComm == wantBase) || trimmedComm == "xray" {
			return true
		}
	}
	if len(cmdline) > 0 {
		argv0 := cmdline
		if nul := bytes.IndexByte(cmdline, 0); nul >= 0 {
			argv0 = cmdline[:nul]
		}
		arg0Base := filepath.Base(strings.TrimSpace(string(argv0)))
		if arg0Base != "" && arg0Base != "." && arg0Base != string(filepath.Separator) {
			if (wantBase != "" && arg0Base == wantBase) || arg0Base == "xray" {
				return true
			}
		}
	}
	return false
}

// QueryInstanceEpoch returns a stable process instance identity ("<pid>:<starttime>")
// for the running external Xray process so restarts are detected even when counters
// surpass the previous baseline within the first sampling window.
func (e *ExternalManager) QueryInstanceEpoch(ctx context.Context) string {
	if e == nil {
		return ""
	}
	if e.InstanceEpochFn != nil {
		return strings.TrimSpace(e.InstanceEpochFn(ctx))
	}
	if out, err := e.runner()(ctx, "systemctl", "show", "--property=MainPID", "--value", e.ServiceName); err == nil {
		if pid, perr := strconv.Atoi(strings.TrimSpace(string(out))); perr == nil && pid > 0 {
			if epoch := procPIDEpoch(pid); epoch != "" {
				return epoch
			}
		}
	}
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return ""
	}
	wantBin := strings.TrimSpace(e.BinaryPath)
	for _, ent := range entries {
		if !ent.IsDir() {
			continue
		}
		pid, perr := strconv.Atoi(ent.Name())
		if perr != nil || pid <= 0 {
			continue
		}
		procDir := filepath.Join("/proc", ent.Name())
		exeLink, exeErr := os.Readlink(filepath.Join(procDir, "exe"))
		commBytes, _ := os.ReadFile(filepath.Join(procDir, "comm"))
		cmdlineBytes, _ := os.ReadFile(filepath.Join(procDir, "cmdline"))
		if matchProcCandidate(wantBin, exeLink, exeErr, string(commBytes), cmdlineBytes) {
			if epoch := procPIDEpoch(pid); epoch != "" {
				return epoch
			}
		}
	}
	return ""
}

func procPIDEpoch(pid int) string {
	data, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
	if err != nil {
		return ""
	}
	start, ok := parseProcStatStarttime(data)
	if !ok {
		return ""
	}
	return fmt.Sprintf("%d:%s", pid, start)
}

// parseProcStatStarttime extracts field 22 (starttime) from Linux /proc/<pid>/stat.
func parseProcStatStarttime(data []byte) (string, bool) {
	s := string(data)
	closeIdx := strings.LastIndexByte(s, ')')
	if closeIdx < 0 || closeIdx+1 >= len(s) {
		return "", false
	}
	fields := strings.Fields(s[closeIdx+1:])
	// Field 3 (state) is index 0 after ')'; field 22 (starttime) is index 19.
	if len(fields) <= 19 || fields[19] == "" {
		return "", false
	}
	return fields[19], true
}

// ConfBackup snapshots regular files in an external Xray confdir for rollback.
type ConfBackup struct {
	dir     string
	existed bool
	files   map[string][]byte
}

// BackupConfDir captures all existing regular files directly inside e.GetConfDir().
func (e *ExternalManager) BackupConfDir() (*ConfBackup, error) {
	confDir := e.GetConfDir()
	if confDir == "" {
		return nil, fmt.Errorf("external xray confdir is empty")
	}
	bk := &ConfBackup{
		dir:   confDir,
		files: make(map[string][]byte),
	}
	entries, err := os.ReadDir(confDir)
	if err != nil {
		if os.IsNotExist(err) {
			return bk, nil
		}
		return nil, fmt.Errorf("read confdir %s for backup: %w", confDir, err)
	}
	bk.existed = true
	for _, ent := range entries {
		if ent.IsDir() {
			continue
		}
		p := filepath.Join(confDir, ent.Name())
		data, err := os.ReadFile(p)
		if err != nil {
			return nil, fmt.Errorf("backup %s: %w", p, err)
		}
		bk.files[ent.Name()] = data
	}
	return bk, nil
}

// Restore restores backed-up files and removes any newly added regular files.
func (b *ConfBackup) Restore() error {
	if b == nil || b.dir == "" {
		return nil
	}
	if !b.existed {
		var firstErr error
		for _, fn := range []string{mainConfigFileName, overrideAPIFileName} {
			dst := filepath.Join(b.dir, fn)
			if err := os.Remove(dst); err != nil && !os.IsNotExist(err) && firstErr == nil {
				firstErr = err
			}
		}
		return firstErr
	}
	if err := os.MkdirAll(b.dir, 0o755); err != nil {
		return err
	}
	var firstErr error
	entries, err := os.ReadDir(b.dir)
	if err == nil {
		for _, ent := range entries {
			if ent.IsDir() {
				continue
			}
			if _, ok := b.files[ent.Name()]; !ok {
				if rerr := os.Remove(filepath.Join(b.dir, ent.Name())); rerr != nil && !os.IsNotExist(rerr) && firstErr == nil {
					firstErr = rerr
				}
			}
		}
	}
	for name, data := range b.files {
		dst := filepath.Join(b.dir, name)
		tmp := dst + ".restore.tmp"
		if err := os.WriteFile(tmp, data, 0o600); err != nil {
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		if err := os.Rename(tmp, dst); err != nil {
			_ = os.Remove(tmp)
			if firstErr == nil {
				firstErr = err
			}
		}
	}
	return firstErr
}

// ValidateConfig runs `xray -test -confdir <confDir>` when ConfDir is configured,
// falling back to `xray -test -config <cfgPath>` for single-file configs, when BinaryPath exists on disk.
func (e *ExternalManager) ValidateConfig(ctx context.Context, cfgPath string) error {
	if e.BinaryPath == "" {
		return nil
	}
	info, err := os.Stat(e.BinaryPath)
	if err != nil || info.IsDir() {
		return nil
	}
	if confDir := e.GetConfDir(); confDir != "" {
		out, err := e.runner()(ctx, e.BinaryPath, "-test", "-confdir", confDir)
		if err != nil {
			return fmt.Errorf("xray -test -confdir %s failed: %w (%s)", confDir, err, strings.TrimSpace(string(out)))
		}
		return nil
	}
	out, err := e.runner()(ctx, e.BinaryPath, "-test", "-config", cfgPath)
	if err != nil {
		return fmt.Errorf("xray -test -config %s failed: %w (%s)", cfgPath, err, strings.TrimSpace(string(out)))
	}
	return nil
}

// EnsureExternalAPIConfig guarantees that an external Xray config (together with any
// sibling JSON files in e.GetConfDir()) exposes both HandlerService and StatsService over gRPC
// on e.APIAddr, along with stats, dokodemo-door API inbound, and routing rule.
// Existing api.tag and extra services (e.g. ReflectionService, LoggerService) are preserved.
func (e *ExternalManager) EnsureExternalAPIConfig(rawCfg []byte) ([]byte, error) {
	mainCfg, _, err := e.EnsureExternalAPIConfigWithOverride(rawCfg)
	return mainCfg, err
}

// EnsureExternalAPIConfigWithOverride works like EnsureExternalAPIConfig and additionally
// returns an atomic override payload for zz-subseek-api.json whenever a sibling JSON file
// sorting lexically after 00-subseek.json defines an incomplete/tag-divergent top-level "api"
// block or defines a top-level "routing" block that would replace 00-subseek.json's routing
// under Xray's conf.Config.Override semantics.
func (e *ExternalManager) EnsureExternalAPIConfigWithOverride(rawCfg []byte) ([]byte, []byte, error) {
	if e == nil || strings.TrimSpace(e.APIAddr) == "" || len(rawCfg) == 0 {
		return rawCfg, nil, nil
	}
	host, portStr, err := net.SplitHostPort(strings.TrimSpace(e.APIAddr))
	if err != nil {
		return rawCfg, nil, fmt.Errorf("invalid xray_api_addr %q: %w", e.APIAddr, err)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 0 || port > 65535 {
		return rawCfg, nil, fmt.Errorf("invalid xray_api_addr port %q", portStr)
	}
	if port == 0 {
		return rawCfg, nil, nil
	}
	if host == "" {
		host = "127.0.0.1"
	}

	var doc map[string]any
	if err := json.Unmarshal(rawCfg, &doc); err != nil {
		return rawCfg, nil, nil
	}

	if err := checkConfDirLateOverrideConflicts(e.GetConfDir()); err != nil {
		return rawCfg, nil, err
	}

	sib := scanConfDirAPI(e.GetConfDir(), port)
	const defaultAPITag = "subseek-api"
	const apiInTag = "subseek-api-in"

	apiDoc, docHasAPI := doc["api"].(map[string]any)
	docAPITag := ""
	if docHasAPI {
		docAPITag, _ = apiDoc["tag"].(string)
		docAPITag = strings.TrimSpace(docAPITag)
	}

	apiTag := defaultAPITag
	if sib.hasLaterAPI && sib.lastLaterAPITag != "" {
		apiTag = sib.lastLaterAPITag
	} else if docAPITag != "" {
		apiTag = docAPITag
	} else if sib.hasAPI && sib.apiTag != "" {
		apiTag = sib.apiTag
	}

	mergedServices := make([]string, 0, 4)
	seenSvc := make(map[string]bool)
	addSvc := func(s string) {
		s = strings.TrimSpace(s)
		if s == "" || seenSvc[s] {
			return
		}
		seenSvc[s] = true
		mergedServices = append(mergedServices, s)
	}
	if docHasAPI {
		if list, ok := apiDoc["services"].([]any); ok {
			for _, item := range list {
				if s, ok := item.(string); ok {
					addSvc(s)
				}
			}
		}
	}
	for _, s := range sib.services {
		addSvc(s)
	}

	requiredServices := []string{"HandlerService", "StatsService"}
	missingRequired := false
	for _, reqSvc := range requiredServices {
		if !seenSvc[reqSvc] {
			missingRequired = true
			addSvc(reqSvc)
		}
	}

	docHasStats := hasStatsBlock(doc)
	docHasInbound, docAPIInTag := findAPIInbound(doc, port, apiInTag, false)
	hasStats := docHasStats || sib.hasStats
	hasInbound := docHasInbound || sib.hasInbound
	effectiveInTag := sib.inboundTag
	if effectiveInTag == "" {
		effectiveInTag = docAPIInTag
	}
	if effectiveInTag == "" {
		effectiveInTag = apiInTag
	}

	// Build declared outbound tags so dangling-API-tag cleanup never rewrites real outbounds.
	declaredOutbounds := make(map[string]bool, len(sib.outboundTags))
	for tag := range sib.outboundTags {
		declaredOutbounds[tag] = true
	}
	if obs, ok := doc["outbounds"].([]any); ok {
		for _, rawOb := range obs {
			if m, ok := rawOb.(map[string]any); ok {
				if tag, _ := m["tag"].(string); strings.TrimSpace(tag) != "" {
					declaredOutbounds[strings.TrimSpace(tag)] = true
				}
			}
		}
	}
	staleAPITags := make(map[string]bool)
	markStale := func(tag string) {
		tag = strings.TrimSpace(tag)
		if tag != "" && tag != apiTag && !declaredOutbounds[tag] {
			staleAPITags[tag] = true
		}
	}
	markStale(docAPITag)
	markStale(defaultAPITag)
	for tag := range sib.allAPITags {
		markStale(tag)
	}

	modified := false
	docTagMismatch := docHasAPI && docAPITag != apiTag
	if !docHasAPI {
		if !sib.hasAPI || missingRequired || sib.needsAPIOverride {
			doc["api"] = map[string]any{
				"tag":      apiTag,
				"services": mergedServices,
			}
			modified = true
		}
	} else {
		if docAPITag != apiTag {
			apiDoc["tag"] = apiTag
			modified = true
		}
		if missingRequired || sib.needsAPIOverride {
			apiDoc["services"] = mergedServices
			modified = true
		}
		doc["api"] = apiDoc
	}

	if !hasStats {
		doc["stats"] = map[string]any{}
		modified = true
	}

	if !hasInbound {
		inbounds, _ := doc["inbounds"].([]any)
		inbounds = append(inbounds, map[string]any{
			"tag":      apiInTag,
			"listen":   host,
			"port":     port,
			"protocol": "dokodemo-door",
			"settings": map[string]any{"address": host},
		})
		doc["inbounds"] = inbounds
		effectiveInTag = apiInTag
		modified = true
	}

	// Rewrite any stale API outboundTag in doc["routing"]["rules"] before rule matching.
	docRouting, _ := doc["routing"].(map[string]any)
	docRules, _ := docRouting["rules"].([]any)
	if len(docRules) > 0 && len(staleAPITags) > 0 {
		rewritten, changed := rewriteStaleAPIRules(docRules, staleAPITags, apiTag)
		if changed {
			docRules = rewritten
			docRouting["rules"] = docRules
			doc["routing"] = docRouting
			modified = true
		}
	}

	docHasRule := rulesHaveAPI(docRules, effectiveInTag, apiTag)
	sibEffectiveRules := sib.allRules
	if len(sibEffectiveRules) > 0 && len(staleAPITags) > 0 {
		sibEffectiveRules, _ = rewriteStaleAPIRules(sibEffectiveRules, staleAPITags, apiTag)
	}
	sibHasRule := rulesHaveAPI(sibEffectiveRules, effectiveInTag, apiTag)
	hasRule := docHasRule || sibHasRule

	if !hasRule {
		if docRouting == nil {
			docRouting = map[string]any{"domainStrategy": "AsIs"}
		}
		docRules = append([]any{map[string]any{
			"type":        "field",
			"inboundTag":  []string{effectiveInTag},
			"outboundTag": apiTag,
		}}, docRules...)
		docRouting["rules"] = docRules
		doc["routing"] = docRouting
		modified = true
	}

	needOverrideFile := sib.needsAPIOverride ||
		sib.hasLaterRouting ||
		(sib.hasLaterAPI && (docTagMismatch || sib.lastLaterAPITag == ""))

	var apiOverride []byte
	if needOverrideFile {
		overrideDoc := map[string]any{
			"api": map[string]any{
				"tag":      apiTag,
				"services": mergedServices,
			},
		}
		if sib.hasLaterRouting {
			overrideDoc["routing"] = buildAuthoritativeRouting(docRouting, sib.laterRoutings, effectiveInTag, apiTag, staleAPITags)
		}
		overrideBytes, merr := json.Marshal(overrideDoc)
		if merr != nil {
			return rawCfg, nil, merr
		}
		apiOverride = overrideBytes
	}

	if !modified {
		return rawCfg, apiOverride, nil
	}
	out, err := json.Marshal(doc)
	if err != nil {
		return rawCfg, nil, err
	}
	return out, apiOverride, nil
}

type confDirAPIState struct {
	hasAPI           bool
	apiTag           string
	allAPITags       map[string]bool
	services         []string
	hasLaterAPI      bool
	lastLaterAPITag  string
	needsAPIOverride bool
	hasLaterRouting  bool
	laterRoutings    []map[string]any
	hasStats         bool
	hasInbound       bool
	inboundTag       string
	outboundTags     map[string]bool
	allRules         []any
}

func hasStatsBlock(doc map[string]any) bool {
	_, ok := doc["stats"].(map[string]any)
	return ok
}

func jsonPortNumber(v any) (int, bool) {
	switch p := v.(type) {
	case float64:
		return int(p), true
	case int:
		return p, true
	case string:
		n, err := strconv.Atoi(strings.TrimSpace(p))
		return n, err == nil
	default:
		return 0, false
	}
}

func findAPIInbound(doc map[string]any, apiPort int, defaultTag string, siblingOnly bool) (bool, string) {
	inbs, _ := doc["inbounds"].([]any)
	for _, rawInb := range inbs {
		m, ok := rawInb.(map[string]any)
		if !ok {
			continue
		}
		tag, _ := m["tag"].(string)
		proto, _ := m["protocol"].(string)
		p, hasPort := jsonPortNumber(m["port"])
		if siblingOnly {
			if hasPort && p == apiPort && strings.EqualFold(strings.TrimSpace(proto), "dokodemo-door") {
				return true, strings.TrimSpace(tag)
			}
			continue
		}
		if defaultTag != "" && tag == defaultTag {
			return true, tag
		}
		if hasPort && p == apiPort && (proto == "" || strings.EqualFold(strings.TrimSpace(proto), "dokodemo-door")) {
			return true, tag
		}
	}
	return false, ""
}

func ruleMatchesAPI(rawRule any, effectiveInTag, apiTag string) bool {
	if effectiveInTag == "" || apiTag == "" {
		return false
	}
	m, ok := rawRule.(map[string]any)
	if !ok {
		return false
	}
	ob, _ := m["outboundTag"].(string)
	if strings.TrimSpace(ob) != apiTag {
		return false
	}
	switch inTags := m["inboundTag"].(type) {
	case []any:
		for _, item := range inTags {
			if t, ok := item.(string); ok && strings.TrimSpace(t) == effectiveInTag {
				return true
			}
		}
	case []string:
		for _, t := range inTags {
			if strings.TrimSpace(t) == effectiveInTag {
				return true
			}
		}
	}
	return false
}

func rulesHaveAPI(rules []any, effectiveInTag, apiTag string) bool {
	for _, rawRule := range rules {
		if ruleMatchesAPI(rawRule, effectiveInTag, apiTag) {
			return true
		}
	}
	return false
}

func cloneRuleMap(rawRule any) (map[string]any, bool) {
	b, err := json.Marshal(rawRule)
	if err != nil {
		return nil, false
	}
	var m map[string]any
	if err := json.Unmarshal(b, &m); err != nil {
		return nil, false
	}
	return m, true
}

func rewriteStaleAPIRules(rules []any, staleAPITags map[string]bool, apiTag string) ([]any, bool) {
	if len(rules) == 0 || len(staleAPITags) == 0 || apiTag == "" {
		return rules, false
	}
	out := make([]any, len(rules))
	changed := false
	for i, rawRule := range rules {
		m, ok := rawRule.(map[string]any)
		if !ok {
			out[i] = rawRule
			continue
		}
		ob, _ := m["outboundTag"].(string)
		if staleAPITags[strings.TrimSpace(ob)] {
			cp, ok := cloneRuleMap(m)
			if ok {
				cp["outboundTag"] = apiTag
				out[i] = cp
				changed = true
				continue
			}
		}
		out[i] = rawRule
	}
	return out, changed
}

func canonicalRuleKey(rawRule any) string {
	b, err := json.Marshal(rawRule)
	if err != nil {
		return ""
	}
	return string(b)
}

func isExactSingleInboundAPIRule(rawRule any, effectiveInTag, apiTag string) bool {
	m, ok := rawRule.(map[string]any)
	if !ok {
		return false
	}
	ob, _ := m["outboundTag"].(string)
	if strings.TrimSpace(ob) != apiTag {
		return false
	}
	var tags []string
	switch inTags := m["inboundTag"].(type) {
	case []any:
		for _, item := range inTags {
			if t, ok := item.(string); ok {
				tags = append(tags, strings.TrimSpace(t))
			}
		}
	case []string:
		for _, t := range inTags {
			tags = append(tags, strings.TrimSpace(t))
		}
	}
	return len(tags) == 1 && tags[0] == effectiveInTag
}

func mergeBalancers(existing, incoming []any) []any {
	order := make([]string, 0, len(existing)+len(incoming))
	byTag := make(map[string]any, len(existing)+len(incoming))
	var anon []any
	add := func(item any) {
		m, ok := item.(map[string]any)
		if !ok {
			anon = append(anon, item)
			return
		}
		tag, _ := m["tag"].(string)
		tag = strings.TrimSpace(tag)
		if tag == "" {
			anon = append(anon, item)
			return
		}
		if _, exists := byTag[tag]; !exists {
			order = append(order, tag)
		}
		byTag[tag] = item
	}
	for _, it := range existing {
		add(it)
	}
	for _, it := range incoming {
		add(it)
	}
	out := make([]any, 0, len(order)+len(anon))
	for _, tag := range order {
		out = append(out, byTag[tag])
	}
	out = append(out, anon...)
	return out
}

func buildAuthoritativeRouting(docRouting map[string]any, laterRoutings []map[string]any, effectiveInTag, apiTag string, staleAPITags map[string]bool) map[string]any {
	merged := make(map[string]any)
	var balancers []any
	copyMeta := func(src map[string]any) {
		for k, v := range src {
			if k == "rules" {
				continue
			}
			if k == "balancers" {
				if arr, ok := v.([]any); ok {
					balancers = mergeBalancers(balancers, arr)
				}
				continue
			}
			if v != nil {
				merged[k] = v
			}
		}
	}
	if docRouting != nil {
		copyMeta(docRouting)
	}
	for _, lr := range laterRoutings {
		copyMeta(lr)
	}
	if len(balancers) > 0 {
		merged["balancers"] = balancers
	}

	topRule := map[string]any{
		"type":        "field",
		"inboundTag":  []string{effectiveInTag},
		"outboundTag": apiTag,
	}
	seen := make(map[string]bool)
	rules := make([]any, 0)
	addRule := func(r any) {
		key := canonicalRuleKey(r)
		if key != "" && seen[key] {
			return
		}
		if key != "" {
			seen[key] = true
		}
		rules = append(rules, r)
	}
	addRule(topRule)

	appendFiltered := func(src []any) {
		if len(src) == 0 {
			return
		}
		rewritten, _ := rewriteStaleAPIRules(src, staleAPITags, apiTag)
		for _, r := range rewritten {
			if isExactSingleInboundAPIRule(r, effectiveInTag, apiTag) {
				continue
			}
			addRule(r)
		}
	}
	if docRouting != nil {
		if docRules, ok := docRouting["rules"].([]any); ok {
			appendFiltered(docRules)
		}
	}
	for _, lr := range laterRoutings {
		if sibRules, ok := lr["rules"].([]any); ok {
			appendFiltered(sibRules)
		}
	}
	merged["rules"] = rules
	return merged
}

// checkConfDirLateOverrideConflicts reports user JSON files sorting lexically after
// zz-subseek-api.json that define top-level "api" or "routing" keys, because Xray's
// confdir Override semantics let them replace the managed subseek-api contract.
func checkConfDirLateOverrideConflicts(confDir string) error {
	if strings.TrimSpace(confDir) == "" {
		return nil
	}
	entries, err := os.ReadDir(confDir)
	if err != nil {
		return nil
	}
	sort.Slice(entries, func(i, j int) bool {
		return entries[i].Name() < entries[j].Name()
	})
	var conflicts []string
	for _, ent := range entries {
		name := ent.Name()
		if ent.IsDir() || !strings.HasSuffix(strings.ToLower(name), ".json") || name <= overrideAPIFileName {
			continue
		}
		data, rerr := os.ReadFile(filepath.Join(confDir, name))
		if rerr != nil {
			continue
		}
		var doc map[string]any
		if json.Unmarshal(data, &doc) != nil {
			continue
		}
		var keys []string
		if _, ok := doc["api"]; ok {
			keys = append(keys, "api")
		}
		if _, ok := doc["routing"]; ok {
			keys = append(keys, "routing")
		}
		if len(keys) > 0 {
			conflicts = append(conflicts, fmt.Sprintf("%s (overrides %s)", name, strings.Join(keys, "/")))
		}
	}
	if len(conflicts) > 0 {
		return fmt.Errorf("confdir override conflict: file(s) sorting lexically after %s override subseek-api contract: %s; rename them to sort before %s",
			overrideAPIFileName, strings.Join(conflicts, ", "), overrideAPIFileName)
	}
	return nil
}

func scanConfDirAPI(confDir string, apiPort int) confDirAPIState {
	st := confDirAPIState{
		allAPITags:   make(map[string]bool),
		outboundTags: make(map[string]bool),
	}
	if strings.TrimSpace(confDir) == "" {
		return st
	}
	entries, err := os.ReadDir(confDir)
	if err != nil {
		return st
	}
	sort.Slice(entries, func(i, j int) bool {
		return entries[i].Name() < entries[j].Name()
	})
	seenSvc := make(map[string]bool)
	for _, ent := range entries {
		name := ent.Name()
		if ent.IsDir() || name == mainConfigFileName || name == overrideAPIFileName || !strings.HasSuffix(strings.ToLower(name), ".json") {
			continue
		}
		data, err := os.ReadFile(filepath.Join(confDir, name))
		if err != nil {
			continue
		}
		var doc map[string]any
		if json.Unmarshal(data, &doc) != nil {
			continue
		}
		if apiObj, ok := doc["api"].(map[string]any); ok {
			st.hasAPI = true
			curTag := ""
			if t, _ := apiObj["tag"].(string); strings.TrimSpace(t) != "" {
				curTag = strings.TrimSpace(t)
				st.allAPITags[curTag] = true
				if st.apiTag == "" {
					st.apiTag = curTag
				}
			}
			fileSvc := make(map[string]bool)
			if list, ok := apiObj["services"].([]any); ok {
				for _, item := range list {
					if s, ok := item.(string); ok {
						s = strings.TrimSpace(s)
						if s != "" {
							fileSvc[s] = true
							if !seenSvc[s] {
								seenSvc[s] = true
								st.services = append(st.services, s)
							}
						}
					}
				}
			}
			// entries are sorted lexically; track the last overriding file after 00-subseek.json.
			if name > mainConfigFileName {
				st.hasLaterAPI = true
				st.lastLaterAPITag = curTag
				st.needsAPIOverride = !fileSvc["HandlerService"] || !fileSvc["StatsService"]
			}
		}
		if hasStatsBlock(doc) {
			st.hasStats = true
		}
		if found, tag := findAPIInbound(doc, apiPort, "", true); found {
			st.hasInbound = true
			if st.inboundTag == "" {
				st.inboundTag = tag
			}
		}
		if obs, ok := doc["outbounds"].([]any); ok {
			for _, rawOb := range obs {
				if m, ok := rawOb.(map[string]any); ok {
					if tag, _ := m["tag"].(string); strings.TrimSpace(tag) != "" {
						st.outboundTags[strings.TrimSpace(tag)] = true
					}
				}
			}
		}
		if routing, ok := doc["routing"].(map[string]any); ok {
			if name > mainConfigFileName {
				st.hasLaterRouting = true
				st.laterRoutings = append(st.laterRoutings, routing)
			}
			if rules, ok := routing["rules"].([]any); ok {
				st.allRules = append(st.allRules, rules...)
			}
		}
	}
	return st
}

func writeFileAtomic(dst string, data []byte) error {
	tmp := dst + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	if err := os.Rename(tmp, dst); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}

// WriteConfigAtomic writes rawJSON into confdir/00-subseek.json atomically.
func (e *ExternalManager) WriteConfigAtomic(rawJSON []byte) (string, error) {
	confDir := e.GetConfDir()
	if confDir == "" {
		return "", fmt.Errorf("external xray confdir is empty")
	}
	if err := os.MkdirAll(confDir, 0o755); err != nil {
		return "", err
	}
	dst := filepath.Join(confDir, mainConfigFileName)
	if err := writeFileAtomic(dst, rawJSON); err != nil {
		return "", err
	}
	return dst, nil
}

// WriteConfigFilesAtomic atomically writes 00-subseek.json and either atomically
// writes zz-subseek-api.json (when apiOverride is non-empty) or removes any stale
// zz-subseek-api.json left over from earlier overrides.
func (e *ExternalManager) WriteConfigFilesAtomic(rawJSON, apiOverride []byte) (string, error) {
	confDir := e.GetConfDir()
	dst, err := e.WriteConfigAtomic(rawJSON)
	if err != nil {
		return "", err
	}
	overrideDst := filepath.Join(confDir, overrideAPIFileName)
	if len(apiOverride) > 0 {
		if err := writeFileAtomic(overrideDst, apiOverride); err != nil {
			return "", err
		}
		return dst, nil
	}
	if err := os.Remove(overrideDst); err != nil && !os.IsNotExist(err) {
		return "", err
	}
	return dst, nil
}

func (e *ExternalManager) dialGRPC() (*grpc.ClientConn, error) {
	return grpc.NewClient(e.APIAddr, grpc.WithTransportCredentials(insecure.NewCredentials()))
}

// ListInbounds queries HandlerService.ListInbounds and fetches users per inbound.
func (e *ExternalManager) ListInbounds(ctx context.Context, includeUsers bool) ([]wproto.ScannedInbound, error) {
	conn, err := e.dialGRPC()
	if err != nil {
		return nil, err
	}
	defer conn.Close()

	hc := proxymancmd.NewHandlerServiceClient(conn)
	resp, err := hc.ListInbounds(ctx, &proxymancmd.ListInboundsRequest{})
	if err != nil {
		return nil, err
	}
	out := make([]wproto.ScannedInbound, 0, len(resp.Inbounds))
	for _, inb := range resp.Inbounds {
		item := wproto.ScannedInbound{Tag: inb.Tag}
		if inb.ProxySettings != nil {
			item.Protocol = inb.ProxySettings.Type
		}
		if includeUsers {
			if ur, err := hc.GetInboundUsers(ctx, &proxymancmd.GetInboundUserRequest{Tag: inb.Tag}); err == nil {
			for _, u := range ur.Users {
				item.Users = append(item.Users, wproto.ScannedUser{Email: u.Email, Level: u.Level})
			}
		}
		}
		out = append(out, item)
	}
	return out, nil
}

func isUserAlreadyExistsErr(err error) bool {
	if err == nil {
		return false
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "already exists")
}

func isNeedFullSyncExternalErr(err error) bool {
	if err == nil {
		return false
	}
	switch status.Code(err) {
	case codes.Unimplemented, codes.Unavailable, codes.FailedPrecondition:
		return true
	}
	msg := strings.ToLower(err.Error())
	for _, pat := range []string{
		"handler not found",
		"inbound not found",
		"not found: handler",
		"unsupported",
		"does not implement",
		"usermanager",
		"user manager",
		"unknown service",
		"refusing to remove the last user",
		"remove the last user",
		"at least one user",
	} {
		if strings.Contains(msg, pat) {
			return true
		}
	}
	return false
}

func wrapExternalFullSyncErr(err error) error {
	if err == nil {
		return nil
	}
	if isNeedFullSyncExternalErr(err) {
		return fmt.Errorf("%w: %v", ErrNeedFullSync, err)
	}
	return err
}

// AddUser calls HandlerService.AlterInbound with AddUserOperation.
// If the email already exists on the inbound, it removes and re-adds idempotently.
// Unavailable/unsupported/missing-handler errors are wrapped with ErrNeedFullSync.
func (e *ExternalManager) AddUser(ctx context.Context, cred wproto.UserCredential) error {
	acct, err := buildUserAccount(cred)
	if err != nil {
		return err
	}
	conn, err := e.dialGRPC()
	if err != nil {
		return fmt.Errorf("%w: %v", ErrNeedFullSync, err)
	}
	defer conn.Close()

	tag := cred.EffectiveTag()
	hc := proxymancmd.NewHandlerServiceClient(conn)
	req := &proxymancmd.AlterInboundRequest{
		Tag: tag,
		Operation: xserial.ToTypedMessage(&proxymancmd.AddUserOperation{
			User: &xprot.User{
				Level:   cred.Level,
				Email:   cred.Email,
				Account: acct,
			},
		}),
	}
	_, err = hc.AlterInbound(ctx, req)
	if err != nil && isUserAlreadyExistsErr(err) {
		if rmErr := e.RemoveUser(ctx, tag, cred.Email); rmErr != nil {
			return rmErr
		}
		_, err = hc.AlterInbound(ctx, req)
		if err != nil {
			return fmt.Errorf("%w: re-add user after remove failed: %v", ErrNeedFullSync, err)
		}
	}
	return wrapExternalFullSyncErr(err)
}

// RemoveUser calls HandlerService.AlterInbound with RemoveUserOperation.
// Missing user emails are treated as idempotent success; missing handlers or
// unsupported/unavailable RPC errors are wrapped with ErrNeedFullSync.
func (e *ExternalManager) RemoveUser(ctx context.Context, tag, email string) error {
	conn, err := e.dialGRPC()
	if err != nil {
		return fmt.Errorf("%w: %v", ErrNeedFullSync, err)
	}
	defer conn.Close()

	hc := proxymancmd.NewHandlerServiceClient(conn)
	_, err = hc.AlterInbound(ctx, &proxymancmd.AlterInboundRequest{
		Tag:       tag,
		Operation: xserial.ToTypedMessage(&proxymancmd.RemoveUserOperation{Email: email}),
	})
	if err == nil || isUserNotFoundErr(err) {
		return nil
	}
	return wrapExternalFullSyncErr(err)
}

func (e *ExternalManager) queryTrafficStats(ctx context.Context, pattern string, reset bool) (map[string][2]int64, error) {
	conn, err := e.dialGRPC()
	if err != nil {
		return nil, err
	}
	defer conn.Close()

	sc := statscmd.NewStatsServiceClient(conn)
	resp, err := sc.QueryStats(ctx, &statscmd.QueryStatsRequest{
		Pattern: pattern,
		Reset_:  reset,
	})
	if err != nil {
		return nil, err
	}
	result := make(map[string][2]int64)
	for _, s := range resp.Stat {
		parts := strings.Split(s.Name, ">>>")
		if len(parts) != 4 || parts[2] != "traffic" {
			continue
		}
		cur := result[parts[1]]
		if parts[3] == "uplink" {
			cur[0] = s.Value
		} else if parts[3] == "downlink" {
			cur[1] = s.Value
		}
		result[parts[1]] = cur
	}
	return result, nil
}

// QueryUserStats calls StatsService.QueryStats and returns uplink/downlink totals by raw email key.
func (e *ExternalManager) QueryUserStats(ctx context.Context, reset bool) (map[string][2]int64, error) {
	return e.queryTrafficStats(ctx, "user>>>", reset)
}

// QueryInboundStats calls StatsService.QueryStats for inbound>>> counters.
func (e *ExternalManager) QueryInboundStats(ctx context.Context, reset bool) (map[string][2]int64, error) {
	return e.queryTrafficStats(ctx, "inbound>>>", reset)
}

// QueryOutboundStats calls StatsService.QueryStats for outbound>>> counters.
func (e *ExternalManager) QueryOutboundStats(ctx context.Context, reset bool) (map[string][2]int64, error) {
	return e.queryTrafficStats(ctx, "outbound>>>", reset)
}

// QueryOnlineIPs calls StatsService.GetAllOnlineUsers and GetStatsOnlineIpList,
// returning online client IPs keyed by user email (including composite keys).
// Gracefully returns nil when the external core does not support online IP RPCs.
func (e *ExternalManager) QueryOnlineIPs(ctx context.Context) (map[string][]string, error) {
	conn, err := e.dialGRPC()
	if err != nil {
		return nil, err
	}
	defer conn.Close()

	sc := statscmd.NewStatsServiceClient(conn)
	usersResp, err := sc.GetAllOnlineUsers(ctx, &statscmd.GetAllOnlineUsersRequest{})
	if err != nil {
		if code := status.Code(err); code == codes.Unimplemented || code == codes.NotFound {
			return nil, nil
		}
		return nil, err
	}
	if len(usersResp.Users) == 0 {
		return nil, nil
	}

	online := make(map[string][]string, len(usersResp.Users))
	for _, rawName := range usersResp.Users {
		statName := rawName
		email := rawName
		if strings.HasPrefix(rawName, "user>>>") {
			email = strings.TrimSuffix(strings.TrimPrefix(rawName, "user>>>"), ">>>online")
		} else {
			statName = "user>>>" + rawName + ">>>online"
		}
		ipResp, ierr := sc.GetStatsOnlineIpList(ctx, &statscmd.GetStatsRequest{Name: statName})
		if ierr != nil {
			if code := status.Code(ierr); code == codes.Unimplemented || code == codes.NotFound {
				continue
			}
			return online, ierr
		}
		if len(ipResp.Ips) == 0 {
			continue
		}
		ips := make([]string, 0, len(ipResp.Ips))
		for ip := range ipResp.Ips {
			ips = append(ips, ip)
		}
		online[email] = ips
	}
	return online, nil
}
