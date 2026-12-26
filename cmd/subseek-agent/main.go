package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log"
	"os"
	"os/signal"
	"sort"
	"strconv"
	"sync"
	"syscall"
	"time"

	"github.com/AoiTrace/subseek-agent/internal/config"
	"github.com/AoiTrace/subseek-agent/internal/control"
	"github.com/AoiTrace/subseek-agent/internal/forward"
	"github.com/AoiTrace/subseek-agent/internal/limiter"
	"github.com/AoiTrace/subseek-agent/internal/linktest"
	"github.com/AoiTrace/subseek-agent/internal/netcheck"
	"github.com/AoiTrace/subseek-agent/internal/nginx"
	"github.com/AoiTrace/subseek-agent/internal/ops"
	"github.com/AoiTrace/subseek-agent/internal/probe"
	"github.com/AoiTrace/subseek-agent/internal/protocol"
	"github.com/AoiTrace/subseek-agent/internal/tunnel"
	"github.com/AoiTrace/subseek-agent/internal/xray"
)

// Version is injected at build time via -ldflags "-X main.Version=...".
var Version = "0.1.0"

type agentRuntime struct {
	mu          sync.Mutex
	sampleMu    sync.Mutex
	windowStart time.Time

	carryOverReport *protocol.StatsReportPayload

	cfg         *config.Config
	registry    *limiter.Registry
	xrayCtrl    *xray.Controller
	embBaseline *xray.ExternalStatsBaseline
	extBaseline *xray.ExternalStatsBaseline
	extSeeded   bool
	nginxDep    *nginx.Deployer
	fwdMgr     *forward.Manager
	tunnelMgr  *tunnel.Manager
	linkSvc    *linktest.Service
	netChecker *netcheck.Checker
	prober     *probe.Prober
	collector  *probe.Collector
	opsExec    *ops.Executor
	logBuf     *ops.LogBuffer
	client     *control.Client
}

func newAgentRuntime(cfg *config.Config) *agentRuntime {
	reg := limiter.NewRegistry()
	ext := xray.NewExternalManager(cfg.XrayServiceName, cfg.XrayBinary, cfg.XrayConfDir, cfg.XrayAPIAddr)
	xrayCtrl := xray.NewController(cfg.XrayMode, reg, ext, cfg.GeoDataDir, cfg.GeoIPURL, cfg.GeoSiteURL)
	// Legacy StatsBaselinePath is read only for one-time migration into the unified checkpoint.
	extBaseline, berr := xray.NewExternalStatsBaseline(cfg.StatsBaselinePath)
	if berr != nil {
		log.Printf("subseek-agent: load legacy external stats baseline failed: %v", berr)
		extBaseline, _ = xray.NewExternalStatsBaseline("")
	}
	embBaseline, _ := xray.NewExternalStatsBaseline("")
	nginxDep := nginx.NewDeployer(cfg.NginxConfDir, cfg.NginxCertDir, cfg.NginxBin)
	fwdMgr := forward.NewManager(cfg.ForwardEngine)
	tunnelMgr := tunnel.NewManager()
	linkSvc := linktest.NewService()
	netChecker := netcheck.NewChecker()
	prober := probe.NewProber()
	collector := probe.NewCollector()
	opsExec := &ops.Executor{
		Version:         Version,
		Role:            cfg.Role,
		XrayServiceName: cfg.XrayServiceName,
		XrayBinaryPath:  cfg.XrayBinary,
		GeoDataDir:      cfg.GeoDataDir,
		GeoIPURL:        cfg.GeoIPURL,
		GeoSiteURL:      cfg.GeoSiteURL,
		NginxBin:        cfg.NginxBin,
		XrayCtrl:        xrayCtrl,
	}
	rt := &agentRuntime{
		windowStart: time.Now().UTC(),
		cfg:         cfg,
		registry:    reg,
		xrayCtrl:    xrayCtrl,
		embBaseline: embBaseline,
		extBaseline: extBaseline,
		nginxDep:    nginxDep,
		fwdMgr:      fwdMgr,
		tunnelMgr:   tunnelMgr,
		linkSvc:     linkSvc,
		netChecker:  netChecker,
		prober:      prober,
		collector:   collector,
		opsExec:     opsExec,
		logBuf:      ops.NewLogBuffer(ops.DefaultLogBufferCapacity),
	}
	xrayCtrl.SetBeforeRuntimeStop(rt.drainBeforeRuntimeStop)
	return rt
}

func (a *agentRuntime) drainBeforeRuntimeStop() {
	if a.client != nil {
		_ = a.collectAndEnqueueStatsMode(a.client, true)
	}
}

func (a *agentRuntime) serverID() int64 {
	if a.client != nil {
		return a.client.ServerID()
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.cfg.ServerID
}

func (a *agentRuntime) role() string {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.cfg.Role
}

func (a *agentRuntime) xrayVersion(ctx context.Context) string {
	return a.xrayCtrl.RuntimeVersion(ctx)
}

func (a *agentRuntime) applyDynamicAck(ctx context.Context, info control.RegisterAckInfo) {
	a.mu.Lock()
	if info.ServerID > 0 {
		a.cfg.ServerID = info.ServerID
	}
	if info.Role != "" {
		a.cfg.Role = info.Role
	}
	effectiveRole := a.cfg.Role
	disableXray := info.XrayMode == xray.ModeDisabled || !protocol.AllowsXray(effectiveRole)
	disableForward := !protocol.AllowsForward(effectiveRole)
	targetXrayMode := ""
	if disableXray {
		targetXrayMode = xray.ModeDisabled
		a.cfg.XrayMode = xray.ModeDisabled
	} else if info.XrayMode == xray.ModeEmbedded || info.XrayMode == xray.ModeExternal {
		targetXrayMode = info.XrayMode
		a.cfg.XrayMode = info.XrayMode
	}
	a.mu.Unlock()

	if info.Role != "" && a.opsExec != nil {
		a.opsExec.SetRole(info.Role)
	}

	if disableForward {
		fwdHadActive := a.fwdMgr.ActiveEngine() != ""
		if err := a.fwdMgr.Disable(); err != nil {
			log.Printf("subseek-agent: disable forward failed: %v", err)
		}
		if err := a.tunnelMgr.Disable(); err != nil {
			log.Printf("subseek-agent: disable tunnel failed: %v", err)
		}
		if fwdHadActive && a.client != nil {
			_ = a.collectAndEnqueueStatsWithClient(a.client)
		}
	}

	if targetXrayMode != "" {
		changed, err := a.xrayCtrl.ConvergeMode(ctx, targetXrayMode)
		if err != nil {
			log.Printf("subseek-agent: converge xray mode %s failed: %v", targetXrayMode, err)
		}
		if (changed || (disableXray && err == nil)) && a.client != nil {
			a.client.SetConfigVersion(0)
		}
	}
}

func (a *agentRuntime) retryPendingDemotionCleanup(ctx context.Context) {
	a.mu.Lock()
	role := a.cfg.Role
	cfgXrayMode := a.cfg.XrayMode
	a.mu.Unlock()

	if !protocol.AllowsForward(role) && a.fwdMgr.ActiveEngine() != "" {
		if err := a.fwdMgr.Disable(); err != nil {
			log.Printf("subseek-agent: retry disable forward failed: %v", err)
		}
	}
	if (cfgXrayMode == xray.ModeDisabled || !protocol.AllowsXray(role)) && a.xrayCtrl.Mode() != xray.ModeDisabled {
		retryCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
		changed, err := a.xrayCtrl.ConvergeMode(retryCtx, xray.ModeDisabled)
		cancel()
		if err != nil {
			log.Printf("subseek-agent: retry disable xray failed: %v", err)
		} else if changed && a.client != nil {
			a.client.SetConfigVersion(0)
		}
	}
}

func (a *agentRuntime) handleCommand(ctx context.Context, env protocol.Envelope) (*protocol.Envelope, error) {
	reply := func(msgType string, payload any) (*protocol.Envelope, error) {
		id, _ := protocol.GenerateNonce()
		out, err := protocol.NewEnvelope(id, msgType, a.serverID(), 0, env.ID, payload)
		if err != nil {
			return nil, err
		}
		return &out, nil
	}

	switch env.Type {
	case protocol.TypeXrayModeSwitch:
		if err := config.CheckRoleGuard(a.role(), env.Type); err != nil {
			return reply(protocol.TypeXrayModeSwitchResult, protocol.XrayModeSwitchResultPayload{
				OK:         false,
				ActiveMode: a.xrayCtrl.Mode(),
				Error:      err.Error(),
			})
		}
		req, err := protocol.DecodePayload[protocol.XrayModeSwitchPayload](env)
		if err != nil {
			return reply(protocol.TypeXrayModeSwitchResult, protocol.XrayModeSwitchResultPayload{OK: false, Error: err.Error()})
		}
		res := a.xrayCtrl.SwitchMode(ctx, req)
		if res.OK && res.NeedFullSync && a.client != nil {
			a.client.SetConfigVersion(0)
		}
		return reply(protocol.TypeXrayModeSwitchResult, res)

	case protocol.TypeXrayConfigSync:
		if err := config.CheckRoleGuard(a.role(), env.Type); err != nil {
			return reply(protocol.TypeXrayConfigSyncResult, protocol.XrayConfigSyncResultPayload{OK: false, Error: err.Error()})
		}
		req, err := protocol.DecodePayload[protocol.XrayConfigSyncPayload](env)
		if err != nil {
			return reply(protocol.TypeXrayConfigSyncResult, protocol.XrayConfigSyncResultPayload{OK: false, Error: err.Error()})
		}
		res := a.xrayCtrl.SyncConfig(ctx, req)
		if res.OK && res.Version > 0 && a.client != nil {
			a.client.SetConfigVersion(res.Version)
		}
		return reply(protocol.TypeXrayConfigSyncResult, res)

	case protocol.TypeXrayInboundsScan:
		if err := config.CheckRoleGuard(a.role(), env.Type); err != nil {
			return reply(protocol.TypeXrayInboundsScanRes, protocol.XrayInboundsScanResultPayload{OK: false, Error: err.Error()})
		}
		req, err := protocol.DecodePayload[protocol.XrayInboundsScanPayload](env)
		if err != nil {
			return reply(protocol.TypeXrayInboundsScanRes, protocol.XrayInboundsScanResultPayload{OK: false, Error: err.Error()})
		}
		return reply(protocol.TypeXrayInboundsScanRes, a.xrayCtrl.ScanInbounds(ctx, req))

	case protocol.TypeRateLimitPush:
		if err := config.CheckRoleGuard(a.role(), env.Type); err != nil {
			return reply(protocol.TypeRateLimitAck, protocol.RateLimitAckPayload{OK: false, Error: err.Error()})
		}
		req, err := protocol.DecodePayload[protocol.RateLimitPushPayload](env)
		if err != nil {
			return reply(protocol.TypeRateLimitAck, protocol.RateLimitAckPayload{OK: false, Error: err.Error()})
		}
		applied, accepted := a.registry.ApplyPoliciesVersioned(req.Version, req.ReplaceAll, req.EffectiveUsers(), req.EffectiveRemove())
		if !accepted {
			curVer := a.registry.LastAppliedVersion()
			log.Printf("subseek-agent: ignored stale ratelimit.push v%d < current v%d", req.Version, curVer)
			return reply(protocol.TypeRateLimitAck, protocol.RateLimitAckPayload{OK: true, Version: curVer, Applied: 0})
		}
		return reply(protocol.TypeRateLimitAck, protocol.RateLimitAckPayload{OK: true, Version: req.Version, Applied: applied})

	case protocol.TypeRealityProbe:
		if err := config.CheckRoleGuard(a.role(), env.Type); err != nil {
			return reply(protocol.TypeRealityProbeResult, protocol.RealityProbeResultPayload{Error: err.Error()})
		}
		req, err := protocol.DecodePayload[protocol.RealityProbePayload](env)
		if err != nil {
			return reply(protocol.TypeRealityProbeResult, protocol.RealityProbeResultPayload{Error: err.Error()})
		}
		res := a.prober.ProbeAll(ctx, req, protocol.MaxProbeConcurrency(a.role()))
		return reply(protocol.TypeRealityProbeResult, res)

	case protocol.TypeNginxDeploy:
		if err := config.CheckRoleGuard(a.role(), env.Type); err != nil {
			return reply(protocol.TypeNginxDeployResult, protocol.NginxDeployResultPayload{OK: false, Error: err.Error()})
		}
		req, err := protocol.DecodePayload[protocol.NginxDeployPayload](env)
		if err != nil {
			return reply(protocol.TypeNginxDeployResult, protocol.NginxDeployResultPayload{OK: false, Error: err.Error()})
		}
		return reply(protocol.TypeNginxDeployResult, a.nginxDep.Deploy(ctx, req))

	case protocol.TypeForwardSync:
		if err := config.CheckRoleGuard(a.role(), env.Type); err != nil {
			return reply(protocol.TypeForwardSyncResult, protocol.ForwardStatusPayload{OK: false, Error: err.Error()})
		}
		req, err := protocol.DecodePayload[protocol.ForwardSyncPayload](env)
		if err != nil {
			return reply(protocol.TypeForwardSyncResult, protocol.ForwardStatusPayload{OK: false, Error: err.Error()})
		}
		return reply(protocol.TypeForwardSyncResult, a.fwdMgr.Sync(ctx, req))

	case protocol.TypeTunnelSync:
		if err := config.CheckRoleGuard(a.role(), env.Type); err != nil {
			return reply(protocol.TypeTunnelSyncResult, protocol.TunnelSyncResultPayload{OK: false, ActiveServers: []string{}, ConnectedClients: []string{}, Error: err.Error()})
		}
		req, err := protocol.DecodePayload[protocol.TunnelSyncPayload](env)
		if err != nil {
			return reply(protocol.TypeTunnelSyncResult, protocol.TunnelSyncResultPayload{OK: false, ActiveServers: []string{}, ConnectedClients: []string{}, Error: err.Error()})
		}
		return reply(protocol.TypeTunnelSyncResult, a.tunnelMgr.Sync(ctx, req))

	case protocol.TypeForwardHopProbe:
		if err := config.CheckRoleGuard(a.role(), env.Type); err != nil {
			return reply(protocol.TypeForwardHopProbeRes, protocol.ForwardHopProbeResultPayload{})
		}
		req, err := protocol.DecodePayload[protocol.ForwardHopProbePayload](env)
		if err != nil {
			return reply(protocol.TypeForwardHopProbeRes, protocol.ForwardHopProbeResultPayload{})
		}
		return reply(protocol.TypeForwardHopProbeRes, linktest.ProbeHops(ctx, req))

	case protocol.TypeForwardIperf3:
		if err := config.CheckRoleGuard(a.role(), env.Type); err != nil {
			return reply(protocol.TypeForwardIperf3Result, protocol.ForwardIperf3ResultPayload{OK: false, Error: err.Error()})
		}
		req, err := protocol.DecodePayload[protocol.ForwardIperf3Payload](env)
		if err != nil {
			return reply(protocol.TypeForwardIperf3Result, protocol.ForwardIperf3ResultPayload{OK: false, Error: err.Error()})
		}
		return reply(protocol.TypeForwardIperf3Result, a.linkSvc.Handle(ctx, req))

	case protocol.TypeProbeNetcheck:
		if err := config.CheckRoleGuard(a.role(), env.Type); err != nil {
			return reply(protocol.TypeProbeNetcheckResult, protocol.ProbeNetcheckResultPayload{Error: err.Error()})
		}
		req, err := protocol.DecodePayload[protocol.ProbeNetcheckPayload](env)
		if err != nil {
			return reply(protocol.TypeProbeNetcheckResult, protocol.ProbeNetcheckResultPayload{Error: err.Error()})
		}
		return reply(protocol.TypeProbeNetcheckResult, a.netChecker.Run(ctx, req))

	case protocol.TypeAgentLogs:
		if err := config.CheckRoleGuard(a.role(), env.Type); err != nil {
			return reply(protocol.TypeAgentLogsResult, protocol.AgentLogsResultPayload{OK: false, Lines: []protocol.AgentLogEntry{}, Error: err.Error()})
		}
		req, err := protocol.DecodePayload[protocol.AgentLogsPayload](env)
		if err != nil {
			return reply(protocol.TypeAgentLogsResult, protocol.AgentLogsResultPayload{OK: false, Lines: []protocol.AgentLogEntry{}, Error: err.Error()})
		}
		if a.cfg.LogFile != "" {
			if res, ferr := ops.ReadLogFileTail(a.cfg.LogFile, req); ferr == nil {
				return reply(protocol.TypeAgentLogsResult, res)
			}
		}
		return reply(protocol.TypeAgentLogsResult, a.logBuf.Query(req))

	case protocol.TypeOpsExec:
		req, err := protocol.DecodePayload[protocol.OpsExecPayload](env)
		if err != nil {
			return reply(protocol.TypeOpsStream, protocol.OpsStreamPayload{Seq: 1, Stream: "status", Done: true, ExitCode: 1, Error: err.Error()})
		}
		a.opsExec.Execute(ctx, req, func(chunk protocol.OpsStreamPayload) {
			if a.client == nil {
				return
			}
			id, _ := protocol.GenerateNonce()
			if streamEnv, serr := protocol.NewEnvelope(id, protocol.TypeOpsStream, a.serverID(), 0, env.ID, chunk); serr == nil {
				_ = a.client.Send(ctx, streamEnv)
			}
		})
		return nil, nil

	default:
		return nil, fmt.Errorf("unknown command type %q", env.Type)
	}
}

func (a *agentRuntime) capabilities() []string {
	role := a.role()
	caps := []string{
		"stats",
		"linktest.hop_probe",
		"probe",
		"probe.netcheck",
		"ops.whitelist",
		"agent.logs",
	}
	if config.CheckRoleGuard(role, protocol.TypeForwardSync) == nil {
		caps = append(caps, "forward", "forward.uoa", "forward.proxy_protocol", "forward.toa")
	}
	if config.CheckRoleGuard(role, protocol.TypeTunnelSync) == nil {
		caps = append(caps, "tunnel")
	}
	if config.CheckRoleGuard(role, protocol.TypeForwardIperf3) == nil {
		caps = append(caps, "linktest.iperf3")
	}
	if protocol.AllowsNginx(role) {
		caps = append(caps, "nginx.deploy")
	}
	if protocol.AllowsXray(role) {
		caps = append(caps, "xray.embedded", "xray.external", "xray.switch", "ratelimit.vision")
	}
	return caps
}

type sampledStats struct {
	report *protocol.StatsReportPayload

	winStart     int64
	winEnd       int64
	rawRegUsers  []protocol.UserTrafficDelta
	rawForward   []protocol.ForwardTrafficDelta
	rawNIC       protocol.NICDelta
	xrayUsers    map[string][2]int64
	xrayOnline   map[string][]string
	xrayInbounds []protocol.InboundTrafficDelta

	embReadOK           bool
	embNextBase         xray.CounterBaseline
	extReadOK           bool
	extNextBase         xray.CounterBaseline
	extChanged          bool
	extPersistedChanged bool
}

func (a *agentRuntime) seedExternalBaselineFromClient(cli *control.Client) {
	if cli == nil {
		return
	}
	a.mu.Lock()
	if a.extSeeded {
		a.mu.Unlock()
		return
	}
	a.extSeeded = true
	a.mu.Unlock()

	if raw := cli.ExternalBaseline(); len(raw) > 0 {
		if err := a.extBaseline.LoadJSON(raw); err != nil {
			log.Printf("subseek-agent: load unified checkpoint external baseline failed: %v", err)
		}
	}
}

func mergeInboundTrafficDeltas(dst, src []protocol.InboundTrafficDelta) []protocol.InboundTrafficDelta {
	if len(src) == 0 {
		return dst
	}
	idx := make(map[string]int, len(dst))
	for i, d := range dst {
		idx[d.Tag] = i
	}
	for _, s := range src {
		if s.UpBytes == 0 && s.DownBytes == 0 {
			continue
		}
		if i, ok := idx[s.Tag]; ok {
			dst[i].UpBytes += s.UpBytes
			dst[i].DownBytes += s.DownBytes
			continue
		}
		idx[s.Tag] = len(dst)
		dst = append(dst, s)
	}
	return dst
}

type forwardDeltaKey struct {
	ruleID        string
	revision      int64
	chainID       string
	hopIndex      int
	userPackageID int64
}

func makeForwardDeltaKey(d protocol.ForwardTrafficDelta) forwardDeltaKey {
	return forwardDeltaKey{
		ruleID:        d.RuleID,
		revision:      d.Revision,
		chainID:       d.ChainID,
		hopIndex:      d.HopIndex,
		userPackageID: d.UserPackageID,
	}
}

func mergeForwardTrafficDeltasFIFO(dst, src []protocol.ForwardTrafficDelta, resetActiveConns bool) []protocol.ForwardTrafficDelta {
	if len(src) == 0 {
		return dst
	}
	out := make([]protocol.ForwardTrafficDelta, 0, len(dst)+len(src))
	idx := make(map[forwardDeltaKey]int, len(dst)+len(src))
	add := func(d protocol.ForwardTrafficDelta, preferIncomingConns bool) {
		if d.UpBytes == 0 && d.DownBytes == 0 && len(d.ClientIPs) == 0 {
			return
		}
		if resetActiveConns {
			d.ActiveConns = 0
		}
		k := makeForwardDeltaKey(d)
		if i, ok := idx[k]; ok {
			out[i].UpBytes += d.UpBytes
			out[i].DownBytes += d.DownBytes
			if resetActiveConns {
				out[i].ActiveConns = 0
			} else if preferIncomingConns {
				out[i].ActiveConns = d.ActiveConns
			}
			out[i].ClientIPs = mergeUniqueStrings(out[i].ClientIPs, d.ClientIPs)
			return
		}
		if len(d.ClientIPs) > 0 {
			d.ClientIPs = append([]string(nil), d.ClientIPs...)
		}
		idx[k] = len(out)
		out = append(out, d)
	}
	for _, d := range dst {
		add(d, false)
	}
	for _, d := range src {
		add(d, true)
	}
	return out
}

func mergeAdditiveUserDeltas(dst, src []protocol.UserTrafficDelta) []protocol.UserTrafficDelta {
	if len(src) == 0 {
		return dst
	}
	out := make([]protocol.UserTrafficDelta, 0, len(dst)+len(src))
	idx := make(map[userInboundKey]int, len(dst)+len(src))
	add := func(d protocol.UserTrafficDelta, preferIncomingMeta bool) {
		tag, baseEmail := limiter.SplitCompositeEmail(d.Email)
		if d.InboundTag != "" {
			tag = d.InboundTag
		}
		if baseEmail == "" {
			return
		}
		if d.UpBytes == 0 && d.DownBytes == 0 && d.PeakUpBPS == 0 && d.PeakDownBPS == 0 &&
			d.ActiveConns == 0 && len(d.OnlineIPs) == 0 && len(d.OnlineIPDetails) == 0 {
			return
		}
		d.Email = baseEmail
		d.InboundTag = tag
		key := userInboundKey{email: baseEmail, inboundTag: tag}
		if i, ok := idx[key]; ok {
			out[i].UpBytes += d.UpBytes
			out[i].DownBytes += d.DownBytes
			if d.PeakUpBPS > out[i].PeakUpBPS {
				out[i].PeakUpBPS = d.PeakUpBPS
			}
			if d.PeakDownBPS > out[i].PeakDownBPS {
				out[i].PeakDownBPS = d.PeakDownBPS
			}
			if preferIncomingMeta {
				out[i].ActiveConns = d.ActiveConns
				if len(d.OnlineIPs) > 0 {
					out[i].OnlineIPs = mergeUniqueStrings(out[i].OnlineIPs, d.OnlineIPs)
				}
				if len(d.OnlineIPDetails) > 0 {
					out[i].OnlineIPDetails = append([]protocol.OnlineIPInfo(nil), d.OnlineIPDetails...)
				}
			} else {
				if d.ActiveConns > out[i].ActiveConns {
					out[i].ActiveConns = d.ActiveConns
				}
				out[i].OnlineIPs = mergeUniqueStrings(out[i].OnlineIPs, d.OnlineIPs)
				if len(out[i].OnlineIPDetails) == 0 && len(d.OnlineIPDetails) > 0 {
					out[i].OnlineIPDetails = append([]protocol.OnlineIPInfo(nil), d.OnlineIPDetails...)
				}
			}
			return
		}
		if len(d.OnlineIPs) > 0 {
			d.OnlineIPs = append([]string(nil), d.OnlineIPs...)
		}
		if len(d.OnlineIPDetails) > 0 {
			d.OnlineIPDetails = append([]protocol.OnlineIPInfo(nil), d.OnlineIPDetails...)
		}
		idx[key] = len(out)
		out = append(out, d)
	}
	for _, d := range dst {
		add(d, false)
	}
	for _, d := range src {
		add(d, true)
	}

	// Coalesce an untagged ("", email) entry into the sole non-empty InboundTag entry
	// for that same email, mirroring mergeStatsUserDeltas so cross-cycle
	// carryOver + untagged external counters never split and cause double-billing or loss.
	nonEmptyTags := make(map[string]map[string]struct{}, len(out))
	for _, d := range out {
		if d.InboundTag == "" {
			continue
		}
		set := nonEmptyTags[d.Email]
		if set == nil {
			set = make(map[string]struct{})
			nonEmptyTags[d.Email] = set
		}
		set[d.InboundTag] = struct{}{}
	}
	removeIdx := make(map[int]struct{})
	for i := range out {
		if out[i].InboundTag != "" {
			continue
		}
		tags := nonEmptyTags[out[i].Email]
		if len(tags) != 1 {
			continue
		}
		var onlyTag string
		for tag := range tags {
			onlyTag = tag
		}
		tIdx, ok := idx[userInboundKey{email: out[i].Email, inboundTag: onlyTag}]
		if !ok || tIdx == i {
			continue
		}
		out[tIdx].UpBytes += out[i].UpBytes
		out[tIdx].DownBytes += out[i].DownBytes
		if out[i].PeakUpBPS > out[tIdx].PeakUpBPS {
			out[tIdx].PeakUpBPS = out[i].PeakUpBPS
		}
		if out[i].PeakDownBPS > out[tIdx].PeakDownBPS {
			out[tIdx].PeakDownBPS = out[i].PeakDownBPS
		}
		if out[i].ActiveConns > out[tIdx].ActiveConns {
			out[tIdx].ActiveConns = out[i].ActiveConns
		}
		out[tIdx].OnlineIPs = mergeUniqueStrings(out[tIdx].OnlineIPs, out[i].OnlineIPs)
		out[tIdx].OnlineIPDetails = mergeUniqueOnlineIPDetails(out[tIdx].OnlineIPDetails, out[i].OnlineIPDetails)
		removeIdx[i] = struct{}{}
	}
	if len(removeIdx) > 0 {
		compacted := make([]protocol.UserTrafficDelta, 0, len(out)-len(removeIdx))
		for i, d := range out {
			if _, drop := removeIdx[i]; drop {
				continue
			}
			compacted = append(compacted, d)
		}
		out = compacted
	}

	return out
}

func mergeUniqueOnlineIPDetails(a, b []protocol.OnlineIPInfo) []protocol.OnlineIPInfo {
	if len(b) == 0 {
		return a
	}
	seen := make(map[string]int, len(a)+len(b))
	out := make([]protocol.OnlineIPInfo, 0, len(a)+len(b))
	addInfo := func(info protocol.OnlineIPInfo, maxConn bool) {
		if idx, ok := seen[info.IP]; ok {
			if maxConn {
				if info.ConnCount > out[idx].ConnCount {
					out[idx].ConnCount = info.ConnCount
				}
			} else {
				out[idx].ConnCount += info.ConnCount
			}
			if info.FirstSeenAt > 0 && (out[idx].FirstSeenAt == 0 || info.FirstSeenAt < out[idx].FirstSeenAt) {
				out[idx].FirstSeenAt = info.FirstSeenAt
			}
			return
		}
		seen[info.IP] = len(out)
		out = append(out, info)
	}
	for _, info := range a {
		addInfo(info, false)
	}
	for _, info := range b {
		addInfo(info, true)
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].IP < out[j].IP
	})
	return out
}

func (a *agentRuntime) sampleStats() sampledStats {
	return a.sampleStatsWithOptions(true)
}

func (a *agentRuntime) sampleStatsWithOptions(sampleDeferrable bool) sampledStats {
	now := time.Now().UTC()
	a.mu.Lock()
	winStart := a.windowStart.Unix()
	a.windowStart = now
	a.mu.Unlock()

	var rawRegUsers []protocol.UserTrafficDelta
	if sampleDeferrable || a.xrayCtrl.Mode() != xray.ModeEmbedded || !a.xrayCtrl.Embedded().IsRunning() {
		rawRegUsers = a.registry.SnapshotAndReset(now)
	}
	rawForward := a.fwdMgr.DeltaAndReset()
	var xrayUsers map[string][2]int64
	var xrayOnline map[string][]string
	var xrayInbounds []protocol.InboundTrafficDelta

	var ss sampledStats

	if sampleDeferrable && a.xrayCtrl.Mode() == xray.ModeEmbedded && a.xrayCtrl.Embedded().IsRunning() {
		emb := a.xrayCtrl.Embedded()
		// Non-destructive read paired with in-memory generation-tracked baseline.
		traffic, inbTraffic, online := emb.ReadAllStats(false)
		curEpoch := strconv.FormatUint(emb.Generation(), 10)
		uDelta, iDelta, _, nb := a.embBaseline.ComputeDeltasWithEpoch(traffic, inbTraffic, nil, curEpoch)
		ss.embReadOK = true
		ss.embNextBase = nb
		xrayUsers = uDelta
		xrayOnline = online

		if len(iDelta) > 0 {
			xrayInbounds = make([]protocol.InboundTrafficDelta, 0, len(iDelta))
			for tag, td := range iDelta {
				xrayInbounds = append(xrayInbounds, protocol.InboundTrafficDelta{
					Tag:       tag,
					UpBytes:   td[0],
					DownBytes: td[1],
				})
			}
			sort.Slice(xrayInbounds, func(i, j int) bool {
				return xrayInbounds[i].Tag < xrayInbounds[j].Tag
			})
		}
	} else if sampleDeferrable && a.xrayCtrl.Mode() == xray.ModeExternal && a.xrayCtrl.External() != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		ext := a.xrayCtrl.External()
		// Bracketed epoch check + strictly non-destructive reads (reset=false).
		epochBefore := ext.QueryInstanceEpoch(ctx)
		userTotals, uerr := ext.QueryUserStats(ctx, false)
		inbTotals, ierr := ext.QueryInboundStats(ctx, false)
		outTotals, outErr := ext.QueryOutboundStats(ctx, false)
		online, oerr := ext.QueryOnlineIPs(ctx)
		epochAfter := ext.QueryInstanceEpoch(ctx)
		cancel()

		if oerr != nil {
			log.Printf("subseek-agent: external QueryOnlineIPs failed: %v", oerr)
		}
		if uerr != nil {
			log.Printf("subseek-agent: external QueryUserStats failed: %v", uerr)
		}
		if ierr != nil {
			log.Printf("subseek-agent: external QueryInboundStats failed: %v", ierr)
		}
		if outErr != nil {
			log.Printf("subseek-agent: external QueryOutboundStats failed: %v", outErr)
		}

		if epochBefore != "" && epochAfter != "" && epochBefore != epochAfter {
			log.Printf("subseek-agent: external xray instance epoch changed mid-sample (%s -> %s); skipping dirty read", epochBefore, epochAfter)
		} else {
			verifiedEpoch := ""
			if epochBefore != "" && epochBefore == epochAfter {
				verifiedEpoch = epochBefore
			}
			if uerr == nil && ierr == nil && outErr == nil {
				uDelta, iDelta, _, nb := a.extBaseline.ComputeDeltasWithEpoch(userTotals, inbTotals, outTotals, verifiedEpoch)
				ss.extReadOK = true
				ss.extNextBase = nb
				ss.extChanged = a.extBaseline.Changed(nb)
				ss.extPersistedChanged = a.extBaseline.PersistedChanged(nb)
				xrayUsers = uDelta
				xrayOnline = online

				if len(iDelta) > 0 {
					xrayInbounds = make([]protocol.InboundTrafficDelta, 0, len(iDelta))
					for tag, td := range iDelta {
						xrayInbounds = append(xrayInbounds, protocol.InboundTrafficDelta{
							Tag:       tag,
							UpBytes:   td[0],
							DownBytes: td[1],
						})
					}
					sort.Slice(xrayInbounds, func(i, j int) bool {
						return xrayInbounds[i].Tag < xrayInbounds[j].Tag
					})
				}
			} else if len(online) > 0 {
				xrayOnline = online
			}
		}
	}

	var nic protocol.NICDelta
	if sampleDeferrable {
		metrics := a.collector.Collect()
		nic = protocol.NICDelta{
			Rx: metrics.NICDeltaRx,
			Tx: metrics.NICDeltaTx,
		}
	}

	var userDeltas []protocol.UserTrafficDelta
	if len(rawRegUsers) > 0 || len(xrayUsers) > 0 || len(xrayOnline) > 0 {
		userDeltas = mergeStatsUserDeltas(rawRegUsers, xrayUsers, xrayOnline)
	}
	var inboundDeltas []protocol.InboundTrafficDelta
	if len(xrayInbounds) > 0 {
		inboundDeltas = append([]protocol.InboundTrafficDelta(nil), xrayInbounds...)
	}

	ss.winStart = winStart
	ss.winEnd = now.Unix()
	ss.rawRegUsers = rawRegUsers
	ss.rawForward = rawForward
	ss.rawNIC = nic
	ss.xrayUsers = xrayUsers
	ss.xrayOnline = xrayOnline
	ss.xrayInbounds = xrayInbounds
	ss.report = &protocol.StatsReportPayload{
		WindowStart:   winStart,
		WindowEnd:     now.Unix(),
		UserDeltas:    userDeltas,
		InboundDeltas: inboundDeltas,
		ForwardDeltas: rawForward,
		NICDelta:      nic,
	}
	return ss
}

func (a *agentRuntime) buildStatsReport() *protocol.StatsReportPayload {
	ss := a.sampleStats()
	if ss.embReadOK {
		a.embBaseline.SetBaseline(ss.embNextBase)
	}
	if ss.extReadOK && ss.extChanged {
		a.extBaseline.SetBaseline(ss.extNextBase)
	}
	return ss.report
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

func (a *agentRuntime) restoreRemainderLocked(rem *protocol.StatsReportPayload) {
	if !hasStatsContent(rem) {
		return
	}
	if a.carryOverReport == nil {
		a.carryOverReport = &protocol.StatsReportPayload{
			WindowStart: rem.WindowStart,
			WindowEnd:   rem.WindowEnd,
		}
	}
	if rem.WindowStart > 0 && (a.carryOverReport.WindowStart == 0 || rem.WindowStart < a.carryOverReport.WindowStart) {
		a.carryOverReport.WindowStart = rem.WindowStart
	}
	if rem.WindowEnd > a.carryOverReport.WindowEnd {
		a.carryOverReport.WindowEnd = rem.WindowEnd
	}
	a.carryOverReport.UserDeltas = mergeAdditiveUserDeltas(a.carryOverReport.UserDeltas, rem.UserDeltas)
	a.carryOverReport.InboundDeltas = mergeInboundTrafficDeltas(a.carryOverReport.InboundDeltas, rem.InboundDeltas)
	a.carryOverReport.ForwardDeltas = mergeForwardTrafficDeltasFIFO(a.carryOverReport.ForwardDeltas, rem.ForwardDeltas, true)
	a.carryOverReport.NICDelta.Rx += rem.NICDelta.Rx
	a.carryOverReport.NICDelta.Tx += rem.NICDelta.Tx
}

func mergeReportsFIFO(a, b *protocol.StatsReportPayload) *protocol.StatsReportPayload {
	if !hasStatsContent(a) && !hasStatsContent(b) {
		return nil
	}
	out := &protocol.StatsReportPayload{}
	if a != nil {
		out.WindowStart = a.WindowStart
		out.WindowEnd = a.WindowEnd
		out.UserDeltas = mergeAdditiveUserDeltas(nil, a.UserDeltas)
		out.InboundDeltas = mergeInboundTrafficDeltas(nil, a.InboundDeltas)
		out.ForwardDeltas = mergeForwardTrafficDeltasFIFO(nil, a.ForwardDeltas, false)
		out.NICDelta = a.NICDelta
	}
	if b != nil {
		if b.WindowStart > 0 && (out.WindowStart == 0 || b.WindowStart < out.WindowStart) {
			out.WindowStart = b.WindowStart
		}
		if b.WindowEnd > out.WindowEnd {
			out.WindowEnd = b.WindowEnd
		}
		out.UserDeltas = mergeAdditiveUserDeltas(out.UserDeltas, b.UserDeltas)
		out.InboundDeltas = mergeInboundTrafficDeltas(out.InboundDeltas, b.InboundDeltas)
		out.ForwardDeltas = mergeForwardTrafficDeltasFIFO(out.ForwardDeltas, b.ForwardDeltas, false)
		out.NICDelta.Rx += b.NICDelta.Rx
		out.NICDelta.Tx += b.NICDelta.Tx
	}
	if !hasStatsContent(out) {
		return nil
	}
	return out
}

func mergeCarryAndSample(prevCarry *protocol.StatsReportPayload, ss sampledStats) *protocol.StatsReportPayload {
	win := &protocol.StatsReportPayload{
		WindowStart:   ss.winStart,
		WindowEnd:     ss.winEnd,
		InboundDeltas: ss.xrayInbounds,
		ForwardDeltas: ss.rawForward,
		NICDelta:      ss.rawNIC,
	}
	if ss.report != nil {
		win.UserDeltas = ss.report.UserDeltas
	}
	return mergeReportsFIFO(prevCarry, win)
}

// partitionCarryAndWindow prioritizes prevCarry ahead of newly arrived window keys
// while keeping any same-email / same-inbound / same-forward / NIC overlap coalesced
// inside batch1 so no key is split across two atomic checkpoint commits.
func partitionCarryAndWindow(prevCarry, window *protocol.StatsReportPayload) (batch1, batch2 *protocol.StatsReportPayload) {
	if !hasStatsContent(prevCarry) {
		return window, nil
	}
	if !hasStatsContent(window) {
		return prevCarry, nil
	}
	carryEmails := make(map[string]bool, len(prevCarry.UserDeltas))
	for _, u := range prevCarry.UserDeltas {
		_, baseEmail := limiter.SplitCompositeEmail(u.Email)
		if baseEmail != "" {
			carryEmails[baseEmail] = true
		}
	}
	carryInbs := make(map[string]bool, len(prevCarry.InboundDeltas))
	for _, ib := range prevCarry.InboundDeltas {
		carryInbs[ib.Tag] = true
	}
	carryFwds := make(map[forwardDeltaKey]bool, len(prevCarry.ForwardDeltas))
	for _, fd := range prevCarry.ForwardDeltas {
		carryFwds[makeForwardDeltaKey(fd)] = true
	}
	carryHasNIC := prevCarry.NICDelta.Rx != 0 || prevCarry.NICDelta.Tx != 0

	overlap := &protocol.StatsReportPayload{WindowStart: window.WindowStart, WindowEnd: window.WindowEnd}
	newOnly := &protocol.StatsReportPayload{WindowStart: window.WindowStart, WindowEnd: window.WindowEnd}

	for _, u := range window.UserDeltas {
		_, baseEmail := limiter.SplitCompositeEmail(u.Email)
		if carryEmails[baseEmail] {
			overlap.UserDeltas = append(overlap.UserDeltas, u)
		} else {
			newOnly.UserDeltas = append(newOnly.UserDeltas, u)
		}
	}
	for _, ib := range window.InboundDeltas {
		if carryInbs[ib.Tag] {
			overlap.InboundDeltas = append(overlap.InboundDeltas, ib)
		} else {
			newOnly.InboundDeltas = append(newOnly.InboundDeltas, ib)
		}
	}
	for _, fd := range window.ForwardDeltas {
		if carryFwds[makeForwardDeltaKey(fd)] {
			overlap.ForwardDeltas = append(overlap.ForwardDeltas, fd)
		} else {
			newOnly.ForwardDeltas = append(newOnly.ForwardDeltas, fd)
		}
	}
	if window.NICDelta.Rx != 0 || window.NICDelta.Tx != 0 {
		if carryHasNIC {
			overlap.NICDelta = window.NICDelta
		} else {
			newOnly.NICDelta = window.NICDelta
		}
	}

	batch1 = mergeReportsFIFO(prevCarry, overlap)
	if hasStatsContent(newOnly) {
		batch2 = newOnly
	}
	return batch1, batch2
}

func buildSafeExternalBaseline(prev, next xray.CounterBaseline, committedCandidate *protocol.StatsReportPayload, rem *protocol.StatsReportPayload, acceptedAny bool) xray.CounterBaseline {
	if rem == nil {
		return next
	}
	epochChanged := prev.InstanceEpoch != next.InstanceEpoch || prev.LastVerifiedEpoch != next.LastVerifiedEpoch
	if epochChanged && !acceptedAny {
		return prev
	}
	hasEmptyTag := make(map[string]bool)
	nonEmptyTags := make(map[string]map[string]struct{})
	if committedCandidate != nil {
		for _, d := range committedCandidate.UserDeltas {
			if d.InboundTag == "" {
				hasEmptyTag[d.Email] = true
				continue
			}
			set := nonEmptyTags[d.Email]
			if set == nil {
				set = make(map[string]struct{})
				nonEmptyTags[d.Email] = set
			}
			set[d.InboundTag] = struct{}{}
		}
	}
	remUsers := make(map[userInboundKey]bool, len(rem.UserDeltas))
	for _, u := range rem.UserDeltas {
		remUsers[userInboundKey{email: u.Email, inboundTag: u.InboundTag}] = true
	}
	remInbounds := make(map[string]bool, len(rem.InboundDeltas))
	for _, ib := range rem.InboundDeltas {
		remInbounds[ib.Tag] = true
	}
	restartedNewEpoch := next.InstanceEpoch != "" &&
		((prev.InstanceEpoch != "" && prev.InstanceEpoch != next.InstanceEpoch) ||
			(prev.InstanceEpoch == "" && prev.LastVerifiedEpoch != "" && prev.LastVerifiedEpoch != next.InstanceEpoch))
	reconcilingDegradedNewEpoch := prev.InstanceEpoch == "" && prev.LastVerifiedEpoch != "" && restartedNewEpoch

	keepDegradedEmitted := next.InstanceEpoch == ""
	mergeMap := func(prevMap, nextMap, prevDeg, nextDeg map[string][2]int64, isRejected func(string) bool) (map[string][2]int64, map[string][2]int64) {
		if len(nextMap) == 0 {
			return nil, nil
		}
		var out, deg map[string][2]int64
		for rawK, val := range nextMap {
			if !isRejected(rawK) {
				if val[0] != 0 || val[1] != 0 {
					if out == nil {
						out = make(map[string][2]int64)
					}
					out[rawK] = val
				}
				if keepDegradedEmitted {
					if dv, ok := nextDeg[rawK]; ok && (dv[0] != 0 || dv[1] != 0) {
						if deg == nil {
							deg = make(map[string][2]int64)
						}
						deg[rawK] = dv
					}
				}
				continue
			}
			if restartedNewEpoch && !reconcilingDegradedNewEpoch {
				continue
			}
			pv := prevMap[rawK]
			dv := prevDeg[rawK]
			var keptOut, keptDeg [2]int64
			for dir := 0; dir < 2; dir++ {
				if val[dir] < pv[dir] {
					continue
				}
				if reconcilingDegradedNewEpoch {
					keptOut[dir] = dv[dir]
				} else {
					keptOut[dir] = pv[dir]
					if keepDegradedEmitted {
						keptDeg[dir] = dv[dir]
					}
				}
			}
			if keptOut[0] != 0 || keptOut[1] != 0 {
				if out == nil {
					out = make(map[string][2]int64)
				}
				out[rawK] = keptOut
			}
			if keepDegradedEmitted && (keptDeg[0] != 0 || keptDeg[1] != 0) {
				if deg == nil {
					deg = make(map[string][2]int64)
				}
				deg[rawK] = keptDeg
			}
		}
		return out, deg
	}

	targetKey := func(rawK string) userInboundKey {
		rawTag, rawEmail := limiter.SplitCompositeEmail(rawK)
		if rawTag != "" {
			return userInboundKey{email: rawEmail, inboundTag: rawTag}
		}
		if !hasEmptyTag[rawEmail] {
			if tags := nonEmptyTags[rawEmail]; len(tags) == 1 {
				for onlyTag := range tags {
					return userInboundKey{email: rawEmail, inboundTag: onlyTag}
				}
			}
		}
		return userInboundKey{email: rawEmail, inboundTag: ""}
	}
	userReject := func(rawK string) bool {
		return remUsers[targetKey(rawK)]
	}
	inbReject := func(rawK string) bool { return remInbounds[rawK] }

	safeUsers, safeDegUsers := mergeMap(prev.Users, next.Users, prev.DegradedEmittedUsers, next.DegradedEmittedUsers, userReject)
	safeInbs, safeDegInbs := mergeMap(prev.Inbounds, next.Inbounds, prev.DegradedEmittedInbounds, next.DegradedEmittedInbounds, inbReject)
	return xray.CounterBaseline{
		Users:                    safeUsers,
		Inbounds:                 safeInbs,
		Outbounds:                next.Outbounds,
		InstanceEpoch:            next.InstanceEpoch,
		LastVerifiedEpoch:        next.LastVerifiedEpoch,
		DegradedEmittedUsers:     safeDegUsers,
		DegradedEmittedInbounds:  safeDegInbs,
		DegradedEmittedOutbounds: next.DegradedEmittedOutbounds,
		UpdatedAt:                next.UpdatedAt,
	}
}

// collectAndEnqueueStatsWithClient samples deltas under sampleMu, commits them
// incrementally within the unified TelemetryCheckpoint byte budget, keeps only
// accepted keys in the persisted disk ExternalBaseline, and preserves any
// unaccepted remainder in the single carryOverReport slot in FIFO order.
func (a *agentRuntime) collectAndEnqueueStatsWithClient(cli *control.Client) error {
	a.retryPendingDemotionCleanup(context.Background())
	return a.collectAndEnqueueStatsMode(cli, false)
}

func (a *agentRuntime) collectAndEnqueueStatsMode(cli *control.Client, drainSources bool) error {
	if cli == nil {
		return nil
	}
	a.sampleMu.Lock()
	defer a.sampleMu.Unlock()

	a.seedExternalBaselineFromClient(cli)

	sampleDeferrable := drainSources || !cli.CheckpointFull()
	ss := a.sampleStatsWithOptions(sampleDeferrable)

	prevCarry := a.carryOverReport
	a.carryOverReport = nil

	windowReport := mergeCarryAndSample(nil, ss)
	batch1, batch2 := partitionCarryAndWindow(prevCarry, windowReport)
	fullCandidate := mergeReportsFIFO(batch1, batch2)

	readDiskPrev := func() xray.CounterBaseline {
		var snap xray.CounterBaseline
		if rawDisk := cli.ExternalBaseline(); len(rawDisk) > 0 {
			if err := json.Unmarshal(rawDisk, &snap); err != nil {
				log.Printf("subseek-agent: decode disk external baseline failed: %v", err)
				return xray.CounterBaseline{}
			}
		}
		return snap
	}
	diskPrevSnap := readDiskPrev()

	var targetFullBase xray.CounterBaseline
	hasTargetBase := false
	if ss.extReadOK {
		targetFullBase = ss.extNextBase
		hasTargetBase = true
	} else if a.xrayCtrl.Mode() == xray.ModeExternal {
		targetFullBase = a.extBaseline.Snapshot()
		hasTargetBase = true
	}

	var buildExtBase1 func(rem *protocol.StatsReportPayload, acceptedAny bool) (bool, json.RawMessage)
	if hasTargetBase && !diskPrevSnap.SamePersisted(targetFullBase) {
		buildExtBase1 = func(rem *protocol.StatsReportPayload, acceptedAny bool) (bool, json.RawMessage) {
			remTotal := mergeReportsFIFO(rem, batch2)
			safe := buildSafeExternalBaseline(diskPrevSnap, targetFullBase, fullCandidate, remTotal, acceptedAny)
			if !diskPrevSnap.SamePersisted(safe) {
				return true, xray.EncodeCounterBaseline(safe)
			}
			return false, nil
		}
	}

	rem1, err := cli.StageAndCommitStatsWithBaseline(
		batch1,
		nil,
		false,
		buildExtBase1,
	)

	finalRem := rem1
	if rem1 != nil || err != nil || !hasStatsContent(batch2) {
		a.restoreRemainderLocked(rem1)
		a.restoreRemainderLocked(batch2)
		if finalRem == nil && hasStatsContent(batch2) {
			finalRem = batch2
		}
	} else {
		diskPrevSnap2 := readDiskPrev()
		var buildExtBase2 func(rem *protocol.StatsReportPayload, acceptedAny bool) (bool, json.RawMessage)
		if hasTargetBase && !diskPrevSnap2.SamePersisted(targetFullBase) {
			buildExtBase2 = func(rem *protocol.StatsReportPayload, acceptedAny bool) (bool, json.RawMessage) {
				safe := buildSafeExternalBaseline(diskPrevSnap2, targetFullBase, batch2, rem, acceptedAny)
				if !diskPrevSnap2.SamePersisted(safe) {
					return true, xray.EncodeCounterBaseline(safe)
				}
				return false, nil
			}
		}
		rem2, err2 := cli.StageAndCommitStatsWithBaseline(
			batch2,
			nil,
			false,
			buildExtBase2,
		)
		a.restoreRemainderLocked(rem2)
		finalRem = rem2
		err = err2
	}

	// Advance in-memory baselines so non-destructive deltas moved into carryOverReport
	// are never re-read or double-counted on subsequent samples. For pure hold ticks
	// (extPersistedChanged == false), only advance unknownEpochStreak when no backpressure
	// remainder occurred.
	if ss.embReadOK {
		a.embBaseline.SetBaseline(ss.embNextBase)
	}
	if ss.extReadOK && ss.extChanged {
		if ss.extPersistedChanged || drainSources || finalRem == nil {
			a.extBaseline.SetBaseline(ss.extNextBase)
		}
	}
	return err
}

func (a *agentRuntime) collectAndEnqueueStats(enqueue func(*protocol.StatsReportPayload) (*protocol.StatsReportPayload, error)) error {
	if a.client != nil {
		return a.collectAndEnqueueStatsWithClient(a.client)
	}
	ss := a.sampleStats()
	if ss.report == nil {
		return nil
	}
	if _, err := enqueue(ss.report); err != nil {
		return err
	}
	if ss.embReadOK {
		a.embBaseline.SetBaseline(ss.embNextBase)
	}
	if ss.extReadOK && ss.extChanged {
		a.extBaseline.SetBaseline(ss.extNextBase)
	}
	return nil
}

type userInboundKey struct {
	email      string
	inboundTag string
}

func mergeUniqueStrings(a, b []string) []string {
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

// mergeStatsUserDeltas reconciles Registry.SnapshotAndReset deltas with Xray
// ReadAllStats counters using (baseEmail, inboundTag) dual-key semantics.
// Composite "<inboundTag>::<baseEmail>" keys are decoded losslessly; when an Xray
// stats key has no inbound tag and baseEmail has exactly one known non-empty
// inbound tag in the current window, it coalesces into that sole stream.
func mergeStatsUserDeltas(userDeltas []protocol.UserTrafficDelta, traffic map[string][2]int64, online map[string][]string) []protocol.UserTrafficDelta {
	out := make([]protocol.UserTrafficDelta, 0, len(userDeltas)+len(traffic))
	idx := make(map[userInboundKey]int, len(userDeltas))
	knownTags := make(map[string]map[string]struct{})
	addTag := func(email, tag string) {
		if email == "" || tag == "" {
			return
		}
		set := knownTags[email]
		if set == nil {
			set = make(map[string]struct{})
			knownTags[email] = set
		}
		set[tag] = struct{}{}
	}

	for _, d := range userDeltas {
		tag, baseEmail := limiter.SplitCompositeEmail(d.Email)
		if d.InboundTag != "" {
			tag = d.InboundTag
		}
		d.Email = baseEmail
		d.InboundTag = tag
		key := userInboundKey{email: baseEmail, inboundTag: tag}
		addTag(baseEmail, tag)
		if i, ok := idx[key]; ok {
			out[i].UpBytes += d.UpBytes
			out[i].DownBytes += d.DownBytes
			if d.PeakUpBPS > out[i].PeakUpBPS {
				out[i].PeakUpBPS = d.PeakUpBPS
			}
			if d.PeakDownBPS > out[i].PeakDownBPS {
				out[i].PeakDownBPS = d.PeakDownBPS
			}
			out[i].ActiveConns += d.ActiveConns
			out[i].OnlineIPs = mergeUniqueStrings(out[i].OnlineIPs, d.OnlineIPs)
			continue
		}
		idx[key] = len(out)
		out = append(out, d)
	}

	for rawKey := range traffic {
		tag, baseEmail := limiter.SplitCompositeEmail(rawKey)
		addTag(baseEmail, tag)
	}
	for rawKey := range online {
		tag, baseEmail := limiter.SplitCompositeEmail(rawKey)
		addTag(baseEmail, tag)
	}

	resolveKey := func(rawKey string) userInboundKey {
		tag, baseEmail := limiter.SplitCompositeEmail(rawKey)
		if tag == "" {
			if tags := knownTags[baseEmail]; len(tags) == 1 {
				for onlyTag := range tags {
					tag = onlyTag
				}
			}
		}
		return userInboundKey{email: baseEmail, inboundTag: tag}
	}

	for rawKey, td := range traffic {
		key := resolveKey(rawKey)
		if key.email == "" {
			continue
		}
		i, ok := idx[key]
		if !ok {
			idx[key] = len(out)
			out = append(out, protocol.UserTrafficDelta{
				Email:      key.email,
				InboundTag: key.inboundTag,
				UpBytes:    td[0],
				DownBytes:  td[1],
			})
			continue
		}
		if td[0] > out[i].UpBytes {
			out[i].UpBytes = td[0]
		}
		if td[1] > out[i].DownBytes {
			out[i].DownBytes = td[1]
		}
	}

	for rawKey, ips := range online {
		key := resolveKey(rawKey)
		if key.email == "" || len(ips) == 0 {
			continue
		}
		i, ok := idx[key]
		if !ok {
			copied := append([]string(nil), ips...)
			sort.Strings(copied)
			idx[key] = len(out)
			out = append(out, protocol.UserTrafficDelta{
				Email:      key.email,
				InboundTag: key.inboundTag,
				OnlineIPs:  copied,
			})
			continue
		}
		if len(out[i].OnlineIPs) == 0 {
			copied := append([]string(nil), ips...)
			sort.Strings(copied)
			out[i].OnlineIPs = copied
		}
	}

	sort.Slice(out, func(i, j int) bool {
		if out[i].Email != out[j].Email {
			return out[i].Email < out[j].Email
		}
		return out[i].InboundTag < out[j].InboundTag
	})
	return out
}

func (a *agentRuntime) close() {
	_ = a.linkSvc.Close()
	_ = a.tunnelMgr.Close()
	_ = a.fwdMgr.Close()
	_ = a.xrayCtrl.Close()
}

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintf(os.Stderr, "subseek-agent: %v\n", err)
		os.Exit(1)
	}
}

func run(args []string) error {
	if len(args) > 0 && args[0] == "version" {
		fmt.Println("subseek-agent " + Version)
		return nil
	}

	fs := flag.NewFlagSet("subseek-agent", flag.ContinueOnError)
	cfgPath := fs.String("config", "", "path to YAML/JSON config file")
	showVer := fs.Bool("version", false, "print version and exit")
	checkCfg := fs.Bool("check-config", false, "validate configuration and exit")
	flagRole := fs.String("role", "", "override server role (full|monitor_only|lite_landing)")
	flagMode := fs.String("mode", "", "override control mode (ws|http|pull)")
	flagMaster := fs.String("master-url", "", "override master URL")
	flagDomain := fs.String("agent-domain", "", "override dedicated agent_domain")
	flagToken := fs.String("token", "", "override agent token")
	flagSecret := fs.String("secret", "", "override HMAC secret")
	flagXrayMode := fs.String("xray-mode", "", "override xray runtime mode (embedded|external|disabled)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *showVer {
		fmt.Println("subseek-agent " + Version)
		return nil
	}

	cfg, err := config.Load(*cfgPath)
	if err != nil {
		return err
	}
	if *flagRole != "" {
		cfg.Role = *flagRole
	}
	if *flagMode != "" {
		cfg.Mode = *flagMode
	}
	if *flagMaster != "" {
		cfg.MasterURL = *flagMaster
	}
	if *flagDomain != "" {
		cfg.AgentDomain = *flagDomain
	}
	if *flagToken != "" {
		cfg.Token = *flagToken
	}
	if *flagSecret != "" {
		cfg.Secret = *flagSecret
	}
	if *flagXrayMode != "" {
		cfg.XrayMode = *flagXrayMode
	}
	if err := cfg.Validate(); err != nil {
		return fmt.Errorf("invalid config: %w", err)
	}
	if *checkCfg {
		fmt.Println("config ok")
		return nil
	}

	if cfg.StatsBaselinePath == "" {
		cfg.StatsBaselinePath = cfg.EffectiveStatsBaselinePath()
	}
	rt := newAgentRuntime(cfg)
	defer rt.close()

	prevLogOut := log.Writer()
	log.SetOutput(io.MultiWriter(os.Stderr, rt.logBuf))
	defer log.SetOutput(prevLogOut)

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	cli, err := control.NewClient(control.ClientConfig{
		ServerID:              cfg.ServerID,
		Token:                 cfg.Token,
		Secret:                cfg.Secret,
		Version:               Version,
		Role:                  cfg.Role,
		Mode:                  cfg.Mode,
		MasterURL:             cfg.MasterURL,
		AgentDomain:           cfg.AgentDomain,
		BackupMasterURLs:      cfg.BackupMasterURLs,
		XrayMode:              cfg.XrayMode,
		XrayVersion:           xray.EmbeddedCoreVersion(),
		HeartbeatInterval:     time.Duration(cfg.HeartbeatIntervalSec) * time.Second,
		StatsInterval:         time.Duration(cfg.StatsIntervalSec) * time.Second,
		PullInterval:          time.Duration(cfg.PullIntervalSec) * time.Second,
		TLSInsecureSkipVerify: cfg.TLSInsecureSkipVerify,
		Capabilities:          rt.capabilities(),
		MetricsProvider:       rt.collector.Collect,
		StatsCommitProvider: func(_ func(*protocol.StatsReportPayload) (*protocol.StatsReportPayload, error)) error {
			return rt.collectAndEnqueueStatsWithClient(rt.client)
		},
		StatsQueuePath: cfg.EffectiveStatsQueuePath(),
		XrayStatusFn: func() (string, bool, int, int) {
			return rt.xrayCtrl.Status(ctx)
		},
		XrayVersionFn: func() string {
			return rt.xrayVersion(ctx)
		},
		ConfigVersionFn:    rt.xrayCtrl.ConfigVersion,
		ConfigHashFn:       rt.xrayCtrl.ConfigHash,
		RateLimitVersionFn: rt.registry.LastAppliedVersion,
		OnDynamicAck: func(info control.RegisterAckInfo) {
			rt.applyDynamicAck(ctx, info)
		},
		Handler: rt.handleCommand,
		OnError: func(err error) {
			log.Printf("subseek-agent: %v", err)
		},
	})
	if err != nil {
		return err
	}
	rt.client = cli

	if protocol.AllowsXray(cfg.Role) && cfg.XrayMode == xray.ModeEmbedded && cfg.XrayConfigPath != "" {
		if raw, rerr := os.ReadFile(cfg.XrayConfigPath); rerr == nil && len(raw) > 0 {
			if serr := rt.xrayCtrl.Embedded().StartJSON(raw); serr != nil {
				log.Printf("subseek-agent: initial embedded xray start failed: %v", serr)
			}
		}
	}

	log.Printf("subseek-agent %s starting (server_id=%d role=%s mode=%s xray=%s)", Version, cfg.ServerID, cfg.Role, cfg.Mode, cfg.XrayMode)
	if err := cli.Run(ctx); err != nil && ctx.Err() == nil {
		return err
	}
	log.Printf("subseek-agent shutdown complete")
	return nil
}
