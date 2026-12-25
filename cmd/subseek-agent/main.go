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
		_ = a.collectAndEnqueueStatsWithClient(a.client)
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
	disableXray := info.XrayMode == xray.ModeDisabled || (info.Role != "" && !protocol.AllowsXray(info.Role))
	if disableXray {
		a.cfg.XrayMode = xray.ModeDisabled
	}
	a.mu.Unlock()

	if info.Role != "" && a.opsExec != nil {
		a.opsExec.SetRole(info.Role)
	}

	if disableXray {
		if err := a.xrayCtrl.Disable(ctx); err != nil {
			log.Printf("subseek-agent: disable xray failed: %v", err)
		}
		if a.client != nil {
			a.client.SetConfigVersion(0)
		}
		return
	}

	if (info.XrayMode == xray.ModeEmbedded || info.XrayMode == xray.ModeExternal) &&
		protocol.AllowsXray(effectiveRole) &&
		a.xrayCtrl.Mode() == xray.ModeDisabled {
		if a.xrayCtrl.EnsureActiveMode(info.XrayMode) {
			a.mu.Lock()
			a.cfg.XrayMode = info.XrayMode
			a.mu.Unlock()
			if a.client != nil {
				a.client.SetConfigVersion(0)
			}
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
		return reply(protocol.TypeXrayModeSwitchResult, a.xrayCtrl.SwitchMode(ctx, req))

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
	report      *protocol.StatsReportPayload
	embReadOK   bool
	embNextBase xray.CounterBaseline
	extReadOK   bool
	extNextBase xray.CounterBaseline
	extChanged  bool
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

func (a *agentRuntime) sampleStats() sampledStats {
	now := time.Now().UTC()
	a.mu.Lock()
	winStart := a.windowStart.Unix()
	a.windowStart = now
	a.mu.Unlock()

	userDeltas := a.registry.SnapshotAndReset(now)
	var inboundDeltas []protocol.InboundTrafficDelta

	var ss sampledStats

	if a.xrayCtrl.Mode() == xray.ModeEmbedded && a.xrayCtrl.Embedded().IsRunning() {
		emb := a.xrayCtrl.Embedded()
		// Non-destructive read paired with in-memory generation-tracked baseline.
		traffic, inbTraffic, online := emb.ReadAllStats(false)
		curEpoch := strconv.FormatUint(emb.Generation(), 10)
		uDelta, iDelta, _, nb := a.embBaseline.ComputeDeltasWithEpoch(traffic, inbTraffic, nil, curEpoch)
		ss.embReadOK = true
		ss.embNextBase = nb

		if len(uDelta) > 0 || len(online) > 0 {
			userDeltas = mergeStatsUserDeltas(userDeltas, uDelta, online)
		}
		if len(iDelta) > 0 {
			inboundDeltas = make([]protocol.InboundTrafficDelta, 0, len(iDelta))
			for tag, td := range iDelta {
				inboundDeltas = append(inboundDeltas, protocol.InboundTrafficDelta{
					Tag:       tag,
					UpBytes:   td[0],
					DownBytes: td[1],
				})
			}
			sort.Slice(inboundDeltas, func(i, j int) bool {
				return inboundDeltas[i].Tag < inboundDeltas[j].Tag
			})
		}
	} else if a.xrayCtrl.Mode() == xray.ModeExternal && a.xrayCtrl.External() != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		ext := a.xrayCtrl.External()
		// Strictly non-destructive reads (reset=false) paired with unified checkpoint monotonic baselines + InstanceEpoch.
		curEpoch := ext.QueryInstanceEpoch(ctx)
		userTotals, uerr := ext.QueryUserStats(ctx, false)
		inbTotals, ierr := ext.QueryInboundStats(ctx, false)
		outTotals, outErr := ext.QueryOutboundStats(ctx, false)
		online, oerr := ext.QueryOnlineIPs(ctx)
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

		if uerr == nil && ierr == nil && outErr == nil {
			uDelta, iDelta, _, nb := a.extBaseline.ComputeDeltasWithEpoch(userTotals, inbTotals, outTotals, curEpoch)
			ss.extReadOK = true
			ss.extNextBase = nb
			ss.extChanged = a.extBaseline.Changed(nb)

			if len(uDelta) > 0 || len(online) > 0 {
				userDeltas = mergeStatsUserDeltas(userDeltas, uDelta, online)
			}
			if len(iDelta) > 0 {
				inboundDeltas = make([]protocol.InboundTrafficDelta, 0, len(iDelta))
				for tag, td := range iDelta {
					inboundDeltas = append(inboundDeltas, protocol.InboundTrafficDelta{
						Tag:       tag,
						UpBytes:   td[0],
						DownBytes: td[1],
					})
				}
				sort.Slice(inboundDeltas, func(i, j int) bool {
					return inboundDeltas[i].Tag < inboundDeltas[j].Tag
				})
			}
		} else if len(online) > 0 {
			userDeltas = mergeStatsUserDeltas(userDeltas, nil, online)
		}
	}

	metrics := a.collector.Collect()
	ss.report = &protocol.StatsReportPayload{
		WindowStart:   winStart,
		WindowEnd:     now.Unix(),
		UserDeltas:    userDeltas,
		InboundDeltas: inboundDeltas,
		ForwardDeltas: a.fwdMgr.DeltaAndReset(),
		NICDelta: protocol.NICDelta{
			Rx: metrics.NICDeltaRx,
			Tx: metrics.NICDeltaTx,
		},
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

// collectAndEnqueueStatsWithClient always samples deltas under sampleMu, merges them
// in-place into the single O(active keys) TelemetryCheckpoint.StagedReport slot,
// advances baselines atomically with StagedReport, and drains into pendingItems as budget permits.
func (a *agentRuntime) collectAndEnqueueStatsWithClient(cli *control.Client) error {
	if cli == nil {
		return nil
	}
	a.sampleMu.Lock()
	defer a.sampleMu.Unlock()

	a.seedExternalBaselineFromClient(cli)

	ss := a.sampleStats()
	var reportToCommit *protocol.StatsReportPayload
	if ss.report != nil && hasStatsContent(ss.report) {
		reportToCommit = ss.report
	}
	var rawBase json.RawMessage
	hasBase := false
	if ss.extReadOK && ss.extChanged {
		rawBase = xray.EncodeCounterBaseline(ss.extNextBase)
		hasBase = true
	}

	err := cli.StageAndCommitStats(reportToCommit, rawBase, hasBase)
	// Always advance in-memory baselines alongside StagedReport so a transient
	// disk error never causes double-counting on the next cycle.
	if ss.extReadOK && ss.extChanged {
		a.extBaseline.SetBaseline(ss.extNextBase)
	}
	if ss.embReadOK {
		a.embBaseline.SetBaseline(ss.embNextBase)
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
		ConfigVersionFn: rt.xrayCtrl.ConfigVersion,
		ConfigHashFn:    rt.xrayCtrl.ConfigHash,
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
