package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"log"
	"os"
	"os/signal"
	"sort"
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
	windowStart time.Time

	cfg         *config.Config
	registry    *limiter.Registry
	xrayCtrl    *xray.Controller
	extBaseline *xray.ExternalStatsBaseline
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
	extBaseline, berr := xray.NewExternalStatsBaseline(cfg.StatsBaselinePath)
	if berr != nil {
		log.Printf("subseek-agent: load external stats baseline failed: %v", berr)
		extBaseline, _ = xray.NewExternalStatsBaseline("")
	}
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
	return &agentRuntime{
		windowStart: time.Now().UTC(),
		cfg:         cfg,
		registry:    reg,
		xrayCtrl:    xrayCtrl,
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
}

func (a *agentRuntime) serverID() int64 {
	if a.client != nil {
		return a.client.ServerID()
	}
	return a.cfg.ServerID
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
		if err := config.CheckRoleGuard(a.cfg.Role, env.Type); err != nil {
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
		if err := config.CheckRoleGuard(a.cfg.Role, env.Type); err != nil {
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
		req, err := protocol.DecodePayload[protocol.XrayInboundsScanPayload](env)
		if err != nil {
			return reply(protocol.TypeXrayInboundsScanRes, protocol.XrayInboundsScanResultPayload{OK: false, Error: err.Error()})
		}
		return reply(protocol.TypeXrayInboundsScanRes, a.xrayCtrl.ScanInbounds(ctx, req))

	case protocol.TypeRateLimitPush:
		req, err := protocol.DecodePayload[protocol.RateLimitPushPayload](env)
		if err != nil {
			return reply(protocol.TypeRateLimitAck, protocol.RateLimitAckPayload{OK: false, Error: err.Error()})
		}
		applied := a.registry.ApplyPolicies(req.ReplaceAll, req.EffectiveUsers(), req.EffectiveRemove())
		return reply(protocol.TypeRateLimitAck, protocol.RateLimitAckPayload{OK: true, Version: req.Version, Applied: applied})

	case protocol.TypeRealityProbe:
		req, err := protocol.DecodePayload[protocol.RealityProbePayload](env)
		if err != nil {
			return reply(protocol.TypeRealityProbeResult, protocol.RealityProbeResultPayload{Error: err.Error()})
		}
		res := a.prober.ProbeAll(ctx, req, protocol.MaxProbeConcurrency(a.cfg.Role))
		return reply(protocol.TypeRealityProbeResult, res)

	case protocol.TypeNginxDeploy:
		if err := config.CheckRoleGuard(a.cfg.Role, env.Type); err != nil {
			return reply(protocol.TypeNginxDeployResult, protocol.NginxDeployResultPayload{OK: false, Error: err.Error()})
		}
		req, err := protocol.DecodePayload[protocol.NginxDeployPayload](env)
		if err != nil {
			return reply(protocol.TypeNginxDeployResult, protocol.NginxDeployResultPayload{OK: false, Error: err.Error()})
		}
		return reply(protocol.TypeNginxDeployResult, a.nginxDep.Deploy(ctx, req))

	case protocol.TypeForwardSync:
		req, err := protocol.DecodePayload[protocol.ForwardSyncPayload](env)
		if err != nil {
			return reply(protocol.TypeForwardSyncResult, protocol.ForwardStatusPayload{OK: false, Error: err.Error()})
		}
		return reply(protocol.TypeForwardSyncResult, a.fwdMgr.Sync(ctx, req))

	case protocol.TypeTunnelSync:
		req, err := protocol.DecodePayload[protocol.TunnelSyncPayload](env)
		if err != nil {
			return reply(protocol.TypeTunnelSyncResult, protocol.TunnelSyncResultPayload{OK: false, ActiveServers: []string{}, ConnectedClients: []string{}, Error: err.Error()})
		}
		return reply(protocol.TypeTunnelSyncResult, a.tunnelMgr.Sync(ctx, req))

	case protocol.TypeForwardHopProbe:
		req, err := protocol.DecodePayload[protocol.ForwardHopProbePayload](env)
		if err != nil {
			return reply(protocol.TypeForwardHopProbeRes, protocol.ForwardHopProbeResultPayload{})
		}
		return reply(protocol.TypeForwardHopProbeRes, linktest.ProbeHops(ctx, req))

	case protocol.TypeForwardIperf3:
		req, err := protocol.DecodePayload[protocol.ForwardIperf3Payload](env)
		if err != nil {
			return reply(protocol.TypeForwardIperf3Result, protocol.ForwardIperf3ResultPayload{OK: false, Error: err.Error()})
		}
		return reply(protocol.TypeForwardIperf3Result, a.linkSvc.Handle(ctx, req))

	case protocol.TypeProbeNetcheck:
		req, err := protocol.DecodePayload[protocol.ProbeNetcheckPayload](env)
		if err != nil {
			return reply(protocol.TypeProbeNetcheckResult, protocol.ProbeNetcheckResultPayload{Error: err.Error()})
		}
		return reply(protocol.TypeProbeNetcheckResult, a.netChecker.Run(ctx, req))

	case protocol.TypeAgentLogs:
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
	caps := []string{
		"stats",
		"forward",
		"forward.uoa",
		"forward.proxy_protocol",
		"forward.toa",
		"tunnel",
		"linktest.hop_probe",
		"linktest.iperf3",
		"probe",
		"probe.netcheck",
		"ops.whitelist",
		"agent.logs",
	}
	if protocol.AllowsXray(a.cfg.Role) {
		caps = append(caps, "xray.embedded", "xray.external", "xray.switch", "ratelimit.vision", "nginx.deploy")
	}
	return caps
}

func (a *agentRuntime) buildStatsReport() *protocol.StatsReportPayload {
	rep, _, _, _ := a.buildStatsReportWithBaseline()
	return rep
}

func (a *agentRuntime) buildStatsReportWithBaseline() (*protocol.StatsReportPayload, bool, xray.CounterBaseline, bool) {
	now := time.Now().UTC()
	a.mu.Lock()
	winStart := a.windowStart.Unix()
	a.windowStart = now
	a.mu.Unlock()

	userDeltas := a.registry.SnapshotAndReset(now)
	var inboundDeltas []protocol.InboundTrafficDelta
	var (
		extReadOK bool
		nextBase  xray.CounterBaseline
		changed   bool
	)

	if a.xrayCtrl.Mode() == xray.ModeEmbedded && a.xrayCtrl.Embedded().IsRunning() {
		traffic, inbTraffic, online := a.xrayCtrl.Embedded().ReadAllStats(true)
		userDeltas = mergeStatsUserDeltas(userDeltas, traffic, online)
		if len(inbTraffic) > 0 {
			inboundDeltas = make([]protocol.InboundTrafficDelta, 0, len(inbTraffic))
			for tag, td := range inbTraffic {
				inboundDeltas = append(inboundDeltas, protocol.InboundTrafficDelta{
					Tag:       tag,
					UpBytes:   td[0],
					DownBytes: td[1],
				})
			}
		}
	} else if a.xrayCtrl.Mode() == xray.ModeExternal && a.xrayCtrl.External() != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		ext := a.xrayCtrl.External()
		// Strictly non-destructive reads (reset=false) paired with persistent monotonic baselines.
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
			extReadOK = true
			uDelta, iDelta, _, nb := a.extBaseline.ComputeDeltas(userTotals, inbTotals, outTotals)
			nextBase = nb
			changed = a.extBaseline.Changed(nb)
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
	return &protocol.StatsReportPayload{
		WindowStart:   winStart,
		WindowEnd:     now.Unix(),
		UserDeltas:    userDeltas,
		InboundDeltas: inboundDeltas,
		ForwardDeltas: a.fwdMgr.DeltaAndReset(),
		NICDelta: protocol.NICDelta{
			Rx: metrics.NICDeltaRx,
			Tx: metrics.NICDeltaTx,
		},
	}, extReadOK, nextBase, changed
}

func (a *agentRuntime) collectAndEnqueueStats(enqueue func(*protocol.StatsReportPayload) (*protocol.StatsReportPayload, error)) error {
	report, extReadOK, nextBase, changed := a.buildStatsReportWithBaseline()
	if report == nil {
		return nil
	}
	if _, err := enqueue(report); err != nil {
		return err
	}
	if extReadOK && changed {
		if err := a.extBaseline.Commit(nextBase); err != nil {
			return fmt.Errorf("commit external stats baseline: %w", err)
		}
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
	flagXrayMode := fs.String("xray-mode", "", "override xray runtime mode (embedded|external)")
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
		StatsCommitProvider:   rt.collectAndEnqueueStats,
		StatsQueuePath:        cfg.EffectiveStatsQueuePath(),
		XrayStatusFn: func() (string, bool, int, int) {
			return rt.xrayCtrl.Status(ctx)
		},
		ConfigVersionFn: rt.xrayCtrl.ConfigVersion,
		ConfigHashFn:    rt.xrayCtrl.ConfigHash,
		OnRegisterAck: func(info control.RegisterAckInfo) {
			if info.ServerID > 0 {
				rt.cfg.ServerID = info.ServerID
			}
			if info.Role != "" {
				rt.cfg.Role = info.Role
				rt.opsExec.Role = info.Role
			}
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
