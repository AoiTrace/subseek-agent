package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"os"
	"os/signal"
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
var Version = "0.1.0-dev"

type agentRuntime struct {
	mu          sync.Mutex
	windowStart time.Time

	cfg        *config.Config
	registry   *limiter.Registry
	xrayCtrl   *xray.Controller
	nginxDep   *nginx.Deployer
	fwdMgr     *forward.Manager
	tunnelMgr  *tunnel.Manager
	linkSvc    *linktest.Service
	netChecker *netcheck.Checker
	prober     *probe.Prober
	collector  *probe.Collector
	opsExec    *ops.Executor
	client     *control.Client
}

func newAgentRuntime(cfg *config.Config) *agentRuntime {
	reg := limiter.NewRegistry()
	ext := xray.NewExternalManager(cfg.XrayServiceName, cfg.XrayBinary, cfg.XrayConfDir, cfg.XrayAPIAddr)
	xrayCtrl := xray.NewController(cfg.XrayMode, reg, ext, cfg.GeoDataDir, cfg.GeoIPURL, cfg.GeoSiteURL)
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
		nginxDep:    nginxDep,
		fwdMgr:      fwdMgr,
		tunnelMgr:   tunnelMgr,
		linkSvc:     linkSvc,
		netChecker:  netChecker,
		prober:      prober,
		collector:   collector,
		opsExec:     opsExec,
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
	}
	if protocol.AllowsXray(a.cfg.Role) {
		caps = append(caps, "xray.embedded", "xray.external", "xray.switch", "ratelimit.vision", "nginx.deploy")
	}
	return caps
}

func (a *agentRuntime) buildStatsReport() *protocol.StatsReportPayload {
	now := time.Now().UTC()
	a.mu.Lock()
	winStart := a.windowStart.Unix()
	a.windowStart = now
	a.mu.Unlock()

	userDeltas := a.registry.SnapshotAndReset(now)
	var inboundDeltas []protocol.InboundTrafficDelta

	if a.xrayCtrl.Mode() == xray.ModeEmbedded && a.xrayCtrl.Embedded().IsRunning() {
		traffic, inbTraffic, online := a.xrayCtrl.Embedded().ReadAllStats(true)
		idx := make(map[string]int, len(userDeltas))
		for i := range userDeltas {
			idx[userDeltas[i].Email] = i
		}
		for email, td := range traffic {
			i, ok := idx[email]
			if !ok {
				userDeltas = append(userDeltas, protocol.UserTrafficDelta{Email: email, UpBytes: td[0], DownBytes: td[1]})
				idx[email] = len(userDeltas) - 1
				continue
			}
			if td[0] > userDeltas[i].UpBytes {
				userDeltas[i].UpBytes = td[0]
			}
			if td[1] > userDeltas[i].DownBytes {
				userDeltas[i].DownBytes = td[1]
			}
		}
		for email, ips := range online {
			if i, ok := idx[email]; ok && len(userDeltas[i].OnlineIPs) == 0 {
				userDeltas[i].OnlineIPs = append([]string(nil), ips...)
			}
		}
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
		if inbTraffic, err := a.xrayCtrl.External().QueryInboundStats(ctx, true); err == nil && len(inbTraffic) > 0 {
			inboundDeltas = make([]protocol.InboundTrafficDelta, 0, len(inbTraffic))
			for tag, td := range inbTraffic {
				inboundDeltas = append(inboundDeltas, protocol.InboundTrafficDelta{
					Tag:       tag,
					UpBytes:   td[0],
					DownBytes: td[1],
				})
			}
		}
		cancel()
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
	}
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

	rt := newAgentRuntime(cfg)
	defer rt.close()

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
		StatsProvider:         rt.buildStatsReport,
		XrayStatusFn: func() (string, bool, int, int) {
			return rt.xrayCtrl.Status(ctx)
		},
		ConfigVersionFn: rt.xrayCtrl.ConfigVersion,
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
