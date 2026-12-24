package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/AoiTrace/subseek-agent/internal/config"
	"github.com/AoiTrace/subseek-agent/internal/control"
	"github.com/AoiTrace/subseek-agent/internal/forward"
	"github.com/AoiTrace/subseek-agent/internal/limiter"
	"github.com/AoiTrace/subseek-agent/internal/nginx"
	"github.com/AoiTrace/subseek-agent/internal/ops"
	"github.com/AoiTrace/subseek-agent/internal/probe"
	"github.com/AoiTrace/subseek-agent/internal/protocol"
	"github.com/AoiTrace/subseek-agent/internal/xray"
)

// Version is injected at build time via -ldflags "-X main.Version=...".
var Version = "0.1.0-dev"

type agentRuntime struct {
	cfg       *config.Config
	registry  *limiter.Registry
	xrayCtrl  *xray.Controller
	nginxDep  *nginx.Deployer
	fwdMgr    *forward.Manager
	prober    *probe.Prober
	collector *probe.Collector
	opsExec   *ops.Executor
	client    *control.Client
}

func newAgentRuntime(cfg *config.Config) *agentRuntime {
	reg := limiter.NewRegistry()
	ext := xray.NewExternalManager(cfg.XrayServiceName, cfg.XrayBinary, cfg.XrayConfDir, cfg.XrayAPIAddr)
	xrayCtrl := xray.NewController(cfg.XrayMode, reg, ext, cfg.GeoDataDir, cfg.GeoIPURL, cfg.GeoSiteURL)
	nginxDep := nginx.NewDeployer(cfg.NginxConfDir, cfg.NginxCertDir, cfg.NginxBin)
	fwdMgr := forward.NewManager(cfg.ForwardEngine)
	prober := probe.NewProber()
	collector := probe.NewCollector()
	opsExec := &ops.Executor{
		Version:         Version,
		Role:            cfg.Role,
		XrayServiceName: cfg.XrayServiceName,
		NginxBin:        cfg.NginxBin,
	}
	return &agentRuntime{
		cfg:       cfg,
		registry:  reg,
		xrayCtrl:  xrayCtrl,
		nginxDep:  nginxDep,
		fwdMgr:    fwdMgr,
		prober:    prober,
		collector: collector,
		opsExec:   opsExec,
	}
}

func (a *agentRuntime) handleCommand(ctx context.Context, env protocol.Envelope) (*protocol.Envelope, error) {
	reply := func(msgType string, payload any) (*protocol.Envelope, error) {
		id, _ := protocol.GenerateNonce()
		out, err := protocol.NewEnvelope(id, msgType, a.cfg.ServerID, 0, env.ID, payload)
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
		return reply(protocol.TypeXrayConfigSyncResult, a.xrayCtrl.SyncConfig(ctx, req))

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
		applied := a.registry.ApplyPolicies(req.ReplaceAll, req.Policies, req.Remove)
		return reply(protocol.TypeRateLimitAck, protocol.RateLimitAckPayload{OK: true, Applied: applied})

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

	case protocol.TypeOpsExec:
		req, err := protocol.DecodePayload[protocol.OpsExecPayload](env)
		if err != nil {
			return reply(protocol.TypeOpsStream, protocol.OpsStreamPayload{Done: true, ExitCode: 1, Error: err.Error()})
		}
		a.opsExec.Execute(ctx, req, func(chunk protocol.OpsStreamPayload) {
			if a.client == nil {
				return
			}
			id, _ := protocol.GenerateNonce()
			if streamEnv, serr := protocol.NewEnvelope(id, protocol.TypeOpsStream, a.cfg.ServerID, 0, env.ID, chunk); serr == nil {
				_ = a.client.Send(ctx, streamEnv)
			}
		})
		return nil, nil

	default:
		return nil, fmt.Errorf("unknown command type %q", env.Type)
	}
}

func (a *agentRuntime) capabilities() []string {
	caps := []string{"stats", "forward", "probe", "ops.whitelist"}
	if protocol.AllowsXray(a.cfg.Role) {
		caps = append(caps, "xray.embedded", "xray.external", "xray.switch", "ratelimit.vision", "nginx.deploy")
	}
	return caps
}

func (a *agentRuntime) buildStatsReport() *protocol.StatsReportPayload {
	now := time.Now()
	users := a.registry.SnapshotAndReset(now)
	if a.xrayCtrl.Mode() == xray.ModeEmbedded && a.xrayCtrl.Embedded().IsRunning() {
		traffic, online := a.xrayCtrl.Embedded().ReadStats(true)
		idx := make(map[string]int, len(users))
		for i := range users {
			idx[users[i].Email] = i
		}
		for email, td := range traffic {
			i, ok := idx[email]
			if !ok {
				users = append(users, protocol.UserTrafficDelta{Email: email, UpBytes: td[0], DownBytes: td[1]})
				idx[email] = len(users) - 1
				continue
			}
			if td[0] > users[i].UpBytes {
				users[i].UpBytes = td[0]
			}
			if td[1] > users[i].DownBytes {
				users[i].DownBytes = td[1]
			}
		}
		for email, ips := range online {
			if i, ok := idx[email]; ok && len(users[i].OnlineIPs) == 0 {
				for _, ip := range ips {
					users[i].OnlineIPs = append(users[i].OnlineIPs, protocol.OnlineIPInfo{IP: ip, ConnCount: 1, FirstSeenAt: now.Unix()})
				}
			}
		}
	}
	metrics := a.collector.Collect()
	return &protocol.StatsReportPayload{
		WindowSec: int64(a.cfg.StatsIntervalSec),
		Users:     users,
		Metrics:   &metrics,
	}
}

func (a *agentRuntime) close() {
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
		HeartbeatInterval:     time.Duration(cfg.HeartbeatIntervalSec) * time.Second,
		StatsInterval:         time.Duration(cfg.StatsIntervalSec) * time.Second,
		PullInterval:          time.Duration(cfg.PullIntervalSec) * time.Second,
		TLSInsecureSkipVerify: cfg.TLSInsecureSkipVerify,
		Capabilities:          rt.capabilities(),
		MetricsProvider:       rt.collector.Collect,
		StatsProvider:         rt.buildStatsReport,
		XrayStatusFn: func() (string, bool, int64) {
			return rt.xrayCtrl.Status(ctx)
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

	// If starting in full role with an existing embedded xray config on disk, load it immediately.
	if protocol.AllowsXray(cfg.Role) && cfg.XrayMode == xray.ModeEmbedded && cfg.XrayConfigPath != "" {
		if raw, rerr := os.ReadFile(cfg.XrayConfigPath); rerr == nil && len(raw) > 0 {
			if serr := rt.xrayCtrl.Embedded().StartJSON(raw); serr != nil {
				log.Printf("subseek-agent: initial embedded xray start failed: %v", serr)
			}
		}
	}

	log.Printf("subseek-agent %s starting (role=%s mode=%s xray=%s)", Version, cfg.Role, cfg.Mode, cfg.XrayMode)
	if err := cli.Run(ctx); err != nil && ctx.Err() == nil {
		return err
	}
	log.Printf("subseek-agent shutdown complete")
	return nil
}
