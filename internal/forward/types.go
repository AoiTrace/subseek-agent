package forward

import (
	"context"
	"fmt"
	"net"
	"regexp"
	"strings"

	"github.com/AoiTrace/subseek-agent/internal/protocol"
)

const (
	EngineAuto     = "auto"
	EngineNFTables = "nftables"
	EngineIPTables = "iptables"
	EngineRelay    = "relay"
)

var (
	ruleIDRe   = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$`)
	hostNameRe = regexp.MustCompile(`^[a-zA-Z0-9._:-]+$`)
)

// Engine applies a forwarding ruleset and reports per-rule runtime status.
type Engine interface {
	Kind() string
	Sync(ctx context.Context, rules []protocol.ForwardRule) error
	Status() []protocol.ForwardRuleStatus
	Close() error
}

// ValidateRule strictly validates every field of a forwarding rule to guarantee
// zero command/ruleset injection and sound port ranges.
func ValidateRule(r protocol.ForwardRule) error {
	if r.ID == "" || !ruleIDRe.MatchString(r.ID) {
		return fmt.Errorf("invalid rule id %q", r.ID)
	}
	proto := strings.ToLower(strings.TrimSpace(r.Protocol))
	if proto == "" {
		proto = "both"
	}
	if proto != "tcp" && proto != "udp" && proto != "both" {
		return fmt.Errorf("rule %s: invalid protocol %q", r.ID, r.Protocol)
	}
	if r.ListenPort < 1 || r.ListenPort > 65535 {
		return fmt.Errorf("rule %s: invalid listen_port %d", r.ID, r.ListenPort)
	}
	endPort := r.EffectiveListenPortEnd()
	if endPort < r.ListenPort || endPort > 65535 {
		return fmt.Errorf("rule %s: invalid listen_port_end %d", r.ID, r.ListenPortEnd)
	}
	if r.TargetPort < 1 || r.TargetPort > 65535 {
		return fmt.Errorf("rule %s: invalid target_port %d", r.ID, r.TargetPort)
	}
	tEnd := r.TargetPortEnd
	if tEnd == 0 {
		tEnd = r.TargetPort + (endPort - r.ListenPort)
	}
	if tEnd < r.TargetPort || tEnd > 65535 {
		return fmt.Errorf("rule %s: invalid target_port_end %d", r.ID, r.TargetPortEnd)
	}
	if (endPort - r.ListenPort) != (tEnd - r.TargetPort) {
		return fmt.Errorf("rule %s: listen and target port range sizes differ", r.ID)
	}
	if r.ListenAddr != "" && net.ParseIP(r.ListenAddr) == nil {
		return fmt.Errorf("rule %s: invalid listen_addr %q", r.ID, r.ListenAddr)
	}
	targets := rawRuleTargets(r)
	if len(targets) == 0 {
		return fmt.Errorf("rule %s: at least one target host is required", r.ID)
	}
	for _, t := range targets {
		if !isValidTargetHost(t) {
			return fmt.Errorf("rule %s: invalid target host %q", r.ID, t)
		}
	}
	if r.SpeedLimitBPS < 0 {
		return fmt.Errorf("rule %s: negative speed_limit_bps", r.ID)
	}
	pp := strings.ToLower(strings.TrimSpace(string(r.ProxyProtocol)))
	if pp != "" && pp != "v1" && pp != "v2" {
		return fmt.Errorf("rule %s: invalid proxy_protocol %q", r.ID, r.ProxyProtocol)
	}
	if r.MaxConns < 0 {
		return fmt.Errorf("rule %s: negative max_conns", r.ID)
	}
	rim := strings.ToLower(strings.TrimSpace(r.RealIPMode))
	switch rim {
	case "", "none", "proxy_v1", "proxy_v2", "toa":
	default:
		return fmt.Errorf("rule %s: invalid real_ip_mode %q", r.ID, r.RealIPMode)
	}
	if r.TunnelID != "" && !ruleIDRe.MatchString(r.TunnelID) {
		return fmt.Errorf("rule %s: invalid tunnel_id %q", r.ID, r.TunnelID)
	}
	return nil
}

func isValidTargetHost(raw string) bool {
	t := strings.TrimSpace(raw)
	if t == "" || strings.HasPrefix(t, "-") {
		return false
	}
	if strings.HasPrefix(t, "[") || strings.HasSuffix(t, "]") {
		if !strings.HasPrefix(t, "[") || !strings.HasSuffix(t, "]") {
			return false
		}
		return net.ParseIP(t[1:len(t)-1]) != nil
	}
	return hostNameRe.MatchString(t)
}

func rawRuleTargets(r protocol.ForwardRule) []string {
	if len(r.Targets) > 0 {
		out := make([]string, 0, len(r.Targets))
		for _, t := range r.Targets {
			if s := strings.TrimSpace(t); s != "" {
				out = append(out, s)
			}
		}
		return out
	}
	if s := strings.TrimSpace(r.TargetHost); s != "" {
		return []string{s}
	}
	return nil
}

func ruleTargets(r protocol.ForwardRule) []string {
	raw := rawRuleTargets(r)
	for i, t := range raw {
		if strings.HasPrefix(t, "[") && strings.HasSuffix(t, "]") {
			if ip := net.ParseIP(t[1 : len(t)-1]); ip != nil {
				raw[i] = ip.String()
			}
		}
	}
	return raw
}

func ruleRequiresRelay(r protocol.ForwardRule) bool {
	return r.UserPackageID > 0 ||
		r.EffectiveRealIPMode() != "" ||
		r.AcceptProxyProtocol ||
		r.UOAEnabled ||
		r.MaxConns > 0 ||
		r.SpeedLimitBPS > 0 ||
		r.TunnelID != "" ||
		r.StickyIP ||
		len(ruleTargets(r)) > 1
}

func normalizedProto(p string) string {
	switch strings.ToLower(strings.TrimSpace(p)) {
	case "tcp":
		return "tcp"
	case "udp":
		return "udp"
	default:
		return "both"
	}
}
