package forward

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strings"
	"sync"

	"github.com/AoiTrace/subseek-agent/internal/protocol"
)

const (
	IPTablesPreChain  = "SUBSEEK_FWD_PRE"
	IPTablesPostChain = "SUBSEEK_FWD_POST"
)

// IPTablesEngine syncs idempotent rules inside isolated SUBSEEK_FWD_* chains
// using argument slices only (no shell execution).
type IPTablesEngine struct {
	mu     sync.Mutex
	rules  []protocol.ForwardRule
	RunCmd CmdRunner
}

func (e *IPTablesEngine) Kind() string { return EngineIPTables }

func (e *IPTablesEngine) runner() CmdRunner {
	if e.RunCmd != nil {
		return e.RunCmd
	}
	return defaultCmdRunner
}

// BuildIPTablesCommands returns structured iptables argument slices.
func BuildIPTablesCommands(rules []protocol.ForwardRule) ([][]string, error) {
	cmds := [][]string{
		{"-t", "nat", "-N", IPTablesPreChain},
		{"-t", "nat", "-F", IPTablesPreChain},
		{"-t", "nat", "-N", IPTablesPostChain},
		{"-t", "nat", "-F", IPTablesPostChain},
	}
	for _, r := range rules {
		if !r.Enabled {
			continue
		}
		if err := ValidateRule(r); err != nil {
			return nil, err
		}
		if ruleRequiresRelay(r) {
			return nil, fmt.Errorf("rule %s: requires userspace relay engine", r.ID)
		}
		targets := ruleTargets(r)
		ip := net.ParseIP(targets[0])
		if ip == nil || ip.To4() == nil {
			return nil, fmt.Errorf("rule %s: iptables requires literal IPv4 target, got %q", r.ID, targets[0])
		}
		endPort := r.ListenPortEnd
		if endPort == 0 {
			endPort = r.ListenPort
		}
		dport := fmt.Sprintf("%d", r.ListenPort)
		dst := fmt.Sprintf("%s:%d", ip.String(), r.TargetPort)
		if endPort > r.ListenPort {
			tEnd := r.TargetPortEnd
			if tEnd == 0 {
				tEnd = r.TargetPort + (endPort - r.ListenPort)
			}
			dport = fmt.Sprintf("%d:%d", r.ListenPort, endPort)
			dst = fmt.Sprintf("%s:%d-%d", ip.String(), r.TargetPort, tEnd)
		}
		for _, p := range expandProtos(normalizedProto(r.Protocol)) {
			args := []string{"-t", "nat", "-A", IPTablesPreChain, "-p", p}
			if r.ListenAddr != "" {
				args = append(args, "-d", r.ListenAddr)
			}
			args = append(args, "--dport", dport, "-j", "DNAT", "--to-destination", dst, "-m", "comment", "--comment", "subseek:"+r.ID)
			cmds = append(cmds, args)
		}
	}
	cmds = append(cmds, []string{"-t", "nat", "-A", IPTablesPostChain, "-m", "conntrack", "--ctstate", "DNAT", "-j", "MASQUERADE"})
	return cmds, nil
}

func (e *IPTablesEngine) Sync(ctx context.Context, rules []protocol.ForwardRule) error {
	cmds, err := BuildIPTablesCommands(rules)
	if err != nil {
		return err
	}
	for i, args := range cmds {
		out, err := e.runner()(ctx, nil, "iptables", args...)
		// Ignore "Chain already exists" for -N calls.
		if err != nil && i < 4 && args[2] == "-N" {
			continue
		}
		if err != nil {
			return fmt.Errorf("iptables %v failed: %w (%s)", args, err, strings.TrimSpace(string(out)))
		}
	}
	e.mu.Lock()
	e.rules = append([]protocol.ForwardRule(nil), rules...)
	e.mu.Unlock()
	return nil
}

func (e *IPTablesEngine) Status() []protocol.ForwardRuleStatus {
	e.mu.Lock()
	defer e.mu.Unlock()
	out := make([]protocol.ForwardRuleStatus, 0, len(e.rules))
	for _, r := range e.rules {
		out = append(out, protocol.ForwardRuleStatus{ID: r.ID, Active: r.Enabled})
	}
	return out
}

func isIPTablesMissingChainErr(out []byte, err error) bool {
	msg := strings.ToLower(string(out) + " " + err.Error())
	return strings.Contains(msg, "no chain") || strings.Contains(msg, "does not exist")
}

func (e *IPTablesEngine) Close() error {
	var errs []error
	for _, chain := range []string{IPTablesPreChain, IPTablesPostChain} {
		out, err := e.runner()(context.Background(), nil, "iptables", "-t", "nat", "-F", chain)
		if err != nil && !isIPTablesMissingChainErr(out, err) {
			errs = append(errs, fmt.Errorf("iptables -t nat -F %s failed: %w (%s)", chain, err, strings.TrimSpace(string(out))))
		}
	}
	if len(errs) > 0 {
		return errors.Join(errs...)
	}
	e.mu.Lock()
	e.rules = nil
	e.mu.Unlock()
	return nil
}
