package forward

import (
	"bytes"
	"context"
	"fmt"
	"net"
	"os/exec"
	"strings"
	"sync"

	"github.com/AoiTrace/subseek-agent/internal/protocol"
)

const NFTablesTableName = "subseek_fwd"

// CmdRunner runs kernel firewall commands without shell invocation.
type CmdRunner func(ctx context.Context, stdin []byte, name string, args ...string) ([]byte, error)

func defaultCmdRunner(ctx context.Context, stdin []byte, name string, args ...string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, name, args...)
	if stdin != nil {
		cmd.Stdin = bytes.NewReader(stdin)
	}
	return cmd.CombinedOutput()
}

// NFTablesEngine syncs idempotent DNAT/MASQUERADE rules in isolated table inet subseek_fwd.
type NFTablesEngine struct {
	mu     sync.Mutex
	rules  []protocol.ForwardRule
	RunCmd CmdRunner
}

func (e *NFTablesEngine) Kind() string { return EngineNFTables }

func (e *NFTablesEngine) runner() CmdRunner {
	if e.RunCmd != nil {
		return e.RunCmd
	}
	return defaultCmdRunner
}

// BuildNFTablesRuleset generates a strictly validated atomic nftables script.
func BuildNFTablesRuleset(rules []protocol.ForwardRule) (string, error) {
	var b strings.Builder
	b.WriteString("table inet " + NFTablesTableName + "\n")
	b.WriteString("flush table inet " + NFTablesTableName + "\n")
	b.WriteString("table inet " + NFTablesTableName + " {\n")
	b.WriteString("  chain prerouting {\n")
	b.WriteString("    type nat hook prerouting priority dstnat; policy accept;\n")

	for _, r := range rules {
		if !r.Enabled {
			continue
		}
		if err := ValidateRule(r); err != nil {
			return "", err
		}
		if ruleRequiresRelay(r) {
			return "", fmt.Errorf("rule %s: requires userspace relay engine", r.ID)
		}
		targets := ruleTargets(r)
		ip := net.ParseIP(targets[0])
		if ip == nil {
			return "", fmt.Errorf("rule %s: nftables requires literal IP target, got %q", r.ID, targets[0])
		}
		family := "ip"
		if ip.To4() == nil {
			family = "ip6"
		}
		endPort := r.ListenPortEnd
		if endPort == 0 {
			endPort = r.ListenPort
		}
		portExpr := fmt.Sprintf("%d", r.ListenPort)
		targetExpr := fmt.Sprintf("%s:%d", ip.String(), r.TargetPort)
		if ip.To4() == nil {
			targetExpr = fmt.Sprintf("[%s]:%d", ip.String(), r.TargetPort)
		}
		if endPort > r.ListenPort {
			tEnd := r.TargetPortEnd
			if tEnd == 0 {
				tEnd = r.TargetPort + (endPort - r.ListenPort)
			}
			portExpr = fmt.Sprintf("%d-%d", r.ListenPort, endPort)
			targetExpr = fmt.Sprintf("%s:%d-%d", ip.String(), r.TargetPort, tEnd)
			if ip.To4() == nil {
				targetExpr = fmt.Sprintf("[%s]:%d-%d", ip.String(), r.TargetPort, tEnd)
			}
		}
		protos := expandProtos(normalizedProto(r.Protocol))
		for _, p := range protos {
			matchAddr := ""
			if r.ListenAddr != "" {
				lIP := net.ParseIP(r.ListenAddr)
				lf := "ip"
				if lIP.To4() == nil {
					lf = "ip6"
				}
				matchAddr = fmt.Sprintf("%s daddr %s ", lf, lIP.String())
			}
			fmt.Fprintf(&b, "    %s%s dport %s dnat %s to %s comment \"subseek:%s\"\n", matchAddr, p, portExpr, family, targetExpr, r.ID)
		}
	}

	b.WriteString("  }\n")
	b.WriteString("  chain postrouting {\n")
	b.WriteString("    type nat hook postrouting priority srcnat; policy accept;\n")
	b.WriteString("    ct status dnat masquerade\n")
	b.WriteString("  }\n")
	b.WriteString("}\n")
	return b.String(), nil
}

func expandProtos(p string) []string {
	if p == "both" {
		return []string{"tcp", "udp"}
	}
	return []string{p}
}

func (e *NFTablesEngine) Sync(ctx context.Context, rules []protocol.ForwardRule) error {
	script, err := BuildNFTablesRuleset(rules)
	if err != nil {
		return err
	}
	if out, err := e.runner()(ctx, []byte(script), "nft", "-f", "-"); err != nil {
		return fmt.Errorf("nft apply failed: %w (%s)", err, strings.TrimSpace(string(out)))
	}
	e.mu.Lock()
	e.rules = append([]protocol.ForwardRule(nil), rules...)
	e.mu.Unlock()
	return nil
}

func (e *NFTablesEngine) Status() []protocol.ForwardRuleStatus {
	e.mu.Lock()
	defer e.mu.Unlock()
	out := make([]protocol.ForwardRuleStatus, 0, len(e.rules))
	for _, r := range e.rules {
		out = append(out, protocol.ForwardRuleStatus{ID: r.ID, Active: r.Enabled})
	}
	return out
}

func isNFTMissingErr(out []byte, err error) bool {
	msg := strings.ToLower(string(out) + " " + err.Error())
	return strings.Contains(msg, "no such file") || strings.Contains(msg, "does not exist")
}

func (e *NFTablesEngine) Close() error {
	out, err := e.runner()(context.Background(), nil, "nft", "delete", "table", "inet", NFTablesTableName)
	if err != nil && !isNFTMissingErr(out, err) {
		return fmt.Errorf("nft delete table inet %s failed: %w (%s)", NFTablesTableName, err, strings.TrimSpace(string(out)))
	}
	e.mu.Lock()
	e.rules = nil
	e.mu.Unlock()
	return nil
}
