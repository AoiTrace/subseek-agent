package config

import (
	"testing"

	"github.com/AoiTrace/subseek-agent/internal/protocol"
)

func TestCheckRoleGuardThreeRoleMatrix(t *testing.T) {
	xrayActions := []string{
		"xray.mode.switch",
		"xray.config.sync",
		"xray.inbounds.scan",
		"xray.install",
		"xray.start",
		"xray.stop",
		"xray.restart",
		"xray.uninstall",
		"xray.status",
	}
	nginxActions := []string{
		"nginx.deploy",
		"nginx.install",
		"nginx.reload",
		"nginx.test",
	}
	forwardMutateActions := []string{
		"forward.sync",
		"tunnel.sync",
		"forward.iperf3",
	}
	commonAllowed := []string{
		"agent.upgrade",
		"agent.logs",
		"agent.version",
		"agent.health",
		"sys.info",
		"sys.uptime",
		"reality.probe",
		"probe.netcheck",
		"forward.hop_probe",
		"forward.status",
		"stats.report",
	}

	assertAllowed := func(role string, actions []string) {
		t.Helper()
		for _, a := range actions {
			if err := CheckRoleGuard(role, a); err != nil {
				t.Errorf("role=%q action=%q: expected allowed, got err=%v", role, a, err)
			}
		}
	}
	assertForbidden := func(role string, actions []string) {
		t.Helper()
		for _, a := range actions {
			if err := CheckRoleGuard(role, a); err == nil {
				t.Errorf("role=%q action=%q: expected forbidden, got nil", role, a)
			}
		}
	}

	// Empty and full roles allow all actions.
	for _, r := range []string{"", protocol.RoleFull} {
		assertAllowed(r, xrayActions)
		assertAllowed(r, nginxActions)
		assertAllowed(r, forwardMutateActions)
		assertAllowed(r, []string{"ratelimit.push", "geodata.update"})
		assertAllowed(r, commonAllowed)
	}

	// monitor_only allows nginx + geodata.update + common; forbids xray.*, ratelimit.push, forward mutators.
	assertAllowed(protocol.RoleMonitorOnly, nginxActions)
	assertAllowed(protocol.RoleMonitorOnly, []string{"geodata.update"})
	assertAllowed(protocol.RoleMonitorOnly, commonAllowed)
	assertForbidden(protocol.RoleMonitorOnly, xrayActions)
	assertForbidden(protocol.RoleMonitorOnly, []string{"ratelimit.push"})
	assertForbidden(protocol.RoleMonitorOnly, forwardMutateActions)

	// lite_landing allows forward mutators + common; forbids xray.*, ratelimit.push, nginx.*, geodata.update.
	assertAllowed(protocol.RoleLiteLanding, forwardMutateActions)
	assertAllowed(protocol.RoleLiteLanding, commonAllowed)
	assertForbidden(protocol.RoleLiteLanding, xrayActions)
	assertForbidden(protocol.RoleLiteLanding, nginxActions)
	assertForbidden(protocol.RoleLiteLanding, []string{"ratelimit.push", "geodata.update"})

	// Unknown non-empty role fails closed on guarded capabilities.
	assertForbidden("unknown_role", xrayActions)
	assertForbidden("unknown_role", nginxActions)
	assertForbidden("unknown_role", forwardMutateActions)
	assertForbidden("unknown_role", []string{"ratelimit.push", "geodata.update"})
}
