package ops

import (
	"context"
	"strings"
	"testing"

	"github.com/AoiTrace/subseek-agent/internal/protocol"
)

func TestOpsExecutorThreeRoleMatrix(t *testing.T) {
	runOp := func(role, op string) protocol.OpsStreamPayload {
		t.Helper()
		ex := &Executor{
			Version:    "1.0.0",
			Role:       role,
			GeoDataDir: t.TempDir(),
			LookPath:   func(string) (string, error) { return "/usr/bin/apt-get", nil },
			RunCmd: func(context.Context, string, ...string) ([]byte, error) {
				return []byte("ok"), nil
			},
		}
		var frames []protocol.OpsStreamPayload
		ex.Execute(context.Background(), protocol.OpsExecPayload{TaskID: op, Op: op}, func(p protocol.OpsStreamPayload) {
			frames = append(frames, p)
		})
		if len(frames) == 0 {
			t.Fatalf("role=%s op=%s emitted no frames", role, op)
		}
		return frames[len(frames)-1]
	}

	assertRoleGuardDenied := func(role string, ops []string) {
		t.Helper()
		for _, op := range ops {
			last := runOp(role, op)
			if last.ExitCode == 0 || !strings.Contains(last.Error, "forbidden") {
				t.Errorf("role=%s op=%s: expected forbidden error, got %+v", role, op, last)
			}
		}
	}

	assertNotRoleDenied := func(role string, ops []string) {
		t.Helper()
		for _, op := range ops {
			last := runOp(role, op)
			if strings.Contains(last.Error, "forbidden") {
				t.Errorf("role=%s op=%s: unexpectedly denied by role guard: %+v", role, op, last)
			}
		}
	}

	// monitor_only forbids all xray.* including xray.status; allows nginx.* + geodata.update + read-only diagnostics + agent.upgrade.
	assertRoleGuardDenied(protocol.RoleMonitorOnly, []string{
		ActionXrayStatus,
		ActionXrayInstall,
		ActionXrayStart,
		ActionXrayStop,
		ActionXrayRestart,
		ActionXrayUninstall,
	})
	assertNotRoleDenied(protocol.RoleMonitorOnly, []string{
		ActionNginxTest,
		ActionNginxReload,
		ActionNginxInstall,
		ActionGeoDataUpdate,
		ActionAgentUpgrade,
		ActionAgentVersion,
		ActionAgentHealth,
		ActionSysInfo,
		ActionSysUptime,
	})

	// lite_landing forbids xray.*, nginx.*, geodata.update; allows agent.upgrade + read-only diagnostics.
	assertRoleGuardDenied(protocol.RoleLiteLanding, []string{
		ActionXrayStatus,
		ActionXrayInstall,
		ActionXrayStart,
		ActionXrayStop,
		ActionXrayRestart,
		ActionXrayUninstall,
		ActionNginxTest,
		ActionNginxReload,
		ActionNginxInstall,
		ActionGeoDataUpdate,
	})
	assertNotRoleDenied(protocol.RoleLiteLanding, []string{
		ActionAgentUpgrade,
		ActionAgentVersion,
		ActionAgentHealth,
		ActionSysInfo,
		ActionSysUptime,
	})
}
