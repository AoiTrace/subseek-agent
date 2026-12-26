package xray

import (
	"context"
	"fmt"
	"testing"

	"github.com/AoiTrace/subseek-agent/internal/limiter"
)

// R19-02 (Mutation M10 kill): When Controller is in ModeExternal and switching
// to ModeEmbedded, any failure from ExternalManager.Stop (either command error
// or exit-0 while systemd remains active) MUST return changed=false, non-nil err,
// and keep Controller.Mode() strictly at ModeExternal.
func TestR1902_ConvergeModeExternalToEmbeddedStopFailureRetainsExternalMode(t *testing.T) {
	cases := []struct {
		name     string
		stopErr  error
		pkillErr error
	}{
		{name: "systemctl_stop_error_still_active", stopErr: fmt.Errorf("exit status 1"), pkillErr: nil},
		{name: "systemctl_stop_exit0_still_active", stopErr: nil, pkillErr: nil},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ext := NewExternalManager("xray", "/usr/local/bin/xray", t.TempDir(), "127.0.0.1:0")
			ext.RunCmd = func(_ context.Context, name string, args ...string) ([]byte, error) {
				if name == "systemctl" && len(args) >= 1 {
					switch args[0] {
					case "stop":
						return []byte(""), tc.stopErr
					case "is-active":
						return []byte("active\n"), nil
					}
				}
				if name == "pkill" {
					return []byte(""), tc.pkillErr
				}
				return []byte("ok"), nil
			}
			ctrl := NewController(ModeExternal, limiter.NewRegistry(), ext, t.TempDir(), "", "")
			t.Cleanup(func() { _ = ctrl.Close() })

			changed, err := ctrl.ConvergeMode(context.Background(), ModeEmbedded)
			if err == nil {
				t.Fatalf("R19-02/M10 FAILED (%s): ConvergeMode(ModeEmbedded) returned nil error while external remained active", tc.name)
			}
			if changed {
				t.Fatalf("R19-02/M10 FAILED (%s): expected changed=false on stop failure, got true", tc.name)
			}
			if got := ctrl.Mode(); got != ModeExternal {
				t.Fatalf("R19-02/M10 FAILED (%s): expected Mode() to remain %q, got %q", tc.name, ModeExternal, got)
			}
		})
	}
}
