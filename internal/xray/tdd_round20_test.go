package xray

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sync"
	"testing"

	"github.com/AoiTrace/subseek-agent/internal/limiter"
	wproto "github.com/AoiTrace/subseek-agent/internal/protocol"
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

// C6-04: Pre-stop and post-stop `systemctl is-active` errors/timeouts/transitional
// states must never be treated as confirmed stopped.
func TestC604_ExternalIsActiveThreeStateFailClosed(t *testing.T) {
	t.Run("disable_confirmed_stopped_states_skip_stop", func(t *testing.T) {
		for _, st := range []string{"inactive", "failed", "dead", "not-found"} {
			t.Run(st, func(t *testing.T) {
				stops := 0
				ext := NewExternalManager("xray", "/usr/local/bin/xray", t.TempDir(), "127.0.0.1:0")
				ext.RunCmd = func(_ context.Context, name string, args ...string) ([]byte, error) {
					if name == "systemctl" && len(args) > 0 && args[0] == "is-active" {
						return []byte(st + "\n"), fmt.Errorf("exit status 3")
					}
					if name == "systemctl" && len(args) > 0 && args[0] == "stop" {
						stops++
					}
					return []byte("ok"), nil
				}
				ctrl := NewController(ModeExternal, limiter.NewRegistry(), ext, t.TempDir(), "", "")
				t.Cleanup(func() { _ = ctrl.Close() })
				if err := ctrl.Disable(context.Background()); err != nil {
					t.Fatalf("Disable() on confirmed stopped %q failed: %v", st, err)
				}
				if ctrl.Mode() != ModeDisabled || stops != 0 {
					t.Fatalf("state %q: mode=%q stops=%d, want disabled/0", st, ctrl.Mode(), stops)
				}
			})
		}
	})

	t.Run("disable_unknown_or_transitional_pre_stop_fails_closed", func(t *testing.T) {
		cases := []struct {
			name string
			out  string
			err  error
		}{
			{name: "deadline_exceeded", out: "", err: context.DeadlineExceeded},
			{name: "dbus_error", out: "Failed to connect to bus", err: fmt.Errorf("exit status 1")},
			{name: "activating", out: "activating\n", err: fmt.Errorf("exit status 3")},
			{name: "reloading", out: "reloading\n", err: fmt.Errorf("exit status 3")},
			{name: "deactivating", out: "deactivating\n", err: fmt.Errorf("exit status 3")},
			{name: "unknown_word", out: "mystery\n", err: nil},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				ext := NewExternalManager("xray", "/usr/local/bin/xray", t.TempDir(), "127.0.0.1:0")
				ext.RunCmd = func(_ context.Context, name string, args ...string) ([]byte, error) {
					if name == "systemctl" && len(args) > 0 && args[0] == "is-active" {
						return []byte(tc.out), tc.err
					}
					return []byte("ok"), nil
				}
				ctrl := NewController(ModeExternal, limiter.NewRegistry(), ext, t.TempDir(), "", "")
				t.Cleanup(func() { _ = ctrl.Close() })

				if err := ctrl.Disable(context.Background()); err == nil {
					t.Fatalf("C6-04 FAILED (%s): Disable() succeeded despite unknown is-active state", tc.name)
				}
				if ctrl.Mode() != ModeExternal {
					t.Fatalf("C6-04 FAILED (%s): Mode() changed to %q, want %q", tc.name, ctrl.Mode(), ModeExternal)
				}
			})
		}
	})

	t.Run("stop_post_check_unknown_fails_closed", func(t *testing.T) {
		cases := []struct {
			name string
			out  string
			err  error
		}{
			{name: "timeout", out: "", err: context.DeadlineExceeded},
			{name: "deactivating", out: "deactivating\n", err: fmt.Errorf("exit status 3")},
			{name: "active_with_err", out: "active\n", err: fmt.Errorf("exit status 1")},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				ext := NewExternalManager("xray", "/usr/local/bin/xray", t.TempDir(), "127.0.0.1:0")
				ext.RunCmd = func(_ context.Context, name string, args ...string) ([]byte, error) {
					if name == "systemctl" && len(args) > 0 {
						switch args[0] {
						case "stop":
							return []byte(""), nil
						case "is-active":
							return []byte(tc.out), tc.err
						}
					}
					return []byte("ok"), nil
				}
				if err := ext.Stop(context.Background()); err == nil {
					t.Fatalf("C6-04 FAILED (%s): Stop() returned nil when post-stop is-active was unknown", tc.name)
				}
			})
		}
	})

	t.Run("switch_mode_external_to_embedded_fails_closed_on_unknown_state", func(t *testing.T) {
		var mu sync.Mutex
		isActiveCalls := 0
		ext := NewExternalManager("xray", "/usr/local/bin/xray", t.TempDir(), "127.0.0.1:0")
		ext.RunCmd = func(_ context.Context, name string, args ...string) ([]byte, error) {
			if name == "systemctl" && len(args) > 0 && args[0] == "is-active" {
				mu.Lock()
				isActiveCalls++
				call := isActiveCalls
				mu.Unlock()
				if call == 1 {
					return []byte("active\n"), nil
				}
				return []byte(""), context.DeadlineExceeded
			}
			return []byte("ok"), nil
		}
		ctrl := NewController(ModeExternal, limiter.NewRegistry(), ext, t.TempDir(), "", "")
		t.Cleanup(func() { _ = ctrl.Close() })

		cfg := fmt.Sprintf(`{"log":{"loglevel":"none"},"inbounds":[{"tag":"s1","listen":"127.0.0.1","port":%d,"protocol":"socks","settings":{"auth":"noauth"}}],"outbounds":[{"tag":"direct","protocol":"freedom"}]}`, freeTCPPort(t))
		res := ctrl.SwitchMode(context.Background(), wproto.XrayModeSwitchPayload{
			TargetMode: ModeEmbedded,
			ConfigJSON: json.RawMessage(cfg),
		})
		if res.OK || res.ActiveMode != ModeExternal || ctrl.Mode() != ModeExternal {
			t.Fatalf("C6-04 FAILED: SwitchMode(embedded) must fail closed on post-stop unknown, got res=%+v mode=%q", res, ctrl.Mode())
		}
		if ctrl.Embedded().IsRunning() {
			t.Fatal("C6-04 FAILED: embedded runtime must not start when external stop is unconfirmed")
		}
	})
}

// C6-04 (Mutations M01/M02/M13/M14 kill): Verify CheckRunState guards for
// expired ctx with "inactive" stdout, context.DeadlineExceeded/Canceled errors
// with "inactive" stdout, "active" stdout with non-nil error, and
// Controller.stopExternalIfNeeded short-circuiting on canceled ctx.
func TestC604_CheckRunStateContextCancellationAndActiveWithErrGuards(t *testing.T) {
	t.Run("expired_ctx_with_inactive_stdout_returns_unknown_and_shortcircuits_stop", func(t *testing.T) {
		killedErr := fmt.Errorf("signal: killed")
		cases := []struct {
			name    string
			retErr  error
			wantErr error
		}{
			{name: "non_nil_err", retErr: killedErr, wantErr: killedErr},
			{name: "nil_err", retErr: nil, wantErr: context.Canceled},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				ctx, cancel := context.WithCancel(context.Background())
				defer cancel()
				stopCalls := 0
				beforeStopCalls := 0

				ext := NewExternalManager("xray", "/usr/local/bin/xray", t.TempDir(), "127.0.0.1:0")
				ext.RunCmd = func(_ context.Context, name string, args ...string) ([]byte, error) {
					if name == "systemctl" && len(args) > 0 {
						switch args[0] {
						case "is-active":
							cancel()
							return []byte("inactive\n"), tc.retErr
						case "stop":
							stopCalls++
							return []byte(""), nil
						}
					}
					return []byte("ok"), nil
				}

				ctrl := NewController(ModeExternal, limiter.NewRegistry(), ext, t.TempDir(), "", "")
				ctrl.SetBeforeRuntimeStop(func() { beforeStopCalls++ })
				t.Cleanup(func() { _ = ctrl.Close() })

				err := ctrl.Disable(ctx)
				if err == nil {
					t.Fatalf("C6-04 FAILED (%s): Disable() returned nil error when ctx expired during is-active", tc.name)
				}
				if !errors.Is(err, tc.wantErr) {
					t.Fatalf("C6-04 FAILED (%s): expected error wrapping %v, got %v", tc.name, tc.wantErr, err)
				}
				if got := ctrl.Mode(); got != ModeExternal {
					t.Fatalf("C6-04 FAILED (%s): expected Mode()=%q, got %q", tc.name, ModeExternal, got)
				}
				if stopCalls != 0 || beforeStopCalls != 0 {
					t.Fatalf("C6-04 FAILED (%s): expected stopCalls=0 and beforeStopCalls=0 on canceled ctx, got stop=%d beforeStop=%d",
						tc.name, stopCalls, beforeStopCalls)
				}
			})
		}
	})

	t.Run("deadline_or_canceled_err_with_inactive_stdout_returns_unknown", func(t *testing.T) {
		for _, tc := range []struct {
			name   string
			retErr error
		}{
			{name: "deadline_exceeded", retErr: context.DeadlineExceeded},
			{name: "canceled", retErr: context.Canceled},
		} {
			t.Run(tc.name, func(t *testing.T) {
				ext := NewExternalManager("xray", "/usr/local/bin/xray", t.TempDir(), "127.0.0.1:0")
				ext.RunCmd = func(_ context.Context, name string, args ...string) ([]byte, error) {
					if name == "systemctl" && len(args) > 0 && args[0] == "is-active" {
						return []byte("inactive\n"), tc.retErr
					}
					return []byte("ok"), nil
				}
				st, err := ext.CheckRunState(context.Background())
				if st != ExternalStateUnknown || err == nil {
					t.Fatalf("C6-04 FAILED (%s): CheckRunState() = (%v, %v), want (%v, non-nil)", tc.name, st, err, ExternalStateUnknown)
				}
				if !errors.Is(err, tc.retErr) {
					t.Fatalf("C6-04 FAILED (%s): expected error wrapping %v, got %v", tc.name, tc.retErr, err)
				}
			})
		}
	})

	t.Run("active_stdout_with_non_nil_err_is_unknown_not_running", func(t *testing.T) {
		ext := NewExternalManager("xray", "/usr/local/bin/xray", t.TempDir(), "127.0.0.1:0")
		ext.RunCmd = func(_ context.Context, name string, args ...string) ([]byte, error) {
			if name == "systemctl" && len(args) > 0 && args[0] == "is-active" {
				return []byte("active\n"), fmt.Errorf("exit status 1")
			}
			return []byte("ok"), nil
		}
		st, err := ext.CheckRunState(context.Background())
		if st != ExternalStateUnknown || err == nil {
			t.Fatalf("C6-04 FAILED: CheckRunState() = (%v, %v), want (%v, non-nil)", st, err, ExternalStateUnknown)
		}
		if ext.IsRunning(context.Background()) {
			t.Fatal("C6-04 FAILED: IsRunning() must be false when active stdout is paired with non-nil error")
		}
	})
}
