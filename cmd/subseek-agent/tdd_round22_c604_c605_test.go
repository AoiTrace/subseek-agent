package main

import (
	"context"
	"fmt"
	"path/filepath"
	"sync"
	"testing"

	"github.com/AoiTrace/subseek-agent/internal/config"
	"github.com/AoiTrace/subseek-agent/internal/control"
	"github.com/AoiTrace/subseek-agent/internal/protocol"
	"github.com/AoiTrace/subseek-agent/internal/xray"
)

func newC604AgentRuntime(t *testing.T) (*agentRuntime, *control.Client) {
	t.Helper()
	cfg := config.DefaultConfig()
	cfg.ServerID = 1
	cfg.Role = protocol.RoleFull
	cfg.XrayMode = xray.ModeExternal
	cfg.XrayBinary = "/usr/local/bin/xray"
	cfg.StatsQueuePath = filepath.Join(t.TempDir(), "stats_queue.json")
	rt := newAgentRuntime(cfg)
	t.Cleanup(func() { rt.close() })

	cli, err := control.NewClient(control.ClientConfig{
		ServerID:       1,
		Token:          "t",
		Secret:         "s",
		Mode:           "ws",
		MasterURL:      "http://127.0.0.1:1",
		StatsQueuePath: cfg.StatsQueuePath,
	})
	if err != nil {
		t.Fatal(err)
	}
	cli.SetConfigVersion(93)
	rt.client = cli
	return rt, cli
}

// T6-05 (C6-04): Pre-stop `systemctl is-active` timeout or D-Bus error must NOT
// be misread as "already stopped"; the agent must retain ModeExternal and
// ConfigVersion=93, and stop + converge once the command runner recovers.
func TestT605_PreStopIsActiveTimeoutRetainsModeConfigVersionAndRetries(t *testing.T) {
	cases := []struct {
		name string
		out  []byte
		err  error
	}{
		{name: "deadline_exceeded", out: nil, err: context.DeadlineExceeded},
		{name: "dbus_exit_status_1", out: []byte("Failed to connect to bus: Connection refused\n"), err: fmt.Errorf("exit status 1")},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rt, cli := newC604AgentRuntime(t)

			var (
				mu         sync.Mutex
				extRunning = true
				faulty     = true
				stopCalls  int
			)
			rt.xrayCtrl.External().RunCmd = func(_ context.Context, name string, args ...string) ([]byte, error) {
				mu.Lock()
				defer mu.Unlock()
				if name == "systemctl" && len(args) >= 1 {
					switch args[0] {
					case "is-active":
						if faulty {
							return tc.out, tc.err
						}
						if extRunning {
							return []byte("active\n"), nil
						}
						return []byte("inactive\n"), fmt.Errorf("exit status 3")
					case "stop":
						stopCalls++
						if faulty {
							return []byte("Failed to stop xray.service: timeout"), context.DeadlineExceeded
						}
						extRunning = false
						return []byte(""), nil
					}
				}
				if name == "pkill" {
					if faulty {
						return []byte("pkill timeout"), context.DeadlineExceeded
					}
					extRunning = false
					return []byte(""), nil
				}
				return []byte("ok"), nil
			}

			rt.applyDynamicAck(context.Background(), control.RegisterAckInfo{
				Role:     protocol.RoleMonitorOnly,
				XrayMode: xray.ModeDisabled,
			})
			if got := rt.xrayCtrl.Mode(); got != xray.ModeExternal {
				t.Fatalf("T6-05 FAILED (%s): Mode() = %q, want %q", tc.name, got, xray.ModeExternal)
			}
			if got := cli.ConfigVersion(); got != 93 {
				t.Fatalf("T6-05 FAILED (%s): ConfigVersion() = %d, want 93", tc.name, got)
			}
			mu.Lock()
			firstStops := stopCalls
			stillRunning := extRunning
			mu.Unlock()
			if firstStops == 0 {
				t.Fatalf("T6-05 FAILED (%s): expected stop attempt instead of skipping on unknown is-active", tc.name)
			}
			if !stillRunning {
				t.Fatalf("T6-05 FAILED (%s): expected external still marked running while faulty", tc.name)
			}

			// Recover command runner and trigger a single stats collection tick.
			mu.Lock()
			faulty = false
			mu.Unlock()
			if err := rt.collectAndEnqueueStatsWithClient(cli); err != nil {
				t.Fatalf("collectAndEnqueueStatsWithClient failed: %v", err)
			}

			mu.Lock()
			finalRunning := extRunning
			finalStops := stopCalls
			mu.Unlock()
			if finalRunning {
				t.Fatalf("T6-05 FAILED (%s): expected external stopped after recovery", tc.name)
			}
			if finalStops < 2 {
				t.Fatalf("T6-05 FAILED (%s): expected stop retried on recovery, got %d", tc.name, finalStops)
			}
			if got := rt.xrayCtrl.Mode(); got != xray.ModeDisabled {
				t.Fatalf("T6-05 FAILED (%s): Mode() = %q after recovery, want %q", tc.name, got, xray.ModeDisabled)
			}
			if got := cli.ConfigVersion(); got != 0 {
				t.Fatalf("T6-05 FAILED (%s): ConfigVersion() = %d after recovery, want 0", tc.name, got)
			}
		})
	}
}

// T6-06 (C6-04): When `systemctl stop` returns 0 but post-stop `systemctl is-active`
// times out or reports a transitional state, the agent must keep ModeExternal and
// ConfigVersion=93 until a subsequent stats tick verifies stopped state (or stops
// a still-running external process).
func TestT606_PostStopIsActiveTimeoutRetainsPendingVerificationAndConverges(t *testing.T) {
	t.Run("stopped_but_post_check_timeout", func(t *testing.T) {
		rt, cli := newC604AgentRuntime(t)

		var (
			mu          sync.Mutex
			extRunning  = true
			postTimeout = true
			stopCalls   int
		)
		rt.xrayCtrl.External().RunCmd = func(_ context.Context, name string, args ...string) ([]byte, error) {
			mu.Lock()
			defer mu.Unlock()
			if name == "systemctl" && len(args) >= 1 {
				switch args[0] {
				case "is-active":
					if extRunning {
						return []byte("active\n"), nil
					}
					if postTimeout {
						return nil, context.DeadlineExceeded
					}
					return []byte("inactive\n"), fmt.Errorf("exit status 3")
				case "stop":
					stopCalls++
					extRunning = false
					return []byte(""), nil
				}
			}
			return []byte("ok"), nil
		}

		rt.applyDynamicAck(context.Background(), control.RegisterAckInfo{
			Role:     protocol.RoleMonitorOnly,
			XrayMode: xray.ModeDisabled,
		})
		if got := rt.xrayCtrl.Mode(); got != xray.ModeExternal {
			t.Fatalf("T6-06 FAILED: Mode() = %q after post-stop timeout, want %q", got, xray.ModeExternal)
		}
		if got := cli.ConfigVersion(); got != 93 {
			t.Fatalf("T6-06 FAILED: ConfigVersion() = %d after post-stop timeout, want 93", got)
		}

		mu.Lock()
		postTimeout = false
		mu.Unlock()
		if err := rt.collectAndEnqueueStatsWithClient(cli); err != nil {
			t.Fatalf("collectAndEnqueueStatsWithClient failed: %v", err)
		}
		mu.Lock()
		stillRunning := extRunning
		stops := stopCalls
		mu.Unlock()
		if stillRunning || stops != 1 {
			t.Fatalf("T6-06 FAILED: expected stopped without redundant stop (running=%v stops=%d)", stillRunning, stops)
		}
		if got := rt.xrayCtrl.Mode(); got != xray.ModeDisabled {
			t.Fatalf("T6-06 FAILED: Mode() = %q after recovery, want %q", got, xray.ModeDisabled)
		}
		if got := cli.ConfigVersion(); got != 0 {
			t.Fatalf("T6-06 FAILED: ConfigVersion() = %d after recovery, want 0", got)
		}
	})

	t.Run("stop_exit0_but_deactivating_then_still_active", func(t *testing.T) {
		rt, cli := newC604AgentRuntime(t)

		var (
			mu          sync.Mutex
			extRunning  = true
			stopCalls   int
			postUnknown = true
		)
		rt.xrayCtrl.External().RunCmd = func(_ context.Context, name string, args ...string) ([]byte, error) {
			mu.Lock()
			defer mu.Unlock()
			if name == "systemctl" && len(args) >= 1 {
				switch args[0] {
				case "is-active":
					if postUnknown && stopCalls == 1 {
						return []byte("deactivating\n"), fmt.Errorf("exit status 3")
					}
					if extRunning {
						return []byte("active\n"), nil
					}
					return []byte("inactive\n"), fmt.Errorf("exit status 3")
				case "stop":
					stopCalls++
					if stopCalls == 1 {
						// First stop returned exit 0 without actually terminating the process.
						return []byte(""), nil
					}
					extRunning = false
					return []byte(""), nil
				}
			}
			return []byte("ok"), nil
		}

		rt.applyDynamicAck(context.Background(), control.RegisterAckInfo{
			Role:     protocol.RoleMonitorOnly,
			XrayMode: xray.ModeDisabled,
		})
		if got := rt.xrayCtrl.Mode(); got != xray.ModeExternal {
			t.Fatalf("T6-06 FAILED: Mode() = %q while deactivating, want %q", got, xray.ModeExternal)
		}
		if got := cli.ConfigVersion(); got != 93 {
			t.Fatalf("T6-06 FAILED: ConfigVersion() = %d while deactivating, want 93", got)
		}

		mu.Lock()
		postUnknown = false
		mu.Unlock()
		if err := rt.collectAndEnqueueStatsWithClient(cli); err != nil {
			t.Fatalf("collectAndEnqueueStatsWithClient failed: %v", err)
		}
		mu.Lock()
		stillRunning := extRunning
		stops := stopCalls
		mu.Unlock()
		if stillRunning || stops != 2 {
			t.Fatalf("T6-06 FAILED: expected recovery to re-stop live process (running=%v stops=%d)", stillRunning, stops)
		}
		if got := rt.xrayCtrl.Mode(); got != xray.ModeDisabled {
			t.Fatalf("T6-06 FAILED: Mode() = %q after recovery, want %q", got, xray.ModeDisabled)
		}
		if got := cli.ConfigVersion(); got != 0 {
			t.Fatalf("T6-06 FAILED: ConfigVersion() = %d after recovery, want 0", got)
		}
	})
}
