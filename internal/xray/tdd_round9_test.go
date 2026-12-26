package xray

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"

	wproto "github.com/AoiTrace/subseek-agent/internal/protocol"
)

func testSocksConfigJSON(t *testing.T) []byte {
	t.Helper()
	port := freeTCPPort(t)
	return []byte(fmt.Sprintf(`{
		"log": {"loglevel": "none"},
		"inbounds": [{"tag": "s1", "listen": "127.0.0.1", "port": %d, "protocol": "socks", "settings": {"auth": "noauth"}}],
		"outbounds": [{"tag": "direct", "protocol": "freedom"}]
	}`, port))
}

func TestControllerDisabledModeInitialStateAndSyncRejected(t *testing.T) {
	ctx := context.Background()
	var mu sync.Mutex
	var cmds []string
	ext := NewExternalManager("xray", "/usr/local/bin/xray", t.TempDir(), "127.0.0.1:0")
	ext.RunCmd = func(_ context.Context, name string, args ...string) ([]byte, error) {
		mu.Lock()
		cmds = append(cmds, name+" "+strings.Join(args, " "))
		mu.Unlock()
		return []byte("active"), nil
	}

	ctrl := NewController(ModeDisabled, nil, ext, "", "", "")
	defer ctrl.Close()

	if got := ctrl.Mode(); got != ModeDisabled {
		t.Fatalf("Mode() = %q, want %q", got, ModeDisabled)
	}
	mode, running, activeConns, onlineUsers := ctrl.Status(ctx)
	if mode != ModeDisabled || running || activeConns != 0 || onlineUsers != 0 {
		t.Fatalf("Status() = (%q, %v, %d, %d), want (%q, false, 0, 0)", mode, running, activeConns, onlineUsers, ModeDisabled)
	}
	if err := ctrl.StartLast(ctx); err == nil || !strings.Contains(err.Error(), "disabled") {
		t.Fatalf("StartLast() err = %v, want error containing disabled", err)
	}
	res := ctrl.SyncConfig(ctx, wproto.XrayConfigSyncPayload{
		Mode:       "full",
		Version:    1,
		FullConfig: json.RawMessage(testSocksConfigJSON(t)),
	})
	if res.OK || res.ActiveMode != ModeDisabled || !strings.Contains(res.Error, "disabled") {
		t.Fatalf("SyncConfig() while disabled = %+v, want OK=false ActiveMode=disabled Error=disabled", res)
	}
	if ctrl.Embedded().IsRunning() {
		t.Fatal("embedded xray must not start while disabled")
	}
	scan := ctrl.ScanInbounds(ctx, wproto.XrayInboundsScanPayload{IncludeUsers: true, IncludeConfDir: true})
	if !scan.OK || scan.Mode != ModeDisabled || len(scan.Inbounds) != 0 {
		t.Fatalf("ScanInbounds() while disabled = %+v, want OK=true Mode=disabled empty", scan)
	}

	mu.Lock()
	defer mu.Unlock()
	if len(cmds) != 0 {
		t.Fatalf("expected no external commands while disabled, got %v", cmds)
	}
}

func TestControllerDisableStopsEmbeddedCallsDrainAndReenables(t *testing.T) {
	ctx := context.Background()
	var cmds []string
	ext := NewExternalManager("xray", "/usr/local/bin/xray", t.TempDir(), "127.0.0.1:0")
	ext.RunCmd = func(_ context.Context, name string, args ...string) ([]byte, error) {
		cmds = append(cmds, name+" "+strings.Join(args, " "))
		return []byte("active"), nil
	}

	ctrl := NewController(ModeEmbedded, nil, ext, "", "", "")
	defer ctrl.Close()

	drainCalls := 0
	ctrl.SetBeforeRuntimeStop(func() {
		drainCalls++
	})

	cfgJSON := testSocksConfigJSON(t)
	if res := ctrl.SyncConfig(ctx, wproto.XrayConfigSyncPayload{
		Mode:       "full",
		Version:    1,
		ConfigHash: "h1",
		FullConfig: json.RawMessage(cfgJSON),
	}); !res.OK {
		t.Fatalf("initial SyncConfig failed: %+v", res)
	}
	if !ctrl.Embedded().IsRunning() {
		t.Fatal("expected embedded xray running before Disable")
	}

	if err := ctrl.Disable(ctx); err != nil {
		t.Fatalf("Disable() failed: %v", err)
	}
	if drainCalls != 1 {
		t.Fatalf("drainCalls = %d, want 1", drainCalls)
	}
	if ctrl.Embedded().IsRunning() {
		t.Fatal("expected embedded xray stopped after Disable")
	}
	if ctrl.Mode() != ModeDisabled {
		t.Fatalf("Mode() = %q, want %q", ctrl.Mode(), ModeDisabled)
	}
	if ctrl.ConfigVersion() != 0 || ctrl.ConfigHash() != "" {
		t.Fatalf("expected configVersion/hash reset after Disable, got ver=%d hash=%q", ctrl.ConfigVersion(), ctrl.ConfigHash())
	}
	if len(cmds) != 0 {
		t.Fatalf("expected external systemd untouched when disabling embedded mode, got %v", cmds)
	}

	// Second Disable is a clean no-op.
	if err := ctrl.Disable(ctx); err != nil {
		t.Fatalf("second Disable() failed: %v", err)
	}
	if drainCalls != 1 || len(cmds) != 0 {
		t.Fatalf("second Disable() had unexpected side effects: drainCalls=%d cmds=%v", drainCalls, cmds)
	}

	// SyncConfig remains rejected while disabled.
	if res := ctrl.SyncConfig(ctx, wproto.XrayConfigSyncPayload{
		Mode:       "full",
		Version:    2,
		ConfigHash: "h2",
		FullConfig: json.RawMessage(cfgJSON),
	}); res.OK || !strings.Contains(res.Error, "disabled") {
		t.Fatalf("expected SyncConfig rejected while disabled, got %+v", res)
	}

	// Re-enable cleanly via EnsureActiveMode and apply the same version v1 again.
	if !ctrl.EnsureActiveMode(ModeEmbedded) {
		t.Fatal("expected EnsureActiveMode(embedded) to transition from disabled")
	}
	if ctrl.EnsureActiveMode(ModeExternal) {
		t.Fatal("expected EnsureActiveMode(external) to be no-op when already embedded")
	}
	if ctrl.Mode() != ModeEmbedded {
		t.Fatalf("Mode() = %q, want %q", ctrl.Mode(), ModeEmbedded)
	}
	if res := ctrl.SyncConfig(ctx, wproto.XrayConfigSyncPayload{
		Mode:       "full",
		Version:    1,
		ConfigHash: "h1",
		FullConfig: json.RawMessage(cfgJSON),
	}); !res.OK {
		t.Fatalf("SyncConfig after re-enable failed: %+v", res)
	}
	if !ctrl.Embedded().IsRunning() || ctrl.ConfigVersion() != 1 {
		t.Fatalf("expected embedded running at v1 after re-enable, running=%v ver=%d", ctrl.Embedded().IsRunning(), ctrl.ConfigVersion())
	}
}

func TestControllerSwitchModeToDisabledAndBackToEmbedded(t *testing.T) {
	ctx := context.Background()
	ctrl := NewController(ModeEmbedded, nil, nil, "", "", "")
	defer ctrl.Close()

	drainCalls := 0
	ctrl.SetBeforeRuntimeStop(func() {
		drainCalls++
	})

	cfgJSON := testSocksConfigJSON(t)
	if res := ctrl.SyncConfig(ctx, wproto.XrayConfigSyncPayload{
		Mode:       "full",
		Version:    5,
		ConfigHash: "h5",
		FullConfig: json.RawMessage(cfgJSON),
	}); !res.OK {
		t.Fatalf("initial SyncConfig failed: %+v", res)
	}

	swOff := ctrl.SwitchMode(ctx, wproto.XrayModeSwitchPayload{TargetMode: ModeDisabled})
	if !swOff.OK || swOff.ActiveMode != ModeDisabled {
		t.Fatalf("SwitchMode(disabled) = %+v, want OK=true ActiveMode=disabled", swOff)
	}
	if ctrl.Embedded().IsRunning() || drainCalls != 1 {
		t.Fatalf("expected embedded stopped and drain called once, running=%v drain=%d", ctrl.Embedded().IsRunning(), drainCalls)
	}

	swOn := ctrl.SwitchMode(ctx, wproto.XrayModeSwitchPayload{
		TargetMode: ModeEmbedded,
		ConfigJSON: json.RawMessage(cfgJSON),
	})
	if !swOn.OK || swOn.ActiveMode != ModeEmbedded {
		t.Fatalf("SwitchMode(embedded) from disabled = %+v, want OK=true ActiveMode=embedded", swOn)
	}
	if !ctrl.Embedded().IsRunning() {
		t.Fatal("expected embedded xray running after switching back from disabled")
	}
}

func TestControllerDisableExternalOnlyStopsIfRunning(t *testing.T) {
	ctx := context.Background()

	t.Run("not_running_skips_stop", func(t *testing.T) {
		var cmds []string
		ext := NewExternalManager("xray", "/usr/local/bin/xray", t.TempDir(), "127.0.0.1:0")
		ext.RunCmd = func(_ context.Context, name string, args ...string) ([]byte, error) {
			cmd := name + " " + strings.Join(args, " ")
			cmds = append(cmds, cmd)
			if len(args) > 0 && args[0] == "is-active" {
				return []byte("inactive"), errors.New("inactive")
			}
			return []byte("ok"), nil
		}
		ctrl := NewController(ModeExternal, nil, ext, "", "", "")
		drainCalls := 0
		ctrl.SetBeforeRuntimeStop(func() { drainCalls++ })

		if err := ctrl.Disable(ctx); err != nil {
			t.Fatalf("Disable() failed: %v", err)
		}
		if ctrl.Mode() != ModeDisabled || drainCalls != 0 {
			t.Fatalf("unexpected state: mode=%q drain=%d", ctrl.Mode(), drainCalls)
		}
		joined := strings.Join(cmds, " | ")
		if strings.Contains(joined, "stop") {
			t.Fatalf("expected no stop command when external is inactive, got %s", joined)
		}
	})

	t.Run("running_drains_and_stops", func(t *testing.T) {
		var cmds []string
		active := true
		ext := NewExternalManager("xray", "/usr/local/bin/xray", t.TempDir(), "127.0.0.1:0")
		ext.RunCmd = func(_ context.Context, name string, args ...string) ([]byte, error) {
			cmd := name + " " + strings.Join(args, " ")
			cmds = append(cmds, cmd)
			if len(args) > 0 && args[0] == "is-active" {
				if active {
					return []byte("active"), nil
				}
				return []byte("inactive"), nil
			}
			if len(args) > 0 && args[0] == "stop" {
				active = false
			}
			return []byte("ok"), nil
		}
		ctrl := NewController(ModeExternal, nil, ext, "", "", "")
		drainCalls := 0
		ctrl.SetBeforeRuntimeStop(func() { drainCalls++ })

		if err := ctrl.Disable(ctx); err != nil {
			t.Fatalf("Disable() failed: %v", err)
		}
		if ctrl.Mode() != ModeDisabled || drainCalls != 1 {
			t.Fatalf("unexpected state: mode=%q drain=%d", ctrl.Mode(), drainCalls)
		}
		joined := strings.Join(cmds, " | ")
		if !strings.Contains(joined, "systemctl stop xray") {
			t.Fatalf("expected systemctl stop xray when external is active, got %s", joined)
		}
	})
}
