package ops

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"sync"
	"testing"

	"github.com/AoiTrace/subseek-agent/internal/protocol"
	"github.com/AoiTrace/subseek-agent/internal/xray"
)

func TestOpsXrayInstallAndUninstallInvalidateVersionCache(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	binPath := filepath.Join(dir, "xray")

	fakeBin := append([]byte{0x7f, 'E', 'L', 'F'}, []byte("subseek-xray-v26.11.0")...)
	sum := sha256.Sum256(fakeBin)
	goodHash := hex.EncodeToString(sum[:])

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(fakeBin)
	}))
	defer srv.Close()

	var (
		mu        sync.Mutex
		verOut    = "Xray 26.10.21 (Xray, Penetrates Everything.)\n"
		verErr    error
		extActive = true
	)
	ext := xray.NewExternalManager("xray", binPath, t.TempDir(), "127.0.0.1:0")
	ext.RunCmd = func(_ context.Context, name string, args ...string) ([]byte, error) {
		if len(args) == 1 && args[0] == "version" {
			mu.Lock()
			out, err := verOut, verErr
			mu.Unlock()
			return []byte(out), err
		}
		if name == "systemctl" && len(args) > 0 {
			mu.Lock()
			defer mu.Unlock()
			switch args[0] {
			case "is-active":
				if extActive {
					return []byte("active\n"), nil
				}
				return []byte("inactive\n"), errors.New("exit status 3")
			case "stop":
				extActive = false
			case "start":
				extActive = true
			}
		}
		return []byte("ok"), nil
	}
	ctrl := xray.NewController(xray.ModeExternal, nil, ext, "", "", "")
	defer ctrl.Close()

	if got := ctrl.RuntimeVersion(ctx); got != "external-xray/26.10.21" {
		t.Fatalf("primed RuntimeVersion() = %q, want external-xray/26.10.21", got)
	}

	ex := &Executor{
		Version:         "0.9.5",
		Role:            protocol.RoleFull,
		XrayBinaryPath:  binPath,
		AllowInsecureDL: true,
		XrayCtrl:        ctrl,
	}

	// Simulate upgraded binary after xray.install (Start/Stop is NOT called here).
	mu.Lock()
	verOut = "Xray 26.11.0 (Xray, Penetrates Everything.)\n"
	mu.Unlock()

	var installFrames []protocol.OpsStreamPayload
	ex.Execute(ctx, protocol.OpsExecPayload{
		TaskID: "inst-1",
		Op:     ActionXrayInstall,
		Params: map[string]string{"url": srv.URL, "sha256": goodHash},
	}, func(p protocol.OpsStreamPayload) {
		installFrames = append(installFrames, p)
	})
	if len(installFrames) == 0 || !installFrames[len(installFrames)-1].Done || installFrames[len(installFrames)-1].ExitCode != 0 {
		t.Fatalf("xray.install failed: %+v", installFrames)
	}
	if got := ctrl.RuntimeVersion(ctx); got != "external-xray/26.11.0" {
		t.Fatalf("after xray.install, RuntimeVersion() = %q, want external-xray/26.11.0", got)
	}

	// Switch controller to ModeDisabled so ctrl.Stop does not invoke ext.Stop;
	// this verifies uninstallXray itself invalidates the external version cache.
	if err := ctrl.Disable(ctx); err != nil {
		t.Fatalf("ctrl.Disable failed: %v", err)
	}
	mu.Lock()
	verOut = ""
	verErr = errors.New("binary removed")
	mu.Unlock()

	var uninstallFrames []protocol.OpsStreamPayload
	ex.Execute(ctx, protocol.OpsExecPayload{
		TaskID: "uninst-1",
		Op:     ActionXrayUninstall,
	}, func(p protocol.OpsStreamPayload) {
		uninstallFrames = append(uninstallFrames, p)
	})
	if len(uninstallFrames) == 0 || !uninstallFrames[len(uninstallFrames)-1].Done || uninstallFrames[len(uninstallFrames)-1].ExitCode != 0 {
		t.Fatalf("xray.uninstall failed: %+v", uninstallFrames)
	}
	if got := ext.RuntimeVersion(ctx); got != "external-xray" {
		t.Fatalf("after xray.uninstall, ext.RuntimeVersion() = %q, want external-xray", got)
	}
}
