package ops

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/AoiTrace/subseek-agent/internal/protocol"
)

type fakeXrayLifecycle struct {
	started int
	stopped int
}

func (f *fakeXrayLifecycle) StartLast(context.Context) error { f.started++; return nil }
func (f *fakeXrayLifecycle) Stop(context.Context) error      { f.stopped++; return nil }

func TestOpsAllNineWhitelistActionsAndMonotonicSeq(t *testing.T) {
	dir := t.TempDir()
	fakeBin := append([]byte{0x7f, 'E', 'L', 'F'}, []byte("subseek-xray-and-agent-binary")...)
	sum := sha256.Sum256(fakeBin)
	goodHash := hex.EncodeToString(sum[:])

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(fakeBin)
	}))
	defer srv.Close()

	var cmds []string
	lc := &fakeXrayLifecycle{}
	ex := &Executor{
		Version:         "1.2.3",
		Role:            protocol.RoleFull,
		XrayBinaryPath:  filepath.Join(dir, "xray"),
		SelfBinaryPath:  filepath.Join(dir, "subseek-agent"),
		GeoDataDir:      filepath.Join(dir, "geo"),
		AllowInsecureDL: true,
		XrayCtrl:        lc,
		LookPath:        func(bin string) (string, error) { if bin == "apt-get" { return "/usr/bin/apt-get", nil }; return "", os.ErrNotExist },
		RunCmd: func(ctx context.Context, name string, args ...string) ([]byte, error) {
			cmds = append(cmds, name+" "+strings.Join(args, " "))
			return []byte("ok"), nil
		},
	}
	_ = os.WriteFile(ex.SelfBinaryPath, []byte("old-agent"), 0o755)

	runAndCheck := func(op string, params map[string]string) {
		t.Helper()
		var out []protocol.OpsStreamPayload
		ex.Execute(context.Background(), protocol.OpsExecPayload{TaskID: op, Op: op, Params: params}, func(p protocol.OpsStreamPayload) {
			out = append(out, p)
		})
		if len(out) == 0 {
			t.Fatalf("%s produced no stream frames", op)
		}
		for i, f := range out {
			if f.Seq != uint64(i+1) {
				t.Fatalf("%s non-monotonic seq at %d: got %d", op, i, f.Seq)
			}
		}
		last := out[len(out)-1]
		if !last.Done || last.ExitCode != 0 || last.Progress != 100 || last.Stream != "status" {
			t.Fatalf("%s failed: %+v", op, last)
		}
	}

	runAndCheck(ActionXrayInstall, map[string]string{"url": srv.URL, "sha256": goodHash})
	runAndCheck(ActionXrayStart, nil)
	runAndCheck(ActionXrayRestart, nil)
	runAndCheck(ActionXrayStop, nil)
	runAndCheck(ActionXrayUninstall, nil)
	runAndCheck(ActionNginxInstall, nil)
	runAndCheck(ActionNginxReload, nil)
	runAndCheck(ActionAgentUpgrade, map[string]string{"url": srv.URL, "sha256": goodHash})
	runAndCheck(ActionGeoDataUpdate, map[string]string{"geoip_url": srv.URL + "/geoip.dat", "geosite_url": srv.URL + "/geosite.dat"})

	if lc.started != 2 || lc.stopped != 3 {
		t.Fatalf("unexpected lifecycle calls start=%d stop=%d", lc.started, lc.stopped)
	}
	if _, err := os.Stat(ex.XrayBinaryPath); !os.IsNotExist(err) {
		t.Fatal("expected xray binary removed after xray.uninstall")
	}

	// Reject arbitrary shell command and role violation.
	var denied []protocol.OpsStreamPayload
	ex.Execute(context.Background(), protocol.OpsExecPayload{TaskID: "bad", Op: "sh -c id"}, func(p protocol.OpsStreamPayload) { denied = append(denied, p) })
	if denied[len(denied)-1].ExitCode == 0 {
		t.Fatal("expected shell rejection")
	}
	ex.Role = protocol.RoleMonitorOnly
	var roleDenied []protocol.OpsStreamPayload
	ex.Execute(context.Background(), protocol.OpsExecPayload{TaskID: "rd", Op: ActionXrayRestart}, func(p protocol.OpsStreamPayload) { roleDenied = append(roleDenied, p) })
	if roleDenied[len(roleDenied)-1].ExitCode == 0 {
		t.Fatal("expected role guard rejection")
	}
}

func TestOpsDownloadSSRFAndSizeLimit(t *testing.T) {
	bigPayload := make([]byte, 2048)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(bigPayload)
	}))
	defer srv.Close()

	dir := t.TempDir()
	target := filepath.Join(dir, "subseek-agent")
	_ = os.WriteFile(target, []byte("old"), 0o755)
	sum := sha256.Sum256(bigPayload)

	// 1. Default AllowInsecureDL=false blocks http://127.0.0.1 and http://169.254.169.254.
	exSafe := &Executor{Version: "0.1.0", Role: protocol.RoleFull, SelfBinaryPath: target}
	for _, u := range []string{srv.URL, "https://169.254.169.254/latest/meta-data", "http://127.0.0.1/x"} {
		var out []protocol.OpsStreamPayload
		exSafe.Execute(context.Background(), protocol.OpsExecPayload{
			TaskID: "ssrf", Op: ActionAgentUpgrade,
			Params: map[string]string{"url": u, "sha256": hex.EncodeToString(sum[:])},
		}, func(p protocol.OpsStreamPayload) { out = append(out, p) })
		if out[len(out)-1].ExitCode == 0 {
			t.Fatalf("expected SSRF/HTTPS block for %s", u)
		}
	}

	// 2. MaxDownloadB rejects oversized download and cleans up temp file.
	exCap := &Executor{Version: "0.1.0", Role: protocol.RoleFull, SelfBinaryPath: target, AllowInsecureDL: true, MaxDownloadB: 512}
	var out []protocol.OpsStreamPayload
	exCap.Execute(context.Background(), protocol.OpsExecPayload{
		TaskID: "cap", Op: ActionAgentUpgrade,
		Params: map[string]string{"url": srv.URL, "sha256": hex.EncodeToString(sum[:])},
	}, func(p protocol.OpsStreamPayload) { out = append(out, p) })
	if out[len(out)-1].ExitCode == 0 {
		t.Fatal("expected size limit failure")
	}
	if _, err := os.Stat(target + ".stage.tmp"); !os.IsNotExist(err) {
		t.Fatal("expected temp download cleaned up")
	}
	if cur, _ := os.ReadFile(target); string(cur) != "old" {
		t.Fatalf("target modified on oversized download: %q", string(cur))
	}
}
