package ops

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/AoiTrace/subseek-agent/internal/config"
	"github.com/AoiTrace/subseek-agent/internal/netguard"
	"github.com/AoiTrace/subseek-agent/internal/protocol"
	"github.com/AoiTrace/subseek-agent/internal/xray"
)

// All 9 core whitelisted operational actions (+ diagnostics).
// Arbitrary shell strings are strictly forbidden.
const (
	ActionXrayInstall   = "xray.install"
	ActionXrayStart     = "xray.start"
	ActionXrayStop      = "xray.stop"
	ActionXrayRestart   = "xray.restart"
	ActionXrayUninstall = "xray.uninstall"
	ActionNginxInstall  = "nginx.install"
	ActionNginxReload   = "nginx.reload"
	ActionAgentUpgrade  = "agent.upgrade"
	ActionGeoDataUpdate = "geodata.update"

	// Diagnostic helpers.
	ActionAgentVersion = "agent.version"
	ActionAgentHealth  = "agent.health"
	ActionXrayStatus   = "xray.status"
	ActionNginxTest    = "nginx.test"
	ActionSysUptime    = "sys.uptime"
	ActionSysInfo      = "sys.info"
)

// CmdRunner abstracts exec calls for unit testing without shell invocation.
type CmdRunner func(ctx context.Context, name string, args ...string) ([]byte, error)

// XrayLifecycle links ops xray.start/stop/restart to the active xray.Controller.
type XrayLifecycle interface {
	StartLast(ctx context.Context) error
	Stop(ctx context.Context) error
}

// EmitFunc streams ordered ops.stream payloads to Master (SSE relay).
type EmitFunc func(protocol.OpsStreamPayload)

// Executor runs strictly whitelisted operational commands with monotonic seq & progress.
type Executor struct {
	roleMu          sync.RWMutex
	Version         string
	Role            string
	XrayServiceName string
	XrayBinaryPath  string
	GeoDataDir      string
	GeoIPURL        string
	GeoSiteURL      string
	NginxBin        string
	SelfBinaryPath  string
	AllowInsecureDL bool // tests only (allows http://127.0.0.1)
	MaxDownloadB    int64
	XrayCtrl        XrayLifecycle
	RunCmd          CmdRunner
	LookPath        func(string) (string, error)
}

func (e *Executor) lookPath(bin string) bool {
	lp := e.LookPath
	if lp == nil {
		lp = exec.LookPath
	}
	_, err := lp(bin)
	return err == nil
}

// SetRole updates the executor's runtime role guard in a race-free manner.
func (e *Executor) SetRole(role string) {
	e.roleMu.Lock()
	e.Role = role
	e.roleMu.Unlock()
}

func (e *Executor) currentRole() string {
	e.roleMu.RLock()
	defer e.roleMu.RUnlock()
	return e.Role
}

func (e *Executor) maxBytes() int64 {
	if e.MaxDownloadB > 0 {
		return e.MaxDownloadB
	}
	return netguard.MaxDownloadBytes
}

// Execute validates action against the whitelist and role guard, streams stdout/stderr/status
// frames with monotonically increasing seq and progress (0-100), and terminates with Done=true.
func (e *Executor) Execute(ctx context.Context, req protocol.OpsExecPayload, emit EmitFunc) {
	if emit == nil {
		emit = func(protocol.OpsStreamPayload) {}
	}
	var seq atomic.Uint64
	send := func(stream, line string, progress int) {
		if progress < 0 {
			progress = 0
		}
		if progress > 100 {
			progress = 100
		}
		emit(protocol.OpsStreamPayload{
			TaskID:   req.TaskID,
			Seq:      seq.Add(1),
			Stream:   stream,
			Line:     line,
			Progress: progress,
		})
	}
	finish := func(code int, err error) {
		msg := ""
		if err != nil {
			msg = err.Error()
		}
		prog := 100
		if code != 0 {
			prog = 0
		}
		emit(protocol.OpsStreamPayload{
			TaskID:   req.TaskID,
			Seq:      seq.Add(1),
			Stream:   "status",
			Progress: prog,
			Done:     true,
			ExitCode: code,
			Error:    msg,
		})
	}

	op := req.EffectiveOp()
	params := req.EffectiveParams()

	timeout := 120 * time.Second
	if req.TimeoutSec > 0 && req.TimeoutSec <= 600 {
		timeout = time.Duration(req.TimeoutSec) * time.Second
	}
	tctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	if err := config.CheckRoleGuard(e.currentRole(), op); err != nil {
		finish(1, err)
		return
	}

	svc := e.XrayServiceName
	if svc == "" {
		svc = "xray"
	}
	nginxBin := e.NginxBin
	if nginxBin == "" {
		nginxBin = "nginx"
	}

	switch op {
	case ActionAgentVersion:
		send("stdout", "subseek-agent "+e.Version+" ("+runtime.GOOS+"/"+runtime.GOARCH+")", 50)
		finish(0, nil)
	case ActionAgentHealth:
		send("stdout", "status=ok role="+e.Role, 50)
		finish(0, nil)
	case ActionSysInfo:
		host, _ := os.Hostname()
		send("stdout", fmt.Sprintf("hostname=%s os=%s arch=%s cpus=%d", host, runtime.GOOS, runtime.GOARCH, runtime.NumCPU()), 50)
		finish(0, nil)
	case ActionSysUptime:
		if data, err := os.ReadFile("/proc/uptime"); err == nil {
			send("stdout", strings.TrimSpace(string(data)), 50)
			finish(0, nil)
		} else {
			e.runStreamingCmd(tctx, send, finish, "uptime")
		}
	case ActionXrayStatus:
		e.runStreamingCmd(tctx, send, finish, "systemctl", "status", "--no-pager", svc)
	case ActionXrayStart:
		send("status", "starting xray", 20)
		if e.XrayCtrl != nil {
			if err := e.XrayCtrl.StartLast(tctx); err != nil {
				finish(1, err)
				return
			}
			send("stdout", "xray started", 90)
			finish(0, nil)
			return
		}
		e.runStreamingCmd(tctx, send, finish, "systemctl", "start", svc)
	case ActionXrayStop:
		send("status", "stopping xray", 20)
		if e.XrayCtrl != nil {
			if err := e.XrayCtrl.Stop(tctx); err != nil {
				finish(1, err)
				return
			}
			send("stdout", "xray stopped", 90)
			finish(0, nil)
			return
		}
		e.runStreamingCmd(tctx, send, finish, "systemctl", "stop", svc)
	case ActionXrayRestart:
		send("status", "restarting xray", 20)
		if e.XrayCtrl != nil {
			_ = e.XrayCtrl.Stop(tctx)
			if err := e.XrayCtrl.StartLast(tctx); err != nil {
				finish(1, err)
				return
			}
			send("stdout", "xray restarted", 90)
			finish(0, nil)
			return
		}
		e.runStreamingCmd(tctx, send, finish, "systemctl", "restart", svc)
	case ActionXrayInstall:
		if err := e.installXray(tctx, params, send); err != nil {
			finish(1, err)
			return
		}
		finish(0, nil)
	case ActionXrayUninstall:
		if err := e.uninstallXray(tctx, svc, send); err != nil {
			finish(1, err)
			return
		}
		finish(0, nil)
	case ActionNginxInstall:
		e.installNginx(tctx, send, finish)
	case ActionNginxTest:
		e.runStreamingCmd(tctx, send, finish, nginxBin, "-t")
	case ActionNginxReload:
		send("status", "validating nginx config", 25)
		if out, err := e.execSimple(tctx, nginxBin, "-t"); err != nil {
			if len(out) > 0 {
				send("stderr", strings.TrimSpace(string(out)), 25)
			}
			finish(1, fmt.Errorf("nginx -t failed: %w", err))
			return
		}
		send("status", "reloading nginx", 70)
		e.runStreamingCmd(tctx, send, finish, nginxBin, "-s", "reload")
	case ActionGeoDataUpdate:
		dir := params["geodata_dir"]
		if dir == "" {
			dir = e.GeoDataDir
		}
		geoipURL := params["geoip_url"]
		if geoipURL == "" {
			geoipURL = e.GeoIPURL
		}
		geositeURL := params["geosite_url"]
		if geositeURL == "" {
			geositeURL = e.GeoSiteURL
		}
		send("status", "updating geodata files", 30)
		if err := xray.EnsureGeoDataWithOptions(tctx, dir, geoipURL, geositeURL, true, e.AllowInsecureDL); err != nil {
			finish(1, err)
			return
		}
		send("stdout", "geodata updated in "+dir, 95)
		finish(0, nil)
	case ActionAgentUpgrade:
		if err := e.upgradeSelf(tctx, params["url"], params["sha256"], send); err != nil {
			finish(1, err)
			return
		}
		finish(0, nil)
	default:
		finish(126, fmt.Errorf("ops action %q is not in whitelist", op))
	}
}

func (e *Executor) execSimple(ctx context.Context, name string, args ...string) ([]byte, error) {
	if e.RunCmd != nil {
		return e.RunCmd(ctx, name, args...)
	}
	return exec.CommandContext(ctx, name, args...).CombinedOutput()
}

func (e *Executor) installXray(ctx context.Context, params map[string]string, send func(string, string, int)) error {
	rawURL := strings.TrimSpace(params["url"])
	expectedSHA := strings.TrimSpace(params["sha256"])
	if rawURL == "" {
		return errors.New("xray.install requires params.url")
	}
	if len(expectedSHA) != 64 {
		return errors.New("xray.install requires a valid 64-hex params.sha256")
	}
	target := e.XrayBinaryPath
	if target == "" {
		target = "/usr/local/bin/xray"
	}
	if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
		return err
	}
	send("status", "downloading xray binary", 25)
	if err := netguard.DownloadAtomic(ctx, rawURL, target, expectedSHA, e.maxBytes(), e.AllowInsecureDL, 0o755); err != nil {
		return err
	}
	if err := verifyExecutableHeader(target); err != nil {
		_ = os.Remove(target)
		return err
	}
	e.invalidateXrayVersionCache()
	send("stdout", "xray installed at "+target, 95)
	return nil
}

func (e *Executor) invalidateXrayVersionCache() {
	if inv, ok := e.XrayCtrl.(interface{ InvalidateVersionCache() }); ok {
		inv.InvalidateVersionCache()
	}
}

func (e *Executor) uninstallXray(ctx context.Context, svc string, send func(string, string, int)) error {
	send("status", "stopping xray service", 30)
	if e.XrayCtrl != nil {
		_ = e.XrayCtrl.Stop(ctx)
	} else {
		_, _ = e.execSimple(ctx, "systemctl", "stop", svc)
	}
	target := e.XrayBinaryPath
	if target == "" {
		target = "/usr/local/bin/xray"
	}
	send("status", "removing xray binary", 70)
	if err := os.Remove(target); err != nil && !os.IsNotExist(err) {
		return err
	}
	e.invalidateXrayVersionCache()
	send("stdout", "xray uninstalled", 95)
	return nil
}

func (e *Executor) installNginx(ctx context.Context, send func(string, string, int), finish func(int, error)) {
	send("status", "detecting package manager", 15)
	switch {
	case e.lookPath("apt-get"):
		send("status", "installing nginx via apt-get", 40)
		e.runStreamingCmd(ctx, send, finish, "apt-get", "install", "-y", "nginx")
	case e.lookPath("dnf"):
		send("status", "installing nginx via dnf", 40)
		e.runStreamingCmd(ctx, send, finish, "dnf", "install", "-y", "nginx")
	case e.lookPath("yum"):
		send("status", "installing nginx via yum", 40)
		e.runStreamingCmd(ctx, send, finish, "yum", "install", "-y", "nginx")
	default:
		finish(1, errors.New("no supported package manager (apt-get/dnf/yum) found"))
	}
}

func (e *Executor) runStreamingCmd(ctx context.Context, send func(string, string, int), finish func(int, error), name string, args ...string) {
	if e.RunCmd != nil {
		out, err := e.RunCmd(ctx, name, args...)
		if len(out) > 0 {
			for _, line := range strings.Split(strings.TrimRight(string(out), "\n"), "\n") {
				if err != nil {
					send("stderr", line, 60)
				} else {
					send("stdout", line, 80)
				}
			}
		}
		if err != nil {
			finish(1, err)
			return
		}
		finish(0, nil)
		return
	}

	cmd := exec.CommandContext(ctx, name, args...)
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		finish(1, err)
		return
	}
	stderr, err := cmd.StderrPipe()
	if err != nil {
		finish(1, err)
		return
	}
	if err := cmd.Start(); err != nil {
		finish(1, err)
		return
	}

	doneCh := make(chan struct{}, 2)
	stream := func(kind string, r io.Reader) {
		defer func() { doneCh <- struct{}{} }()
		sc := bufio.NewScanner(r)
		sc.Buffer(make([]byte, 4096), 256*1024)
		for sc.Scan() {
			send(kind, sc.Text(), 60)
		}
	}
	go stream("stdout", stdout)
	go stream("stderr", stderr)
	<-doneCh
	<-doneCh

	err = cmd.Wait()
	if err != nil {
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			finish(exitErr.ExitCode(), err)
			return
		}
		finish(1, err)
		return
	}
	finish(0, nil)
}

func (e *Executor) upgradeSelf(ctx context.Context, rawURL, expectedSHA256 string, send func(string, string, int)) error {
	expected := strings.ToLower(strings.TrimSpace(expectedSHA256))
	if len(expected) != 64 {
		return errors.New("agent.upgrade requires a valid 64-hex sha256 digest")
	}
	target := e.SelfBinaryPath
	if target == "" {
		var err error
		target, err = os.Executable()
		if err != nil {
			return fmt.Errorf("resolve executable path: %w", err)
		}
	}
	send("status", "downloading agent update", 25)
	stagePath := target + ".stage"
	defer os.Remove(stagePath)

	if err := netguard.DownloadAtomic(ctx, rawURL, stagePath, expected, e.maxBytes(), e.AllowInsecureDL, 0o755); err != nil {
		return err
	}
	send("status", "verifying executable header", 75)
	if err := verifyExecutableHeader(stagePath); err != nil {
		return err
	}
	if err := os.Rename(stagePath, target); err != nil {
		return fmt.Errorf("atomic replace failed: %w", err)
	}
	send("stdout", "upgrade verified and installed sha256="+expected, 95)
	return nil
}

func verifyExecutableHeader(path string) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	var magic [4]byte
	if _, err := io.ReadFull(f, magic[:]); err != nil {
		return fmt.Errorf("binary too small: %w", err)
	}
	if runtime.GOOS == "linux" && !bytes.Equal(magic[:], []byte{0x7f, 'E', 'L', 'F'}) {
		return errors.New("downloaded binary is not a valid ELF executable")
	}
	return nil
}
