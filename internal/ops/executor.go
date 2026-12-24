package ops

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/AoiTrace/subseek-agent/internal/config"
	"github.com/AoiTrace/subseek-agent/internal/protocol"
)

// Whitelisted actions (arbitrary shell commands are strictly forbidden).
const (
	ActionAgentVersion = "agent.version"
	ActionAgentHealth  = "agent.health"
	ActionAgentUpgrade = "agent.upgrade"
	ActionXrayStatus   = "xray.status"
	ActionXrayRestart  = "xray.restart"
	ActionNginxTest    = "nginx.test"
	ActionNginxReload  = "nginx.reload"
	ActionSysUptime    = "sys.uptime"
	ActionSysInfo      = "sys.info"
)

// EmitFunc streams incremental ops.stream payloads to Master (SSE relay).
type EmitFunc func(protocol.OpsStreamPayload)

// Executor runs strictly whitelisted operational commands with line-by-line streaming.
type Executor struct {
	Version         string
	Role            string
	XrayServiceName string
	NginxBin        string
	SelfBinaryPath  string
	AllowInsecureDL bool // tests only (allows http://127.0.0.1)
}

// Execute validates action against the whitelist and role guard, streams stdout/stderr
// line by line via emit, and finishes with a Done=true payload.
func (e *Executor) Execute(ctx context.Context, req protocol.OpsExecPayload, emit EmitFunc) {
	if emit == nil {
		emit = func(protocol.OpsStreamPayload) {}
	}
	send := func(stream, line string) {
		emit(protocol.OpsStreamPayload{
			TaskID: req.TaskID,
			Stream: stream,
			Line:   line,
		})
	}
	finish := func(code int, err error) {
		msg := ""
		if err != nil {
			msg = err.Error()
		}
		emit(protocol.OpsStreamPayload{
			TaskID:   req.TaskID,
			Stream:   "system",
			Done:     true,
			ExitCode: code,
			Error:    msg,
		})
	}

	timeout := 60 * time.Second
	if req.TimeoutSec > 0 && req.TimeoutSec <= 600 {
		timeout = time.Duration(req.TimeoutSec) * time.Second
	}
	tctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	if err := config.CheckRoleGuard(e.Role, req.Action); err != nil {
		finish(1, err)
		return
	}

	switch req.Action {
	case ActionAgentVersion:
		send("stdout", "subseek-agent "+e.Version+" ("+runtime.GOOS+"/"+runtime.GOARCH+")")
		finish(0, nil)
	case ActionAgentHealth:
		send("stdout", "status=ok role="+e.Role)
		finish(0, nil)
	case ActionSysInfo:
		host, _ := os.Hostname()
		send("stdout", fmt.Sprintf("hostname=%s os=%s arch=%s cpus=%d", host, runtime.GOOS, runtime.GOARCH, runtime.NumCPU()))
		finish(0, nil)
	case ActionSysUptime:
		if data, err := os.ReadFile("/proc/uptime"); err == nil {
			send("stdout", strings.TrimSpace(string(data)))
			finish(0, nil)
		} else {
			e.runStreamingCmd(tctx, send, finish, "uptime")
		}
	case ActionXrayStatus:
		svc := e.XrayServiceName
		if svc == "" {
			svc = "xray"
		}
		e.runStreamingCmd(tctx, send, finish, "systemctl", "status", "--no-pager", svc)
	case ActionXrayRestart:
		svc := e.XrayServiceName
		if svc == "" {
			svc = "xray"
		}
		e.runStreamingCmd(tctx, send, finish, "systemctl", "restart", svc)
	case ActionNginxTest:
		bin := e.NginxBin
		if bin == "" {
			bin = "nginx"
		}
		e.runStreamingCmd(tctx, send, finish, bin, "-t")
	case ActionNginxReload:
		bin := e.NginxBin
		if bin == "" {
			bin = "nginx"
		}
		e.runStreamingCmd(tctx, send, finish, bin, "-s", "reload")
	case ActionAgentUpgrade:
		err := e.upgradeSelf(tctx, req.Args["url"], req.Args["sha256"], send)
		if err != nil {
			finish(1, err)
			return
		}
		finish(0, nil)
	default:
		finish(126, fmt.Errorf("ops action %q is not in whitelist", req.Action))
	}
}

func (e *Executor) runStreamingCmd(ctx context.Context, send func(string, string), finish func(int, error), name string, args ...string) {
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
			send(kind, sc.Text())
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

func (e *Executor) upgradeSelf(ctx context.Context, rawURL, expectedSHA256 string, send func(string, string)) error {
	expected := strings.ToLower(strings.TrimSpace(expectedSHA256))
	if len(expected) != 64 {
		return errors.New("agent.upgrade requires a valid 64-hex sha256 digest")
	}
	parsed, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil || parsed.Host == "" {
		return fmt.Errorf("invalid upgrade url %q", rawURL)
	}
	if parsed.Scheme != "https" && !(e.AllowInsecureDL && parsed.Scheme == "http") {
		return fmt.Errorf("upgrade url must use https (got %q)", parsed.Scheme)
	}
	target := e.SelfBinaryPath
	if target == "" {
		target, err = os.Executable()
		if err != nil {
			return fmt.Errorf("resolve executable path: %w", err)
		}
	}
	send("system", "downloading update from "+parsed.Host)

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, parsed.String(), nil)
	if err != nil {
		return err
	}
	resp, err := (&http.Client{Timeout: 2 * time.Minute}).Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("upgrade download HTTP %d", resp.StatusCode)
	}

	dir := filepath.Dir(target)
	tmpFile, err := os.CreateTemp(dir, ".subseek-upgrade-*")
	if err != nil {
		return err
	}
	tmpPath := tmpFile.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()

	h := sha256.New()
	if _, err := io.Copy(io.MultiWriter(tmpFile, h), resp.Body); err != nil {
		_ = tmpFile.Close()
		return err
	}
	if err := tmpFile.Close(); err != nil {
		return err
	}

	got := hex.EncodeToString(h.Sum(nil))
	if !bytes.Equal([]byte(got), []byte(expected)) {
		return fmt.Errorf("sha256 mismatch: got %s want %s", got, expected)
	}
	if err := verifyExecutableHeader(tmpPath); err != nil {
		return err
	}
	if err := os.Chmod(tmpPath, 0o755); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, target); err != nil {
		return fmt.Errorf("atomic replace failed: %w", err)
	}
	cleanup = false
	send("stdout", "upgrade verified and installed sha256="+got)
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
