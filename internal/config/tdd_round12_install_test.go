package config

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/AoiTrace/subseek-agent/internal/protocol"
)

func installScriptPath(t *testing.T) string {
	t.Helper()
	p, err := filepath.Abs(filepath.Join("..", "..", "install.sh"))
	if err != nil {
		t.Fatalf("resolve install.sh: %v", err)
	}
	return p
}

func runInstallScript(t *testing.T, env []string, args ...string) (stdout, stderr string, err error) {
	t.Helper()
	cmdArgs := append([]string{installScriptPath(t)}, args...)
	cmd := exec.Command("bash", cmdArgs...)
	if len(env) > 0 {
		cmd.Env = append(os.Environ(), env...)
	}
	var outBuf, errBuf bytes.Buffer
	cmd.Stdout = &outBuf
	cmd.Stderr = &errBuf
	err = cmd.Run()
	return outBuf.String(), errBuf.String(), err
}

func TestInstallScriptHelpIncludesDisabledXrayMode(t *testing.T) {
	stdout, stderr, err := runInstallScript(t, nil, "--help")
	if err != nil {
		t.Fatalf("install.sh --help failed: %v (stderr=%q)", err, stderr)
	}
	want := "embedded | external | disabled (default: embedded for full, disabled otherwise)"
	if !strings.Contains(stdout, want) {
		t.Fatalf("help output missing %q; got:\n%s", want, stdout)
	}
}

func TestInstallScriptRejectsInvalidXrayMode(t *testing.T) {
	_, stderr, err := runInstallScript(t, nil, "status", "--role", "full", "--xray-mode", "bogus")
	if err == nil {
		t.Fatalf("expected non-zero exit for invalid xray-mode bogus")
	}
	if !strings.Contains(stderr, "Error: invalid xray-mode: bogus") {
		t.Fatalf("unexpected stderr: %q", stderr)
	}
}

func TestInstallScriptAcceptsDisabledXrayMode(t *testing.T) {
	_, stderr, err := runInstallScript(t, nil, "status", "--role", "full", "--xray-mode", "disabled", "--server-id", "notanint")
	if err == nil {
		t.Fatalf("expected non-zero exit for invalid server-id")
	}
	if strings.Contains(stderr, "invalid xray-mode") {
		t.Fatalf("install.sh rejected --xray-mode disabled: %q", stderr)
	}
	if !strings.Contains(stderr, "Error: --server-id must be a positive integer") {
		t.Fatalf("expected server-id validation error after xray-mode validation, got: %q", stderr)
	}
}

func TestInstallScriptWritesExpectedXrayModeByRole(t *testing.T) {
	raw, err := os.ReadFile(installScriptPath(t))
	if err != nil {
		t.Fatalf("read install.sh: %v", err)
	}
	for _, v := range []string{
		"SUBSEEK_AGENT_BIN_PATH",
		"SUBSEEK_AGENT_CFG_DIR",
		"SUBSEEK_AGENT_DATA_DIR",
		"SUBSEEK_AGENT_UNIT_PATH",
	} {
		if !strings.Contains(string(raw), v) {
			t.Fatalf("install.sh missing %s override required to test install safely without touching host paths", v)
		}
	}

	cases := []struct {
		name         string
		role         string
		xrayModeArg  string
		wantXrayMode string
	}{
		{name: "full_default_embedded", role: protocol.RoleFull, wantXrayMode: "embedded"},
		{name: "full_explicit_disabled", role: protocol.RoleFull, xrayModeArg: "disabled", wantXrayMode: "disabled"},
		{name: "full_explicit_external", role: protocol.RoleFull, xrayModeArg: "external", wantXrayMode: "external"},
		{name: "monitor_only_default_disabled", role: protocol.RoleMonitorOnly, wantXrayMode: "disabled"},
		{name: "lite_landing_default_disabled", role: protocol.RoleLiteLanding, wantXrayMode: "disabled"},
		{name: "lite_landing_normalizes_embedded_to_disabled", role: protocol.RoleLiteLanding, xrayModeArg: "embedded", wantXrayMode: "disabled"},
		{name: "monitor_only_normalizes_external_to_disabled", role: protocol.RoleMonitorOnly, xrayModeArg: "external", wantXrayMode: "disabled"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			tmp := t.TempDir()
			fakeBin := filepath.Join(tmp, "fakebin")
			if err := os.MkdirAll(fakeBin, 0o755); err != nil {
				t.Fatal(err)
			}

			fakeID := filepath.Join(fakeBin, "id")
			idScript := "#!/usr/bin/env bash\nif [[ \"${1:-}\" == \"-u\" ]]; then echo 0; else exec /usr/bin/id \"$@\"; fi\n"
			if err := os.WriteFile(fakeID, []byte(idScript), 0o755); err != nil {
				t.Fatal(err)
			}

			stubAgent := filepath.Join(fakeBin, "stub-agent")
			if err := os.WriteFile(stubAgent, []byte("#!/usr/bin/env bash\nexit 0\n"), 0o755); err != nil {
				t.Fatal(err)
			}

			fakeCurl := filepath.Join(fakeBin, "curl")
			curlScript := `#!/usr/bin/env bash
set -euo pipefail
url=""
out=""
while [[ $# -gt 0 ]]; do
  case "$1" in
    -o) out="$2"; shift 2 ;;
    -*) shift ;;
    *) url="$1"; shift ;;
  esac
done
if [[ "${url}" == */checksums.txt ]]; then
  sum="$(sha256sum "` + stubAgent + `" | awk '{print $1}')"
  asset="subseek-agent-$(uname -s | tr '[:upper:]' '[:lower:]')-$(case "$(uname -m)" in x86_64|amd64) echo amd64;; aarch64|arm64) echo arm64;; esac)"
  printf '%s  %s\n' "${sum}" "${asset}" > "${out}"
else
  cp "` + stubAgent + `" "${out}"
fi
`
			if err := os.WriteFile(fakeCurl, []byte(curlScript), 0o755); err != nil {
				t.Fatal(err)
			}

			fakeSystemctl := filepath.Join(fakeBin, "systemctl")
			if err := os.WriteFile(fakeSystemctl, []byte("#!/usr/bin/env bash\nexit 0\n"), 0o755); err != nil {
				t.Fatal(err)
			}

			cfgDir := filepath.Join(tmp, "etc", "subseek-agent")
			dataDir := filepath.Join(tmp, "var", "lib", "subseek-agent")
			binPath := filepath.Join(tmp, "usr", "local", "bin", "subseek-agent")
			unitPath := filepath.Join(tmp, "etc", "systemd", "system", "subseek-agent.service")
			if err := os.MkdirAll(filepath.Dir(binPath), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.MkdirAll(filepath.Dir(unitPath), 0o755); err != nil {
				t.Fatal(err)
			}

			env := []string{
				"PATH=" + fakeBin + ":" + os.Getenv("PATH"),
				"SUBSEEK_AGENT_BIN_PATH=" + binPath,
				"SUBSEEK_AGENT_CFG_DIR=" + cfgDir,
				"SUBSEEK_AGENT_DATA_DIR=" + dataDir,
				"SUBSEEK_AGENT_UNIT_PATH=" + unitPath,
			}
			args := []string{
				"install",
				"--master-url", "https://panel.example.com",
				"--token", "tok",
				"--secret", "sec",
				"--role", tc.role,
			}
			if tc.xrayModeArg != "" {
				args = append(args, "--xray-mode", tc.xrayModeArg)
			}

			stdout, stderr, err := runInstallScript(t, env, args...)
			if err != nil {
				t.Fatalf("install.sh failed: %v\nstdout:\n%s\nstderr:\n%s", err, stdout, stderr)
			}

			cfgPath := filepath.Join(cfgDir, "agent.yaml")
			cfg, err := Load(cfgPath)
			if err != nil {
				t.Fatalf("Load(%s): %v", cfgPath, err)
			}
			if err := cfg.Validate(); err != nil {
				t.Fatalf("Validate(): %v", err)
			}
			if cfg.Role != tc.role {
				t.Fatalf("cfg.Role = %q, want %q", cfg.Role, tc.role)
			}
			if cfg.XrayMode != tc.wantXrayMode {
				t.Fatalf("cfg.XrayMode = %q, want %q", cfg.XrayMode, tc.wantXrayMode)
			}
		})
	}
}

func TestInstallScriptSupportsBackupMasterURLsAndAgentDomain(t *testing.T) {
	stdout, stderr, err := runInstallScript(t, nil, "--help")
	if err != nil {
		t.Fatalf("install.sh --help failed: %v (stderr=%q)", err, stderr)
	}
	if !strings.Contains(stdout, "--backup-master-urls") {
		t.Fatalf("help output missing --backup-master-urls; got:\n%s", stdout)
	}

	tmp := t.TempDir()
	fakeBin := filepath.Join(tmp, "fakebin")
	if err := os.MkdirAll(fakeBin, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(fakeBin, "id"), []byte("#!/usr/bin/env bash\nif [[ \"${1:-}\" == \"-u\" ]]; then echo 0; else exec /usr/bin/id \"$@\"; fi\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	stubAgent := filepath.Join(fakeBin, "stub-agent")
	if err := os.WriteFile(stubAgent, []byte("#!/usr/bin/env bash\nexit 0\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	curlScript := `#!/usr/bin/env bash
set -euo pipefail
url=""
out=""
while [[ $# -gt 0 ]]; do
  case "$1" in
    -o) out="$2"; shift 2 ;;
    -*) shift ;;
    *) url="$1"; shift ;;
  esac
done
if [[ "${url}" == */checksums.txt ]]; then
  sum="$(sha256sum "` + stubAgent + `" | awk '{print $1}')"
  asset="subseek-agent-$(uname -s | tr '[:upper:]' '[:lower:]')-$(case "$(uname -m)" in x86_64|amd64) echo amd64;; aarch64|arm64) echo arm64;; esac)"
  printf '%s  %s\n' "${sum}" "${asset}" > "${out}"
else
  cp "` + stubAgent + `" "${out}"
fi
`
	if err := os.WriteFile(filepath.Join(fakeBin, "curl"), []byte(curlScript), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(fakeBin, "systemctl"), []byte("#!/usr/bin/env bash\nexit 0\n"), 0o755); err != nil {
		t.Fatal(err)
	}

	cfgDir := filepath.Join(tmp, "etc", "subseek-agent")
	dataDir := filepath.Join(tmp, "var", "lib", "subseek-agent")
	binPath := filepath.Join(tmp, "usr", "local", "bin", "subseek-agent")
	unitPath := filepath.Join(tmp, "etc", "systemd", "system", "subseek-agent.service")
	if err := os.MkdirAll(filepath.Dir(binPath), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(unitPath), 0o755); err != nil {
		t.Fatal(err)
	}

	env := []string{
		"PATH=" + fakeBin + ":" + os.Getenv("PATH"),
		"SUBSEEK_AGENT_BIN_PATH=" + binPath,
		"SUBSEEK_AGENT_CFG_DIR=" + cfgDir,
		"SUBSEEK_AGENT_DATA_DIR=" + dataDir,
		"SUBSEEK_AGENT_UNIT_PATH=" + unitPath,
	}
	args := []string{
		"install",
		"--master-url", "https://mmw.ooo.vg",
		"--agent-domain", "agent.ooo.vg",
		"--backup-master-urls", "https://b1.ooo.vg, https://b2.ooo.vg ,",
		"--server-id", "7",
		"--token", "tok",
		"--secret", "sec",
		"--role", protocol.RoleFull,
		"--mode", "ws",
		"--xray-mode", "embedded",
	}

	out, errOut, err := runInstallScript(t, env, args...)
	if err != nil {
		t.Fatalf("install.sh failed: %v\nstdout:\n%s\nstderr:\n%s", err, out, errOut)
	}

	cfg, err := Load(filepath.Join(cfgDir, "agent.yaml"))
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("Validate: %v", err)
	}
	if cfg.MasterURL != "https://mmw.ooo.vg" || cfg.AgentDomain != "agent.ooo.vg" || cfg.ServerID != 7 {
		t.Fatalf("unexpected core fields: master=%q domain=%q id=%d", cfg.MasterURL, cfg.AgentDomain, cfg.ServerID)
	}
	if len(cfg.BackupMasterURLs) != 2 || cfg.BackupMasterURLs[0] != "https://b1.ooo.vg" || cfg.BackupMasterURLs[1] != "https://b2.ooo.vg" {
		t.Fatalf("unexpected backup_master_urls: %#v", cfg.BackupMasterURLs)
	}
}
