package ops

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/AoiTrace/subseek-agent/internal/protocol"
)

func TestOpsWhitelistStreamingAndRoleGuard(t *testing.T) {
	ex := &Executor{Version: "1.2.3", Role: protocol.RoleMonitorOnly}

	collect := func(req protocol.OpsExecPayload) []protocol.OpsStreamPayload {
		var out []protocol.OpsStreamPayload
		ex.Execute(context.Background(), req, func(p protocol.OpsStreamPayload) {
			out = append(out, p)
		})
		return out
	}

	// Reject arbitrary shell command.
	chunks := collect(protocol.OpsExecPayload{TaskID: "t1", Action: "sh -c whoami"})
	if len(chunks) == 0 || !chunks[len(chunks)-1].Done || chunks[len(chunks)-1].ExitCode == 0 {
		t.Fatalf("expected shell rejection, got %+v", chunks)
	}

	// Reject xray.restart in monitor_only role.
	chunks = collect(protocol.OpsExecPayload{TaskID: "t2", Action: ActionXrayRestart})
	if len(chunks) == 0 || chunks[len(chunks)-1].ExitCode == 0 {
		t.Fatalf("expected role guard rejection, got %+v", chunks)
	}

	// Allowed whitelisted action streams output + done.
	chunks = collect(protocol.OpsExecPayload{TaskID: "t3", Action: ActionAgentVersion})
	if len(chunks) < 2 || chunks[0].Line == "" || !chunks[len(chunks)-1].Done || chunks[len(chunks)-1].ExitCode != 0 {
		t.Fatalf("unexpected version stream: %+v", chunks)
	}
}

func TestOpsSelfUpgradeSHA256Verification(t *testing.T) {
	fakeBin := append([]byte{0x7f, 'E', 'L', 'F'}, []byte("subseek-new-binary-payload")...)
	sum := sha256.Sum256(fakeBin)
	goodHash := hex.EncodeToString(sum[:])

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(fakeBin)
	}))
	defer srv.Close()

	dir := t.TempDir()
	target := filepath.Join(dir, "subseek-agent")
	if err := os.WriteFile(target, []byte("old-binary"), 0o755); err != nil {
		t.Fatal(err)
	}

	ex := &Executor{Version: "0.1.0", Role: protocol.RoleFull, SelfBinaryPath: target, AllowInsecureDL: true}

	// Bad SHA-256 must NOT overwrite target.
	var badRes []protocol.OpsStreamPayload
	ex.Execute(context.Background(), protocol.OpsExecPayload{
		TaskID: "up-bad",
		Action: ActionAgentUpgrade,
		Args:   map[string]string{"url": srv.URL, "sha256": "0000000000000000000000000000000000000000000000000000000000000000"},
	}, func(p protocol.OpsStreamPayload) { badRes = append(badRes, p) })
	if badRes[len(badRes)-1].ExitCode == 0 {
		t.Fatal("expected sha256 mismatch failure")
	}
	cur, _ := os.ReadFile(target)
	if string(cur) != "old-binary" {
		t.Fatalf("target modified on bad digest: %q", string(cur))
	}

	// Good SHA-256 atomically installs with 0755.
	var goodRes []protocol.OpsStreamPayload
	ex.Execute(context.Background(), protocol.OpsExecPayload{
		TaskID: "up-ok",
		Action: ActionAgentUpgrade,
		Args:   map[string]string{"url": srv.URL, "sha256": goodHash},
	}, func(p protocol.OpsStreamPayload) { goodRes = append(goodRes, p) })
	if goodRes[len(goodRes)-1].ExitCode != 0 {
		t.Fatalf("expected upgrade success, got %+v", goodRes)
	}
	cur, _ = os.ReadFile(target)
	if string(cur) != string(fakeBin) {
		t.Fatalf("binary content mismatch after upgrade")
	}
	fi, _ := os.Stat(target)
	if fi.Mode().Perm() != 0o755 {
		t.Fatalf("expected 0755 mode, got %v", fi.Mode().Perm())
	}
}
