package nginx

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/AoiTrace/subseek-agent/internal/protocol"
)

func TestNginxDeployAndRollback(t *testing.T) {
	dir := t.TempDir()
	confDir := filepath.Join(dir, "conf.d")
	certDir := filepath.Join(dir, "ssl")
	_ = os.MkdirAll(confDir, 0o755)
	_ = os.MkdirAll(certDir, 0o755)

	origPath := filepath.Join(confDir, "site.conf")
	if err := os.WriteFile(origPath, []byte("original-conf"), 0o644); err != nil {
		t.Fatal(err)
	}

	var calls []string
	dep := NewDeployer(confDir, certDir, "nginx")
	dep.RunCmd = func(ctx context.Context, name string, args ...string) ([]byte, error) {
		calls = append(calls, name+" "+strings.Join(args, " "))
		return []byte("ok"), nil
	}

	res := dep.Deploy(context.Background(), protocol.NginxDeployPayload{
		Domain:          "edge.example.com",
		GenerateReality: true,
		RealitySocket:   "/run/xray/reality.sock",
		RealityCertPath: "/etc/nginx/ssl/fullchain.pem",
		RealityKeyPath:  "/etc/nginx/ssl/privkey.pem",
		Reload:          true,
		Files: []protocol.NginxFileSpec{
			{Kind: "conf", Name: "site.conf", Content: "new-conf"},
			{Kind: "key", Name: "edge.key", Content: "secret-key"},
		},
	})
	if !res.OK || res.RolledBack {
		t.Fatalf("expected deploy OK, got %+v", res)
	}
	if len(calls) != 2 || calls[0] != "nginx -t" || calls[1] != "nginx -s reload" {
		t.Fatalf("unexpected nginx calls: %v", calls)
	}
	fi, err := os.Stat(filepath.Join(certDir, "edge.key"))
	if err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("expected key mode 0600, got %v err=%v", fi.Mode().Perm(), err)
	}

	// Simulate nginx -t failure -> rollback existing file and remove new file.
	if err := os.WriteFile(origPath, []byte("before-fail"), 0o644); err != nil {
		t.Fatal(err)
	}
	newConf := filepath.Join(confDir, "new.conf")
	dep.RunCmd = func(ctx context.Context, name string, args ...string) ([]byte, error) {
		return []byte("syntax error"), errors.New("exit 1")
	}
	res = dep.Deploy(context.Background(), protocol.NginxDeployPayload{
		Domain: "edge.example.com",
		Files: []protocol.NginxFileSpec{
			{Kind: "conf", Name: "site.conf", Content: "broken"},
			{Kind: "conf", Name: "new.conf", Content: "should-be-removed"},
		},
	})
	if res.OK || !res.RolledBack {
		t.Fatalf("expected rollback on nginx -t failure, got %+v", res)
	}
	data, _ := os.ReadFile(origPath)
	if string(data) != "before-fail" {
		t.Fatalf("expected rollback to restore original, got %q", string(data))
	}
	if _, err := os.Stat(newConf); !os.IsNotExist(err) {
		t.Fatalf("expected new.conf removed on rollback")
	}

	// Simulate reload failure -> rollback.
	dep.RunCmd = func(ctx context.Context, name string, args ...string) ([]byte, error) {
		if len(args) > 0 && args[0] == "-s" {
			return []byte("reload fail"), errors.New("exit 1")
		}
		return []byte("ok"), nil
	}
	res = dep.Deploy(context.Background(), protocol.NginxDeployPayload{
		Domain: "edge.example.com",
		Reload: true,
		Files:  []protocol.NginxFileSpec{{Kind: "conf", Name: "site.conf", Content: "bad-reload"}},
	})
	if res.OK || !res.RolledBack {
		t.Fatalf("expected rollback on reload failure, got %+v", res)
	}
	data, _ = os.ReadFile(origPath)
	if string(data) != "before-fail" {
		t.Fatalf("expected rollback after reload fail, got %q", string(data))
	}

	// Rejection checks: traversal & injection.
	if res := dep.Deploy(context.Background(), protocol.NginxDeployPayload{
		Domain: "bad.com; include /etc/shadow;",
		Files:  []protocol.NginxFileSpec{{Kind: "conf", Name: "ok.conf", Content: "x"}},
	}); res.OK {
		t.Fatal("expected domain injection rejection")
	}
	if res := dep.Deploy(context.Background(), protocol.NginxDeployPayload{
		Domain: "ok.example.com",
		Files:  []protocol.NginxFileSpec{{Kind: "conf", Name: "../escape.conf", Content: "x"}},
	}); res.OK {
		t.Fatal("expected path traversal rejection")
	}
}

func TestNginxDeployMasterFlatFields(t *testing.T) {
	dir := t.TempDir()
	confDir := filepath.Join(dir, "conf.d")
	certDir := filepath.Join(dir, "ssl")
	_ = os.MkdirAll(confDir, 0o755)
	_ = os.MkdirAll(certDir, 0o755)
	dep := NewDeployer(confDir, certDir, "nginx")
	dep.RunCmd = func(ctx context.Context, name string, args ...string) ([]byte, error) {
		return []byte("ok"), nil
	}
	res := dep.Deploy(context.Background(), protocol.NginxDeployPayload{
		SiteID:        "77",
		Domain:        "app.example.com",
		ConfigContent: "server { server_name app.example.com; }",
		CertPEM:       "CERT-DATA",
		KeyPEM:        "KEY-DATA",
		PathCert:      filepath.Join(certDir, "app.pem"),
		PathKey:       filepath.Join(certDir, "app.key"),
		Reload:        true,
	})
	if !res.OK || res.SiteID != "77" {
		t.Fatalf("unexpected flat deploy result: %+v", res)
	}
	if b, err := os.ReadFile(filepath.Join(confDir, "subseek-app.example.com.conf")); err != nil || !strings.Contains(string(b), "app.example.com") {
		t.Fatalf("conf not written: %v %q", err, string(b))
	}
	if fi, err := os.Stat(filepath.Join(certDir, "app.key")); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("key mode wrong: %v %v", err, fi)
	}
}
