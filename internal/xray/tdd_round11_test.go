package xray

import (
	"context"
	"strings"
	"sync"
	"testing"
)

func TestExternalManagerStartAndStopInvalidateVersionCache(t *testing.T) {
	ctx := context.Background()
	var mu sync.Mutex
	curVer := "Xray 26.10.21 (Xray, Penetrates Everything.)\n"

	ext := NewExternalManager("xray", "/usr/local/bin/xray", t.TempDir(), "127.0.0.1:0")
	ext.RunCmd = func(_ context.Context, name string, args ...string) ([]byte, error) {
		if len(args) == 1 && args[0] == "version" {
			mu.Lock()
			v := curVer
			mu.Unlock()
			return []byte(v), nil
		}
		if name == "systemctl" && (strings.Join(args, " ") == "stop xray" || strings.Join(args, " ") == "start xray") {
			return []byte("ok"), nil
		}
		return []byte("unexpected"), nil
	}

	if got := ext.RuntimeVersion(ctx); got != "external-xray/26.10.21" {
		t.Fatalf("initial RuntimeVersion() = %q, want external-xray/26.10.21", got)
	}

	mu.Lock()
	curVer = "Xray 26.11.0 (Xray, Penetrates Everything.)\n"
	mu.Unlock()

	if got := ext.RuntimeVersion(ctx); got != "external-xray/26.10.21" {
		t.Fatalf("expected cached version before Stop, got %q", got)
	}
	if err := ext.Stop(ctx); err != nil {
		t.Fatalf("Stop failed: %v", err)
	}
	if got := ext.RuntimeVersion(ctx); got != "external-xray/26.11.0" {
		t.Fatalf("after Stop, RuntimeVersion() = %q, want external-xray/26.11.0", got)
	}

	mu.Lock()
	curVer = "Xray 26.12.0 (Xray, Penetrates Everything.)\n"
	mu.Unlock()

	if got := ext.RuntimeVersion(ctx); got != "external-xray/26.11.0" {
		t.Fatalf("expected cached version before Start, got %q", got)
	}
	if err := ext.Start(ctx); err != nil {
		t.Fatalf("Start failed: %v", err)
	}
	if got := ext.RuntimeVersion(ctx); got != "external-xray/26.12.0" {
		t.Fatalf("after Start, RuntimeVersion() = %q, want external-xray/26.12.0", got)
	}
}
