package xray

import (
	"context"
	"errors"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
)

func TestExternalManagerRuntimeVersionParsesAndCaches(t *testing.T) {
	ctx := context.Background()
	var calls atomic.Int32
	var gotCmd string
	var mu sync.Mutex

	ext := NewExternalManager("xray", "/usr/local/bin/xray", t.TempDir(), "127.0.0.1:0")
	ext.RunCmd = func(cmdCtx context.Context, name string, args ...string) ([]byte, error) {
		if _, ok := cmdCtx.Deadline(); !ok {
			t.Error("expected bounded deadline on RuntimeVersion command context")
		}
		calls.Add(1)
		mu.Lock()
		gotCmd = name + " " + strings.Join(args, " ")
		mu.Unlock()
		return []byte("Xray 26.10.21 (Xray, Penetrates Everything.) 1234567 (go1.24 linux/amd64)\n"), nil
	}

	first := ext.RuntimeVersion(ctx)
	second := ext.RuntimeVersion(ctx)
	if first != "external-xray/26.10.21" || second != "external-xray/26.10.21" {
		t.Fatalf("RuntimeVersion() = (%q, %q), want external-xray/26.10.21", first, second)
	}
	if calls.Load() != 1 {
		t.Fatalf("expected version command cached after 1 call, got %d", calls.Load())
	}
	mu.Lock()
	defer mu.Unlock()
	if gotCmd != "/usr/local/bin/xray version" {
		t.Fatalf("cmd = %q, want %q", gotCmd, "/usr/local/bin/xray version")
	}
}

func TestExternalManagerRuntimeVersionDefaultsToXrayBinaryWhenEmpty(t *testing.T) {
	ctx := context.Background()
	var gotName string
	var gotArgs []string
	ext := NewExternalManager("xray", "   ", t.TempDir(), "127.0.0.1:0")
	ext.RunCmd = func(_ context.Context, name string, args ...string) ([]byte, error) {
		gotName = name
		gotArgs = append([]string(nil), args...)
		return []byte("\n  Xray 26.10.21-rc_1 (Xray)\n"), nil
	}

	if got := ext.RuntimeVersion(ctx); got != "external-xray/26.10.21-rc_1" {
		t.Fatalf("RuntimeVersion() = %q, want external-xray/26.10.21-rc_1", got)
	}
	if gotName != "xray" || len(gotArgs) != 1 || gotArgs[0] != "version" {
		t.Fatalf("command = (%q, %v), want (\"xray\", [\"version\"])", gotName, gotArgs)
	}
}

func TestExternalManagerRuntimeVersionFallbackUncached(t *testing.T) {
	ctx := context.Background()

	var nilExt *ExternalManager
	if got := nilExt.RuntimeVersion(ctx); got != "external-xray" {
		t.Fatalf("nil RuntimeVersion() = %q, want external-xray", got)
	}

	ext := NewExternalManager("xray", "/usr/local/bin/xray", t.TempDir(), "127.0.0.1:0")
	responses := []struct {
		out []byte
		err error
	}{
		{out: nil, err: errors.New("xray not installed")},
		{out: []byte("not xray 1.2.3\n"), err: nil},
		{out: []byte("Xray v26.10.21 (invalid non-digit prefix)\n"), err: nil},
		{out: []byte("Xray 26.10.21;bad (invalid char)\n"), err: nil},
		{out: []byte("Xray \n"), err: nil},
		{out: []byte("   \n\n"), err: nil},
		{out: []byte("Xray 26.11.0 (Xray, Penetrates Everything.)\n"), err: nil},
	}
	idx := 0
	ext.RunCmd = func(_ context.Context, _ string, _ ...string) ([]byte, error) {
		r := responses[idx]
		idx++
		return r.out, r.err
	}

	for i := 0; i < len(responses)-1; i++ {
		if got := ext.RuntimeVersion(ctx); got != "external-xray" {
			t.Fatalf("case %d: RuntimeVersion() = %q, want external-xray", i, got)
		}
	}
	if got := ext.RuntimeVersion(ctx); got != "external-xray/26.11.0" {
		t.Fatalf("recovery RuntimeVersion() = %q, want external-xray/26.11.0", got)
	}
	if idx != len(responses) {
		t.Fatalf("expected %d uncached calls before valid version, got %d", len(responses), idx)
	}
}

func TestControllerRuntimeVersionByMode(t *testing.T) {
	ctx := context.Background()

	embCtrl := NewController(ModeEmbedded, nil, nil, "", "", "")
	defer embCtrl.Close()
	if got := embCtrl.RuntimeVersion(ctx); got != EmbeddedCoreVersion() {
		t.Fatalf("embedded RuntimeVersion() = %q, want %q", got, EmbeddedCoreVersion())
	}

	ext := NewExternalManager("xray", "/usr/local/bin/xray", t.TempDir(), "127.0.0.1:0")
	ext.RunCmd = func(_ context.Context, _ string, _ ...string) ([]byte, error) {
		return []byte("Xray 26.10.21 (Xray)\n"), nil
	}
	extCtrl := NewController(ModeExternal, nil, ext, "", "", "")
	defer extCtrl.Close()
	if got := extCtrl.RuntimeVersion(ctx); got != "external-xray/26.10.21" {
		t.Fatalf("external RuntimeVersion() = %q, want external-xray/26.10.21", got)
	}

	nilExtCtrl := NewController(ModeExternal, nil, nil, "", "", "")
	defer nilExtCtrl.Close()
	if got := nilExtCtrl.RuntimeVersion(ctx); got != "external-xray" {
		t.Fatalf("external(nil) RuntimeVersion() = %q, want external-xray", got)
	}

	disCtrl := NewController(ModeDisabled, nil, ext, "", "", "")
	defer disCtrl.Close()
	if got := disCtrl.RuntimeVersion(ctx); got != EmbeddedCoreVersion() {
		t.Fatalf("disabled RuntimeVersion() = %q, want %q", got, EmbeddedCoreVersion())
	}
}
