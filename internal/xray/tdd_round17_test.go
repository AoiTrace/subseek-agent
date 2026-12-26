package xray

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"testing"

	wproto "github.com/AoiTrace/subseek-agent/internal/protocol"
)

// R16-R02: Controller.SwitchMode success into both embedded and external modes
// must clear configVersion/configHash and return NeedFullSync=true so an immediate
// authoritative full sync with the exact same Version and ConfigHash is applied.
func TestRound17_SwitchModeResetsVersionHashAndSetsNeedFullSync(t *testing.T) {
	ctx := context.Background()
	confDir := t.TempDir()
	ext := NewExternalManager("xray", "", confDir, fmt.Sprintf("127.0.0.1:%d", freeTCPPort(t)))
	var (
		mu        sync.Mutex
		extActive = true
	)
	ext.RunCmd = func(_ context.Context, name string, args ...string) ([]byte, error) {
		mu.Lock()
		defer mu.Unlock()
		if name == "systemctl" && len(args) > 0 {
			switch args[0] {
			case "is-active":
				if extActive {
					return []byte("active\n"), nil
				}
				return []byte("inactive\n"), fmt.Errorf("exit status 3")
			case "stop":
				extActive = false
			case "start":
				extActive = true
			}
		}
		return []byte("ok"), nil
	}

	ctrl := NewController(ModeExternal, nil, ext, "", "", "")
	defer ctrl.Close()

	authCfg := fmt.Sprintf(`{"log":{"loglevel":"none"},"inbounds":[{"tag":"vless-auth","listen":"127.0.0.1","port":%d,"protocol":"vless","settings":{"decryption":"none","clients":[{"id":"11111111-1111-1111-1111-111111111111","email":"u@subseek"}]}}],"outbounds":[{"tag":"direct","protocol":"freedom"}]}`, freeTCPPort(t))
	sum := sha256.Sum256([]byte(authCfg))
	authHash := hex.EncodeToString(sum[:])

	if res := ctrl.SyncConfig(ctx, wproto.XrayConfigSyncPayload{
		Mode:       "full",
		Version:    5,
		ConfigHash: authHash,
		FullConfig: json.RawMessage(authCfg),
	}); !res.OK {
		t.Fatalf("initial external sync failed: %+v", res)
	}

	unmanaged := fmt.Sprintf(`{"inbounds":[{"tag":"unmanaged-in","listen":"127.0.0.1","port":%d,"protocol":"socks","settings":{"auth":"noauth"}}]}`, freeTCPPort(t))
	if err := os.WriteFile(filepath.Join(confDir, "10-unmanaged.json"), []byte(unmanaged), 0o600); err != nil {
		t.Fatal(err)
	}

	// External -> Embedded (merge_confdir: true).
	swEmb := ctrl.SwitchMode(ctx, wproto.XrayModeSwitchPayload{
		TargetMode:   ModeEmbedded,
		MergeConfDir: true,
		ConfDir:      confDir,
	})
	if !swEmb.OK || swEmb.ActiveMode != ModeEmbedded || !swEmb.NeedFullSync {
		t.Fatalf("R16-R02 FAILED: SwitchMode(embedded) = %+v, want OK=true ActiveMode=embedded NeedFullSync=true", swEmb)
	}
	if ctrl.ConfigVersion() != 0 || ctrl.ConfigHash() != "" {
		t.Fatalf("R16-R02 FAILED: expected version=0 hash=\"\" after SwitchMode(embedded), got ver=%d hash=%q", ctrl.ConfigVersion(), ctrl.ConfigHash())
	}

	// Same Version=5, same ConfigHash authoritative full sync must apply (Applied > 0).
	res2 := ctrl.SyncConfig(ctx, wproto.XrayConfigSyncPayload{
		Mode:       "full",
		Version:    5,
		ConfigHash: authHash,
		FullConfig: json.RawMessage(authCfg),
	})
	if !res2.OK || res2.Applied == 0 {
		t.Fatalf("R16-R02 FAILED: expected same-hash authoritative full sync Applied>0, got %+v", res2)
	}

	// Embedded -> External must also reset version/hash and set NeedFullSync=true.
	swExt := ctrl.SwitchMode(ctx, wproto.XrayModeSwitchPayload{
		TargetMode: ModeExternal,
		ConfDir:    confDir,
	})
	if !swExt.OK || swExt.ActiveMode != ModeExternal || !swExt.NeedFullSync {
		t.Fatalf("R16-R02 FAILED: SwitchMode(external) = %+v, want OK=true ActiveMode=external NeedFullSync=true", swExt)
	}
	if ctrl.ConfigVersion() != 0 || ctrl.ConfigHash() != "" {
		t.Fatalf("R16-R02 FAILED: expected version=0 hash=\"\" after SwitchMode(external), got ver=%d hash=%q", ctrl.ConfigVersion(), ctrl.ConfigHash())
	}
}
