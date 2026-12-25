package main

import (
	"context"
	"testing"

	"github.com/AoiTrace/subseek-agent/internal/config"
	"github.com/AoiTrace/subseek-agent/internal/protocol"
	"github.com/AoiTrace/subseek-agent/internal/xray"
)

func TestRuntimeXrayVersionReportsAvailableCoreVersion(t *testing.T) {
	ctx := context.Background()

	cases := []struct {
		name     string
		role     string
		xrayMode string
		want     string
	}{
		{
			name:     "full_embedded",
			role:     protocol.RoleFull,
			xrayMode: xray.ModeEmbedded,
			want:     xray.EmbeddedCoreVersion(),
		},
		{
			name:     "full_external",
			role:     protocol.RoleFull,
			xrayMode: xray.ModeExternal,
			want:     "external-xray/26.10.21",
		},
		{
			name:     "full_disabled",
			role:     protocol.RoleFull,
			xrayMode: xray.ModeDisabled,
			want:     xray.EmbeddedCoreVersion(),
		},
		{
			name:     "monitor_only_embedded",
			role:     protocol.RoleMonitorOnly,
			xrayMode: xray.ModeEmbedded,
			want:     xray.EmbeddedCoreVersion(),
		},
		{
			name:     "lite_landing_external",
			role:     protocol.RoleLiteLanding,
			xrayMode: xray.ModeExternal,
			want:     "external-xray/26.10.21",
		},
		{
			name:     "lite_landing_disabled",
			role:     protocol.RoleLiteLanding,
			xrayMode: xray.ModeDisabled,
			want:     xray.EmbeddedCoreVersion(),
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := config.DefaultConfig()
			cfg.Role = tc.role
			cfg.XrayMode = tc.xrayMode
			rt := newAgentRuntime(cfg)
			defer rt.close()

			rt.xrayCtrl.External().RunCmd = func(_ context.Context, _ string, _ ...string) ([]byte, error) {
				return []byte("Xray 26.10.21 (Xray, Penetrates Everything.)\n"), nil
			}
			if got := rt.xrayVersion(ctx); got != tc.want {
				t.Fatalf("xrayVersion() = %q, want %q", got, tc.want)
			}
		})
	}
}
