package config

import (
	"strings"
	"testing"

	"github.com/AoiTrace/subseek-agent/internal/protocol"
)

func TestValidateAllowsDisabledXrayMode(t *testing.T) {
	cases := []struct {
		name         string
		role         string
		xrayMode     string
		wantXrayMode string
		wantErrSub   string
	}{
		{name: "monitor_only_disabled", role: protocol.RoleMonitorOnly, xrayMode: "disabled", wantXrayMode: "disabled"},
		{name: "lite_landing_disabled", role: protocol.RoleLiteLanding, xrayMode: "disabled", wantXrayMode: "disabled"},
		{name: "full_disabled", role: protocol.RoleFull, xrayMode: "disabled", wantXrayMode: "disabled"},
		{name: "monitor_only_default_disabled", role: protocol.RoleMonitorOnly, xrayMode: "", wantXrayMode: "disabled"},
		{name: "lite_landing_default_disabled", role: protocol.RoleLiteLanding, xrayMode: "", wantXrayMode: "disabled"},
		{name: "full_default_embedded", role: protocol.RoleFull, xrayMode: "", wantXrayMode: "embedded"},
		{name: "invalid_xray_mode", role: protocol.RoleFull, xrayMode: "bogus", wantErrSub: `invalid xray_mode "bogus"`},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := &Config{
				Role:      tc.role,
				Mode:      "ws",
				MasterURL: "https://panel.example.com",
				Token:     "tok",
				Secret:    "sec",
				XrayMode:  tc.xrayMode,
			}
			err := cfg.Validate()
			if tc.wantErrSub != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErrSub) {
					t.Fatalf("Validate() err = %v, want substring %q", err, tc.wantErrSub)
				}
				return
			}
			if err != nil {
				t.Fatalf("Validate() unexpected error: %v", err)
			}
			if cfg.XrayMode != tc.wantXrayMode {
				t.Fatalf("cfg.XrayMode = %q, want %q", cfg.XrayMode, tc.wantXrayMode)
			}
		})
	}
}
