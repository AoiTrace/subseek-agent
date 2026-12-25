package protocol

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
)

func TestNginxDeployWireStringAndLegacyIntSiteID(t *testing.T) {
	cases := []struct {
		name    string
		raw     string
		wantID  string
		wantErr bool
	}{
		{
			name:   "master_string_selfsteal",
			raw:    `{"site_id":"selfsteal-vless1","domain":"self.example.com","reload":true}`,
			wantID: "selfsteal-vless1",
		},
		{
			name:   "master_string_acme",
			raw:    `{"site_id":"acme-1-nginx","domain":"acme.example.com","reload":true}`,
			wantID: "acme-1-nginx",
		},
		{
			name:   "master_empty_string",
			raw:    `{"site_id":"","domain":"empty.example.com","reload":false}`,
			wantID: "",
		},
		{
			name:   "master_null",
			raw:    `{"site_id":null,"domain":"null.example.com","reload":false}`,
			wantID: "",
		},
		{
			name:   "legacy_int",
			raw:    `{"site_id":42,"domain":"legacy.example.com","reload":true}`,
			wantID: "42",
		},
		{
			name:    "reject_bool",
			raw:     `{"site_id":true,"domain":"bad.example.com"}`,
			wantErr: true,
		},
		{
			name:    "reject_array",
			raw:     `{"site_id":[1],"domain":"bad.example.com"}`,
			wantErr: true,
		},
		{
			name:    "reject_object",
			raw:     `{"site_id":{"a":1},"domain":"bad.example.com"}`,
			wantErr: true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var p NginxDeployPayload
			err := json.Unmarshal([]byte(tc.raw), &p)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("expected error unmarshaling %s, got nil (site_id=%v)", tc.raw, p.SiteID)
				}
				return
			}
			if err != nil {
				t.Fatalf("unmarshal %s failed: %v", tc.raw, err)
			}
			if got := fmt.Sprint(p.SiteID); got != tc.wantID {
				t.Fatalf("site_id = %q, want %q", got, tc.wantID)
			}
		})
	}

	var res NginxDeployResultPayload
	if err := json.Unmarshal([]byte(`{"ok":true,"site_id":"selfsteal-vless1"}`), &res); err != nil {
		t.Fatalf("unmarshal NginxDeployResultPayload with string site_id failed: %v", err)
	}
	if got := fmt.Sprint(res.SiteID); got != "selfsteal-vless1" {
		t.Fatalf("result site_id = %q, want %q", got, "selfsteal-vless1")
	}
	out, err := json.Marshal(res)
	if err != nil {
		t.Fatalf("marshal NginxDeployResultPayload failed: %v", err)
	}
	if !strings.Contains(string(out), `"site_id":"selfsteal-vless1"`) {
		t.Fatalf("expected JSON string site_id in %s", out)
	}
}

func TestAllowsNginxThreeRoleMatrix(t *testing.T) {
	if !AllowsNginx("") {
		t.Fatal("expected empty role to allow nginx")
	}
	if !AllowsNginx(RoleFull) {
		t.Fatal("expected full role to allow nginx")
	}
	if !AllowsNginx(RoleMonitorOnly) {
		t.Fatal("expected monitor_only role to allow nginx")
	}
	if AllowsNginx(RoleLiteLanding) {
		t.Fatal("expected lite_landing role to forbid nginx")
	}
}
