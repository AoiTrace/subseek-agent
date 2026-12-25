package xray

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func TestEnsureExternalAPIConfigInjectsOnlyWhenMissing(t *testing.T) {
	dir := t.TempDir()
	ext := NewExternalManager("xray", "", dir, "127.0.0.1:19085")

	base := []byte(`{"log":{"loglevel":"warning"},"inbounds":[{"tag":"vless-in","listen":"0.0.0.0","port":443,"protocol":"vless","settings":{"clients":[],"decryption":"none"}}],"outbounds":[{"tag":"direct","protocol":"freedom"}]}`)
	out, err := ext.EnsureExternalAPIConfig(base)
	if err != nil {
		t.Fatalf("EnsureExternalAPIConfig: %v", err)
	}
	var doc map[string]any
	if err := json.Unmarshal(out, &doc); err != nil {
		t.Fatalf("unmarshal injected config: %v", err)
	}
	apiObj, ok := doc["api"].(map[string]any)
	if !ok || apiObj["tag"] != "subseek-api" {
		t.Fatalf("expected api block injected, got %#v", doc["api"])
	}
	if _, ok := doc["stats"].(map[string]any); !ok {
		t.Fatalf("expected stats block injected, got %#v", doc["stats"])
	}
	inbounds, _ := doc["inbounds"].([]any)
	foundAPIIn := false
	for _, item := range inbounds {
		if m, ok := item.(map[string]any); ok && m["tag"] == "subseek-api-in" && m["port"] == float64(19085) {
			foundAPIIn = true
		}
	}
	if !foundAPIIn {
		t.Fatalf("expected subseek-api-in inbound on 19085, got %#v", inbounds)
	}
	routing, _ := doc["routing"].(map[string]any)
	rules, _ := routing["rules"].([]any)
	if len(rules) == 0 {
		t.Fatalf("expected api routing rule prepended")
	}
	firstRule, _ := rules[0].(map[string]any)
	if firstRule["outboundTag"] != "subseek-api" {
		t.Fatalf("expected first routing rule -> subseek-api, got %#v", firstRule)
	}

	// Incomplete sibling file (only StatsService, missing HandlerService/stats/inbound/routing) MUST be completed while preserving tag & existing service.
	if err := os.WriteFile(filepath.Join(dir, "99-custom-api.json"), []byte(`{"api":{"tag":"custom","services":["StatsService"]}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	completed, err := ext.EnsureExternalAPIConfig(base)
	if err != nil {
		t.Fatalf("EnsureExternalAPIConfig with incomplete sibling api: %v", err)
	}
	var doc2 map[string]any
	if err := json.Unmarshal(completed, &doc2); err != nil {
		t.Fatal(err)
	}
	api2, ok := doc2["api"].(map[string]any)
	if !ok || api2["tag"] != "custom" {
		t.Fatalf("expected sibling api.tag=custom preserved, got %#v", doc2["api"])
	}
	svcs2 := toStringSet(api2["services"])
	if !svcs2["StatsService"] || !svcs2["HandlerService"] {
		t.Fatalf("expected both StatsService and HandlerService after completion, got %#v", api2["services"])
	}

	// Complete sibling file (api with both services + stats + inbound + routing rule -> custom) leaves rawCfg untouched.
	completeSib := `{"api":{"tag":"custom","services":["HandlerService","StatsService"]},"stats":{},"inbounds":[{"tag":"api-in","listen":"127.0.0.1","port":19085,"protocol":"dokodemo-door","settings":{"address":"127.0.0.1"}}],"routing":{"rules":[{"type":"field","inboundTag":["api-in"],"outboundTag":"custom"}]}}`
	if err := os.WriteFile(filepath.Join(dir, "99-custom-api.json"), []byte(completeSib), 0o600); err != nil {
		t.Fatal(err)
	}
	untouched, err := ext.EnsureExternalAPIConfig(base)
	if err != nil {
		t.Fatalf("EnsureExternalAPIConfig with complete sibling api: %v", err)
	}
	var doc3 map[string]any
	if err := json.Unmarshal(untouched, &doc3); err != nil {
		t.Fatal(err)
	}
	if _, exists := doc3["api"]; exists {
		t.Fatalf("must not inject duplicate api block when sibling confdir file defines complete api")
	}
}
