package config

import (
	"os"
	"path/filepath"
	"testing"
)

func TestConfigLoadSaveAndValidate(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "agent.yaml")
	cfg := DefaultConfig()
	cfg.ServerID = 12
	cfg.Token = "tok"
	cfg.Secret = "sec"
	cfg.MasterURL = "https://panel.example.com"
	cfg.AgentDomain = "agent.example.com"
	cfg.BackupMasterURLs = []string{"https://b1", "https://b2", "https://b3", "https://b4", "https://b5"}

	if err := cfg.Validate(); err != nil {
		t.Fatalf("Validate failed: %v", err)
	}
	if err := SaveAtomic(path, cfg); err != nil {
		t.Fatalf("SaveAtomic: %v", err)
	}
	loaded, err := Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if loaded.ServerID != 12 || len(loaded.BackupMasterURLs) != 5 || loaded.AgentDomain != "agent.example.com" {
		t.Fatalf("unexpected loaded config: %+v", loaded)
	}

	loaded.BackupMasterURLs = append(loaded.BackupMasterURLs, "https://b6")
	if err := loaded.Validate(); err == nil {
		t.Fatalf("expected error for 6 backup_master_urls")
	}

	jpath := filepath.Join(dir, "agent.json")
	if err := os.WriteFile(jpath, []byte(`{"server_id":7,"master_url":"https://m","token":"t","secret":"s","role":"lite_landing"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	jcfg, err := Load(jpath)
	if err != nil {
		t.Fatalf("Load json: %v", err)
	}
	if jcfg.ServerID != 7 {
		t.Fatalf("expected server_id 7, got %d", jcfg.ServerID)
	}
	if err := jcfg.Validate(); err != nil {
		t.Fatalf("Validate json: %v", err)
	}
	if err := CheckRoleGuard(jcfg.Role, "xray.start"); err == nil {
		t.Fatalf("expected lite_landing to block xray.start")
	}
	if err := CheckRoleGuard("monitor_only", "xray.mode.switch"); err == nil {
		t.Fatalf("expected monitor_only to block xray.mode.switch")
	}
	if err := CheckRoleGuard("full", "xray.mode.switch"); err != nil {
		t.Fatalf("expected full role to allow xray.mode.switch: %v", err)
	}
	for _, allowed := range []string{"tunnel.sync", "forward.sync", "forward.hop_probe", "forward.iperf3", "probe.netcheck"} {
		if err := CheckRoleGuard("lite_landing", allowed); err != nil {
			t.Fatalf("expected lite_landing to allow %s: %v", allowed, err)
		}
	}
}

func TestEffectiveStatsQueuePathAndEnvOverride(t *testing.T) {
	cfg := DefaultConfig()
	wantDefault := filepath.Join(filepath.Dir(cfg.StateFile), "stats_queue.json")
	if got := cfg.EffectiveStatsQueuePath(); got != wantDefault {
		t.Fatalf("default EffectiveStatsQueuePath() = %q, want %q", got, wantDefault)
	}

	cfg.StateFile = "  "
	cfg.StatsQueuePath = "  "
	if got := cfg.EffectiveStatsQueuePath(); got != "" {
		t.Fatalf("empty StateFile/StatsQueuePath should return empty path, got %q", got)
	}

	t.Setenv("SUBSEEK_AGENT_STATE_FILE", "/custom/state/node.json")
	cfg.ApplyEnv()
	if got, want := cfg.EffectiveStatsQueuePath(), filepath.Join("/custom/state", "stats_queue.json"); got != want {
		t.Fatalf("state_file env fallback = %q, want %q", got, want)
	}

	t.Setenv("SUBSEEK_AGENT_STATS_QUEUE", "/override/queue.json")
	cfg.ApplyEnv()
	if got := cfg.EffectiveStatsQueuePath(); got != "/override/queue.json" {
		t.Fatalf("stats_queue env override = %q, want %q", got, "/override/queue.json")
	}
}
