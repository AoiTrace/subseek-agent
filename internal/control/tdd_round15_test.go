package control

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

// R4-01: Pull mode GET /api/agent/config must report ratelimit_version so Master
// knows the node's current rate-limit baseline version.
func TestPullConfigSendsRateLimitVersionQueryParam(t *testing.T) {
	var gotRLVer string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/agent/config" {
			gotRLVer = r.URL.Query().Get("ratelimit_version")
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(PullConfigResponse{UpToDate: true, Version: 1})
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	cli, err := NewClient(ClientConfig{
		ServerID:           1,
		Token:              "tok",
		Secret:             "sec",
		Mode:               "pull",
		MasterURL:          srv.URL,
		RateLimitVersionFn: func() int64 { return 42 },
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := cli.pullOnce(context.Background()); err != nil {
		t.Fatalf("pullOnce: %v", err)
	}
	if gotRLVer != "42" {
		t.Fatalf("R4-01 FAILED: expected ratelimit_version=42 in pull query, got %q", gotRLVer)
	}
}
