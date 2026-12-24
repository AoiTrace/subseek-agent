package netcheck

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/AoiTrace/subseek-agent/internal/protocol"
)

func TestClassifyReturnRoute(t *testing.T) {
	cases := []struct {
		carrier string
		hops    []string
		want    string
		asn     string
	}{
		{"CT", []string{"59.43.187.1", "59.43.80.1"}, "CN2_GIA", "AS4809"},
		{"CT", []string{"202.97.33.1", "59.43.187.1"}, "CN2_GT", "AS4809"},
		{"CT", []string{"202.97.33.1", "202.97.50.1"}, "163", "AS4134"},
		{"CU", []string{"218.105.2.1", "210.51.1.1"}, "CU_9929", "AS9929"},
		{"CU", []string{"219.158.10.1"}, "CU_4837", "AS4837"},
		{"CM", []string{"223.120.19.10"}, "CM_CMIN2", "AS58807"},
		{"CM", []string{"223.120.2.1"}, "CM_CMI", "AS58453"},
		{"CT", []string{"1.2.3.4"}, "BGP_DIRECT", ""},
	}
	for _, tc := range cases {
		got := ClassifyReturnRoute(tc.carrier, tc.hops)
		if got.RouteCode != tc.want || got.ASN != tc.asn {
			t.Fatalf("ClassifyReturnRoute(%s, %v) = (%s, %s), want (%s, %s)", tc.carrier, tc.hops, got.RouteCode, got.ASN, tc.want, tc.asn)
		}
	}
}

func TestAll24MediaUnlockItemsOffline(t *testing.T) {
	catalog := UnlockCatalog()
	if len(catalog) != 24 {
		t.Fatalf("expected exactly 24 unlock items, got %d", len(catalog))
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/netflix":
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"countryCode":"SG"}`))
		case "/netflix-orig":
			w.WriteHeader(http.StatusNotFound)
		case "/youtube_premium":
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`"countryCode":"US"`))
		case "/disney_plus":
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"region":"JP"}`))
		case "/tiktok":
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"region":"JP"}`))
		case "/bahamut":
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"animeSn":14667}`))
		case "/abema_tv":
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"isoCountryCode":"JP"}`))
		case "/prime-orig":
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`Originals Only`))
		case "/chatgpt":
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("fl=1\nloc=US\n"))
		case "/claude":
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte("App unavailable in your region"))
		case "/github_copilot":
			w.WriteHeader(http.StatusUnauthorized)
		case "/binance":
			w.WriteHeader(http.StatusUnavailableForLegalReasons)
			_, _ = w.Write([]byte("Service unavailable from a restricted location"))
		case "/okx":
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"code":"0"}`))
		default:
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"country":"US"}`))
		}
	}))
	defer srv.Close()

	overrides := make(map[string]string, len(catalog))
	for _, spec := range catalog {
		overrides[spec.ID] = srv.URL + "/" + spec.ID
	}

	checker := NewChecker()
	checker.HTTPClient = srv.Client()
	checker.BaseURLOverride = overrides
	checker.TraceRoute = func(ctx context.Context, target string) ([]string, error) {
		switch target {
		case "202.96.209.133":
			return []string{"59.43.187.1"}, nil
		case "202.106.0.20":
			return []string{"218.105.2.1"}, nil
		default:
			return nil, errors.New("traceroute unavailable")
		}
	}

	// Start local TCP + TLS targets for CN ping and GFW checks.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			_ = c.Close()
		}
	}()
	tlsSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer tlsSrv.Close()
	tlsHost, tlsPortStr, _ := net.SplitHostPort(tlsSrv.Listener.Addr().String())
	var tlsPort int
	for i := 0; i < len(tlsPortStr); i++ {
		tlsPort = tlsPort*10 + int(tlsPortStr[i]-'0')
	}

	res := checker.Run(context.Background(), protocol.ProbeNetcheckPayload{
		TaskID:    "nc-1",
		RunCNPing: true,
		CNTargets: []protocol.CNPingTarget{
			{ID: "sh-ct", Province: "上海", Carrier: "CT", Host: "127.0.0.1", Port: ln.Addr().(*net.TCPAddr).Port},
		},
		PingSamples:    3,
		RunReturnRoute: true,
		RunMediaUnlock: true,
		GFWTargets: []protocol.GFWTarget{
			{NodeKey: "tcp-ok", Host: "127.0.0.1", Port: ln.Addr().(*net.TCPAddr).Port, Protocol: "tcp"},
			{NodeKey: "tls-ok", Host: tlsHost, Port: tlsPort, Protocol: "tls"},
			{NodeKey: "tcp-fail", Host: "127.0.0.1", Port: 1, Protocol: "tcp"},
		},
		TimeoutMs: 2000,
	})

	if res.TaskID != "nc-1" || res.CheckedAt == 0 {
		t.Fatalf("unexpected header: %+v", res)
	}
	if len(res.CNPing) != 1 || res.CNPing[0].LossPct != 0 {
		t.Fatalf("unexpected cn_ping: %+v", res.CNPing)
	}
	if len(res.ReturnRoutes) != 3 || res.ReturnRoutes[0].RouteCode != "CN2_GIA" || res.ReturnRoutes[1].RouteCode != "CU_9929" || res.ReturnRoutes[2].Error == "" {
		t.Fatalf("unexpected return_routes: %+v", res.ReturnRoutes)
	}
	if len(res.MediaUnlock) != 24 {
		t.Fatalf("expected 24 media_unlock results, got %d", len(res.MediaUnlock))
	}
	byID := make(map[string]protocol.MediaUnlockResult, 24)
	for _, m := range res.MediaUnlock {
		byID[m.ID] = m
	}
	if byID["netflix"].Status != "yes" || byID["netflix"].Region != "SG" {
		t.Fatalf("unexpected netflix: %+v", byID["netflix"])
	}
	for _, id := range []string{"max_hbo", "abema_tv", "google_gemini"} {
		if _, ok := byID[id]; !ok {
			t.Fatalf("missing canonical unlock id %q", id)
		}
	}
	for _, id := range []string{"reddit", "instagram", "binance", "okx"} {
		if byID[id].Category != "social_exchange" {
			t.Fatalf("expected %s category=social_exchange, got %q", id, byID[id].Category)
		}
	}
	if byID["claude"].Status != "no" {
		t.Fatalf("expected claude blocked, got %+v", byID["claude"])
	}
	if byID["github_copilot"].Status != "yes" {
		t.Fatalf("expected github_copilot reachable on 401, got %+v", byID["github_copilot"])
	}
	if byID["binance"].Status != "no" {
		t.Fatalf("expected binance blocked on 451, got %+v", byID["binance"])
	}
	if byID["chatgpt"].Status != "yes" || byID["chatgpt"].Region != "US" {
		t.Fatalf("unexpected chatgpt: %+v", byID["chatgpt"])
	}
	if len(res.GFWChecks) != 3 || !res.GFWChecks[0].Reachable || !res.GFWChecks[1].Reachable || res.GFWChecks[2].Reachable {
		t.Fatalf("unexpected gfw_checks: %+v", res.GFWChecks)
	}

	// Verify Netflix & Prime Video org_only status and legacy alias compatibility.
	checker.BaseURLOverride = map[string]string{
		"netflix":     srv.URL + "/netflix-orig",
		"prime_video": srv.URL + "/prime-orig",
		"max":         srv.URL + "/max_hbo",
		"abematv":     srv.URL + "/abema_tv",
		"gemini":      srv.URL + "/google_gemini",
	}
	origRes := checker.Run(context.Background(), protocol.ProbeNetcheckPayload{
		TaskID:         "nc-orig",
		RunMediaUnlock: true,
		UnlockItems:    []string{"netflix", "prime_video", "max", "abematv", "gemini"},
		TimeoutMs:      2000,
	})
	if len(origRes.MediaUnlock) != 5 {
		t.Fatalf("expected 5 alias/org_only results, got %d (%+v)", len(origRes.MediaUnlock), origRes.MediaUnlock)
	}
	aliasByID := make(map[string]protocol.MediaUnlockResult, 5)
	for _, m := range origRes.MediaUnlock {
		aliasByID[m.ID] = m
	}
	if aliasByID["netflix"].Status != "org_only" {
		t.Fatalf("expected netflix org_only, got %+v", aliasByID["netflix"])
	}
	if aliasByID["prime_video"].Status != "org_only" {
		t.Fatalf("expected prime_video org_only, got %+v", aliasByID["prime_video"])
	}
	for _, id := range []string{"max_hbo", "abema_tv", "google_gemini"} {
		if aliasByID[id].Status != "yes" {
			t.Fatalf("expected legacy alias filter to resolve %s=yes, got %+v", id, aliasByID[id])
		}
	}
}
