package netcheck

import (
	"context"
	"io"
	"net/http"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/AoiTrace/subseek-agent/internal/protocol"
)

const (
	maxUnlockBodyBytes = 256 * 1024
	maxUnlockWorkers   = 8
	defaultUA          = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
)

// UnlockSpec defines one streaming, AI, or social/exchange unlock probe.
type UnlockSpec struct {
	ID       string
	Name     string
	Category string // "streaming" | "ai" | "social_exchange"
	URL      string
	Parse    func(statusCode int, headers http.Header, body string) (status, region, detail string)
}

var unlockIDAliases = map[string]string{
	"max":     "max_hbo",
	"abematv": "abema_tv",
	"gemini":  "google_gemini",
}

var unlockLegacyAliases = map[string]string{
	"max_hbo":       "max",
	"abema_tv":      "abematv",
	"google_gemini": "gemini",
}

func canonicalUnlockID(id string) string {
	norm := strings.ToLower(strings.TrimSpace(id))
	if canon, ok := unlockIDAliases[norm]; ok {
		return canon
	}
	return norm
}

var (
	reCountryCode = regexp.MustCompile(`"(?:countryCode|country_code|country|region)"\s*:\s*"([A-Z]{2})"`)
	reCFTraceLoc  = regexp.MustCompile(`(?m)^loc=([A-Z]{2})$`)
	rePathRegion  = regexp.MustCompile(`^/([a-z]{2})(?:/|$)`)
)

func extractRegion(headers http.Header, body string) string {
	if loc := headers.Get("Location"); loc != "" {
		if m := rePathRegion.FindStringSubmatch(strings.ToLower(loc)); len(m) == 2 {
			return strings.ToUpper(m[1])
		}
	}
	if m := reCFTraceLoc.FindStringSubmatch(body); len(m) == 2 {
		return m[1]
	}
	if m := reCountryCode.FindStringSubmatch(body); len(m) == 2 {
		return m[1]
	}
	return ""
}

func containsAnyFold(s string, subs ...string) bool {
	ls := strings.ToLower(s)
	for _, sub := range subs {
		if strings.Contains(ls, strings.ToLower(sub)) {
			return true
		}
	}
	return false
}

func parseStandardGeo(headers http.Header, statusCode int, body string, blockedPhrases ...string) (status, region, detail string) {
	region = extractRegion(headers, body)
	if containsAnyFold(body, blockedPhrases...) || statusCode == http.StatusUnavailableForLegalReasons {
		return "no", region, "Geo-blocked"
	}
	if statusCode == http.StatusForbidden {
		return "no", region, "HTTP 403 Forbidden"
	}
	if statusCode >= 200 && statusCode < 400 {
		return "yes", region, "Available"
	}
	return "error", region, http.StatusText(statusCode)
}

// UnlockCatalog returns the authoritative 24 streaming/AI/platform unlock definitions.
func UnlockCatalog() []UnlockSpec {
	return []UnlockSpec{
		// Streaming (12)
		{
			ID: "netflix", Name: "Netflix", Category: "streaming",
			URL: "https://www.netflix.com/title/70143836",
			Parse: func(code int, h http.Header, body string) (string, string, string) {
				reg := extractRegion(h, body)
				switch code {
				case http.StatusOK:
					return "yes", reg, "Full Unlock"
				case http.StatusNotFound:
					return "org_only", reg, "Originals Only"
				case http.StatusForbidden:
					return "no", reg, "Blocked"
				default:
					return "error", reg, http.StatusText(code)
				}
			},
		},
		{
			ID: "youtube_premium", Name: "YouTube Premium", Category: "streaming",
			URL: "https://www.youtube.com/premium",
			Parse: func(code int, h http.Header, body string) (string, string, string) {
				reg := extractRegion(h, body)
				if containsAnyFold(body, "Premium is not available in your country", "not available in your country") {
					return "no", reg, "Premium Unavailable"
				}
				if code >= 200 && code < 400 {
					return "yes", reg, "Available"
				}
				return "error", reg, http.StatusText(code)
			},
		},
		{
			ID: "disney_plus", Name: "Disney+", Category: "streaming",
			URL: "https://www.disneyplus.com/",
			Parse: func(code int, h http.Header, body string) (string, string, string) {
				return parseStandardGeo(h, code, body, "forbidden-location", "unavailable in your region", "not available in your country")
			},
		},
		{
			ID: "tiktok", Name: "TikTok", Category: "streaming",
			URL: "https://www.tiktok.com/api/v1/region/",
			Parse: func(code int, h http.Header, body string) (string, string, string) {
				reg := extractRegion(h, body)
				if containsAnyFold(body, "access denied", "not available in your region") || code == http.StatusForbidden || code == http.StatusUnavailableForLegalReasons {
					return "no", reg, "Blocked"
				}
				if code >= 200 && code < 400 {
					return "yes", reg, "Available"
				}
				return "error", reg, http.StatusText(code)
			},
		},
		{
			ID: "spotify", Name: "Spotify", Category: "streaming",
			URL: "https://www.spotify.com/api/country/",
			Parse: func(code int, h http.Header, body string) (string, string, string) {
				return parseStandardGeo(h, code, body, "not available in your country", "unsupported region")
			},
		},
		{
			ID: "twitch", Name: "Twitch", Category: "streaming",
			URL: "https://www.twitch.tv/",
			Parse: func(code int, h http.Header, body string) (string, string, string) {
				return parseStandardGeo(h, code, body, "not available in your region")
			},
		},
		{
			ID: "max_hbo", Name: "Max/HBO", Category: "streaming",
			URL: "https://www.max.com/",
			Parse: func(code int, h http.Header, body string) (string, string, string) {
				return parseStandardGeo(h, code, body, "not available in your region", "geo-blocked", "max is not available")
			},
		},
		{
			ID: "prime_video", Name: "Prime Video", Category: "streaming",
			URL: "https://www.primevideo.com/",
			Parse: func(code int, h http.Header, body string) (string, string, string) {
				reg := extractRegion(h, body)
				if containsAnyFold(body, "service-area-restriction", "not available in your location") {
					return "no", reg, "Region Restricted"
				}
				if containsAnyFold(body, "originals only") {
					return "org_only", reg, "Originals Only"
				}
				if code >= 200 && code < 400 {
					return "yes", reg, "Available"
				}
				return "error", reg, http.StatusText(code)
			},
		},
		{
			ID: "hulu", Name: "Hulu", Category: "streaming",
			URL: "https://www.hulu.com/",
			Parse: func(code int, h http.Header, body string) (string, string, string) {
				return parseStandardGeo(h, code, body, "only available in the united states", "not available in your region")
			},
		},
		{
			ID: "bbc_iplayer", Name: "BBC iPlayer", Category: "streaming",
			URL: "https://www.bbc.co.uk/iplayer",
			Parse: func(code int, h http.Header, body string) (string, string, string) {
				return parseStandardGeo(h, code, body, "only available in the uk", "not available in your location")
			},
		},
		{
			ID: "bahamut", Name: "Bahamut", Category: "streaming",
			URL: "https://ani.gamer.com.tw/ajax/token.php?adID=89422&sn=14667",
			Parse: func(code int, h http.Header, body string) (string, string, string) {
				reg := extractRegion(h, body)
				if containsAnyFold(body, "no permission", "not available", "地區") {
					return "no", reg, "Region Blocked"
				}
				if containsAnyFold(body, "animeSn") || (code >= 200 && code < 300 && !containsAnyFold(body, "error")) {
					if reg == "" {
						reg = "TW"
					}
					return "yes", reg, "Available"
				}
				return "no", reg, http.StatusText(code)
			},
		},
		{
			ID: "abema_tv", Name: "AbemaTV", Category: "streaming",
			URL: "https://api.abema.io/v1/ip/check?device=android",
			Parse: func(code int, h http.Header, body string) (string, string, string) {
				reg := extractRegion(h, body)
				if containsAnyFold(body, "not allowed", "overseas") || code == http.StatusForbidden {
					return "no", reg, "Overseas Blocked"
				}
				if code >= 200 && code < 300 {
					if reg == "" {
						reg = "JP"
					}
					return "yes", reg, "Available"
				}
				return "error", reg, http.StatusText(code)
			},
		},

		// AI (8)
		{
			ID: "chatgpt", Name: "ChatGPT", Category: "ai",
			URL: "https://chatgpt.com/cdn-cgi/trace",
			Parse: func(code int, h http.Header, body string) (string, string, string) {
				return parseStandardGeo(h, code, body, "unsupported_country", "not available in your country", "country_code_blocked")
			},
		},
		{
			ID: "claude", Name: "Claude", Category: "ai",
			URL: "https://claude.ai/cdn-cgi/trace",
			Parse: func(code int, h http.Header, body string) (string, string, string) {
				return parseStandardGeo(h, code, body, "app unavailable", "unsupported region", "not available in your region")
			},
		},
		{
			ID: "google_gemini", Name: "Google Gemini", Category: "ai",
			URL: "https://gemini.google.com/",
			Parse: func(code int, h http.Header, body string) (string, string, string) {
				return parseStandardGeo(h, code, body, "gemini isn't currently supported in your country", "not available in your country")
			},
		},
		{
			ID: "github_copilot", Name: "GitHub Copilot", Category: "ai",
			URL: "https://api.github.com/copilot_internal/v2/token",
			Parse: func(code int, h http.Header, body string) (string, string, string) {
				reg := extractRegion(h, body)
				if containsAnyFold(body, "not available in your country", "region restricted") || code == http.StatusUnavailableForLegalReasons {
					return "no", reg, "Region Blocked"
				}
				if code == http.StatusOK || code == http.StatusUnauthorized || code == http.StatusForbidden {
					// 401/403 without geo-block phrase indicates endpoint reachable for auth.
					if containsAnyFold(body, "blocked", "sanctioned") {
						return "no", reg, "Blocked"
					}
					return "yes", reg, "Available"
				}
				return "error", reg, http.StatusText(code)
			},
		},
		{
			ID: "perplexity", Name: "Perplexity", Category: "ai",
			URL: "https://www.perplexity.ai/",
			Parse: func(code int, h http.Header, body string) (string, string, string) {
				return parseStandardGeo(h, code, body, "not available in your region", "country not supported")
			},
		},
		{
			ID: "midjourney", Name: "Midjourney", Category: "ai",
			URL: "https://www.midjourney.com/",
			Parse: func(code int, h http.Header, body string) (string, string, string) {
				return parseStandardGeo(h, code, body, "not available in your region", "access denied")
			},
		},
		{
			ID: "sora", Name: "Sora", Category: "ai",
			URL: "https://sora.com/",
			Parse: func(code int, h http.Header, body string) (string, string, string) {
				return parseStandardGeo(h, code, body, "sora is not available in your country", "unsupported_country", "not available in your region")
			},
		},
		{
			ID: "grok", Name: "Grok", Category: "ai",
			URL: "https://grok.com/",
			Parse: func(code int, h http.Header, body string) (string, string, string) {
				return parseStandardGeo(h, code, body, "grok is not available", "region not supported", "unsupported region")
			},
		},

		// Social & Exchange (4)
		{
			ID: "reddit", Name: "Reddit", Category: "social_exchange",
			URL: "https://www.reddit.com/",
			Parse: func(code int, h http.Header, body string) (string, string, string) {
				return parseStandardGeo(h, code, body, "whoa there, pardner", "blocked by network security")
			},
		},
		{
			ID: "instagram", Name: "Instagram", Category: "social_exchange",
			URL: "https://www.instagram.com/",
			Parse: func(code int, h http.Header, body string) (string, string, string) {
				return parseStandardGeo(h, code, body, "not available in your country", "restricted in your region")
			},
		},
		{
			ID: "binance", Name: "Binance", Category: "social_exchange",
			URL: "https://api.binance.com/api/v3/ping",
			Parse: func(code int, h http.Header, body string) (string, string, string) {
				return parseStandardGeo(h, code, body, "restricted location", "service unavailable from a restricted location")
			},
		},
		{
			ID: "okx", Name: "OKX", Category: "social_exchange",
			URL: "https://www.okx.com/api/v5/public/time",
			Parse: func(code int, h http.Header, body string) (string, string, string) {
				return parseStandardGeo(h, code, body, "restricted jurisdiction", "service is not available in your region")
			},
		},
	}
}

func (c *Checker) runMediaUnlock(ctx context.Context, filter []string, timeout time.Duration) []protocol.MediaUnlockResult {
	catalog := UnlockCatalog()
	selected := catalog
	if len(filter) > 0 {
		allow := make(map[string]struct{}, len(filter))
		for _, id := range filter {
			if canon := canonicalUnlockID(id); canon != "" {
				allow[canon] = struct{}{}
			}
		}
		selected = make([]UnlockSpec, 0, len(allow))
		for _, spec := range catalog {
			if _, ok := allow[spec.ID]; ok {
				selected = append(selected, spec)
			}
		}
	}

	out := make([]protocol.MediaUnlockResult, len(selected))
	if len(selected) == 0 {
		return out
	}

	cli := c.httpClient(timeout)
	workers := len(selected)
	if workers > maxUnlockWorkers {
		workers = maxUnlockWorkers
	}
	jobs := make(chan int, len(selected))
	for i := range selected {
		jobs <- i
	}
	close(jobs)

	var wg sync.WaitGroup
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for idx := range jobs {
				out[idx] = c.checkOneUnlock(ctx, cli, selected[idx], timeout)
			}
		}()
	}
	wg.Wait()
	return out
}

func (c *Checker) checkOneUnlock(ctx context.Context, cli *http.Client, spec UnlockSpec, timeout time.Duration) protocol.MediaUnlockResult {
	res := protocol.MediaUnlockResult{
		ID:       spec.ID,
		Name:     spec.Name,
		Category: spec.Category,
		Status:   "error",
	}
	targetURL := spec.URL
	if c.BaseURLOverride != nil {
		if ov, ok := c.BaseURLOverride[spec.ID]; ok && ov != "" {
			targetURL = ov
		} else if legacy, hasLegacy := unlockLegacyAliases[spec.ID]; hasLegacy {
			if ov, ok := c.BaseURLOverride[legacy]; ok && ov != "" {
				targetURL = ov
			}
		}
	}

	rctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(rctx, http.MethodGet, targetURL, nil)
	if err != nil {
		res.Detail = err.Error()
		return res
	}
	req.Header.Set("User-Agent", defaultUA)
	req.Header.Set("Accept-Language", "en-US,en;q=0.9")

	start := time.Now()
	resp, err := cli.Do(req)
	res.LatencyMs = time.Since(start).Milliseconds()
	if err != nil {
		res.Detail = err.Error()
		return res
	}
	defer resp.Body.Close()

	raw, _ := io.ReadAll(io.LimitReader(resp.Body, maxUnlockBodyBytes))
	status, region, detail := spec.Parse(resp.StatusCode, resp.Header, string(raw))
	res.Status = status
	res.Region = region
	res.Detail = detail
	return res
}
