package xray

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/AoiTrace/subseek-agent/internal/netguard"
)

const (
	GeoIPFileName   = "geoip.dat"
	GeoSiteFileName = "geosite.dat"
)

// ValidateGeoDataFile verifies that path exists, is non-empty, and is not an HTML error page.
func ValidateGeoDataFile(path string) error {
	info, err := os.Stat(path)
	if err != nil {
		return err
	}
	if info.IsDir() {
		return fmt.Errorf("%s is a directory", path)
	}
	if info.Size() == 0 {
		return fmt.Errorf("%s is empty", path)
	}
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	var head [64]byte
	n, _ := f.Read(head[:])
	lower := strings.ToLower(strings.TrimSpace(string(head[:n])))
	if strings.HasPrefix(lower, "<!doctype") || strings.HasPrefix(lower, "<html") {
		return fmt.Errorf("%s appears to be HTML instead of protobuf geodata", path)
	}
	return nil
}

// EnsureGeoData checks geoip.dat and geosite.dat inside dir. If missing/invalid and
// download is true, it fetches them atomically with HTTPS + SSRF + 256MB size cap.
func EnsureGeoData(ctx context.Context, dir, geoipURL, geositeURL string, download bool) error {
	return EnsureGeoDataWithOptions(ctx, dir, geoipURL, geositeURL, download, false)
}

// EnsureGeoDataWithOptions exposes allowInsecure strictly for local httptest servers.
func EnsureGeoDataWithOptions(ctx context.Context, dir, geoipURL, geositeURL string, download, allowInsecure bool) error {
	if dir == "" {
		return fmt.Errorf("geodata directory is empty")
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return fmt.Errorf("create geodata dir %s: %w", dir, err)
	}
	items := []struct {
		name string
		url  string
	}{
		{GeoIPFileName, geoipURL},
		{GeoSiteFileName, geositeURL},
	}
	for _, it := range items {
		target := filepath.Join(dir, it.name)
		if err := ValidateGeoDataFile(target); err == nil {
			continue
		} else if !download {
			return fmt.Errorf("geodata %s not ready: %w", target, err)
		}
		if strings.TrimSpace(it.url) == "" {
			return fmt.Errorf("geodata %s missing and no download URL configured", it.name)
		}
		if err := netguard.DownloadAtomic(ctx, it.url, target, "", netguard.MaxDownloadBytes, allowInsecure, 0o644); err != nil {
			return fmt.Errorf("download %s: %w", it.name, err)
		}
		if err := ValidateGeoDataFile(target); err != nil {
			_ = os.Remove(target)
			return fmt.Errorf("downloaded %s invalid: %w", it.name, err)
		}
	}
	return nil
}
