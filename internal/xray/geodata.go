package xray

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"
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
// download is true, it fetches them atomically from the configured URLs.
func EnsureGeoData(ctx context.Context, dir, geoipURL, geositeURL string, download bool) error {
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
		if err := downloadAtomic(ctx, it.url, target, ""); err != nil {
			return fmt.Errorf("download %s: %w", it.name, err)
		}
		if err := ValidateGeoDataFile(target); err != nil {
			_ = os.Remove(target)
			return fmt.Errorf("downloaded %s invalid: %w", it.name, err)
		}
	}
	return nil
}

func downloadAtomic(ctx context.Context, rawURL, dst, expectedSHA256 string) error {
	cli := &http.Client{Timeout: 60 * time.Second}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return err
	}
	resp, err := cli.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	tmp := dst + ".tmp"
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o644)
	if err != nil {
		return err
	}
	h := sha256.New()
	if _, err := io.Copy(io.MultiWriter(f, h), resp.Body); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	if expectedSHA256 != "" {
		got := hex.EncodeToString(h.Sum(nil))
		if !bytes.EqualFold([]byte(got), []byte(strings.TrimSpace(expectedSHA256))) {
			_ = os.Remove(tmp)
			return fmt.Errorf("sha256 mismatch: got %s want %s", got, expectedSHA256)
		}
	}
	if err := os.Rename(tmp, dst); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}
