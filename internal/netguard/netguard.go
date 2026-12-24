package netguard

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"strings"
	"time"
)

// MaxDownloadBytes caps remote binary/geodata downloads at 256 MiB.
const MaxDownloadBytes int64 = 256 << 20

// IsDisallowedIP returns true for loopback, private, link-local, multicast, or unspecified IPs.
func IsDisallowedIP(addr netip.Addr) bool {
	addr = addr.Unmap()
	return !addr.IsValid() ||
		addr.IsLoopback() ||
		addr.IsPrivate() ||
		addr.IsLinkLocalUnicast() ||
		addr.IsLinkLocalMulticast() ||
		addr.IsMulticast() ||
		addr.IsUnspecified()
}

// ValidateDownloadURL checks scheme (https required unless allowInsecure) and host syntax.
func ValidateDownloadURL(rawURL string, allowInsecure bool) (*url.URL, error) {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil || u.Host == "" {
		return nil, fmt.Errorf("invalid download url %q", rawURL)
	}
	if u.Scheme != "https" && !(allowInsecure && u.Scheme == "http") {
		return nil, fmt.Errorf("download url must use https (got %q)", u.Scheme)
	}
	return u, nil
}

// SafeHTTPClient blocks non-HTTPS URLs and non-public/metadata IPs (prevents DNS rebinding SSRF)
// unless allowInsecure is explicitly set for local unit tests.
func SafeHTTPClient(timeout time.Duration, allowInsecure bool) *http.Client {
	dialer := &net.Dialer{Timeout: 15 * time.Second}
	tr := &http.Transport{
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			if allowInsecure {
				return dialer.DialContext(ctx, network, addr)
			}
			host, port, err := net.SplitHostPort(addr)
			if err != nil {
				return nil, err
			}
			if ip, perr := netip.ParseAddr(host); perr == nil {
				if IsDisallowedIP(ip) {
					return nil, fmt.Errorf("SSRF blocked non-public IP %s", ip)
				}
				return dialer.DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
			}
			addrs, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
			if err != nil || len(addrs) == 0 {
				return nil, fmt.Errorf("resolve %s failed: %w", host, err)
			}
			var safe netip.Addr
			for _, a := range addrs {
				if !IsDisallowedIP(a) {
					safe = a
					break
				}
			}
			if !safe.IsValid() {
				return nil, fmt.Errorf("SSRF blocked non-public IP %s for host %s", addrs[0], host)
			}
			return dialer.DialContext(ctx, network, net.JoinHostPort(safe.String(), port))
		},
	}
	return &http.Client{
		Timeout:   timeout,
		Transport: tr,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 5 {
				return errors.New("too many redirects")
			}
			if req.URL.Scheme != "https" && !(allowInsecure && req.URL.Scheme == "http") {
				return fmt.Errorf("redirect to disallowed scheme %q", req.URL.Scheme)
			}
			return nil
		},
	}
}

// DownloadAtomic downloads rawURL to dst with HTTPS enforcement, SSRF checks,
// strict maxBytes limit (default MaxDownloadBytes), optional SHA-256 verification, and atomic rename.
func DownloadAtomic(ctx context.Context, rawURL, dst, expectedSHA256 string, maxBytes int64, allowInsecure bool, mode os.FileMode) error {
	if _, err := ValidateDownloadURL(rawURL, allowInsecure); err != nil {
		return err
	}
	if maxBytes <= 0 {
		maxBytes = MaxDownloadBytes
	}
	if mode == 0 {
		mode = 0o644
	}
	cli := SafeHTTPClient(2*time.Minute, allowInsecure)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimSpace(rawURL), nil)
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
	if resp.ContentLength > maxBytes {
		return fmt.Errorf("download size %d exceeds limit %d", resp.ContentLength, maxBytes)
	}

	tmp := dst + ".tmp"
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, mode)
	if err != nil {
		return err
	}
	h := sha256.New()
	limited := io.LimitReader(resp.Body, maxBytes+1)
	written, err := io.Copy(io.MultiWriter(f, h), limited)
	if err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return err
	}
	if written > maxBytes {
		_ = f.Close()
		_ = os.Remove(tmp)
		return fmt.Errorf("download exceeded maximum allowed size (%d bytes)", maxBytes)
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	if expected := strings.TrimSpace(expectedSHA256); expected != "" {
		got := hex.EncodeToString(h.Sum(nil))
		if !bytes.EqualFold([]byte(got), []byte(expected)) {
			_ = os.Remove(tmp)
			return fmt.Errorf("sha256 mismatch: got %s want %s", got, expected)
		}
	}
	if err := os.Chmod(tmp, mode); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	if err := os.Rename(tmp, dst); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}
