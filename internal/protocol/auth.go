package protocol

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Auth headers matching the Master-Agent contract.
const (
	HeaderToken     = "X-Subseek-Agent-Token"
	HeaderTimestamp = "X-Subseek-Timestamp"
	HeaderNonce     = "X-Subseek-Nonce"
	HeaderSignature = "X-Subseek-Signature"

	// MaxClockSkew bounds accepted timestamp drift in either direction.
	MaxClockSkew = 300 * time.Second
)

var (
	ErrMissingAuthHeader = errors.New("missing authentication header")
	ErrInvalidTimestamp  = errors.New("invalid timestamp")
	ErrTimestampSkew     = errors.New("timestamp outside allowed clock skew")
	ErrReplayNonce       = errors.New("replayed nonce")
	ErrInvalidSignature  = errors.New("invalid HMAC signature")
)

// GenerateNonce creates a 128-bit cryptographically random hex nonce.
func GenerateNonce() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", fmt.Errorf("generate nonce: %w", err)
	}
	return hex.EncodeToString(b[:]), nil
}

// CanonicalString builds the exact HMAC signing input:
// ts + "\n" + nonce + "\n" + METHOD + "\n" + path + "\n" + sha256hex(body)
func CanonicalString(ts, nonce, method, path string, body []byte) string {
	sum := sha256.Sum256(body)
	return ts + "\n" + nonce + "\n" + strings.ToUpper(method) + "\n" + path + "\n" + hex.EncodeToString(sum[:])
}

// ComputeSignature computes lowercase hex HMAC-SHA256 over the canonical request string.
func ComputeSignature(secret, ts, nonce, method, path string, body []byte) string {
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(CanonicalString(ts, nonce, method, path, body)))
	return hex.EncodeToString(mac.Sum(nil))
}

// SignRequest generates the four Subseek authentication headers for an outbound request.
func SignRequest(secret, token, method, path string, body []byte, now time.Time, nonce string) (http.Header, error) {
	if nonce == "" {
		var err error
		nonce, err = GenerateNonce()
		if err != nil {
			return nil, err
		}
	}
	ts := strconv.FormatInt(now.UTC().Unix(), 10)
	sig := ComputeSignature(secret, ts, nonce, method, path, body)

	h := make(http.Header, 4)
	h.Set(HeaderToken, token)
	h.Set(HeaderTimestamp, ts)
	h.Set(HeaderNonce, nonce)
	h.Set(HeaderSignature, sig)
	return h, nil
}

// NonceCache tracks recently seen nonces to prevent replay attacks within the skew window.
type NonceCache struct {
	mu      sync.Mutex
	ttl     time.Duration
	entries map[string]time.Time
}

// NewNonceCache constructs a replay cache with the given retention duration.
func NewNonceCache(ttl time.Duration) *NonceCache {
	if ttl <= 0 {
		ttl = 2 * MaxClockSkew
	}
	return &NonceCache{
		ttl:     ttl,
		entries: make(map[string]time.Time),
	}
}

// SeenOrAdd returns true if nonce is already present and unexpired; otherwise records it.
func (c *NonceCache) SeenOrAdd(nonce string, now time.Time) bool {
	c.mu.Lock()
	defer c.mu.Unlock()

	for k, exp := range c.entries {
		if !now.Before(exp) {
			delete(c.entries, k)
		}
	}
	if exp, ok := c.entries[nonce]; ok && now.Before(exp) {
		return true
	}
	c.entries[nonce] = now.Add(c.ttl)
	return false
}

// VerifyRequest validates timestamp freshness, nonce uniqueness, and HMAC-SHA256 signature.
func VerifyRequest(secret string, headers http.Header, method, path string, body []byte, now time.Time, cache *NonceCache) error {
	token := headers.Get(HeaderToken)
	tsStr := headers.Get(HeaderTimestamp)
	nonce := headers.Get(HeaderNonce)
	sig := headers.Get(HeaderSignature)
	if token == "" || tsStr == "" || nonce == "" || sig == "" {
		return ErrMissingAuthHeader
	}

	tsSec, err := strconv.ParseInt(tsStr, 10, 64)
	if err != nil {
		return ErrInvalidTimestamp
	}
	skew := now.UTC().Sub(time.Unix(tsSec, 0).UTC())
	if skew < 0 {
		skew = -skew
	}
	if skew > MaxClockSkew {
		return ErrTimestampSkew
	}

	expected := ComputeSignature(secret, tsStr, nonce, method, path, body)
	expectedBytes, err := hex.DecodeString(expected)
	if err != nil {
		return ErrInvalidSignature
	}
	gotBytes, err := hex.DecodeString(strings.ToLower(strings.TrimSpace(sig)))
	if err != nil || !hmac.Equal(expectedBytes, gotBytes) {
		return ErrInvalidSignature
	}

	if cache != nil && cache.SeenOrAdd(nonce, now.UTC()) {
		return ErrReplayNonce
	}
	return nil
}
