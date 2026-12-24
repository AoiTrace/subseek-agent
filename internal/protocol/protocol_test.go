package protocol

import (
	"net/http"
	"sync"
	"testing"
	"time"
)

func TestEnvelopeRoundTrip(t *testing.T) {
	in := RateLimitPushPayload{
		ReplaceAll: true,
		Policies: []UserRateLimitPolicy{
			{Email: "alice@example.com", SpeedLimitBPS: 65536, DeviceLimit: 3, OnlineIPLimit: 2, IPExceedAction: "kick_oldest"},
		},
	}
	env, err := NewEnvelope("msg-1", TypeRateLimitPush, "srv-1", 42, "", in)
	if err != nil {
		t.Fatalf("NewEnvelope: %v", err)
	}
	out, err := DecodePayload[RateLimitPushPayload](env)
	if err != nil {
		t.Fatalf("DecodePayload: %v", err)
	}
	if !out.ReplaceAll || len(out.Policies) != 1 || out.Policies[0].IPExceedAction != "kick_oldest" {
		t.Fatalf("unexpected decoded payload: %+v", out)
	}
}

func TestHMACSignVerifyAndReplayProtection(t *testing.T) {
	now := time.Unix(1700000000, 0).UTC()
	body := []byte(`{"hello":"subseek"}`)
	cache := NewNonceCache(10 * time.Minute)

	hdr, err := SignRequest("super-secret", "tok-1", http.MethodPost, "/api/agent/heartbeat", body, now, "nonce-abc")
	if err != nil {
		t.Fatalf("SignRequest: %v", err)
	}
	if err := VerifyRequest("super-secret", hdr, http.MethodPost, "/api/agent/heartbeat", body, now.Add(10*time.Second), cache); err != nil {
		t.Fatalf("VerifyRequest valid failed: %v", err)
	}
	// Replay must fail.
	if err := VerifyRequest("super-secret", hdr, http.MethodPost, "/api/agent/heartbeat", body, now.Add(10*time.Second), cache); err != ErrReplayNonce {
		t.Fatalf("expected ErrReplayNonce, got %v", err)
	}
	// Tampered body must fail.
	if err := VerifyRequest("super-secret", hdr, http.MethodPost, "/api/agent/heartbeat", []byte(`{"hello":"tampered"}`), now, nil); err != ErrInvalidSignature {
		t.Fatalf("expected ErrInvalidSignature for body tamper, got %v", err)
	}
	// Tampered path must fail.
	if err := VerifyRequest("super-secret", hdr, http.MethodPost, "/api/agent/other", body, now, nil); err != ErrInvalidSignature {
		t.Fatalf("expected ErrInvalidSignature for path tamper, got %v", err)
	}
	// Clock skew > 300s must fail.
	if err := VerifyRequest("super-secret", hdr, http.MethodPost, "/api/agent/heartbeat", body, now.Add(301*time.Second), nil); err != ErrTimestampSkew {
		t.Fatalf("expected ErrTimestampSkew, got %v", err)
	}
	// Missing header must fail.
	if err := VerifyRequest("super-secret", http.Header{}, http.MethodPost, "/api/agent/heartbeat", body, now, nil); err != ErrMissingAuthHeader {
		t.Fatalf("expected ErrMissingAuthHeader, got %v", err)
	}
}

func TestNonceCacheConcurrent(t *testing.T) {
	cache := NewNonceCache(time.Minute)
	now := time.Now()
	var wg sync.WaitGroup
	replays := make(chan bool, 20)
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			replays <- cache.SeenOrAdd("same-nonce", now)
		}()
	}
	wg.Wait()
	close(replays)
	firstCount := 0
	for seen := range replays {
		if !seen {
			firstCount++
		}
	}
	if firstCount != 1 {
		t.Fatalf("expected exactly 1 first acceptance, got %d", firstCount)
	}
}

func TestRoleHelpers(t *testing.T) {
	if !AllowsXray(RoleFull) || AllowsXray(RoleMonitorOnly) || AllowsXray(RoleLiteLanding) {
		t.Fatalf("unexpected AllowsXray behavior")
	}
	if MaxProbeConcurrency(RoleFull) != 16 || MaxProbeConcurrency(RoleLiteLanding) != 4 {
		t.Fatalf("unexpected MaxProbeConcurrency behavior")
	}
}
