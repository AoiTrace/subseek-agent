package limiter

import (
	"context"
	"sync"
	"time"
)

const (
	minBurstBytes = 8 * 1024
	maxBurstBytes = 64 * 1024
)

// TokenBucket is a thread-safe byte-rate limiter supporting lock-free-friendly
// runtime rate updates, including instant hot-switching between unlimited (<= 0)
// and limited (> 0) states without dropping callers.
type TokenBucket struct {
	mu     sync.Mutex
	rate   int64   // bytes/sec; <= 0 means unlimited
	burst  float64 // max token capacity
	tokens float64
	last   time.Time
	wakeCh chan struct{}
	nowFn  func() time.Time
}

// NewTokenBucket creates a TokenBucket initialized at bytesPerSec (<= 0 for unlimited).
func NewTokenBucket(bytesPerSec int64) *TokenBucket {
	return NewTokenBucketWithClock(bytesPerSec, time.Now)
}

// NewTokenBucketWithClock creates a TokenBucket using an injectable clock.
func NewTokenBucketWithClock(bytesPerSec int64, nowFn func() time.Time) *TokenBucket {
	if nowFn == nil {
		nowFn = time.Now
	}
	burst := calcBurst(bytesPerSec)
	return &TokenBucket{
		rate:   bytesPerSec,
		burst:  burst,
		tokens: burst,
		last:   nowFn(),
		wakeCh: make(chan struct{}),
		nowFn:  nowFn,
	}
}

func calcBurst(rate int64) float64 {
	if rate <= 0 {
		return 0
	}
	b := rate / 4
	if b < minBurstBytes {
		b = minBurstBytes
	}
	if b > maxBurstBytes {
		b = maxBurstBytes
	}
	return float64(b)
}

func (b *TokenBucket) refillLocked(now time.Time) {
	if b.rate <= 0 {
		b.last = now
		return
	}
	elapsed := now.Sub(b.last).Seconds()
	if elapsed > 0 {
		b.tokens += elapsed * float64(b.rate)
		if b.tokens > b.burst {
			b.tokens = b.burst
		}
		b.last = now
	}
}

// Rate returns the currently configured rate in bytes/sec (<= 0 means unlimited).
func (b *TokenBucket) Rate() int64 {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.rate
}

// SetRate atomically updates the byte rate and wakes all waiting goroutines.
func (b *TokenBucket) SetRate(bytesPerSec int64) {
	b.mu.Lock()
	now := b.nowFn()
	b.refillLocked(now)
	if b.rate == bytesPerSec {
		b.mu.Unlock()
		return
	}
	b.rate = bytesPerSec
	if bytesPerSec <= 0 {
		b.burst = 0
		b.tokens = 0
	} else {
		newBurst := calcBurst(bytesPerSec)
		b.burst = newBurst
		if b.tokens > newBurst {
			b.tokens = newBurst
		}
		if b.tokens < 0 {
			// Cap debt proportionally when rate is updated upward/downward.
			if -b.tokens > newBurst {
				b.tokens = -newBurst
			}
		}
	}
	b.last = now
	oldWake := b.wakeCh
	b.wakeCh = make(chan struct{})
	b.mu.Unlock()
	close(oldWake)
}

// MaxChunk returns the largest chunk WaitN should consume in a single step.
func (b *TokenBucket) MaxChunk() int {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.rate <= 0 {
		return 0
	}
	return int(b.burst)
}

// WaitN blocks until n bytes are allowed through the bucket or ctx is cancelled.
// If the bucket is unlimited (rate <= 0), it returns nil immediately.
func (b *TokenBucket) WaitN(ctx context.Context, n int) error {
	if n <= 0 {
		return nil
	}
	remaining := n
	for remaining > 0 {
		b.mu.Lock()
		if b.rate <= 0 {
			b.mu.Unlock()
			return nil
		}
		now := b.nowFn()
		b.refillLocked(now)

		maxStep := int(b.burst)
		if maxStep < 1 {
			maxStep = 1
		}
		step := remaining
		if step > maxStep {
			step = maxStep
		}

		if b.tokens >= 0 {
			// Reserve step bytes (may push tokens negative to serialize concurrent callers).
			b.tokens -= float64(step)
			if b.tokens >= 0 {
				b.mu.Unlock()
				remaining -= step
				continue
			}
			waitSec := (-b.tokens) / float64(b.rate)
			waitDur := time.Duration(waitSec * float64(time.Second))
			wake := b.wakeCh
			b.mu.Unlock()

			if waitDur <= 0 {
				remaining -= step
				continue
			}
			timer := time.NewTimer(waitDur)
			select {
			case <-ctx.Done():
				timer.Stop()
				// Refund reserved debt on cancellation.
				b.mu.Lock()
				if b.rate > 0 {
					b.tokens += float64(step)
					if b.tokens > b.burst {
						b.tokens = b.burst
					}
				}
				b.mu.Unlock()
				return ctx.Err()
			case <-wake:
				timer.Stop()
				// Rate changed (possibly to unlimited); refund and re-evaluate loop.
				b.mu.Lock()
				if b.rate > 0 {
					b.tokens += float64(step)
					if b.tokens > b.burst {
						b.tokens = b.burst
					}
				}
				b.mu.Unlock()
				continue
			case <-timer.C:
				remaining -= step
				continue
			}
		}

		// Tokens are already negative from prior reservations; wait until back to 0.
		waitSec := (-b.tokens) / float64(b.rate)
		waitDur := time.Duration(waitSec * float64(time.Second))
		wake := b.wakeCh
		b.mu.Unlock()
		if waitDur <= 0 {
			continue
		}
		timer := time.NewTimer(waitDur)
		select {
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		case <-wake:
			timer.Stop()
			continue
		case <-timer.C:
			continue
		}
	}
	return nil
}
