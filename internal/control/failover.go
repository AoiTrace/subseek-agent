package control

import (
	"math/rand"
	"strings"
	"sync"
	"time"
)

const (
	// MaxBackupMasterURLs is the maximum number of backup master endpoints allowed.
	MaxBackupMasterURLs = 5
	// DefaultFailoverThreshold rotates endpoint after this many consecutive failures.
	DefaultFailoverThreshold = 3
	// DefaultPrimaryProbeInterval controls how often the agent tries failing back to primary.
	DefaultPrimaryProbeInterval = 60 * time.Second
	// DefaultMinBackoff is the initial exponential backoff delay.
	DefaultMinBackoff = 1 * time.Second
	// DefaultMaxBackoff caps exponential backoff delay.
	DefaultMaxBackoff = 60 * time.Second
)

// Backoff implements exponential backoff (1s -> 2s -> ... -> 60s) with +/-20% jitter.
type Backoff struct {
	Min    time.Duration
	Max    time.Duration
	Jitter float64

	mu       sync.Mutex
	attempts int
	randFn   func() float64
}

// NewBackoff returns a Backoff configured with protocol defaults.
func NewBackoff() *Backoff {
	return &Backoff{
		Min:    DefaultMinBackoff,
		Max:    DefaultMaxBackoff,
		Jitter: 0.20,
		randFn: rand.Float64,
	}
}

// Next returns the next delay and increments the attempt counter.
func (b *Backoff) Next() time.Duration {
	b.mu.Lock()
	defer b.mu.Unlock()

	minD := b.Min
	if minD <= 0 {
		minD = DefaultMinBackoff
	}
	maxD := b.Max
	if maxD <= 0 {
		maxD = DefaultMaxBackoff
	}

	delay := minD
	for i := 0; i < b.attempts && delay < maxD; i++ {
		delay *= 2
		if delay > maxD {
			delay = maxD
		}
	}
	b.attempts++

	jitter := b.Jitter
	if jitter > 0 {
		rf := b.randFn
		if rf == nil {
			rf = rand.Float64
		}
		// Scale into [1-jitter, 1+jitter].
		factor := 1.0 + (rf()*2.0-1.0)*jitter
		delay = time.Duration(float64(delay) * factor)
		if delay <= 0 {
			delay = time.Millisecond
		}
	}
	return delay
}

// Reset clears the failure attempt counter after a successful connection/request.
func (b *Backoff) Reset() {
	b.mu.Lock()
	b.attempts = 0
	b.mu.Unlock()
}

// EndpointManager selects master endpoints with agent_domain priority,
// up to 5 backups, threshold-based failover, and recovery failback to primary.
type EndpointManager struct {
	mu                   sync.Mutex
	endpoints            []string
	activeIdx            int
	consecutiveFailures  int
	failoverThreshold    int
	primaryProbeInterval time.Duration
	lastFailoverAt       time.Time
	nowFn                func() time.Time
}

// NewEndpointManager builds an ordered, deduplicated endpoint list:
// agent_domain (if set) -> master_url -> up to 5 backup_master_urls.
func NewEndpointManager(masterURL, agentDomain string, backups []string) *EndpointManager {
	seen := make(map[string]struct{})
	add := func(list []string, raw string) []string {
		u := strings.TrimRight(strings.TrimSpace(raw), "/")
		if u == "" {
			return list
		}
		if _, ok := seen[u]; ok {
			return list
		}
		seen[u] = struct{}{}
		return append(list, u)
	}

	var eps []string
	// Prioritize dedicated agent_domain to bypass main panel 80/443 blocks.
	if strings.TrimSpace(agentDomain) != "" {
		ad := strings.TrimSpace(agentDomain)
		if !strings.HasPrefix(ad, "http://") && !strings.HasPrefix(ad, "https://") {
			ad = "https://" + ad
		}
		eps = add(eps, ad)
	}
	eps = add(eps, masterURL)

	limit := len(backups)
	if limit > MaxBackupMasterURLs {
		limit = MaxBackupMasterURLs
	}
	for i := 0; i < limit; i++ {
		eps = add(eps, backups[i])
	}

	return &EndpointManager{
		endpoints:            eps,
		failoverThreshold:    DefaultFailoverThreshold,
		primaryProbeInterval: DefaultPrimaryProbeInterval,
		nowFn:                time.Now,
	}
}

// Endpoints returns a snapshot copy of the ordered endpoint list.
func (m *EndpointManager) Endpoints() []string {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]string, len(m.endpoints))
	copy(out, m.endpoints)
	return out
}

// Current returns the currently selected endpoint. If on a backup endpoint and
// PrimaryProbeInterval has elapsed, it temporarily switches back to primary (index 0)
// to test recovery.
func (m *EndpointManager) Current() string {
	m.mu.Lock()
	defer m.mu.Unlock()
	if len(m.endpoints) == 0 {
		return ""
	}
	if m.activeIdx != 0 && m.primaryProbeInterval > 0 && !m.lastFailoverAt.IsZero() {
		if m.nowFn().Sub(m.lastFailoverAt) >= m.primaryProbeInterval {
			m.activeIdx = 0
			m.consecutiveFailures = 0
			m.lastFailoverAt = m.nowFn()
		}
	}
	return m.endpoints[m.activeIdx]
}

// ActiveIndex returns the index of the currently active endpoint.
func (m *EndpointManager) ActiveIndex() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.activeIdx
}

// RecordSuccess resets consecutive failure tracking for the current endpoint.
func (m *EndpointManager) RecordSuccess() {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.consecutiveFailures = 0
	if m.activeIdx == 0 {
		m.lastFailoverAt = time.Time{}
	}
}

// RecordFailure records a failure against the active endpoint and rotates to the
// next endpoint once failoverThreshold consecutive failures occur.
// Returns (rotated, nextEndpoint).
func (m *EndpointManager) RecordFailure() (bool, string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if len(m.endpoints) == 0 {
		return false, ""
	}
	m.consecutiveFailures++
	if len(m.endpoints) > 1 && m.consecutiveFailures >= m.failoverThreshold {
		m.activeIdx = (m.activeIdx + 1) % len(m.endpoints)
		m.consecutiveFailures = 0
		m.lastFailoverAt = m.nowFn()
		return true, m.endpoints[m.activeIdx]
	}
	return false, m.endpoints[m.activeIdx]
}

// Update dynamically replaces the ordered endpoint list (e.g. from register_ack or pull config).
func (m *EndpointManager) Update(masterURL, agentDomain string, backups []string) {
	fresh := NewEndpointManager(masterURL, agentDomain, backups)
	if len(fresh.endpoints) == 0 {
		return
	}
	m.mu.Lock()
	m.endpoints = fresh.endpoints
	if m.activeIdx >= len(m.endpoints) {
		m.activeIdx = 0
	}
	m.mu.Unlock()
}
