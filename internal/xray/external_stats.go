package xray

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// CounterBaseline stores the last durably reported monotonic counter snapshot
// for an external Xray process (queried strictly with reset=false).
type CounterBaseline struct {
	Users                    map[string][2]int64 `json:"users,omitempty"`
	Inbounds                 map[string][2]int64 `json:"inbounds,omitempty"`
	Outbounds                map[string][2]int64 `json:"outbounds,omitempty"`
	InstanceEpoch            string              `json:"instance_epoch,omitempty"`
	LastVerifiedEpoch        string              `json:"last_verified_epoch,omitempty"`
	DegradedEmittedUsers     map[string][2]int64 `json:"degraded_emitted_users,omitempty"`
	DegradedEmittedInbounds  map[string][2]int64 `json:"degraded_emitted_inbounds,omitempty"`
	DegradedEmittedOutbounds map[string][2]int64 `json:"degraded_emitted_outbounds,omitempty"`
	UpdatedAt                int64               `json:"updated_at,omitempty"`
	unknownEpochStreak       int
}

func computeDegradedMapDelta(current, baseline, emitted map[string][2]int64) (delta, nextEmitted map[string][2]int64) {
	if len(current) == 0 {
		return nil, nil
	}
	for k, cur := range current {
		base := baseline[k]
		var d [2]int64
		em := emitted[k]
		for dir := 0; dir < 2; dir++ {
			if cur[dir] < base[dir] {
				// Counter decreased during unknown epoch: new process generation started.
				d[dir] = cur[dir]
				em[dir] = cur[dir]
			} else {
				d[dir] = cur[dir] - base[dir]
				em[dir] += d[dir]
			}
		}
		if d[0] > 0 || d[1] > 0 {
			if delta == nil {
				delta = make(map[string][2]int64)
			}
			delta[k] = d
		}
		if em[0] > 0 || em[1] > 0 {
			if nextEmitted == nil {
				nextEmitted = make(map[string][2]int64)
			}
			nextEmitted[k] = em
		}
	}
	return delta, nextEmitted
}

func computeReconciledMapDelta(current, baseline, emitted map[string][2]int64) map[string][2]int64 {
	if len(current) == 0 {
		return nil
	}
	var out map[string][2]int64
	for k, cur := range current {
		base := baseline[k]
		em := emitted[k]
		var d [2]int64
		for dir := 0; dir < 2; dir++ {
			if cur[dir] < base[dir] {
				// Strictly smaller than last degraded reading => restarted again after degraded read.
				d[dir] = cur[dir]
			} else if cur[dir] > em[dir] {
				d[dir] = cur[dir] - em[dir]
			}
		}
		if d[0] > 0 || d[1] > 0 {
			if out == nil {
				out = make(map[string][2]int64)
			}
			out[k] = d
		}
	}
	return out
}

// SamePersisted reports whether two baselines match across all persisted counter maps and epoch metadata.
func (cb CounterBaseline) SamePersisted(other CounterBaseline) bool {
	return cb.InstanceEpoch == other.InstanceEpoch &&
		cb.LastVerifiedEpoch == other.LastVerifiedEpoch &&
		counterMapsEqual(cb.Users, other.Users) &&
		counterMapsEqual(cb.Inbounds, other.Inbounds) &&
		counterMapsEqual(cb.Outbounds, other.Outbounds) &&
		counterMapsEqual(cb.DegradedEmittedUsers, other.DegradedEmittedUsers) &&
		counterMapsEqual(cb.DegradedEmittedInbounds, other.DegradedEmittedInbounds) &&
		counterMapsEqual(cb.DegradedEmittedOutbounds, other.DegradedEmittedOutbounds)
}

func cloneCounterMap(in map[string][2]int64) map[string][2]int64 {
	if len(in) == 0 {
		return nil
	}
	out := make(map[string][2]int64, len(in))
	for k, v := range in {
		out[k] = v
	}
	return out
}

func computeCounterMapDelta(current, baseline map[string][2]int64, forceReset bool) map[string][2]int64 {
	if len(current) == 0 {
		return nil
	}
	out := make(map[string][2]int64, len(current))
	for k, cur := range current {
		base := baseline[k]
		var d [2]int64
		for dir := 0; dir < 2; dir++ {
			if forceReset || cur[dir] < base[dir] {
				// External Xray restarted (detected via InstanceEpoch or counter decrease).
				d[dir] = cur[dir]
			} else {
				d[dir] = cur[dir] - base[dir]
			}
		}
		if d[0] > 0 || d[1] > 0 {
			out[k] = d
		}
	}
	return out
}

func counterMapsEqual(a, b map[string][2]int64) bool {
	if len(a) != len(b) {
		return false
	}
	for k, av := range a {
		if bv, ok := b[k]; !ok || av != bv {
			return false
		}
	}
	return true
}

const maxUnknownEpochStreak = 3

// ExternalStatsBaseline tracks and atomically persists monotonic external Xray
// counter baselines so deltas are computed losslessly without resetting Xray counters.
type ExternalStatsBaseline struct {
	mu    sync.Mutex
	path  string
	state CounterBaseline
}

func cloneCounterBaseline(st CounterBaseline) CounterBaseline {
	return CounterBaseline{
		Users:                    cloneCounterMap(st.Users),
		Inbounds:                 cloneCounterMap(st.Inbounds),
		Outbounds:                cloneCounterMap(st.Outbounds),
		InstanceEpoch:            st.InstanceEpoch,
		LastVerifiedEpoch:        st.LastVerifiedEpoch,
		DegradedEmittedUsers:     cloneCounterMap(st.DegradedEmittedUsers),
		DegradedEmittedInbounds:  cloneCounterMap(st.DegradedEmittedInbounds),
		DegradedEmittedOutbounds: cloneCounterMap(st.DegradedEmittedOutbounds),
		UpdatedAt:                st.UpdatedAt,
		unknownEpochStreak:       st.unknownEpochStreak,
	}
}

// NewExternalStatsBaseline loads an existing baseline from path if present.
// When path is empty, tracking operates purely in memory.
func NewExternalStatsBaseline(path string) (*ExternalStatsBaseline, error) {
	b := &ExternalStatsBaseline{
		path: strings.TrimSpace(path),
	}
	if b.path == "" {
		return b, nil
	}
	data, err := os.ReadFile(b.path)
	if err != nil {
		if os.IsNotExist(err) {
			return b, nil
		}
		return nil, fmt.Errorf("read external stats baseline %s: %w", b.path, err)
	}
	var st CounterBaseline
	if err := json.Unmarshal(data, &st); err != nil {
		return nil, fmt.Errorf("decode external stats baseline %s: %w", b.path, err)
	}
	b.state = st
	return b, nil
}

// Path returns the persistence file path (empty for in-memory mode).
func (b *ExternalStatsBaseline) Path() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.path
}

// SetPath updates the persistence path and loads existing state if present.
func (b *ExternalStatsBaseline) SetPath(path string) error {
	trimmed := strings.TrimSpace(path)
	b.mu.Lock()
	defer b.mu.Unlock()
	b.path = trimmed
	if trimmed == "" {
		return nil
	}
	data, err := os.ReadFile(trimmed)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return fmt.Errorf("read external stats baseline %s: %w", trimmed, err)
	}
	var st CounterBaseline
	if err := json.Unmarshal(data, &st); err != nil {
		return fmt.Errorf("decode external stats baseline %s: %w", trimmed, err)
	}
	b.state = st
	return nil
}

// Snapshot returns a deep copy of the current committed baseline.
func (b *ExternalStatsBaseline) Snapshot() CounterBaseline {
	b.mu.Lock()
	defer b.mu.Unlock()
	return CounterBaseline{
		Users:                    cloneCounterMap(b.state.Users),
		Inbounds:                 cloneCounterMap(b.state.Inbounds),
		Outbounds:                cloneCounterMap(b.state.Outbounds),
		InstanceEpoch:            b.state.InstanceEpoch,
		LastVerifiedEpoch:        b.state.LastVerifiedEpoch,
		DegradedEmittedUsers:     cloneCounterMap(b.state.DegradedEmittedUsers),
		DegradedEmittedInbounds:  cloneCounterMap(b.state.DegradedEmittedInbounds),
		DegradedEmittedOutbounds: cloneCounterMap(b.state.DegradedEmittedOutbounds),
		UpdatedAt:                b.state.UpdatedAt,
	}
}

// SnapshotJSON encodes a CounterBaseline for unified checkpoint storage.
func EncodeCounterBaseline(cb CounterBaseline) json.RawMessage {
	data, err := json.Marshal(cb)
	if err != nil {
		return nil
	}
	return data
}

// LoadJSON replaces the in-memory baseline from a unified checkpoint JSON blob.
func (b *ExternalStatsBaseline) LoadJSON(raw json.RawMessage) error {
	if len(raw) == 0 {
		return nil
	}
	var st CounterBaseline
	if err := json.Unmarshal(raw, &st); err != nil {
		return fmt.Errorf("decode external stats baseline json: %w", err)
	}
	b.mu.Lock()
	st.unknownEpochStreak = 0
	b.state = st
	b.mu.Unlock()
	return nil
}

// SetBaseline replaces the in-memory baseline without touching a separate file.
// Used when the unified telemetry checkpoint owns atomic disk persistence.
func (b *ExternalStatsBaseline) SetBaseline(next CounterBaseline) {
	b.mu.Lock()
	b.state = cloneCounterBaseline(next)
	if b.state.InstanceEpoch == "" {
		b.state.unknownEpochStreak = 0
	}
	b.mu.Unlock()
}

// ComputeDeltas computes non-negative deltas against the current committed baseline
// without advancing the baseline.
func (b *ExternalStatsBaseline) ComputeDeltas(
	users, inbounds, outbounds map[string][2]int64,
) (userDeltas, inboundDeltas, outboundDeltas map[string][2]int64, next CounterBaseline) {
	return b.ComputeDeltasWithEpoch(users, inbounds, outbounds, "")
}

// ComputeDeltasWithEpoch computes non-negative deltas against the current committed
// baseline while using curEpoch ("<pid>:<starttime>") to detect restarts even when
// new readings exceed the old baseline inside the first sampling window.
// It is pure and never mutates b; callers commit next (including unknown-epoch hold
// streak progression) via SetBaseline or Commit.
func (b *ExternalStatsBaseline) ComputeDeltasWithEpoch(
	users, inbounds, outbounds map[string][2]int64,
	curEpoch string,
) (userDeltas, inboundDeltas, outboundDeltas map[string][2]int64, next CounterBaseline) {
	b.mu.Lock()
	defer b.mu.Unlock()

	curEpoch = strings.TrimSpace(curEpoch)
	nextStreak := 0
	if b.state.InstanceEpoch != "" && curEpoch == "" {
		nextStreak = b.state.unknownEpochStreak + 1
		if nextStreak < maxUnknownEpochStreak {
			next = cloneCounterBaseline(b.state)
			next.unknownEpochStreak = nextStreak
			return nil, nil, nil, next
		}
		// Persistent /proc loss: enter degraded provisional diffing while preserving
		// LastVerifiedEpoch and accumulating DegradedEmitted* for exact reconciliation.
		var degU, degI, degO map[string][2]int64
		userDeltas, degU = computeDegradedMapDelta(users, b.state.Users, b.state.DegradedEmittedUsers)
		inboundDeltas, degI = computeDegradedMapDelta(inbounds, b.state.Inbounds, b.state.DegradedEmittedInbounds)
		outboundDeltas, degO = computeDegradedMapDelta(outbounds, b.state.Outbounds, b.state.DegradedEmittedOutbounds)
		next = CounterBaseline{
			Users:                    cloneCounterMap(users),
			Inbounds:                 cloneCounterMap(inbounds),
			Outbounds:                cloneCounterMap(outbounds),
			InstanceEpoch:            "",
			LastVerifiedEpoch:        b.state.InstanceEpoch,
			DegradedEmittedUsers:     degU,
			DegradedEmittedInbounds:  degI,
			DegradedEmittedOutbounds: degO,
			UpdatedAt:                time.Now().UTC().Unix(),
			unknownEpochStreak:       0,
		}
		return userDeltas, inboundDeltas, outboundDeltas, next
	}

	// Already in degraded mode and /proc is still returning empty epoch.
	if b.state.InstanceEpoch == "" && b.state.LastVerifiedEpoch != "" && curEpoch == "" {
		var degU, degI, degO map[string][2]int64
		userDeltas, degU = computeDegradedMapDelta(users, b.state.Users, b.state.DegradedEmittedUsers)
		inboundDeltas, degI = computeDegradedMapDelta(inbounds, b.state.Inbounds, b.state.DegradedEmittedInbounds)
		outboundDeltas, degO = computeDegradedMapDelta(outbounds, b.state.Outbounds, b.state.DegradedEmittedOutbounds)
		next = CounterBaseline{
			Users:                    cloneCounterMap(users),
			Inbounds:                 cloneCounterMap(inbounds),
			Outbounds:                cloneCounterMap(outbounds),
			InstanceEpoch:            "",
			LastVerifiedEpoch:        b.state.LastVerifiedEpoch,
			DegradedEmittedUsers:     degU,
			DegradedEmittedInbounds:  degI,
			DegradedEmittedOutbounds: degO,
			UpdatedAt:                time.Now().UTC().Unix(),
			unknownEpochStreak:       0,
		}
		return userDeltas, inboundDeltas, outboundDeltas, next
	}

	// Recovering from degraded mode to a verified epoch.
	if b.state.InstanceEpoch == "" && b.state.LastVerifiedEpoch != "" && curEpoch != "" {
		if curEpoch == b.state.LastVerifiedEpoch {
			userDeltas = computeCounterMapDelta(users, b.state.Users, false)
			inboundDeltas = computeCounterMapDelta(inbounds, b.state.Inbounds, false)
			outboundDeltas = computeCounterMapDelta(outbounds, b.state.Outbounds, false)
		} else {
			userDeltas = computeReconciledMapDelta(users, b.state.Users, b.state.DegradedEmittedUsers)
			inboundDeltas = computeReconciledMapDelta(inbounds, b.state.Inbounds, b.state.DegradedEmittedInbounds)
			outboundDeltas = computeReconciledMapDelta(outbounds, b.state.Outbounds, b.state.DegradedEmittedOutbounds)
		}
		next = CounterBaseline{
			Users:         cloneCounterMap(users),
			Inbounds:      cloneCounterMap(inbounds),
			Outbounds:     cloneCounterMap(outbounds),
			InstanceEpoch: curEpoch,
			UpdatedAt:     time.Now().UTC().Unix(),
		}
		return userDeltas, inboundDeltas, outboundDeltas, next
	}

	restarted := curEpoch != "" && b.state.InstanceEpoch != "" && curEpoch != b.state.InstanceEpoch
	userDeltas = computeCounterMapDelta(users, b.state.Users, restarted)
	inboundDeltas = computeCounterMapDelta(inbounds, b.state.Inbounds, restarted)
	outboundDeltas = computeCounterMapDelta(outbounds, b.state.Outbounds, restarted)
	next = CounterBaseline{
		Users:              cloneCounterMap(users),
		Inbounds:           cloneCounterMap(inbounds),
		Outbounds:          cloneCounterMap(outbounds),
		InstanceEpoch:      curEpoch,
		UpdatedAt:          time.Now().UTC().Unix(),
		unknownEpochStreak: 0,
	}
	return userDeltas, inboundDeltas, outboundDeltas, next
}

func (b *ExternalStatsBaseline) persistedChangedLocked(next CounterBaseline) bool {
	return !b.state.SamePersisted(next)
}

// PersistedChanged reports whether next differs from the committed counter maps
// or instance epoch (ignoring in-memory unknown-epoch hold streak updates).
func (b *ExternalStatsBaseline) PersistedChanged(next CounterBaseline) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.persistedChangedLocked(next)
}

// Changed reports whether next differs from the currently committed baseline,
// including in-memory unknown-epoch hold streak updates that must be applied via SetBaseline.
func (b *ExternalStatsBaseline) Changed(next CounterBaseline) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	if next.unknownEpochStreak != b.state.unknownEpochStreak {
		return true
	}
	return b.persistedChangedLocked(next)
}

// Commit atomically persists next to disk (when a path is configured) and updates
// the in-memory baseline ONLY if disk persistence succeeds.
func (b *ExternalStatsBaseline) Commit(next CounterBaseline) error {
	b.mu.Lock()
	defer b.mu.Unlock()

	snap := cloneCounterBaseline(next)
	if snap.InstanceEpoch == "" {
		snap.unknownEpochStreak = 0
	}
	if snap.UpdatedAt == 0 {
		snap.UpdatedAt = time.Now().UTC().Unix()
	}

	if b.path != "" {
		if err := os.MkdirAll(filepath.Dir(b.path), 0o700); err != nil {
			return fmt.Errorf("mkdir external stats baseline dir: %w", err)
		}
		data, err := json.Marshal(snap)
		if err != nil {
			return fmt.Errorf("marshal external stats baseline: %w", err)
		}
		tmp := b.path + ".tmp"
		f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
		if err != nil {
			return fmt.Errorf("open temp external stats baseline: %w", err)
		}
		if _, err := f.Write(data); err != nil {
			_ = f.Close()
			_ = os.Remove(tmp)
			return fmt.Errorf("write temp external stats baseline: %w", err)
		}
		if err := f.Sync(); err != nil {
			_ = f.Close()
			_ = os.Remove(tmp)
			return fmt.Errorf("sync temp external stats baseline: %w", err)
		}
		if err := f.Close(); err != nil {
			_ = os.Remove(tmp)
			return fmt.Errorf("close temp external stats baseline: %w", err)
		}
		if err := os.Rename(tmp, b.path); err != nil {
			_ = os.Remove(tmp)
			return fmt.Errorf("rename external stats baseline: %w", err)
		}
	}

	b.state = snap
	return nil
}
