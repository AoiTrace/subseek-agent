package forward

import (
	"context"
	"fmt"
	"os/exec"
	"sync"

	"github.com/AoiTrace/subseek-agent/internal/protocol"
)

// Manager orchestrates automatic detection and fallback:
// nftables -> iptables -> userspace relay.
type Manager struct {
	mu              sync.Mutex
	runtimeCtx      context.Context
	runtimeCancel   context.CancelFunc
	preferred       string
	active          Engine
	carryOverDeltas []protocol.ForwardTrafficDelta
	LookPath        func(string) (string, error)
	NFT             *NFTablesEngine
	IPT             *IPTablesEngine
	Relay           *RelayEngine
}

// NewManager constructs a forwarding Manager with preferred engine ("auto" by default).
func NewManager(preferred string) *Manager {
	if preferred == "" {
		preferred = EngineAuto
	}
	rctx, rcancel := context.WithCancel(context.Background())
	return &Manager{
		runtimeCtx:    rctx,
		runtimeCancel: rcancel,
		preferred:     preferred,
		LookPath:      exec.LookPath,
		NFT:           &NFTablesEngine{},
		IPT:           &IPTablesEngine{},
		Relay:         NewRelayEngine(),
	}
}

func (m *Manager) lookPath(bin string) bool {
	lp := m.LookPath
	if lp == nil {
		lp = exec.LookPath
	}
	_, err := lp(bin)
	return err == nil
}

func (m *Manager) candidates(override string) []Engine {
	pref := override
	if pref == "" {
		pref = m.preferred
	}
	switch pref {
	case EngineNFTables:
		return []Engine{m.NFT, m.IPT, m.Relay}
	case EngineIPTables:
		return []Engine{m.IPT, m.Relay}
	case EngineRelay:
		return []Engine{m.Relay}
	default: // auto
		var list []Engine
		if m.lookPath("nft") {
			list = append(list, m.NFT)
		}
		if m.lookPath("iptables") {
			list = append(list, m.IPT)
		}
		list = append(list, m.Relay)
		return list
	}
}

// ActiveEngine returns the currently active engine kind.
func (m *Manager) ActiveEngine() string {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.active == nil {
		return ""
	}
	return m.active.Kind()
}

func (m *Manager) ensureRuntimeCtxLocked() context.Context {
	if m.runtimeCtx == nil {
		m.runtimeCtx, m.runtimeCancel = context.WithCancel(context.Background())
	}
	return m.runtimeCtx
}

func (m *Manager) drainActiveLocked(eng Engine) error {
	if eng == nil {
		return nil
	}
	if eng == m.Relay && m.Relay != nil {
		if drained := m.Relay.DrainAndClose(); len(drained) > 0 {
			m.carryOverDeltas = mergeForwardDeltas(m.carryOverDeltas, drained)
		}
		return nil
	}
	return eng.Close()
}

// Sync tries candidate engines in priority order and falls back gracefully on failure.
// Active forwarding rules use the Manager's internal runtime lifecycle context rather
// than the transient command ctx so control-plane reconnects never drop data-plane traffic.
func (m *Manager) Sync(_ context.Context, req protocol.ForwardSyncPayload) protocol.ForwardStatusPayload {
	m.mu.Lock()
	defer m.mu.Unlock()

	runtimeCtx := m.ensureRuntimeCtxLocked()
	var lastErr error
	for _, eng := range m.candidates(req.EffectiveEngine()) {
		if err := eng.Sync(runtimeCtx, req.Rules); err != nil {
			lastErr = err
			continue
		}
		if m.active != nil && m.active != eng {
			if err := m.drainActiveLocked(m.active); err != nil {
				_ = m.drainActiveLocked(eng)
				stats := m.active.Status()
				return protocol.ForwardStatusPayload{
					OK:           false,
					Version:      req.Version,
					ActiveEngine: m.active.Kind(),
					Engine:       m.active.Kind(),
					RuleBytes:    aggregateRuleBytes(stats),
					Rules:        stats,
					Error:        fmt.Sprintf("cleanup previous %s engine: %v", m.active.Kind(), err),
				}
			}
		}
		m.active = eng
		stats := eng.Status()
		return protocol.ForwardStatusPayload{
			OK:           true,
			Version:      req.Version,
			ActiveEngine: eng.Kind(),
			Engine:       eng.Kind(),
			RuleBytes:    aggregateRuleBytes(stats),
			Rules:        stats,
		}
	}
	errStr := "no forwarding engine available"
	if lastErr != nil {
		errStr = lastErr.Error()
	}
	var rulesStatus []protocol.ForwardRuleStatus
	if m.Relay != nil {
		rulesStatus = m.Relay.Status()
	}
	return protocol.ForwardStatusPayload{
		OK:        false,
		Version:   req.Version,
		RuleBytes: aggregateRuleBytes(rulesStatus),
		Rules:     rulesStatus,
		Error:     errStr,
	}
}

// Status reports current active engine and per-rule stats.
func (m *Manager) Status() protocol.ForwardStatusPayload {
	m.mu.Lock()
	eng := m.active
	m.mu.Unlock()
	if eng == nil {
		return protocol.ForwardStatusPayload{OK: true, ActiveEngine: "none", Engine: "none"}
	}
	stats := eng.Status()
	return protocol.ForwardStatusPayload{
		OK:           true,
		ActiveEngine: eng.Kind(),
		Engine:       eng.Kind(),
		RuleBytes:    aggregateRuleBytes(stats),
		Rules:        stats,
	}
}

// DeltaAndReset atomically drains any carried-over deltas (from engine switches or
// disable/close) merged with live incremental deltas from the active relay engine.
func (m *Manager) DeltaAndReset() []protocol.ForwardTrafficDelta {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := m.carryOverDeltas
	m.carryOverDeltas = nil
	if m.active == m.Relay && m.Relay != nil {
		if live := m.Relay.DeltaAndReset(); len(live) > 0 {
			out = mergeForwardDeltas(out, live)
		}
	}
	return out
}

// RestoreDeltas losslessly merges unaccepted traffic deltas back into the Manager's
// carry-over buffer (e.g. under checkpoint backpressure) without reviving stale conn counts.
func (m *Manager) RestoreDeltas(deltas []protocol.ForwardTrafficDelta) {
	if len(deltas) == 0 {
		return
	}
	cleaned := make([]protocol.ForwardTrafficDelta, 0, len(deltas))
	for _, d := range deltas {
		if d.UpBytes == 0 && d.DownBytes == 0 && len(d.ClientIPs) == 0 {
			continue
		}
		d.ActiveConns = 0
		cleaned = append(cleaned, d)
	}
	if len(cleaned) == 0 {
		return
	}
	m.mu.Lock()
	m.carryOverDeltas = mergeForwardDeltas(m.carryOverDeltas, cleaned)
	m.mu.Unlock()
}

// Disable shuts down the active forwarding engine (draining any pending relay bytes
// into carryOverDeltas) and clears active state while keeping the Manager reusable for
// subsequent Sync calls after role re-promotion.
func (m *Manager) Disable() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.active == nil {
		return nil
	}
	if err := m.drainActiveLocked(m.active); err != nil {
		return err
	}
	m.active = nil
	return nil
}

// Close tears down the active engine (draining relay bytes into carryOverDeltas) and
// cancels the Manager's runtime lifecycle context.
func (m *Manager) Close() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	eng := m.active
	cancel := m.runtimeCancel
	m.active = nil
	m.runtimeCtx = nil
	m.runtimeCancel = nil
	if cancel != nil {
		cancel()
	}
	return m.drainActiveLocked(eng)
}

func aggregateRuleBytes(stats []protocol.ForwardRuleStatus) map[string]int64 {
	if len(stats) == 0 {
		return nil
	}
	out := make(map[string]int64, len(stats))
	for _, st := range stats {
		out[st.ID] = st.BytesUp + st.BytesDown
	}
	return out
}
