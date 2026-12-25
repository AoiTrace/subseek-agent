package forward

import (
	"context"
	"os/exec"
	"sync"

	"github.com/AoiTrace/subseek-agent/internal/protocol"
)

// Manager orchestrates automatic detection and fallback:
// nftables -> iptables -> userspace relay.
type Manager struct {
	mu            sync.Mutex
	runtimeCtx    context.Context
	runtimeCancel context.CancelFunc
	preferred     string
	active        Engine
	LookPath      func(string) (string, error)
	NFT           *NFTablesEngine
	IPT           *IPTablesEngine
	Relay         *RelayEngine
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

// Sync tries candidate engines in priority order and falls back gracefully on failure.
// Active forwarding rules use the Manager's internal runtime lifecycle context rather
// than the transient command ctx so control-plane reconnects never drop data-plane traffic.
func (m *Manager) Sync(_ context.Context, req protocol.ForwardSyncPayload) protocol.ForwardStatusPayload {
	m.mu.Lock()
	defer m.mu.Unlock()

	var lastErr error
	for _, eng := range m.candidates(req.EffectiveEngine()) {
		if err := eng.Sync(m.runtimeCtx, req.Rules); err != nil {
			lastErr = err
			continue
		}
		if m.active != nil && m.active != eng {
			_ = m.active.Close()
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

// DeltaAndReset returns incremental per-rule traffic deltas and client IPs from the active relay engine.
func (m *Manager) DeltaAndReset() []protocol.ForwardTrafficDelta {
	m.mu.Lock()
	eng := m.active
	m.mu.Unlock()
	if eng == m.Relay && m.Relay != nil {
		return m.Relay.DeltaAndReset()
	}
	return nil
}

// Close tears down the active engine and cancels the Manager's runtime lifecycle context.
func (m *Manager) Close() error {
	m.mu.Lock()
	eng := m.active
	cancel := m.runtimeCancel
	m.active = nil
	m.mu.Unlock()
	if cancel != nil {
		cancel()
	}
	if eng != nil {
		return eng.Close()
	}
	return nil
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
