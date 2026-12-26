package tunnel

import (
	"context"
	"errors"
	"fmt"
	"net"
	"reflect"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/AoiTrace/subseek-agent/internal/protocol"
)

const defaultTunnelRetryInterval = 2 * time.Second

type degradedTunnelServer struct {
	spec protocol.TunnelServerSpec
	err  string
}

type degradedTunnelClient struct {
	spec protocol.TunnelClientSpec
	err  string
}

// Manager owns active reverse tunnel servers and clients.
// When neither servers nor clients are enabled, zero background goroutines run.
type Manager struct {
	syncMu              sync.Mutex
	mu                  sync.Mutex
	runtimeCtx          context.Context
	runtimeCancel       context.CancelFunc
	servers             map[string]*TunnelServer
	clients             map[string]*TunnelClient
	degradedServers     map[string]degradedTunnelServer
	degradedClients     map[string]degradedTunnelClient
	recoveryRunning     bool
	recoveryWG          sync.WaitGroup
	RetryInterval       time.Duration
	onBeforeServerStart func(protocol.TunnelServerSpec) // tests only
	onBeforeClientStart func(protocol.TunnelClientSpec) // tests only
	version             int64
}

// NewManager creates an idle tunnel Manager with zero background goroutines.
func NewManager() *Manager {
	rctx, rcancel := context.WithCancel(context.Background())
	return &Manager{
		runtimeCtx:      rctx,
		runtimeCancel:   rcancel,
		servers:         make(map[string]*TunnelServer),
		clients:         make(map[string]*TunnelClient),
		degradedServers: make(map[string]degradedTunnelServer),
		degradedClients: make(map[string]degradedTunnelClient),
		RetryInterval:   defaultTunnelRetryInterval,
	}
}

func (m *Manager) ensureRuntimeCtx() context.Context {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.runtimeCtx == nil {
		m.runtimeCtx, m.runtimeCancel = context.WithCancel(context.Background())
	}
	return m.runtimeCtx
}

func validateServerSpec(spec protocol.TunnelServerSpec) error {
	if spec.TunnelID == "" {
		return errors.New("tunnel_id is required")
	}
	if spec.ListenAddr == "" {
		return fmt.Errorf("tunnel %s: listen_addr is required", spec.TunnelID)
	}
	if len(spec.TokenHash) != 64 {
		return fmt.Errorf("tunnel %s: token_hash must be 64-char sha256 hex", spec.TunnelID)
	}
	for _, bf := range spec.BindForwards {
		if bf.ListenPort < 1 || bf.ListenPort > 65535 || bf.RemoteTarget == "" {
			return fmt.Errorf("tunnel %s: invalid bind_forward %q", spec.TunnelID, bf.ID)
		}
	}
	return nil
}

func validateClientSpec(spec protocol.TunnelClientSpec) error {
	if spec.TunnelID == "" {
		return errors.New("tunnel_id is required")
	}
	if spec.EntryAddr == "" || spec.Token == "" {
		return fmt.Errorf("tunnel %s: entry_addr and token are required", spec.TunnelID)
	}
	return nil
}

func sameTunnelServerSpec(a, b protocol.TunnelServerSpec) bool {
	return reflect.DeepEqual(a, b)
}

func sameTunnelClientSpec(a, b protocol.TunnelClientSpec) bool {
	return reflect.DeepEqual(a, b)
}

func normalizeTunnelHost(host string) string {
	if host == "" {
		return "127.0.0.1"
	}
	return host
}

func tunnelAddrsOverlap(a, b string) bool {
	ah, ap, aerr := net.SplitHostPort(a)
	bh, bp, berr := net.SplitHostPort(b)
	if aerr != nil || berr != nil {
		return a == b
	}
	if ap == "0" || bp == "0" || ap != bp {
		return false
	}
	if ah == bh {
		return true
	}
	return ah == "" || ah == "0.0.0.0" || ah == "::" || bh == "" || bh == "0.0.0.0" || bh == "::"
}

func tunnelProtosOverlap(a, b string) bool {
	pa := strings.ToLower(strings.TrimSpace(a))
	pb := strings.ToLower(strings.TrimSpace(b))
	if pa == "" {
		pa = "tcp"
	}
	if pb == "" {
		pb = "tcp"
	}
	return pa == pb || pa == "both" || pb == "both"
}

func tunnelServersOverlap(a, b protocol.TunnelServerSpec) bool {
	if tunnelAddrsOverlap(a.ListenAddr, b.ListenAddr) {
		return true
	}
	for _, bfa := range a.BindForwards {
		aa := net.JoinHostPort(normalizeTunnelHost(bfa.ListenAddr), strconv.Itoa(bfa.ListenPort))
		for _, bfb := range b.BindForwards {
			if !tunnelProtosOverlap(bfa.Protocol, bfb.Protocol) {
				continue
			}
			ab := net.JoinHostPort(normalizeTunnelHost(bfb.ListenAddr), strconv.Itoa(bfb.ListenPort))
			if tunnelAddrsOverlap(aa, ab) {
				return true
			}
		}
	}
	return false
}

func (m *Manager) failStatus(ver int64, err error) protocol.TunnelSyncResultPayload {
	st := m.Status()
	st.OK = false
	st.Version = ver
	st.Error = err.Error()
	return st
}

// Sync incrementally reconciles active servers and clients against req while keeping
// unchanged tunnels alive and rolling back cleanly on any startup/bind error.
// Active tunnels use the Manager's internal runtime lifecycle context rather than
// the transient command ctx so control-plane reconnects never tear down tunnels.
func (m *Manager) Sync(_ context.Context, req protocol.TunnelSyncPayload) protocol.TunnelSyncResultPayload {
	m.syncMu.Lock()
	defer m.syncMu.Unlock()

	desiredServers := make(map[string]protocol.TunnelServerSpec, len(req.Servers))
	serverOrder := make([]string, 0, len(req.Servers))
	for _, spec := range req.Servers {
		if !spec.Enabled {
			continue
		}
		if err := validateServerSpec(spec); err != nil {
			return m.failStatus(req.Version, err)
		}
		if _, dup := desiredServers[spec.TunnelID]; !dup {
			serverOrder = append(serverOrder, spec.TunnelID)
		}
		desiredServers[spec.TunnelID] = spec
	}

	desiredClients := make(map[string]protocol.TunnelClientSpec, len(req.Clients))
	clientOrder := make([]string, 0, len(req.Clients))
	for _, spec := range req.Clients {
		if !spec.Enabled {
			continue
		}
		if err := validateClientSpec(spec); err != nil {
			return m.failStatus(req.Version, err)
		}
		if _, dup := desiredClients[spec.TunnelID]; !dup {
			clientOrder = append(clientOrder, spec.TunnelID)
		}
		desiredClients[spec.TunnelID] = spec
	}

	runtimeCtx := m.ensureRuntimeCtx()
	m.mu.Lock()
	oldServers := make(map[string]*TunnelServer, len(m.servers))
	for id, ts := range m.servers {
		oldServers[id] = ts
	}
	oldClients := make(map[string]*TunnelClient, len(m.clients))
	for id, tc := range m.clients {
		oldClients[id] = tc
	}
	beforeServerStart := m.onBeforeServerStart
	beforeClientStart := m.onBeforeClientStart
	m.mu.Unlock()

	callStartServer := func(spec protocol.TunnelServerSpec) (*TunnelServer, error) {
		if beforeServerStart != nil {
			beforeServerStart(spec)
		}
		return StartTunnelServer(runtimeCtx, spec)
	}
	callStartClient := func(spec protocol.TunnelClientSpec) (*TunnelClient, error) {
		if beforeClientStart != nil {
			beforeClientStart(spec)
		}
		return StartTunnelClient(runtimeCtx, spec)
	}

	nextServers := make(map[string]*TunnelServer, len(desiredServers))
	toStopServers := make(map[string]*TunnelServer)
	var toStartServers []protocol.TunnelServerSpec
	for id, ts := range oldServers {
		if spec, ok := desiredServers[id]; ok && sameTunnelServerSpec(ts.spec, spec) {
			nextServers[id] = ts
			continue
		}
		toStopServers[id] = ts
	}
	for _, id := range serverOrder {
		if _, kept := nextServers[id]; kept {
			continue
		}
		toStartServers = append(toStartServers, desiredServers[id])
	}

	var nonConflictServers, conflictServers []protocol.TunnelServerSpec
	conflictOldServerIDs := make(map[string]bool)
	for _, spec := range toStartServers {
		hasConflict := false
		for id, old := range toStopServers {
			if id == spec.TunnelID || tunnelServersOverlap(spec, old.spec) {
				hasConflict = true
				conflictOldServerIDs[id] = true
			}
		}
		if hasConflict {
			conflictServers = append(conflictServers, spec)
		} else {
			nonConflictServers = append(nonConflictServers, spec)
		}
	}

	startedServersA := make([]*TunnelServer, 0, len(nonConflictServers))
	for _, spec := range nonConflictServers {
		ts, err := callStartServer(spec)
		if err != nil {
			for _, s := range startedServersA {
				s.Close()
			}
			return m.failStatus(req.Version, err)
		}
		startedServersA = append(startedServersA, ts)
		nextServers[spec.TunnelID] = ts
	}

	stoppedServersB := make([]*TunnelServer, 0, len(conflictOldServerIDs))
	startedServersB := make([]*TunnelServer, 0, len(conflictServers))
	rollbackServers := func() []error {
		for _, s := range startedServersB {
			s.Close()
		}
		for _, s := range startedServersA {
			s.Close()
		}
		var rbErrs []error
		needRecovery := false
		m.mu.Lock()
		for _, old := range stoppedServersB {
			if restored, rerr := StartTunnelServer(runtimeCtx, old.spec); rerr == nil {
				m.servers[old.spec.TunnelID] = restored
				delete(m.degradedServers, old.spec.TunnelID)
			} else {
				delete(m.servers, old.spec.TunnelID)
				m.degradedServers[old.spec.TunnelID] = degradedTunnelServer{spec: old.spec, err: rerr.Error()}
				rbErrs = append(rbErrs, fmt.Errorf("rollback server %s: %w", old.spec.TunnelID, rerr))
				needRecovery = true
			}
		}
		if needRecovery {
			m.ensureRecoveryLoopLocked(runtimeCtx)
		}
		m.mu.Unlock()
		return rbErrs
	}

	if len(conflictServers) > 0 {
		for id, old := range toStopServers {
			if !conflictOldServerIDs[id] {
				continue
			}
			old.Close()
			stoppedServersB = append(stoppedServersB, old)
		}
		for _, spec := range conflictServers {
			ts, err := callStartServer(spec)
			if err != nil {
				rbErrs := rollbackServers()
				return m.failStatus(req.Version, errors.Join(append([]error{err}, rbErrs...)...))
			}
			startedServersB = append(startedServersB, ts)
			nextServers[spec.TunnelID] = ts
		}
	}

	nextClients := make(map[string]*TunnelClient, len(desiredClients))
	toStopClients := make(map[string]*TunnelClient)
	var toStartClients []protocol.TunnelClientSpec
	for id, tc := range oldClients {
		if spec, ok := desiredClients[id]; ok && sameTunnelClientSpec(tc.spec, spec) {
			nextClients[id] = tc
			continue
		}
		toStopClients[id] = tc
	}
	for _, id := range clientOrder {
		if _, kept := nextClients[id]; kept {
			continue
		}
		toStartClients = append(toStartClients, desiredClients[id])
	}

	var addedClients, modifiedClients []protocol.TunnelClientSpec
	for _, spec := range toStartClients {
		if _, isMod := toStopClients[spec.TunnelID]; isMod {
			modifiedClients = append(modifiedClients, spec)
		} else {
			addedClients = append(addedClients, spec)
		}
	}

	startedClients := make([]*TunnelClient, 0, len(toStartClients))
	stoppedClientsMod := make([]*TunnelClient, 0, len(modifiedClients))
	rollbackAll := func() []error {
		for _, c := range startedClients {
			c.Close()
		}
		var rbErrs []error
		needRecovery := false
		m.mu.Lock()
		for _, old := range stoppedClientsMod {
			if restored, rerr := StartTunnelClient(runtimeCtx, old.spec); rerr == nil {
				m.clients[old.spec.TunnelID] = restored
				delete(m.degradedClients, old.spec.TunnelID)
			} else {
				delete(m.clients, old.spec.TunnelID)
				m.degradedClients[old.spec.TunnelID] = degradedTunnelClient{spec: old.spec, err: rerr.Error()}
				rbErrs = append(rbErrs, fmt.Errorf("rollback client %s: %w", old.spec.TunnelID, rerr))
				needRecovery = true
			}
		}
		if needRecovery {
			m.ensureRecoveryLoopLocked(runtimeCtx)
		}
		m.mu.Unlock()
		rbErrs = append(rbErrs, rollbackServers()...)
		return rbErrs
	}

	for _, spec := range addedClients {
		tc, err := callStartClient(spec)
		if err != nil {
			rbErrs := rollbackAll()
			return m.failStatus(req.Version, errors.Join(append([]error{err}, rbErrs...)...))
		}
		startedClients = append(startedClients, tc)
		nextClients[spec.TunnelID] = tc
	}
	for _, spec := range modifiedClients {
		if old := toStopClients[spec.TunnelID]; old != nil {
			old.Close()
			stoppedClientsMod = append(stoppedClientsMod, old)
		}
		tc, err := callStartClient(spec)
		if err != nil {
			rbErrs := rollbackAll()
			return m.failStatus(req.Version, errors.Join(append([]error{err}, rbErrs...)...))
		}
		startedClients = append(startedClients, tc)
		nextClients[spec.TunnelID] = tc
	}

	// Briefly await first handshake on newly started clients so connected_clients is accurate.
	for _, tc := range startedClients {
		tc.WaitFirstConnect(300 * time.Millisecond)
	}

	// Stop remaining removed clients and servers before committing.
	for id, old := range toStopClients {
		if _, alreadyMod := desiredClients[id]; alreadyMod {
			continue
		}
		old.Close()
	}
	for id, old := range toStopServers {
		if conflictOldServerIDs[id] {
			continue
		}
		old.Close()
	}

	m.mu.Lock()
	m.servers = nextServers
	m.clients = nextClients
	for id := range m.degradedServers {
		if _, active := nextServers[id]; active {
			delete(m.degradedServers, id)
			continue
		}
		if _, stillDesired := desiredServers[id]; !stillDesired {
			delete(m.degradedServers, id)
		}
	}
	for id := range m.degradedClients {
		if _, active := nextClients[id]; active {
			delete(m.degradedClients, id)
			continue
		}
		if _, stillDesired := desiredClients[id]; !stillDesired {
			delete(m.degradedClients, id)
		}
	}
	m.version = req.Version
	m.mu.Unlock()

	return m.Status()
}

func (m *Manager) retryInterval() time.Duration {
	if m.RetryInterval > 0 {
		return m.RetryInterval
	}
	return defaultTunnelRetryInterval
}

func (m *Manager) ensureRecoveryLoopLocked(runtimeCtx context.Context) {
	if m.recoveryRunning || runtimeCtx == nil {
		return
	}
	m.recoveryRunning = true
	interval := m.retryInterval()
	m.recoveryWG.Add(1)
	go func() {
		defer m.recoveryWG.Done()
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-runtimeCtx.Done():
				m.mu.Lock()
				m.recoveryRunning = false
				m.mu.Unlock()
				return
			case <-ticker.C:
				m.recoverDegraded()
				m.mu.Lock()
				if len(m.degradedServers) == 0 && len(m.degradedClients) == 0 {
					m.recoveryRunning = false
					m.mu.Unlock()
					return
				}
				m.mu.Unlock()
			}
		}
	}()
}

// recoverDegraded attempts to restore any degraded tunnel servers/clients whose rollback failed.
func (m *Manager) recoverDegraded() {
	if !m.syncMu.TryLock() {
		return
	}
	defer m.syncMu.Unlock()

	m.mu.Lock()
	if (len(m.degradedServers) == 0 && len(m.degradedClients) == 0) || m.runtimeCtx == nil || m.runtimeCtx.Err() != nil {
		m.mu.Unlock()
		return
	}
	srvSnap := make([]degradedTunnelServer, 0, len(m.degradedServers))
	for _, d := range m.degradedServers {
		srvSnap = append(srvSnap, d)
	}
	cliSnap := make([]degradedTunnelClient, 0, len(m.degradedClients))
	for _, d := range m.degradedClients {
		cliSnap = append(cliSnap, d)
	}
	runtimeCtx := m.runtimeCtx
	m.mu.Unlock()

	for _, d := range srvSnap {
		restored, err := StartTunnelServer(runtimeCtx, d.spec)
		if err != nil {
			m.mu.Lock()
			if cur, ok := m.degradedServers[d.spec.TunnelID]; ok {
				cur.err = err.Error()
				m.degradedServers[d.spec.TunnelID] = cur
			}
			m.mu.Unlock()
			continue
		}
		m.mu.Lock()
		if _, stillDegraded := m.degradedServers[d.spec.TunnelID]; stillDegraded && m.runtimeCtx == runtimeCtx {
			m.servers[d.spec.TunnelID] = restored
			delete(m.degradedServers, d.spec.TunnelID)
			m.mu.Unlock()
		} else {
			m.mu.Unlock()
			restored.Close()
		}
	}

	for _, d := range cliSnap {
		restored, err := StartTunnelClient(runtimeCtx, d.spec)
		if err != nil {
			m.mu.Lock()
			if cur, ok := m.degradedClients[d.spec.TunnelID]; ok {
				cur.err = err.Error()
				m.degradedClients[d.spec.TunnelID] = cur
			}
			m.mu.Unlock()
			continue
		}
		m.mu.Lock()
		if _, stillDegraded := m.degradedClients[d.spec.TunnelID]; stillDegraded && m.runtimeCtx == runtimeCtx {
			m.clients[d.spec.TunnelID] = restored
			delete(m.degradedClients, d.spec.TunnelID)
			m.mu.Unlock()
		} else {
			m.mu.Unlock()
			restored.Close()
		}
	}
}

// Status reports active servers, currently connected clients, and any degraded entries.
func (m *Manager) Status() protocol.TunnelSyncResultPayload {
	m.recoverDegraded()
	m.mu.Lock()
	defer m.mu.Unlock()
	activeServers := make([]string, 0, len(m.servers))
	for id := range m.servers {
		activeServers = append(activeServers, id)
	}
	sort.Strings(activeServers)

	connectedClients := make([]string, 0, len(m.clients))
	for id, tc := range m.clients {
		if tc.Connected() {
			connectedClients = append(connectedClients, id)
		}
	}
	sort.Strings(connectedClients)

	var degradedServers []string
	if len(m.degradedServers) > 0 {
		degradedServers = make([]string, 0, len(m.degradedServers))
		for id := range m.degradedServers {
			degradedServers = append(degradedServers, id)
		}
		sort.Strings(degradedServers)
	}
	var degradedClients []string
	if len(m.degradedClients) > 0 {
		degradedClients = make([]string, 0, len(m.degradedClients))
		for id := range m.degradedClients {
			degradedClients = append(degradedClients, id)
		}
		sort.Strings(degradedClients)
	}

	return protocol.TunnelSyncResultPayload{
		OK:               true,
		Version:          m.version,
		ActiveServers:    activeServers,
		ConnectedClients: connectedClients,
		DegradedServers:  degradedServers,
		DegradedClients:  degradedClients,
	}
}

// Disable stops all active tunnel servers, clients, degraded recovery loops, and resets
// the synced version so the Manager can cleanly re-enable via Sync after role re-promotion.
func (m *Manager) Disable() error {
	err := m.Close()
	m.mu.Lock()
	m.version = 0
	m.mu.Unlock()
	return err
}

// Close shuts down all tunnel servers and clients and waits for complete exit.
func (m *Manager) Close() error {
	m.syncMu.Lock()
	m.mu.Lock()
	servers := m.servers
	clients := m.clients
	cancel := m.runtimeCancel
	m.servers = make(map[string]*TunnelServer)
	m.clients = make(map[string]*TunnelClient)
	m.degradedServers = make(map[string]degradedTunnelServer)
	m.degradedClients = make(map[string]degradedTunnelClient)
	m.runtimeCtx = nil
	m.runtimeCancel = nil
	m.mu.Unlock()

	if cancel != nil {
		cancel()
	}
	m.syncMu.Unlock()
	m.recoveryWG.Wait()
	for _, c := range clients {
		c.Close()
	}
	for _, s := range servers {
		s.Close()
	}
	return nil
}
