package tunnel

import (
	"context"
	"sort"
	"sync"
	"time"

	"github.com/AoiTrace/subseek-agent/internal/protocol"
)

// Manager owns active reverse tunnel servers and clients.
// When neither servers nor clients are enabled, zero background goroutines run.
type Manager struct {
	mu      sync.Mutex
	servers map[string]*TunnelServer
	clients map[string]*TunnelClient
	version int64
}

// NewManager creates an idle tunnel Manager with zero background goroutines.
func NewManager() *Manager {
	return &Manager{
		servers: make(map[string]*TunnelServer),
		clients: make(map[string]*TunnelClient),
	}
}

// Sync reconciles active servers and clients against req.
// Passing empty servers & clients tears everything down to zero goroutines.
func (m *Manager) Sync(ctx context.Context, req protocol.TunnelSyncPayload) protocol.TunnelSyncResultPayload {
	m.mu.Lock()
	oldServers := m.servers
	oldClients := m.clients
	m.servers = make(map[string]*TunnelServer)
	m.clients = make(map[string]*TunnelClient)
	m.mu.Unlock()

	for _, c := range oldClients {
		c.Close()
	}
	for _, s := range oldServers {
		s.Close()
	}

	newServers := make(map[string]*TunnelServer)
	newClients := make(map[string]*TunnelClient)
	cleanup := func() {
		for _, c := range newClients {
			c.Close()
		}
		for _, s := range newServers {
			s.Close()
		}
	}

	for _, spec := range req.Servers {
		if !spec.Enabled {
			continue
		}
		ts, err := StartTunnelServer(ctx, spec)
		if err != nil {
			cleanup()
			return protocol.TunnelSyncResultPayload{
				OK:               false,
				Version:          req.Version,
				ActiveServers:    []string{},
				ConnectedClients: []string{},
				Error:            err.Error(),
			}
		}
		newServers[spec.TunnelID] = ts
	}

	for _, spec := range req.Clients {
		if !spec.Enabled {
			continue
		}
		tc, err := StartTunnelClient(ctx, spec)
		if err != nil {
			cleanup()
			return protocol.TunnelSyncResultPayload{
				OK:               false,
				Version:          req.Version,
				ActiveServers:    []string{},
				ConnectedClients: []string{},
				Error:            err.Error(),
			}
		}
		newClients[spec.TunnelID] = tc
	}

	// Briefly await first handshake on newly started clients so connected_clients is accurate.
	for _, tc := range newClients {
		tc.WaitFirstConnect(300 * time.Millisecond)
	}

	m.mu.Lock()
	m.servers = newServers
	m.clients = newClients
	m.version = req.Version
	m.mu.Unlock()

	return m.Status()
}

// Status reports active servers and currently connected clients.
func (m *Manager) Status() protocol.TunnelSyncResultPayload {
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

	return protocol.TunnelSyncResultPayload{
		OK:               true,
		Version:          m.version,
		ActiveServers:    activeServers,
		ConnectedClients: connectedClients,
	}
}

// Close shuts down all tunnel servers and clients and waits for complete exit.
func (m *Manager) Close() error {
	m.mu.Lock()
	servers := m.servers
	clients := m.clients
	m.servers = make(map[string]*TunnelServer)
	m.clients = make(map[string]*TunnelClient)
	m.mu.Unlock()

	for _, c := range clients {
		c.Close()
	}
	for _, s := range servers {
		s.Close()
	}
	return nil
}
