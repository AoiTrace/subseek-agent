package xray

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/AoiTrace/subseek-agent/internal/limiter"
	wproto "github.com/AoiTrace/subseek-agent/internal/protocol"
	"github.com/xtls/xray-core/app/proxyman"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/platform"
	xprot "github.com/xtls/xray-core/common/protocol"
	xserial "github.com/xtls/xray-core/common/serial"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/features/inbound"
	"github.com/xtls/xray-core/features/outbound"
	"github.com/xtls/xray-core/features/stats"
	"github.com/xtls/xray-core/infra/conf"
	"github.com/xtls/xray-core/infra/conf/serial"
	"github.com/xtls/xray-core/proxy"
	"github.com/xtls/xray-core/proxy/anytls"
	hysteriaaccount "github.com/xtls/xray-core/proxy/hysteria/account"
	"github.com/xtls/xray-core/proxy/masque"
	"github.com/xtls/xray-core/proxy/mieru"
	"github.com/xtls/xray-core/proxy/naive"
	"github.com/xtls/xray-core/proxy/shadowsocks"
	"github.com/xtls/xray-core/proxy/shadowsocks_2022"
	"github.com/xtls/xray-core/proxy/snell"
	"github.com/xtls/xray-core/proxy/ssh"
	"github.com/xtls/xray-core/proxy/trojan"
	"github.com/xtls/xray-core/proxy/vless"
	"github.com/xtls/xray-core/proxy/vmess"
	"github.com/xtls/xray-core/proxy/wireguard"
)

// ErrNeedFullSync indicates an incremental user/inbound operation cannot run
// in-memory (e.g., dormant/absent inbound or protocol without proxy.UserManager)
// and master should fall back to a full configuration sync.
var ErrNeedFullSync = errors.New("need full sync")

var (
	visionHookOnce       sync.Once
	activeVisionRegistry atomic.Pointer[limiter.Registry]
)

func installVisionHookOnce(reg *limiter.Registry) {
	activeVisionRegistry.Store(reg)
	visionHookOnce.Do(func() {
		proxy.SetVisionLimiterHook(func(email string, rawConn xnet.Conn) xnet.Conn {
			r := activeVisionRegistry.Load()
			if r == nil {
				return nil
			}
			var nc net.Conn = rawConn
			wrapped := r.WrapVisionConn(email, nc)
			if wrapped == nil {
				return nil
			}
			return wrapped
		})
	})
}

// EmbeddedCoreVersion returns the real version reported by the embedded Xray core.
func EmbeddedCoreVersion() string {
	v := strings.TrimSpace(core.Version())
	if v == "" {
		return "embedded-xray/unknown"
	}
	return "embedded-xray/" + v
}

// EmbeddedManager owns an in-process Xray core instance with RateLimitDispatcher
// and VisionLimiterHook integration.
type EmbeddedManager struct {
	mu         sync.Mutex
	instance   *core.Instance
	registry   *limiter.Registry
	registryID string
	geoDataDir string
	rawConfig  []byte
}

// NewEmbeddedManager creates a manager bound to reg.
func NewEmbeddedManager(reg *limiter.Registry, geoDataDir string) *EmbeddedManager {
	if reg == nil {
		reg = limiter.NewRegistry()
	}
	id, _ := wproto.GenerateNonce()
	RegisterLimiterRegistry(id, reg)
	return &EmbeddedManager{
		registry:   reg,
		registryID: id,
		geoDataDir: geoDataDir,
	}
}

// Registry returns the attached rate-limiter registry.
func (m *EmbeddedManager) Registry() *limiter.Registry {
	return m.registry
}

// IsRunning reports whether the embedded core.Instance is active.
func (m *EmbeddedManager) IsRunning() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.instance != nil
}

// RawConfig returns a copy of the last loaded raw JSON config.
func (m *EmbeddedManager) RawConfig() []byte {
	m.mu.Lock()
	defer m.mu.Unlock()
	return append([]byte(nil), m.rawConfig...)
}

// StartJSON parses rawJSON via infra/conf/serial, injects RateLimitDispatcher,
// registers VisionLimiterHook once, and starts the embedded Xray core instance.
func (m *EmbeddedManager) StartJSON(rawJSON []byte) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	if m.geoDataDir != "" {
		_ = os.Setenv(platform.AssetLocation, m.geoDataDir)
	}

	coreCfg, err := serial.LoadJSONConfig(bytes.NewReader(rawJSON))
	if err != nil {
		return fmt.Errorf("load embedded xray json config: %w", err)
	}
	InjectRateLimitDispatcher(coreCfg, m.registryID)

	// Register VisionLimiterHook once before core.Instance.Start().
	installVisionHookOnce(m.registry)

	inst, err := core.New(coreCfg)
	if err != nil {
		return fmt.Errorf("create embedded xray instance: %w", err)
	}
	if err := inst.Start(); err != nil {
		_ = inst.Close()
		return fmt.Errorf("start embedded xray instance: %w", err)
	}

	old := m.instance
	m.instance = inst
	m.rawConfig = append([]byte(nil), rawJSON...)
	if old != nil {
		_ = old.Close()
	}
	return nil
}

// Close gracefully stops the embedded Xray instance and releases its registry binding.
func (m *EmbeddedManager) Close() error {
	m.mu.Lock()
	inst := m.instance
	m.instance = nil
	m.mu.Unlock()
	if activeVisionRegistry.Load() == m.registry {
		activeVisionRegistry.Store(nil)
	}
	UnregisterLimiterRegistry(m.registryID)
	if inst != nil {
		return inst.Close()
	}
	return nil
}

// Stop stops the running instance while keeping registry binding alive for restart/reload.
func (m *EmbeddedManager) Stop() error {
	m.mu.Lock()
	inst := m.instance
	m.instance = nil
	m.mu.Unlock()
	if inst != nil {
		return inst.Close()
	}
	return nil
}

// AddInboundJSON hot-adds an inbound handler without restarting core.Instance.
func (m *EmbeddedManager) AddInboundJSON(rawInbound []byte) error {
	m.mu.Lock()
	inst := m.instance
	m.mu.Unlock()
	if inst == nil {
		return errors.New("embedded xray is not running")
	}
	var detour conf.InboundDetourConfig
	if err := json.Unmarshal(rawInbound, &detour); err != nil {
		return fmt.Errorf("decode inbound json: %w", err)
	}
	cfg, err := detour.Build()
	if err != nil {
		return fmt.Errorf("build inbound config: %w", err)
	}
	if err := core.AddInboundHandler(inst, cfg); err != nil {
		return fmt.Errorf("add inbound handler: %w", err)
	}
	return nil
}

// RemoveInbound hot-removes an inbound handler by tag.
func (m *EmbeddedManager) RemoveInbound(ctx context.Context, tag string) error {
	m.mu.Lock()
	inst := m.instance
	m.mu.Unlock()
	if inst == nil {
		return errors.New("embedded xray is not running")
	}
	ihm, ok := inst.GetFeature(inbound.ManagerType()).(inbound.Manager)
	if !ok || ihm == nil {
		return errors.New("inbound manager feature unavailable")
	}
	return ihm.RemoveHandler(ctx, tag)
}

// AddOutboundJSON hot-adds an outbound handler without restarting core.Instance.
func (m *EmbeddedManager) AddOutboundJSON(rawOutbound []byte) error {
	m.mu.Lock()
	inst := m.instance
	m.mu.Unlock()
	if inst == nil {
		return errors.New("embedded xray is not running")
	}
	var detour conf.OutboundDetourConfig
	if err := json.Unmarshal(rawOutbound, &detour); err != nil {
		return fmt.Errorf("decode outbound json: %w", err)
	}
	cfg, err := detour.Build()
	if err != nil {
		return fmt.Errorf("build outbound config: %w", err)
	}
	if err := core.AddOutboundHandler(inst, cfg); err != nil {
		return fmt.Errorf("add outbound handler: %w", err)
	}
	return nil
}

// RemoveOutbound hot-removes an outbound handler by tag.
func (m *EmbeddedManager) RemoveOutbound(ctx context.Context, tag string) error {
	m.mu.Lock()
	inst := m.instance
	m.mu.Unlock()
	if inst == nil {
		return errors.New("embedded xray is not running")
	}
	ohm, ok := inst.GetFeature(outbound.ManagerType()).(outbound.Manager)
	if !ok || ohm == nil {
		return errors.New("outbound manager feature unavailable")
	}
	return ohm.RemoveHandler(ctx, tag)
}

func (m *EmbeddedManager) userManager(ctx context.Context, tag string) (proxy.UserManager, error) {
	m.mu.Lock()
	inst := m.instance
	m.mu.Unlock()
	if inst == nil {
		return nil, fmt.Errorf("%w: embedded xray is not running", ErrNeedFullSync)
	}
	ihm, ok := inst.GetFeature(inbound.ManagerType()).(inbound.Manager)
	if !ok || ihm == nil {
		return nil, fmt.Errorf("%w: inbound manager feature unavailable", ErrNeedFullSync)
	}
	handler, err := ihm.GetHandler(ctx, tag)
	if err != nil {
		return nil, fmt.Errorf("%w: inbound %q unavailable: %v", ErrNeedFullSync, tag, err)
	}
	gi, ok := handler.(proxy.GetInbound)
	if !ok {
		return nil, fmt.Errorf("%w: inbound %q does not expose GetInbound", ErrNeedFullSync, tag)
	}
	um, ok := gi.GetInbound().(proxy.UserManager)
	if !ok {
		return nil, fmt.Errorf("%w: inbound %q does not support UserManager", ErrNeedFullSync, tag)
	}
	return um, nil
}

func findMatchingUserEmail(ctx context.Context, um proxy.UserManager, rawEmail string) string {
	if rawEmail == "" {
		return ""
	}
	if um.GetUser(ctx, rawEmail) != nil {
		return rawEmail
	}
	wantTag, wantBase := wproto.DecodeRuntimeEmail(rawEmail)
	for _, u := range um.GetUsers(ctx) {
		gotTag, gotBase := wproto.DecodeRuntimeEmail(u.Email)
		if gotBase == wantBase && (wantTag == "" || gotTag == "" || wantTag == gotTag) {
			return u.Email
		}
	}
	return ""
}

// UpsertUser dynamically adds or replaces a user credential on an active inbound.
func (m *EmbeddedManager) UpsertUser(ctx context.Context, cred wproto.UserCredential) error {
	um, err := m.userManager(ctx, cred.EffectiveTag())
	if err != nil {
		return err
	}
	memUser, err := buildMemoryUser(cred)
	if err != nil {
		return err
	}
	if existing := findMatchingUserEmail(ctx, um, cred.Email); existing != "" {
		_ = um.RemoveUser(ctx, existing)
	}
	return um.AddUser(ctx, memUser)
}

// RemoveUser dynamically removes a user by email from an active inbound (instant revocation).
func (m *EmbeddedManager) RemoveUser(ctx context.Context, tag, email string) error {
	um, err := m.userManager(ctx, tag)
	if err != nil {
		return err
	}
	targetEmail := email
	if existing := findMatchingUserEmail(ctx, um, email); existing != "" {
		targetEmail = existing
	}
	return um.RemoveUser(ctx, targetEmail)
}

// ScanInbounds enumerates active inbound handlers and their users without locking hazards.
func (m *EmbeddedManager) ScanInbounds(ctx context.Context, includeUsers bool) ([]wproto.ScannedInbound, error) {
	m.mu.Lock()
	inst := m.instance
	m.mu.Unlock()
	if inst == nil {
		return nil, errors.New("embedded xray is not running")
	}
	ihm, ok := inst.GetFeature(inbound.ManagerType()).(inbound.Manager)
	if !ok || ihm == nil {
		return nil, errors.New("inbound manager feature unavailable")
	}

	handlers := ihm.ListHandlers(ctx)
	out := make([]wproto.ScannedInbound, 0, len(handlers))
	for _, h := range handlers {
		entry := wproto.ScannedInbound{Tag: h.Tag()}
		if ps := h.ProxySettings(); ps != nil {
			entry.Protocol = ps.Type
		}
		if rs := h.ReceiverSettings(); rs != nil {
			if msg, err := rs.GetInstance(); err == nil {
				if recv, ok := msg.(*proxyman.ReceiverConfig); ok {
					if recv.Listen != nil {
						entry.Listen = recv.Listen.AsAddress().String()
					}
					if recv.PortList != nil && len(recv.PortList.Range) > 0 {
						entry.Port = int(recv.PortList.Range[0].From)
					}
					if recv.StreamSettings != nil {
						entry.Transport = recv.StreamSettings.ProtocolName
						if len(recv.StreamSettings.SecuritySettings) > 0 {
							entry.Security = recv.StreamSettings.SecurityType
						}
					}
					if entry.Transport == "" {
						entry.Transport = "tcp"
					}
				}
			}
		}
		if includeUsers {
			if gi, ok := h.(proxy.GetInbound); ok {
				if um, ok := gi.GetInbound().(proxy.UserManager); ok {
					users := um.GetUsers(ctx)
					entry.Users = make([]wproto.ScannedUser, 0, len(users))
					for _, u := range users {
						hash := ""
						if u.Account != nil {
							sum := sha256.Sum256([]byte(fmt.Sprintf("%T:%v", u.Account, u.Account)))
							hash = hex.EncodeToString(sum[:])
						}
						entry.Users = append(entry.Users, wproto.ScannedUser{
							Email:    u.Email,
							UUIDHash: hash,
							Level:    u.Level,
						})
					}
				}
			}
		}
		out = append(out, entry)
	}
	return out, nil
}

// ReadStats safely snapshots per-user traffic counters and online IP maps.
// Strictly obeys Xray's OnlineMap/StatsManager read-lock rule: callbacks only copy values.
// ReadAllStats safely snapshots user traffic, inbound traffic, and online IP maps.
func (m *EmbeddedManager) ReadAllStats(reset bool) (userTraffic map[string][2]int64, inboundTraffic map[string][2]int64, online map[string][]string) {
	m.mu.Lock()
	inst := m.instance
	m.mu.Unlock()
	if inst == nil {
		return nil, nil, nil
	}
	sm, ok := inst.GetFeature(stats.ManagerType()).(stats.Manager)
	if !ok || sm == nil {
		return nil, nil, nil
	}

	type kv struct {
		name string
		val  int64
	}
	var counters []kv
	sm.VisitCounters(func(name string, c stats.Counter) bool {
		if !strings.HasPrefix(name, "user>>>") && !strings.HasPrefix(name, "inbound>>>") {
			return true
		}
		var v int64
		if reset {
			v = c.Set(0)
		} else {
			v = c.Value()
		}
		counters = append(counters, kv{name: name, val: v})
		return true
	})

	userTraffic = make(map[string][2]int64)
	inboundTraffic = make(map[string][2]int64)
	for _, item := range counters {
		parts := strings.Split(item.name, ">>>")
		if len(parts) != 4 || parts[2] != "traffic" {
			continue
		}
		target := userTraffic
		if parts[0] == "inbound" {
			target = inboundTraffic
		}
		cur := target[parts[1]]
		if parts[3] == "uplink" {
			cur[0] = item.val
		} else if parts[3] == "downlink" {
			cur[1] = item.val
		}
		target[parts[1]] = cur
	}

	type omSnap struct {
		email string
		ips   []string
	}
	var snaps []omSnap
	sm.VisitOnlineMaps(func(name string, om stats.OnlineMap) bool {
		if !strings.HasPrefix(name, "user>>>") || !strings.HasSuffix(name, ">>>online") {
			return true
		}
		email := strings.TrimSuffix(strings.TrimPrefix(name, "user>>>"), ">>>online")
		var ips []string
		om.ForEach(func(ip string, _ int64) bool {
			ips = append(ips, ip)
			return true
		})
		snaps = append(snaps, omSnap{email: email, ips: ips})
		return true
	})
	online = make(map[string][]string, len(snaps))
	for _, sn := range snaps {
		online[sn.email] = sn.ips
	}
	return userTraffic, inboundTraffic, online
}

func (m *EmbeddedManager) ReadStats(reset bool) (traffic map[string][2]int64, online map[string][]string) {
	traffic, _, online = m.ReadAllStats(reset)
	return traffic, online
}

func buildUserAccount(cred wproto.UserCredential) (*xserial.TypedMessage, error) {
	protoName := strings.ToLower(strings.TrimSpace(cred.Protocol))
	switch protoName {
	case "vless":
		var a struct {
			ID         string `json:"id"`
			Flow       string `json:"flow"`
			Encryption string `json:"encryption"`
		}
		if err := json.Unmarshal(cred.Account, &a); err != nil {
			return nil, err
		}
		return xserial.ToTypedMessage(&vless.Account{Id: a.ID, Flow: a.Flow, Encryption: a.Encryption}), nil
	case "vmess":
		var a struct {
			ID string `json:"id"`
		}
		if err := json.Unmarshal(cred.Account, &a); err != nil {
			return nil, err
		}
		return xserial.ToTypedMessage(&vmess.Account{Id: a.ID}), nil
	case "trojan":
		var a struct {
			Password string `json:"password"`
		}
		if err := json.Unmarshal(cred.Account, &a); err != nil {
			return nil, err
		}
		return xserial.ToTypedMessage(&trojan.Account{Password: a.Password}), nil
	case "shadowsocks", "shadowsocks_2022", "ss2022":
		var a struct {
			Password   string `json:"password"`
			Key        string `json:"key"`
			CipherType string `json:"method"`
		}
		if err := json.Unmarshal(cred.Account, &a); err != nil {
			return nil, err
		}
		secret := a.Key
		if secret == "" {
			secret = a.Password
		}
		method := strings.ToLower(strings.TrimSpace(a.CipherType))
		if protoName == "shadowsocks_2022" || protoName == "ss2022" || method == "" || strings.HasPrefix(method, "2022-") {
			return xserial.ToTypedMessage(&shadowsocks_2022.Account{
				Key: deriveSS2022Key(secret, method),
			}), nil
		}
		return xserial.ToTypedMessage(&shadowsocks.Account{
			Password:   secret,
			CipherType: parseSSCipher(method),
		}), nil
	case "hysteria", "hysteria2":
		var a struct {
			Auth     string `json:"auth"`
			Password string `json:"password"`
		}
		if err := json.Unmarshal(cred.Account, &a); err != nil {
			return nil, err
		}
		auth := a.Auth
		if auth == "" {
			auth = a.Password
		}
		return xserial.ToTypedMessage(&hysteriaaccount.Account{Auth: auth}), nil
	case "wireguard":
		var a struct {
			PublicKey    string          `json:"publicKey"`
			PreSharedKey string          `json:"preSharedKey"`
			AllowedIPs   []string        `json:"allowedIPs"`
			KeepAlive    json.RawMessage `json:"keepAlive"`
		}
		if err := json.Unmarshal(cred.Account, &a); err != nil {
			return nil, err
		}
		pubKey := a.PublicKey
		if pubKey != "" {
			parsed, err := conf.ParseWireGuardKey(pubKey)
			if err != nil {
				return nil, fmt.Errorf("wireguard publicKey: %w", err)
			}
			pubKey = parsed
		}
		psk := a.PreSharedKey
		if psk != "" {
			parsed, err := conf.ParseWireGuardKey(psk)
			if err != nil {
				return nil, fmt.Errorf("wireguard preSharedKey: %w", err)
			}
			psk = parsed
		}
		keepAlive := strings.Trim(strings.TrimSpace(string(a.KeepAlive)), `"`)
		if keepAlive == "null" {
			keepAlive = ""
		}
		return xserial.ToTypedMessage(&wireguard.PeerConfig{
			PublicKey:    pubKey,
			PreSharedKey: psk,
			AllowedIps:   a.AllowedIPs,
			KeepAlive:    keepAlive,
		}), nil
	case "anytls":
		var a struct {
			Password string `json:"password"`
		}
		if err := json.Unmarshal(cred.Account, &a); err != nil {
			return nil, err
		}
		return xserial.ToTypedMessage(&anytls.Account{Password: a.Password}), nil
	case "snell":
		var a struct {
			PSK      string `json:"psk"`
			Version  uint32 `json:"version"`
			ObfsMode string `json:"obfsMode"`
			ObfsHost string `json:"obfsHost"`
			V6Mode   string `json:"v6Mode"`
			ClientID string `json:"clientId"`
		}
		if err := json.Unmarshal(cred.Account, &a); err != nil {
			return nil, err
		}
		return xserial.ToTypedMessage(&snell.Account{
			Psk: a.PSK, Version: a.Version, ObfsMode: a.ObfsMode,
			ObfsHost: a.ObfsHost, V6Mode: a.V6Mode, ClientId: a.ClientID,
		}), nil
	case "mieru":
		var a struct {
			Username string `json:"username"`
			Password string `json:"password"`
		}
		if err := json.Unmarshal(cred.Account, &a); err != nil {
			return nil, err
		}
		return xserial.ToTypedMessage(&mieru.Account{Username: a.Username, Password: a.Password}), nil
	case "naive":
		var a struct {
			Username string `json:"username"`
			Password string `json:"password"`
		}
		if err := json.Unmarshal(cred.Account, &a); err != nil {
			return nil, err
		}
		return xserial.ToTypedMessage(&naive.Account{Username: a.Username, Password: a.Password}), nil
	case "ssh":
		var a struct {
			Username       string   `json:"username"`
			Password       string   `json:"password"`
			AuthorizedKeys []string `json:"authorizedKeys"`
		}
		if err := json.Unmarshal(cred.Account, &a); err != nil {
			return nil, err
		}
		return xserial.ToTypedMessage(&ssh.Account{Username: a.Username, Password: a.Password, AuthorizedKeys: a.AuthorizedKeys}), nil
	case "masque":
		var a struct {
			Pass     string `json:"pass"`
			Password string `json:"password"`
		}
		if err := json.Unmarshal(cred.Account, &a); err != nil {
			return nil, err
		}
		pw := a.Pass
		if pw == "" {
			pw = a.Password
		}
		return xserial.ToTypedMessage(&masque.Account{Password: pw}), nil
	default:
		return nil, fmt.Errorf("%w: unsupported dynamic user protocol %q", ErrNeedFullSync, cred.Protocol)
	}
}

func buildMemoryUser(cred wproto.UserCredential) (*xprot.MemoryUser, error) {
	acct, err := buildUserAccount(cred)
	if err != nil {
		return nil, err
	}
	u := &xprot.User{
		Level:   cred.Level,
		Email:   cred.Email,
		Account: acct,
	}
	return u.ToMemoryUser()
}

func deriveSS2022Key(secret, method string) string {
	keyLen := 0
	switch strings.ToLower(strings.TrimSpace(method)) {
	case "2022-blake3-aes-128-gcm":
		keyLen = 16
	case "2022-blake3-aes-256-gcm", "2022-blake3-chacha20-poly1305":
		keyLen = 32
	}
	if decoded, err := base64.StdEncoding.DecodeString(secret); err == nil {
		if (keyLen > 0 && len(decoded) == keyLen) || (keyLen == 0 && (len(decoded) == 16 || len(decoded) == 32)) {
			return secret
		}
	}
	if keyLen > 0 {
		sum := sha256.Sum256([]byte("subseek-ss2022:" + secret))
		return base64.StdEncoding.EncodeToString(sum[:keyLen])
	}
	return secret
}

func parseSSCipher(method string) shadowsocks.CipherType {
	switch strings.ToLower(strings.TrimSpace(method)) {
	case "aes-128-gcm", "aead_aes_128_gcm":
		return shadowsocks.CipherType_AES_128_GCM
	case "aes-256-gcm", "aead_aes_256_gcm":
		return shadowsocks.CipherType_AES_256_GCM
	case "chacha20-poly1305", "chacha20-ietf-poly1305", "aead_chacha20_poly1305":
		return shadowsocks.CipherType_CHACHA20_POLY1305
	case "xchacha20-poly1305", "xchacha20-ietf-poly1305", "aead_xchacha20_poly1305":
		return shadowsocks.CipherType_XCHACHA20_POLY1305
	default:
		return shadowsocks.CipherType_UNKNOWN
	}
}
