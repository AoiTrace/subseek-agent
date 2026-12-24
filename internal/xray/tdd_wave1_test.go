package xray

import (
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"testing"

	wproto "github.com/AoiTrace/subseek-agent/internal/protocol"
	proxymancmd "github.com/xtls/xray-core/app/proxyman/command"
	xprot "github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/proxy/hysteria/account"
	"github.com/xtls/xray-core/proxy/shadowsocks_2022"
	"google.golang.org/grpc"
)

func freeUDPPort(t *testing.T) int {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	return pc.LocalAddr().(*net.UDPAddr).Port
}

func randomB64Key(t *testing.T, n int) string {
	t.Helper()
	buf := make([]byte, n)
	if _, err := rand.Read(buf); err != nil {
		t.Fatal(err)
	}
	return base64.StdEncoding.EncodeToString(buf)
}

func TestBuildUserAccountSS2022AndHysteria2(t *testing.T) {
	key16 := randomB64Key(t, 16)
	key32 := randomB64Key(t, 32)

	// SS2022 with empty method (Master multi-user format).
	tm, err := buildUserAccount(wproto.UserCredential{
		InboundTag: "ss2022-128",
		Email:      "u1@subseek",
		Protocol:   "shadowsocks",
		Account:    json.RawMessage(fmt.Sprintf(`{"password":%q}`, key16)),
	})
	if err != nil {
		t.Fatalf("ss2022 empty method failed: %v", err)
	}
	inst, err := tm.GetInstance()
	if err != nil {
		t.Fatalf("GetInstance: %v", err)
	}
	ss22, ok := inst.(*shadowsocks_2022.Account)
	if !ok || ss22.Key != key16 {
		t.Fatalf("expected *shadowsocks_2022.Account{Key:%q}, got %T %+v", key16, inst, inst)
	}

	// SS2022 with key field and explicit method.
	tm2, err := buildUserAccount(wproto.UserCredential{
		InboundTag: "ss2022-256",
		Email:      "u2@subseek",
		Protocol:   "shadowsocks",
		Account:    json.RawMessage(fmt.Sprintf(`{"key":%q,"method":"2022-blake3-aes-256-gcm"}`, key32)),
	})
	if err != nil {
		t.Fatalf("ss2022 explicit key failed: %v", err)
	}
	inst2, _ := tm2.GetInstance()
	if a2, ok := inst2.(*shadowsocks_2022.Account); !ok || a2.Key != key32 {
		t.Fatalf("expected ss2022 key %q, got %T %+v", key32, inst2, inst2)
	}

	// SS2022 raw secret derivation matches sha256("subseek-ss2022:" + pw)[:keyLen].
	sum := sha256.Sum256([]byte("subseek-ss2022:plain-secret"))
	want16 := base64.StdEncoding.EncodeToString(sum[:16])
	tm3, err := buildUserAccount(wproto.UserCredential{
		InboundTag: "ss2022-128",
		Email:      "u3@subseek",
		Protocol:   "shadowsocks",
		Account:    json.RawMessage(`{"password":"plain-secret","method":"2022-blake3-aes-128-gcm"}`),
	})
	if err != nil {
		t.Fatalf("ss2022 derive 16 failed: %v", err)
	}
	inst3, _ := tm3.GetInstance()
	if a3, ok := inst3.(*shadowsocks_2022.Account); !ok || a3.Key != want16 {
		t.Fatalf("expected derived key %q, got %T %+v", want16, inst3, inst3)
	}

	// Hysteria2 with auth field.
	tmHy, err := buildUserAccount(wproto.UserCredential{
		InboundTag: "hy2-in",
		Email:      "hy@subseek",
		Protocol:   "hysteria2",
		Account:    json.RawMessage(`{"auth":"hy2-secret"}`),
	})
	if err != nil {
		t.Fatalf("hysteria2 auth failed: %v", err)
	}
	instHy, _ := tmHy.GetInstance()
	if hy, ok := instHy.(*account.Account); !ok || hy.Auth != "hy2-secret" {
		t.Fatalf("expected *account.Account{Auth:hy2-secret}, got %T %+v", instHy, instHy)
	}

	// Hysteria with password fallback.
	tmHy2, err := buildUserAccount(wproto.UserCredential{
		InboundTag: "hy2-in",
		Email:      "hy2@subseek",
		Protocol:   "hysteria",
		Account:    json.RawMessage(`{"password":"hy2-fallback-pw"}`),
	})
	if err != nil {
		t.Fatalf("hysteria password fallback failed: %v", err)
	}
	instHy2, _ := tmHy2.GetInstance()
	if hy, ok := instHy2.(*account.Account); !ok || hy.Auth != "hy2-fallback-pw" {
		t.Fatalf("expected fallback auth, got %T %+v", instHy2, instHy2)
	}
}

func TestExternalManagerAddUserSS2022AndHysteria2(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	mockH := &mockHandlerServer{users: make(map[string][]*xprot.User)}
	srv := grpc.NewServer()
	proxymancmd.RegisterHandlerServiceServer(srv, mockH)
	go func() { _ = srv.Serve(ln) }()
	defer srv.Stop()

	ext := NewExternalManager("xray", "", t.TempDir(), ln.Addr().String())
	ctx := context.Background()
	key16 := randomB64Key(t, 16)

	if err := ext.AddUser(ctx, wproto.UserCredential{
		InboundTag: "ss2022-ext",
		Email:      "ss@subseek",
		Protocol:   "shadowsocks",
		Account:    json.RawMessage(fmt.Sprintf(`{"password":%q}`, key16)),
	}); err != nil {
		t.Fatalf("external AddUser SS2022 failed: %v", err)
	}
	if err := ext.AddUser(ctx, wproto.UserCredential{
		InboundTag: "hy2-ext",
		Email:      "hy@subseek",
		Protocol:   "hysteria2",
		Account:    json.RawMessage(`{"auth":"ext-hy2-auth"}`),
	}); err != nil {
		t.Fatalf("external AddUser Hysteria2 failed: %v", err)
	}

	mockH.mu.Lock()
	defer mockH.mu.Unlock()
	if len(mockH.users["ss2022-ext"]) != 1 {
		t.Fatalf("expected 1 ss2022 user, got %+v", mockH.users["ss2022-ext"])
	}
	ssInst, err := mockH.users["ss2022-ext"][0].Account.GetInstance()
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := ssInst.(*shadowsocks_2022.Account); !ok {
		t.Fatalf("expected *shadowsocks_2022.Account, got %T", ssInst)
	}
	hyInst, err := mockH.users["hy2-ext"][0].Account.GetInstance()
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := hyInst.(*account.Account); !ok {
		t.Fatalf("expected *account.Account, got %T", hyInst)
	}
}

func TestEmbeddedXrayAllProtocolsStartAndDynamicUsers(t *testing.T) {
	certFile, keyFile := writeSelfSignedCert(t)
	curve := ecdh.X25519()
	wgSrvPriv, err := curve.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	wgPeer1, err := curve.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	wgPeer2, err := curve.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	ss128SrvKey := randomB64Key(t, 16)
	ss128U1Key := randomB64Key(t, 16)
	ss128U2Key := randomB64Key(t, 16)
	ss256SrvKey := randomB64Key(t, 32)
	ss256U1Key := randomB64Key(t, 32)
	ss256U2Key := randomB64Key(t, 32)

	cases := []struct {
		name      string
		tag       string
		cfg       string
		addCred   wproto.UserCredential
		rmEmail   string
	}{
		{
			name: "vless",
			tag:  "vless-in",
			cfg: fmt.Sprintf(`{"log":{"loglevel":"none"},"inbounds":[{"tag":"vless-in","listen":"127.0.0.1","port":%d,"protocol":"vless","settings":{"decryption":"none","clients":[{"id":"11111111-1111-1111-1111-111111111111","email":"init@subseek"}]}}],"outbounds":[{"protocol":"freedom"}]}`, freeTCPPort(t)),
			addCred: wproto.UserCredential{
				InboundTag: "vless-in", Email: "dyn@subseek", Protocol: "vless",
				Account: json.RawMessage(`{"id":"22222222-2222-2222-2222-222222222222"}`),
			},
			rmEmail: "dyn@subseek",
		},
		{
			name: "vmess",
			tag:  "vmess-in",
			cfg: fmt.Sprintf(`{"log":{"loglevel":"none"},"inbounds":[{"tag":"vmess-in","listen":"127.0.0.1","port":%d,"protocol":"vmess","settings":{"clients":[{"id":"11111111-1111-1111-1111-111111111111","email":"init@subseek"}]}}],"outbounds":[{"protocol":"freedom"}]}`, freeTCPPort(t)),
			addCred: wproto.UserCredential{
				InboundTag: "vmess-in", Email: "dyn@subseek", Protocol: "vmess",
				Account: json.RawMessage(`{"id":"22222222-2222-2222-2222-222222222222"}`),
			},
			rmEmail: "dyn@subseek",
		},
		{
			name: "trojan",
			tag:  "trojan-in",
			cfg: fmt.Sprintf(`{"log":{"loglevel":"none"},"inbounds":[{"tag":"trojan-in","listen":"127.0.0.1","port":%d,"protocol":"trojan","settings":{"clients":[{"password":"p1","email":"init@subseek"}]}}],"outbounds":[{"protocol":"freedom"}]}`, freeTCPPort(t)),
			addCred: wproto.UserCredential{
				InboundTag: "trojan-in", Email: "dyn@subseek", Protocol: "trojan",
				Account: json.RawMessage(`{"password":"p2"}`),
			},
			rmEmail: "dyn@subseek",
		},
		{
			name: "shadowsocks-aead",
			tag:  "ss-in",
			cfg: fmt.Sprintf(`{"log":{"loglevel":"none"},"inbounds":[{"tag":"ss-in","listen":"127.0.0.1","port":%d,"protocol":"shadowsocks","settings":{"clients":[{"method":"aes-256-gcm","password":"p1","email":"init@subseek"}]}}],"outbounds":[{"protocol":"freedom"}]}`, freeTCPPort(t)),
			addCred: wproto.UserCredential{
				InboundTag: "ss-in", Email: "dyn@subseek", Protocol: "shadowsocks",
				Account: json.RawMessage(`{"method":"aes-256-gcm","password":"p2"}`),
			},
			rmEmail: "dyn@subseek",
		},
		{
			name: "shadowsocks-2022-aes128",
			tag:  "ss22-128",
			cfg: fmt.Sprintf(`{"log":{"loglevel":"none"},"inbounds":[{"tag":"ss22-128","listen":"127.0.0.1","port":%d,"protocol":"shadowsocks","settings":{"method":"2022-blake3-aes-128-gcm","password":%q,"clients":[{"password":%q,"email":"init@subseek"}]}}],"outbounds":[{"protocol":"freedom"}]}`, freeTCPPort(t), ss128SrvKey, ss128U1Key),
			addCred: wproto.UserCredential{
				InboundTag: "ss22-128", Email: "dyn@subseek", Protocol: "shadowsocks",
				Account: json.RawMessage(fmt.Sprintf(`{"password":%q}`, ss128U2Key)),
			},
			rmEmail: "dyn@subseek",
		},
		{
			name: "shadowsocks-2022-aes256",
			tag:  "ss22-256",
			cfg: fmt.Sprintf(`{"log":{"loglevel":"none"},"inbounds":[{"tag":"ss22-256","listen":"127.0.0.1","port":%d,"protocol":"shadowsocks","settings":{"method":"2022-blake3-aes-256-gcm","password":%q,"clients":[{"password":%q,"email":"init@subseek"}]}}],"outbounds":[{"protocol":"freedom"}]}`, freeTCPPort(t), ss256SrvKey, ss256U1Key),
			addCred: wproto.UserCredential{
				InboundTag: "ss22-256", Email: "dyn@subseek", Protocol: "shadowsocks",
				Account: json.RawMessage(fmt.Sprintf(`{"password":%q}`, ss256U2Key)),
			},
			rmEmail: "dyn@subseek",
		},
		{
			name: "anytls",
			tag:  "anytls-in",
			cfg: fmt.Sprintf(`{"log":{"loglevel":"none"},"inbounds":[{"tag":"anytls-in","listen":"127.0.0.1","port":%d,"protocol":"anytls","settings":{"users":[{"password":"p1","email":"init@subseek"}]},"streamSettings":{"network":"tcp","security":"tls","tlsSettings":{"certificates":[{"certificateFile":%q,"keyFile":%q}]}}}],"outbounds":[{"protocol":"freedom"}]}`, freeTCPPort(t), certFile, keyFile),
			addCred: wproto.UserCredential{
				InboundTag: "anytls-in", Email: "dyn@subseek", Protocol: "anytls",
				Account: json.RawMessage(`{"password":"p2"}`),
			},
			rmEmail: "dyn@subseek",
		},
		{
			name: "snell-v4",
			tag:  "snell4-in",
			cfg: fmt.Sprintf(`{"log":{"loglevel":"none"},"inbounds":[{"tag":"snell4-in","listen":"127.0.0.1","port":%d,"protocol":"snell","settings":{"users":[{"psk":"psk-init-4","version":4,"email":"init@subseek"}]}}],"outbounds":[{"protocol":"freedom"}]}`, freeTCPPort(t)),
			addCred: wproto.UserCredential{
				InboundTag: "snell4-in", Email: "dyn@subseek", Protocol: "snell",
				Account: json.RawMessage(`{"psk":"psk-dyn-4","version":4}`),
			},
			rmEmail: "dyn@subseek",
		},
		{
			name: "snell-v5",
			tag:  "snell5-in",
			cfg: fmt.Sprintf(`{"log":{"loglevel":"none"},"inbounds":[{"tag":"snell5-in","listen":"127.0.0.1","port":%d,"protocol":"snell","settings":{"users":[{"psk":"psk-init-5","version":5,"email":"init@subseek"}]}}],"outbounds":[{"protocol":"freedom"}]}`, freeTCPPort(t)),
			addCred: wproto.UserCredential{
				InboundTag: "snell5-in", Email: "dyn@subseek", Protocol: "snell",
				Account: json.RawMessage(`{"psk":"psk-dyn-5","version":5}`),
			},
			rmEmail: "dyn@subseek",
		},
		{
			name: "mieru",
			tag:  "mieru-in",
			cfg: fmt.Sprintf(`{"log":{"loglevel":"none"},"inbounds":[{"tag":"mieru-in","listen":"127.0.0.1","port":%d,"protocol":"mieru","settings":{"transport":"TCP","users":[{"username":"u1","password":"p1","email":"init@subseek"}]}}],"outbounds":[{"protocol":"freedom"}]}`, freeTCPPort(t)),
			addCred: wproto.UserCredential{
				InboundTag: "mieru-in", Email: "dyn@subseek", Protocol: "mieru",
				Account: json.RawMessage(`{"username":"u2","password":"p2"}`),
			},
			rmEmail: "dyn@subseek",
		},
		{
			name: "naive",
			tag:  "naive-in",
			cfg: fmt.Sprintf(`{"log":{"loglevel":"none"},"inbounds":[{"tag":"naive-in","listen":"127.0.0.1","port":%d,"protocol":"naive","settings":{"network":"tcp","users":[{"username":"u1","password":"p1","email":"init@subseek"}]},"streamSettings":{"network":"tcp","security":"tls","tlsSettings":{"alpn":["h2","http/1.1"],"certificates":[{"certificateFile":%q,"keyFile":%q}]}}}],"outbounds":[{"protocol":"freedom"}]}`, freeTCPPort(t), certFile, keyFile),
			addCred: wproto.UserCredential{
				InboundTag: "naive-in", Email: "dyn@subseek", Protocol: "naive",
				Account: json.RawMessage(`{"username":"u2","password":"p2"}`),
			},
			rmEmail: "dyn@subseek",
		},
		{
			name: "ssh",
			tag:  "ssh-in",
			cfg: fmt.Sprintf(`{"log":{"loglevel":"none"},"inbounds":[{"tag":"ssh-in","listen":"127.0.0.1","port":%d,"protocol":"ssh","settings":{"users":[{"username":"u1","password":"p1","email":"init@subseek"}]}}],"outbounds":[{"protocol":"freedom"}]}`, freeTCPPort(t)),
			addCred: wproto.UserCredential{
				InboundTag: "ssh-in", Email: "dyn@subseek", Protocol: "ssh",
				Account: json.RawMessage(`{"username":"u2","password":"p2"}`),
			},
			rmEmail: "dyn@subseek",
		},
		{
			name: "hysteria2",
			tag:  "hy2-in",
			cfg: fmt.Sprintf(`{"log":{"loglevel":"none"},"inbounds":[{"tag":"hy2-in","listen":"127.0.0.1","port":%d,"protocol":"hysteria","settings":{"version":2,"users":[{"auth":"auth-1","email":"init@subseek"}]},"streamSettings":{"network":"hysteria","security":"tls","tlsSettings":{"alpn":["h3"],"certificates":[{"certificateFile":%q,"keyFile":%q}]}}}],"outbounds":[{"protocol":"freedom"}]}`, freeUDPPort(t), certFile, keyFile),
			addCred: wproto.UserCredential{
				InboundTag: "hy2-in", Email: "dyn@subseek", Protocol: "hysteria2",
				Account: json.RawMessage(`{"auth":"auth-2"}`),
			},
			rmEmail: "dyn@subseek",
		},
		{
			name: "wireguard",
			tag:  "wg-in",
			cfg: fmt.Sprintf(`{"log":{"loglevel":"none"},"inbounds":[{"tag":"wg-in","listen":"127.0.0.1","port":%d,"protocol":"wireguard","settings":{"secretKey":%q,"noKernelTun":true,"peers":[{"email":"init@subseek","publicKey":%q,"allowedIPs":["10.7.0.2/32"]}]}}],"outbounds":[{"protocol":"freedom"}]}`, freeUDPPort(t), base64.StdEncoding.EncodeToString(wgSrvPriv.Bytes()), base64.StdEncoding.EncodeToString(wgPeer1.PublicKey().Bytes())),
			addCred: wproto.UserCredential{
				InboundTag: "wg-in", Email: "dyn@subseek", Protocol: "wireguard",
				Account: json.RawMessage(fmt.Sprintf(`{"publicKey":%q,"allowedIPs":["10.7.0.3/32"]}`, base64.StdEncoding.EncodeToString(wgPeer2.PublicKey().Bytes()))),
			},
			rmEmail: "dyn@subseek",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			mgr := NewEmbeddedManager(nil, "")
			defer mgr.Close()
			if err := mgr.StartJSON([]byte(tc.cfg)); err != nil {
				t.Fatalf("StartJSON(%s): %v", tc.name, err)
			}
			ctx := context.Background()
			if err := mgr.UpsertUser(ctx, tc.addCred); err != nil {
				t.Fatalf("UpsertUser(%s): %v", tc.name, err)
			}
			if err := mgr.RemoveUser(ctx, tc.tag, tc.rmEmail); err != nil {
				t.Fatalf("RemoveUser(%s): %v", tc.name, err)
			}
		})
	}
}

func TestControllerConfigVersionHashAndDeltaBaseline(t *testing.T) {
	ctrl := NewController(ModeEmbedded, nil, nil, "", "", "")
	defer ctrl.Close()

	// Delta against stopped embedded instance must request full sync.
	stoppedRes := ctrl.SyncConfig(context.Background(), wproto.XrayConfigSyncPayload{
		Mode:        "delta",
		BaseVersion: 1,
		Version:     2,
		Delta:       &wproto.XrayConfigDelta{},
	})
	if stoppedRes.OK || !stoppedRes.NeedFullSync {
		t.Fatalf("expected NeedFullSync when embedded stopped, got %+v", stoppedRes)
	}

	port := freeTCPPort(t)
	fullCfg := fmt.Sprintf(`{"log":{"loglevel":"none"},"inbounds":[{"tag":"vless-in","listen":"127.0.0.1","port":%d,"protocol":"vless","settings":{"decryption":"none","clients":[{"id":"11111111-1111-1111-1111-111111111111","email":"init@subseek"}]}}],"outbounds":[{"protocol":"freedom"}]}`, port)
	sum := sha256.Sum256([]byte(fullCfg))
	wantAutoHash := hex.EncodeToString(sum[:])

	fullRes := ctrl.SyncConfig(context.Background(), wproto.XrayConfigSyncPayload{
		Mode:       "full",
		Version:    10,
		FullConfig: json.RawMessage(fullCfg),
	})
	if !fullRes.OK || fullRes.Version != 10 || fullRes.ConfigHash != wantAutoHash {
		t.Fatalf("unexpected full sync result: %+v wantHash=%s", fullRes, wantAutoHash)
	}
	if ctrl.ConfigVersion() != 10 || ctrl.ConfigHash() != wantAutoHash {
		t.Fatalf("controller state mismatch: ver=%d hash=%s", ctrl.ConfigVersion(), ctrl.ConfigHash())
	}

	// Delta with wrong BaseVersion must be rejected without applying.
	badRes := ctrl.SyncConfig(context.Background(), wproto.XrayConfigSyncPayload{
		Mode:        "delta",
		BaseVersion: 9,
		Version:     11,
		ConfigHash:  "should-not-apply",
		Delta: &wproto.XrayConfigDelta{
			UpsertUsers: []wproto.UserCredential{{
				InboundTag: "vless-in", Email: "bad@subseek", Protocol: "vless",
				Account: json.RawMessage(`{"id":"33333333-3333-3333-3333-333333333333"}`),
			}},
		},
	})
	if badRes.OK || !badRes.NeedFullSync || badRes.Version != 10 || badRes.ConfigHash != wantAutoHash {
		t.Fatalf("expected baseline mismatch NeedFullSync, got %+v", badRes)
	}
	if ctrl.ConfigVersion() != 10 || ctrl.ConfigHash() != wantAutoHash {
		t.Fatalf("state mutated on rejected delta: ver=%d hash=%s", ctrl.ConfigVersion(), ctrl.ConfigHash())
	}

	// Delta with matching BaseVersion succeeds and updates version & hash.
	okRes := ctrl.SyncConfig(context.Background(), wproto.XrayConfigSyncPayload{
		Mode:        "delta",
		BaseVersion: 10,
		Version:     11,
		ConfigHash:  "delta-hash-11",
		Delta: &wproto.XrayConfigDelta{
			UpsertUsers: []wproto.UserCredential{{
				InboundTag: "vless-in", Email: "good@subseek", Protocol: "vless",
				Account: json.RawMessage(`{"id":"44444444-4444-4444-4444-444444444444"}`),
			}},
		},
	})
	if !okRes.OK || okRes.Version != 11 || okRes.ConfigHash != "delta-hash-11" {
		t.Fatalf("expected delta sync ok, got %+v", okRes)
	}
	if ctrl.ConfigVersion() != 11 || ctrl.ConfigHash() != "delta-hash-11" {
		t.Fatalf("expected updated version/hash, got ver=%d hash=%s", ctrl.ConfigVersion(), ctrl.ConfigHash())
	}
}
