package xray

import (
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"testing"

	wproto "github.com/AoiTrace/subseek-agent/internal/protocol"
)

func TestEmbeddedLifecycleAllExtendedProtocols(t *testing.T) {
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

	dormantCfg := `{"log":{"loglevel":"none"},"inbounds":[],"outbounds":[{"tag":"direct","protocol":"freedom"}]}`

	type protoSpec struct {
		name    string
		tag     string
		proto   string
		email1  string
		email2  string
		cfg1Fn  func(e1 string) string
		addCred func(e2 string) wproto.UserCredential
	}

	specs := []protoSpec{
		{
			name:   "naive",
			tag:    "naive-in",
			proto:  "naive",
			email1: "alice@subseek",
			email2: "bob@subseek",
			cfg1Fn: func(e1 string) string {
				return fmt.Sprintf(`{"log":{"loglevel":"none"},"inbounds":[{"tag":"naive-in","listen":"127.0.0.1","port":%d,"protocol":"naive","settings":{"network":"tcp","users":[{"username":"u1","password":"p1","email":%q}]},"streamSettings":{"network":"tcp","security":"tls","tlsSettings":{"alpn":["h2","http/1.1"],"certificates":[{"certificateFile":%q,"keyFile":%q}]}}}],"outbounds":[{"tag":"direct","protocol":"freedom"}]}`, freeTCPPort(t), e1, certFile, keyFile)
			},
			addCred: func(e2 string) wproto.UserCredential {
				return wproto.UserCredential{InboundTag: "naive-in", Email: e2, Protocol: "naive", Account: json.RawMessage(`{"username":"u2","password":"p2"}`)}
			},
		},
		{
			name:   "snell",
			tag:    "snell-in",
			proto:  "snell",
			email1: "alice@subseek",
			email2: "bob@subseek",
			cfg1Fn: func(e1 string) string {
				return fmt.Sprintf(`{"log":{"loglevel":"none"},"inbounds":[{"tag":"snell-in","listen":"127.0.0.1","port":%d,"protocol":"snell","settings":{"users":[{"psk":"psk-1","version":4,"email":%q}]}}],"outbounds":[{"tag":"direct","protocol":"freedom"}]}`, freeTCPPort(t), e1)
			},
			addCred: func(e2 string) wproto.UserCredential {
				return wproto.UserCredential{InboundTag: "snell-in", Email: e2, Protocol: "snell", Account: json.RawMessage(`{"psk":"psk-2","version":4}`)}
			},
		},
		{
			name:   "mieru",
			tag:    "mieru-in",
			proto:  "mieru",
			email1: "alice@subseek",
			email2: "bob@subseek",
			cfg1Fn: func(e1 string) string {
				return fmt.Sprintf(`{"log":{"loglevel":"none"},"inbounds":[{"tag":"mieru-in","listen":"127.0.0.1","port":%d,"protocol":"mieru","settings":{"transport":"TCP","users":[{"username":"u1","password":"p1","email":%q}]}}],"outbounds":[{"tag":"direct","protocol":"freedom"}]}`, freeTCPPort(t), e1)
			},
			addCred: func(e2 string) wproto.UserCredential {
				return wproto.UserCredential{InboundTag: "mieru-in", Email: e2, Protocol: "mieru", Account: json.RawMessage(`{"username":"u2","password":"p2"}`)}
			},
		},
		{
			name:   "ss2022-aes128-multi",
			tag:    "ss22-in",
			proto:  "shadowsocks",
			email1: "alice@subseek",
			email2: "bob@subseek",
			cfg1Fn: func(e1 string) string {
				return fmt.Sprintf(`{"log":{"loglevel":"none"},"inbounds":[{"tag":"ss22-in","listen":"127.0.0.1","port":%d,"protocol":"shadowsocks","settings":{"method":"2022-blake3-aes-128-gcm","password":%q,"clients":[{"password":%q,"email":%q}]}}],"outbounds":[{"tag":"direct","protocol":"freedom"}]}`, freeTCPPort(t), ss128SrvKey, ss128U1Key, e1)
			},
			addCred: func(e2 string) wproto.UserCredential {
				return wproto.UserCredential{InboundTag: "ss22-in", Email: e2, Protocol: "shadowsocks", Account: json.RawMessage(fmt.Sprintf(`{"password":%q}`, ss128U2Key))}
			},
		},
		{
			name:   "wireguard",
			tag:    "wg-in",
			proto:  "wireguard",
			email1: "alice@subseek",
			email2: "bob@subseek",
			cfg1Fn: func(e1 string) string {
				return fmt.Sprintf(`{"log":{"loglevel":"none"},"inbounds":[{"tag":"wg-in","listen":"127.0.0.1","port":%d,"protocol":"wireguard","settings":{"secretKey":%q,"noKernelTun":true,"peers":[{"email":%q,"publicKey":%q,"allowedIPs":["10.7.0.2/32"]}]}}],"outbounds":[{"tag":"direct","protocol":"freedom"}]}`, freeUDPPort(t), base64.StdEncoding.EncodeToString(wgSrvPriv.Bytes()), e1, base64.StdEncoding.EncodeToString(wgPeer1.PublicKey().Bytes()))
			},
			addCred: func(e2 string) wproto.UserCredential {
				return wproto.UserCredential{InboundTag: "wg-in", Email: e2, Protocol: "wireguard", Account: json.RawMessage(fmt.Sprintf(`{"publicKey":%q,"allowedIPs":["10.7.0.3/32"]}`, base64.StdEncoding.EncodeToString(wgPeer2.PublicKey().Bytes())))}
			},
		},
		{
			name:   "masque-colon-free-with-routing",
			tag:    "masque-in",
			proto:  "masque",
			email1: "alice:vip@subseek",
			email2: "bob~pro@subseek",
			cfg1Fn: func(e1 string) string {
				return fmt.Sprintf(`{
					"log": {"loglevel": "none"},
					"inbounds": [{
						"tag": "masque-in",
						"listen": "127.0.0.1",
						"port": %d,
						"protocol": "masque",
						"settings": {
							"address": ["10.13.0.1/24"],
							"users": [{"email": %q, "pass": "pw-1", "level": 0}]
						},
						"streamSettings": {
							"network": "masque",
							"security": "tls",
							"tlsSettings": {
								"alpn": ["h3"],
								"certificates": [{"certificateFile": %q, "keyFile": %q}]
							}
						}
					}],
					"routing": {
						"rules": [{
							"type": "field",
							"user": [%q],
							"outboundTag": "direct"
						}]
					},
					"outbounds": [{"tag": "direct", "protocol": "freedom"}]
				}`, freeUDPPort(t), e1, certFile, keyFile, e1)
			},
			addCred: func(e2 string) wproto.UserCredential {
				return wproto.UserCredential{InboundTag: "masque-in", Email: e2, Protocol: "masque", Account: json.RawMessage(`{"pass":"pw-2"}`)}
			},
		},
	}

	ctx := context.Background()
	for _, sp := range specs {
		t.Run(sp.name, func(t *testing.T) {
			ctrl := NewController(ModeEmbedded, nil, nil, "", "", "")
			defer ctrl.Close()

			enc1 := wproto.EncodeRuntimeEmail(sp.tag, sp.email1)
			enc2 := wproto.EncodeRuntimeEmail(sp.tag, sp.email2)
			if decTag, decBase := wproto.DecodeRuntimeEmail(enc1); decTag != sp.tag || decBase != sp.email1 {
				t.Fatalf("codec roundtrip failed for %q: (%q, %q)", enc1, decTag, decBase)
			}

			// Step 0: dormant (0 users, inbound omitted)
			if res := ctrl.SyncConfig(ctx, wproto.XrayConfigSyncPayload{
				Mode: "full", Version: 1, FullConfig: json.RawMessage(dormantCfg),
			}); !res.OK {
				t.Fatalf("0-user dormant full sync failed: %+v", res)
			}
			// Delta against dormant absent inbound MUST return NeedFullSync=true.
			dormantDelta := ctrl.SyncConfig(ctx, wproto.XrayConfigSyncPayload{
				Mode: "delta", BaseVersion: 1, Version: 2,
				Delta: &wproto.XrayConfigDelta{UpsertUsers: []wproto.UserCredential{sp.addCred(enc2)}},
			})
			if dormantDelta.OK || !dormantDelta.NeedFullSync {
				t.Fatalf("expected NeedFullSync for dormant %s inbound, got %+v", sp.tag, dormantDelta)
			}

			// Step 1: 0 -> 1 user via full sync
			if res := ctrl.SyncConfig(ctx, wproto.XrayConfigSyncPayload{
				Mode: "full", Version: 2, FullConfig: json.RawMessage(sp.cfg1Fn(enc1)),
			}); !res.OK {
				t.Fatalf("0->1 full sync failed: %+v", res)
			}
			scan1 := ctrl.ScanInbounds(ctx, wproto.XrayInboundsScanPayload{IncludeUsers: true})
			if !scan1.OK || len(scan1.Inbounds) != 1 || len(scan1.Inbounds[0].Users) != 1 {
				t.Fatalf("expected 1 inbound/1 user after 0->1, got %+v", scan1)
			}

			// Step 2: 1 -> 2 users via delta UpsertUser
			if res := ctrl.SyncConfig(ctx, wproto.XrayConfigSyncPayload{
				Mode: "delta", BaseVersion: 2, Version: 3,
				Delta: &wproto.XrayConfigDelta{UpsertUsers: []wproto.UserCredential{sp.addCred(enc2)}},
			}); !res.OK {
				t.Fatalf("1->2 delta upsert failed: %+v", res)
			}
			scan2 := ctrl.ScanInbounds(ctx, wproto.XrayInboundsScanPayload{IncludeUsers: true})
			if !scan2.OK || len(scan2.Inbounds) != 1 || len(scan2.Inbounds[0].Users) != 2 {
				t.Fatalf("expected 1 inbound/2 users after 1->2, got %+v", scan2)
			}
			// Verify both runtime emails decode losslessly back to (tag, baseEmail).
			decoded := make(map[string]string, 2)
			for _, u := range scan2.Inbounds[0].Users {
				dt, db := wproto.DecodeRuntimeEmail(u.Email)
				decoded[db] = dt
			}
			if decoded[sp.email1] != sp.tag || decoded[sp.email2] != sp.tag {
				t.Fatalf("unexpected decoded users: %+v raw=%+v", decoded, scan2.Inbounds[0].Users)
			}

			// Step 3: 2 -> 1 user via delta RemoveUser
			if res := ctrl.SyncConfig(ctx, wproto.XrayConfigSyncPayload{
				Mode: "delta", BaseVersion: 3, Version: 4,
				Delta: &wproto.XrayConfigDelta{RemoveUsers: []wproto.UserCredential{{InboundTag: sp.tag, Email: enc2}}},
			}); !res.OK {
				t.Fatalf("2->1 delta remove failed: %+v", res)
			}
			scan3 := ctrl.ScanInbounds(ctx, wproto.XrayInboundsScanPayload{IncludeUsers: true})
			if !scan3.OK || len(scan3.Inbounds) != 1 || len(scan3.Inbounds[0].Users) != 1 {
				t.Fatalf("expected 1 inbound/1 user after 2->1, got %+v", scan3)
			}

			// Step 4: 1 -> 0 users via full sync (inbound dormant/omitted again)
			if res := ctrl.SyncConfig(ctx, wproto.XrayConfigSyncPayload{
				Mode: "full", Version: 5, FullConfig: json.RawMessage(dormantCfg),
			}); !res.OK {
				t.Fatalf("1->0 full sync failed: %+v", res)
			}
			scan4 := ctrl.ScanInbounds(ctx, wproto.XrayInboundsScanPayload{IncludeUsers: true})
			if !scan4.OK || len(scan4.Inbounds) != 0 {
				t.Fatalf("expected 0 inbounds after 1->0, got %+v", scan4)
			}
		})
	}
}
