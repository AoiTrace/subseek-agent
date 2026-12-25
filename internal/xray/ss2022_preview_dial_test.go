package xray

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"io"
	"net"
	"testing"
	"time"

	wproto "github.com/AoiTrace/subseek-agent/internal/protocol"
)

// TestSS2022PreviewCredentialClosedLoopDial verifies P1-07 end-to-end against real embedded
// Xray-core-mmwx: a multi-user SS2022 inbound (2022-blake3-aes-128-gcm) paired with a client
// outbound configured using the exact "<compiledServerKey>:<derivedUserKey>" preview format
// must round-trip real TCP echo bytes without corruption or authentication failure.
func TestSS2022PreviewCredentialClosedLoopDial(t *testing.T) {
	echoLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen echo: %v", err)
	}
	defer echoLn.Close()

	go func() {
		for {
			c, aerr := echoLn.Accept()
			if aerr != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()

	echoHost, echoPortStr, err := net.SplitHostPort(echoLn.Addr().String())
	if err != nil {
		t.Fatalf("split echo addr: %v", err)
	}
	var echoPort int
	if _, err := fmt.Sscanf(echoPortStr, "%d", &echoPort); err != nil {
		t.Fatalf("parse echo port: %v", err)
	}

	compiledServerKey := randomB64Key(t, 16)
	rawUserSecret := "user-pkg-secret-p1-07-test"
	userSum := sha256.Sum256([]byte("subseek-ss2022:" + rawUserSecret))
	derivedUserKey := base64.StdEncoding.EncodeToString(userSum[:16])
	previewPassword := compiledServerKey + ":" + derivedUserKey
	runtimeEmail := wproto.EncodeRuntimeEmail("ss22-preview-in", "p1-alice")

	ssPort := freeTCPPort(t)
	srvCfg := fmt.Sprintf(`{
		"log": {"loglevel": "warning"},
		"stats": {},
		"policy": {
			"levels": {"0": {"statsUserUplink": true, "statsUserDownlink": true}},
			"system": {"statsInboundUplink": true, "statsInboundDownlink": true}
		},
		"inbounds": [{
			"tag": "ss22-preview-in",
			"listen": "127.0.0.1",
			"port": %d,
			"protocol": "shadowsocks",
			"settings": {
				"method": "2022-blake3-aes-128-gcm",
				"password": %q,
				"network": "tcp,udp",
				"clients": [{
					"password": %q,
					"email": %q,
					"level": 0
				}]
			}
		}],
		"outbounds": [{
			"tag": "direct",
			"protocol": "freedom",
			"settings": {
				"finalRules": [{"action": "allow", "ip": ["127.0.0.1/32"]}]
			}
		}]
	}`, ssPort, compiledServerKey, derivedUserKey, runtimeEmail)

	srvMgr := NewEmbeddedManager(nil, "")
	defer func() { _ = srvMgr.Stop() }()
	if err := srvMgr.StartJSON([]byte(srvCfg)); err != nil {
		t.Fatalf("start SS2022 server embedded xray: %v", err)
	}

	clientEntryPort := freeTCPPort(t)
	cliCfg := fmt.Sprintf(`{
		"log": {"loglevel": "warning"},
		"inbounds": [{
			"tag": "local-dokodemo",
			"listen": "127.0.0.1",
			"port": %d,
			"protocol": "dokodemo-door",
			"settings": {
				"address": %q,
				"port": %d,
				"network": "tcp"
			}
		}],
		"outbounds": [{
			"tag": "ss22-preview-out",
			"protocol": "shadowsocks",
			"settings": {
				"servers": [{
					"address": "127.0.0.1",
					"port": %d,
					"method": "2022-blake3-aes-128-gcm",
					"password": %q
				}]
			}
		}]
	}`, clientEntryPort, echoHost, echoPort, ssPort, previewPassword)

	cliMgr := NewEmbeddedManager(nil, "")
	defer func() { _ = cliMgr.Stop() }()
	if err := cliMgr.StartJSON([]byte(cliCfg)); err != nil {
		t.Fatalf("start SS2022 client embedded xray: %v", err)
	}

	var conn net.Conn
	deadline := time.Now().Add(3 * time.Second)
	for {
		conn, err = net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", clientEntryPort), 500*time.Millisecond)
		if err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("dial client dokodemo entry: %v", err)
		}
		time.Sleep(25 * time.Millisecond)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))

	payload := []byte("hello-ss2022-round2-preview-credential-echo-payload-0123456789")
	if _, err := conn.Write(payload); err != nil {
		t.Fatalf("write payload through SS2022 tunnel: %v", err)
	}
	got := make([]byte, len(payload))
	if _, err := io.ReadFull(conn, got); err != nil {
		t.Fatalf("read echoed payload through SS2022 tunnel: %v", err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatalf("SS2022 echo mismatch: got %q, want %q", got, payload)
	}
}
