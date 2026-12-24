package tunnel

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strings"
	"sync"
	"time"
)

const (
	frameHeaderLen = 9
	maxFrameLen    = 1 << 20 // 1 MiB cap per frame to keep memory bounded on 128MB hosts

	frameAuth    uint8 = 0x01
	frameAuthOK  uint8 = 0x02
	frameAuthErr uint8 = 0x03
	framePing    uint8 = 0x04
	framePong    uint8 = 0x05

	frameOpen    uint8 = 0x10
	frameOpenOK  uint8 = 0x11
	frameOpenErr uint8 = 0x12
	frameData    uint8 = 0x13
	frameClose   uint8 = 0x14

	protoTCP uint8 = 0x01
	protoUDP uint8 = 0x02

	authTimeout       = 5 * time.Second
	openTimeout       = 10 * time.Second
	pingInterval      = 15 * time.Second
	sessionReadTimout = 45 * time.Second
	streamQueueCap    = 64
)

type muxFrame struct {
	ftype    uint8
	streamID uint32
	payload  []byte
}

type muxConn struct {
	conn    net.Conn
	writeMu sync.Mutex
}

func newMuxConn(c net.Conn) *muxConn {
	return &muxConn{conn: c}
}

func (m *muxConn) writeFrame(ftype uint8, streamID uint32, payload []byte) error {
	if len(payload) > maxFrameLen {
		return fmt.Errorf("frame payload %d exceeds limit %d", len(payload), maxFrameLen)
	}
	var hdr [frameHeaderLen]byte
	hdr[0] = ftype
	binary.BigEndian.PutUint32(hdr[1:5], streamID)
	binary.BigEndian.PutUint32(hdr[5:9], uint32(len(payload)))

	m.writeMu.Lock()
	defer m.writeMu.Unlock()
	_ = m.conn.SetWriteDeadline(time.Now().Add(15 * time.Second))
	if _, err := m.conn.Write(hdr[:]); err != nil {
		return err
	}
	if len(payload) > 0 {
		if _, err := m.conn.Write(payload); err != nil {
			return err
		}
	}
	return nil
}

func readFrame(r io.Reader) (muxFrame, error) {
	var hdr [frameHeaderLen]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return muxFrame{}, err
	}
	length := binary.BigEndian.Uint32(hdr[5:9])
	if length > maxFrameLen {
		return muxFrame{}, fmt.Errorf("incoming frame length %d exceeds limit %d", length, maxFrameLen)
	}
	var payload []byte
	if length > 0 {
		payload = make([]byte, length)
		if _, err := io.ReadFull(r, payload); err != nil {
			return muxFrame{}, err
		}
	}
	return muxFrame{
		ftype:    hdr[0],
		streamID: binary.BigEndian.Uint32(hdr[1:5]),
		payload:  payload,
	}, nil
}

func encodeAuthPayload(tunnelID, token string) []byte {
	tidBytes := []byte(tunnelID)
	tokBytes := []byte(token)
	buf := make([]byte, 2+len(tidBytes)+len(tokBytes))
	binary.BigEndian.PutUint16(buf[0:2], uint16(len(tidBytes)))
	copy(buf[2:], tidBytes)
	copy(buf[2+len(tidBytes):], tokBytes)
	return buf
}

func decodeAuthPayload(payload []byte) (tunnelID, token string, err error) {
	if len(payload) < 2 {
		return "", "", errors.New("auth payload too short")
	}
	tidLen := int(binary.BigEndian.Uint16(payload[0:2]))
	if 2+tidLen > len(payload) {
		return "", "", errors.New("truncated tunnel_id in auth payload")
	}
	tunnelID = string(payload[2 : 2+tidLen])
	token = string(payload[2+tidLen:])
	return tunnelID, token, nil
}

func encodeOpenPayload(proto uint8, target string) []byte {
	tb := []byte(target)
	buf := make([]byte, 3+len(tb))
	buf[0] = proto
	binary.BigEndian.PutUint16(buf[1:3], uint16(len(tb)))
	copy(buf[3:], tb)
	return buf
}

func decodeOpenPayload(payload []byte) (proto uint8, target string, err error) {
	if len(payload) < 3 {
		return 0, "", errors.New("open payload too short")
	}
	proto = payload[0]
	tlen := int(binary.BigEndian.Uint16(payload[1:3]))
	if 3+tlen != len(payload) {
		return 0, "", errors.New("invalid open payload target length")
	}
	target = string(payload[3:])
	if proto != protoTCP && proto != protoUDP {
		return 0, "", fmt.Errorf("unsupported tunnel stream proto %d", proto)
	}
	if target == "" {
		return 0, "", errors.New("empty tunnel target")
	}
	return proto, target, nil
}

func verifyTokenHash(rawToken, expectedHashHex string) bool {
	expectedHashHex = strings.TrimSpace(expectedHashHex)
	if len(expectedHashHex) != sha256.Size*2 || rawToken == "" {
		return false
	}
	want, err := hex.DecodeString(expectedHashHex)
	if err != nil || len(want) != sha256.Size {
		return false
	}
	got := sha256.Sum256([]byte(rawToken))
	return subtle.ConstantTimeCompare(got[:], want) == 1
}

// isTargetAllowed checks target against allowed_targets patterns:
// "*", exact "host:port", "host", "host:*", "*:port", or CIDR prefix.
func isTargetAllowed(target string, allowlist []string) bool {
	target = strings.TrimSpace(target)
	if target == "" {
		return false
	}
	tHost, tPort, err := net.SplitHostPort(target)
	if err != nil {
		tHost = target
		tPort = ""
	}
	tIP, ipErr := netip.ParseAddr(tHost)
	for _, raw := range allowlist {
		pat := strings.TrimSpace(raw)
		if pat == "" {
			continue
		}
		if pat == "*" {
			return true
		}
		if strings.EqualFold(pat, target) {
			return true
		}
		if strings.EqualFold(pat, tHost) {
			return true
		}
		if pHost, pPort, perr := net.SplitHostPort(pat); perr == nil {
			hostOK := pHost == "*" || strings.EqualFold(pHost, tHost)
			portOK := pPort == "*" || pPort == tPort
			if hostOK && portOK {
				return true
			}
			continue
		}
		if ipErr == nil {
			if pfx, cerr := netip.ParsePrefix(pat); cerr == nil && pfx.Contains(tIP.Unmap()) {
				return true
			}
		}
	}
	return false
}

func expandTunnelProtos(p string) []string {
	switch strings.ToLower(strings.TrimSpace(p)) {
	case "tcp":
		return []string{"tcp"}
	case "udp":
		return []string{"udp"}
	default:
		return []string{"tcp", "udp"}
	}
}
