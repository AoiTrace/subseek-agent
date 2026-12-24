package forward

import (
	"bufio"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"time"
)

const (
	// MaxProxyV1HeaderLen is the maximum PROXY Protocol v1 header length per HAProxy spec.
	MaxProxyV1HeaderLen = 108
	// MaxProxyV2PayloadLen caps PROXY Protocol v2 variable payload bytes to guard against abuse.
	MaxProxyV2PayloadLen = 512
	// DefaultProxyHeaderTimeout bounds how long we wait for an upstream PROXY Protocol header.
	DefaultProxyHeaderTimeout = 3 * time.Second
)

var proxyV2Sig = []byte{0x0D, 0x0A, 0x0D, 0x0A, 0x00, 0x0D, 0x0A, 0x51, 0x55, 0x49, 0x54, 0x0A}

// EncodeProxyProtocolV1 builds a PROXY Protocol v1 header line for TCP connections.
func EncodeProxyProtocolV1(src, dst net.Addr) ([]byte, error) {
	st, ok1 := src.(*net.TCPAddr)
	dt, ok2 := dst.(*net.TCPAddr)
	if !ok1 || !ok2 {
		return []byte("PROXY UNKNOWN\r\n"), nil
	}
	if s4, d4 := st.IP.To4(), dt.IP.To4(); s4 != nil && d4 != nil {
		return []byte(fmt.Sprintf("PROXY TCP4 %s %s %d %d\r\n", s4.String(), d4.String(), st.Port, dt.Port)), nil
	}
	return []byte(fmt.Sprintf("PROXY TCP6 %s %s %d %d\r\n", st.IP.To16().String(), dt.IP.To16().String(), st.Port, dt.Port)), nil
}

// EncodeProxyProtocolV2 builds a binary PROXY Protocol v2 header for TCP connections.
func EncodeProxyProtocolV2(src, dst net.Addr) ([]byte, error) {
	st, ok1 := src.(*net.TCPAddr)
	dt, ok2 := dst.(*net.TCPAddr)
	if !ok1 || !ok2 {
		hdr := make([]byte, 16)
		copy(hdr[:12], proxyV2Sig)
		hdr[12] = 0x20 // version 2, LOCAL
		hdr[13] = 0x00 // UNSPEC
		return hdr, nil
	}
	if s4, d4 := st.IP.To4(), dt.IP.To4(); s4 != nil && d4 != nil {
		hdr := make([]byte, 16+12)
		copy(hdr[:12], proxyV2Sig)
		hdr[12] = 0x21 // version 2, PROXY
		hdr[13] = 0x11 // AF_INET, STREAM (TCP)
		binary.BigEndian.PutUint16(hdr[14:16], 12)
		copy(hdr[16:20], s4)
		copy(hdr[20:24], d4)
		binary.BigEndian.PutUint16(hdr[24:26], uint16(st.Port))
		binary.BigEndian.PutUint16(hdr[26:28], uint16(dt.Port))
		return hdr, nil
	}
	s16, d16 := st.IP.To16(), dt.IP.To16()
	hdr := make([]byte, 16+36)
	copy(hdr[:12], proxyV2Sig)
	hdr[12] = 0x21 // version 2, PROXY
	hdr[13] = 0x21 // AF_INET6, STREAM (TCP)
	binary.BigEndian.PutUint16(hdr[14:16], 36)
	copy(hdr[16:32], s16)
	copy(hdr[32:48], d16)
	binary.BigEndian.PutUint16(hdr[48:50], uint16(st.Port))
	binary.BigEndian.PutUint16(hdr[50:52], uint16(dt.Port))
	return hdr, nil
}

// ParseProxyHeader detects and parses an optional PROXY Protocol v1 or v2 header
// at the beginning of br. Non-PROXY payloads leave br intact (matched=false, err=nil).
// Malformed headers that begin with a PROXY v1/v2 signature return an error.
func ParseProxyHeader(br *bufio.Reader) (src, dst *net.TCPAddr, matched bool, err error) {
	first, err := br.Peek(1)
	if err != nil {
		return nil, nil, false, err
	}
	switch first[0] {
	case 'P':
		return parseProxyV1(br)
	case proxyV2Sig[0]:
		return parseProxyV2(br)
	default:
		return nil, nil, false, nil
	}
}

func parseProxyV1(br *bufio.Reader) (src, dst *net.TCPAddr, matched bool, err error) {
	prefix := "PROXY "
	for i := 1; i <= len(prefix); i++ {
		peek, perr := br.Peek(i)
		if perr != nil {
			if errors.Is(perr, io.EOF) {
				return nil, nil, false, nil
			}
			return nil, nil, false, perr
		}
		if peek[i-1] != prefix[i-1] {
			return nil, nil, false, nil
		}
	}

	line := make([]byte, 0, MaxProxyV1HeaderLen)
	for len(line) < MaxProxyV1HeaderLen {
		b, rerr := br.ReadByte()
		if rerr != nil {
			return nil, nil, true, fmt.Errorf("read proxy v1 header: %w", rerr)
		}
		line = append(line, b)
		if b == '\n' {
			break
		}
	}
	if len(line) < 2 || line[len(line)-2] != '\r' || line[len(line)-1] != '\n' {
		return nil, nil, true, errors.New("proxy v1 header exceeds limit or missing CRLF")
	}

	fields := strings.Split(strings.TrimSuffix(string(line), "\r\n"), " ")
	if len(fields) < 2 || fields[0] != "PROXY" {
		return nil, nil, true, errors.New("malformed proxy v1 header")
	}
	if fields[1] == "UNKNOWN" {
		return nil, nil, true, nil
	}
	if len(fields) != 6 {
		return nil, nil, true, fmt.Errorf("invalid proxy v1 field count: %d", len(fields))
	}
	family := fields[1]
	if family != "TCP4" && family != "TCP6" {
		return nil, nil, true, fmt.Errorf("unsupported proxy v1 protocol %q", family)
	}
	srcIP := net.ParseIP(fields[2])
	dstIP := net.ParseIP(fields[3])
	if srcIP == nil || dstIP == nil {
		return nil, nil, true, errors.New("invalid IP in proxy v1 header")
	}
	if family == "TCP4" && (srcIP.To4() == nil || dstIP.To4() == nil) {
		return nil, nil, true, errors.New("expected IPv4 addresses for TCP4 proxy v1 header")
	}
	if family == "TCP6" && (srcIP.To4() != nil || dstIP.To4() != nil) {
		return nil, nil, true, errors.New("expected IPv6 addresses for TCP6 proxy v1 header")
	}
	srcPort, err1 := parseValidPort(fields[4])
	dstPort, err2 := parseValidPort(fields[5])
	if err1 != nil || err2 != nil {
		return nil, nil, true, errors.New("invalid port in proxy v1 header")
	}
	return &net.TCPAddr{IP: srcIP, Port: srcPort}, &net.TCPAddr{IP: dstIP, Port: dstPort}, true, nil
}

func parseProxyV2(br *bufio.Reader) (src, dst *net.TCPAddr, matched bool, err error) {
	for i := 1; i <= len(proxyV2Sig); i++ {
		peek, perr := br.Peek(i)
		if perr != nil {
			if errors.Is(perr, io.EOF) {
				return nil, nil, false, nil
			}
			return nil, nil, false, perr
		}
		if peek[i-1] != proxyV2Sig[i-1] {
			return nil, nil, false, nil
		}
	}

	var hdr [16]byte
	if _, rerr := io.ReadFull(br, hdr[:]); rerr != nil {
		return nil, nil, true, fmt.Errorf("read proxy v2 header: %w", rerr)
	}
	ver := hdr[12] & 0xF0
	cmd := hdr[12] & 0x0F
	if ver != 0x20 {
		return nil, nil, true, fmt.Errorf("unsupported proxy v2 version nibble 0x%x", ver)
	}
	if cmd != 0x00 && cmd != 0x01 {
		return nil, nil, true, fmt.Errorf("unsupported proxy v2 command 0x%x", cmd)
	}
	payloadLen := int(binary.BigEndian.Uint16(hdr[14:16]))
	if payloadLen > MaxProxyV2PayloadLen {
		return nil, nil, true, fmt.Errorf("proxy v2 payload length %d exceeds limit %d", payloadLen, MaxProxyV2PayloadLen)
	}
	payload := make([]byte, payloadLen)
	if payloadLen > 0 {
		if _, rerr := io.ReadFull(br, payload); rerr != nil {
			return nil, nil, true, fmt.Errorf("read proxy v2 payload: %w", rerr)
		}
	}
	if cmd == 0x00 { // LOCAL health check
		return nil, nil, true, nil
	}

	famProto := hdr[13]
	switch famProto {
	case 0x11: // AF_INET, STREAM (TCP)
		if len(payload) < 12 {
			return nil, nil, true, errors.New("truncated proxy v2 IPv4 payload")
		}
		srcIP := make(net.IP, 4)
		dstIP := make(net.IP, 4)
		copy(srcIP, payload[0:4])
		copy(dstIP, payload[4:8])
		srcPort := int(binary.BigEndian.Uint16(payload[8:10]))
		dstPort := int(binary.BigEndian.Uint16(payload[10:12]))
		return &net.TCPAddr{IP: srcIP, Port: srcPort}, &net.TCPAddr{IP: dstIP, Port: dstPort}, true, nil
	case 0x21: // AF_INET6, STREAM (TCP)
		if len(payload) < 36 {
			return nil, nil, true, errors.New("truncated proxy v2 IPv6 payload")
		}
		srcIP := make(net.IP, 16)
		dstIP := make(net.IP, 16)
		copy(srcIP, payload[0:16])
		copy(dstIP, payload[16:32])
		srcPort := int(binary.BigEndian.Uint16(payload[32:34]))
		dstPort := int(binary.BigEndian.Uint16(payload[34:36]))
		return &net.TCPAddr{IP: srcIP, Port: srcPort}, &net.TCPAddr{IP: dstIP, Port: dstPort}, true, nil
	case 0x00: // UNSPEC
		return nil, nil, true, nil
	default:
		return nil, nil, true, fmt.Errorf("unsupported proxy v2 family/proto 0x%02x", famProto)
	}
}

func parseValidPort(s string) (int, error) {
	p, err := strconv.Atoi(s)
	if err != nil || p < 0 || p > 65535 {
		return 0, fmt.Errorf("invalid port %q", s)
	}
	return p, nil
}

// bufferedConn wraps a net.Conn so bytes already peeked into br are drained first.
type bufferedConn struct {
	net.Conn
	br *bufio.Reader
}

func (c *bufferedConn) Read(p []byte) (int, error) {
	return c.br.Read(p)
}

func (c *bufferedConn) CloseWrite() error {
	if cw, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return nil
}

// readUpstreamProxyHeader peeks an optional PROXY v1/v2 header with a bounded deadline.
func readUpstreamProxyHeader(conn net.Conn, timeout time.Duration) (net.Conn, *net.TCPAddr, *net.TCPAddr, bool, error) {
	if timeout <= 0 {
		timeout = DefaultProxyHeaderTimeout
	}
	if err := conn.SetReadDeadline(time.Now().Add(timeout)); err != nil {
		return conn, nil, nil, false, err
	}
	br := bufio.NewReaderSize(conn, MaxProxyV1HeaderLen+MaxProxyV2PayloadLen+16)
	src, dst, matched, err := ParseProxyHeader(br)
	_ = conn.SetReadDeadline(time.Time{})
	if err != nil {
		return conn, nil, nil, matched, err
	}
	if br.Buffered() > 0 {
		return &bufferedConn{Conn: conn, br: br}, src, dst, matched, nil
	}
	return conn, src, dst, matched, nil
}
