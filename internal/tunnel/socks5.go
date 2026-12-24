package tunnel

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"sync"
	"time"
)

// serveSOCKS5Stream runs a lightweight RFC 1928 no-auth SOCKS5 CONNECT handler
// over a bidirectional reader/writer pair (used by lite_landing exit mode when
// no local_socks5_addr is provided).
func serveSOCKS5Stream(ctx context.Context, r io.Reader, w io.Writer, allowlist []string) error {
	var hdr [2]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return err
	}
	if hdr[0] != 0x05 {
		return fmt.Errorf("socks5: unsupported version %d", hdr[0])
	}
	methods := make([]byte, int(hdr[1]))
	if _, err := io.ReadFull(r, methods); err != nil {
		return err
	}
	hasNoAuth := false
	for _, m := range methods {
		if m == 0x00 {
			hasNoAuth = true
			break
		}
	}
	if !hasNoAuth {
		_, _ = w.Write([]byte{0x05, 0xFF})
		return errors.New("socks5: no-auth method not offered")
	}
	if _, err := w.Write([]byte{0x05, 0x00}); err != nil {
		return err
	}

	var req [4]byte
	if _, err := io.ReadFull(r, req[:]); err != nil {
		return err
	}
	if req[0] != 0x05 || req[1] != 0x01 { // only CONNECT supported
		_, _ = w.Write([]byte{0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return fmt.Errorf("socks5: unsupported command %d", req[1])
	}

	var host string
	switch req[3] {
	case 0x01: // IPv4
		var b [4]byte
		if _, err := io.ReadFull(r, b[:]); err != nil {
			return err
		}
		host = net.IP(b[:]).String()
	case 0x03: // Domain
		var dlen [1]byte
		if _, err := io.ReadFull(r, dlen[:]); err != nil {
			return err
		}
		db := make([]byte, int(dlen[0]))
		if _, err := io.ReadFull(r, db); err != nil {
			return err
		}
		host = string(db)
	case 0x04: // IPv6
		var b [16]byte
		if _, err := io.ReadFull(r, b[:]); err != nil {
			return err
		}
		host = net.IP(b[:]).String()
	default:
		_, _ = w.Write([]byte{0x05, 0x08, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return fmt.Errorf("socks5: unsupported atyp %d", req[3])
	}

	var portBuf [2]byte
	if _, err := io.ReadFull(r, portBuf[:]); err != nil {
		return err
	}
	port := int(binary.BigEndian.Uint16(portBuf[:]))
	target := net.JoinHostPort(host, strconv.Itoa(port))

	if len(allowlist) > 0 && !isTargetAllowed(target, allowlist) {
		_, _ = w.Write([]byte{0x05, 0x02, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return fmt.Errorf("socks5: target %q blocked by allowlist", target)
	}

	dialer := net.Dialer{Timeout: 10 * time.Second}
	up, err := dialer.DialContext(ctx, "tcp", target)
	if err != nil {
		_, _ = w.Write([]byte{0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return err
	}
	defer up.Close()

	if _, err := w.Write([]byte{0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0}); err != nil {
		return err
	}

	stopWatch := context.AfterFunc(ctx, func() { _ = up.Close() })
	defer stopWatch()

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		_, _ = io.Copy(up, r)
		if cw, ok := up.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		}
	}()
	go func() {
		defer wg.Done()
		_, _ = io.Copy(w, up)
	}()
	wg.Wait()
	return nil
}
