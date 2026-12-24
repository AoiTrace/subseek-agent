package forward

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
)

const (
	// UOAVersion is the wire version byte for Subseek UDP Origin Address frames.
	UOAVersion uint8 = 0x01
	// UOAFamilyIPv4 indicates a 4-byte IPv4 client address.
	UOAFamilyIPv4 uint8 = 0x04
	// UOAFamilyIPv6 indicates a 16-byte IPv6 client address.
	UOAFamilyIPv6 uint8 = 0x06

	uoaHeaderLenV4 = 4 + 1 + 1 + 4 + 2  // 12 bytes
	uoaHeaderLenV6 = 4 + 1 + 1 + 16 + 2 // 24 bytes
)

// UOAMagic is the 4-byte header prefix "SSUO" (0x53 0x53 0x55 0x4F).
var UOAMagic = [4]byte{0x53, 0x53, 0x55, 0x4F}

// EncodeUOAHeader encodes the client IP:Port into a Subseek UOA header frame.
func EncodeUOAHeader(ap netip.AddrPort) ([]byte, error) {
	if !ap.IsValid() {
		return nil, errors.New("invalid UOA addr:port")
	}
	addr := ap.Addr().Unmap()
	if addr.Is4() {
		hdr := make([]byte, uoaHeaderLenV4)
		copy(hdr[0:4], UOAMagic[:])
		hdr[4] = UOAVersion
		hdr[5] = UOAFamilyIPv4
		a4 := addr.As4()
		copy(hdr[6:10], a4[:])
		binary.BigEndian.PutUint16(hdr[10:12], ap.Port())
		return hdr, nil
	}
	hdr := make([]byte, uoaHeaderLenV6)
	copy(hdr[0:4], UOAMagic[:])
	hdr[4] = UOAVersion
	hdr[5] = UOAFamilyIPv6
	a16 := addr.As16()
	copy(hdr[6:22], a16[:])
	binary.BigEndian.PutUint16(hdr[22:24], ap.Port())
	return hdr, nil
}

// WrapUOA prepends a UOA header carrying client addr:port to payload.
func WrapUOA(ap netip.AddrPort, payload []byte) ([]byte, error) {
	hdr, err := EncodeUOAHeader(ap)
	if err != nil {
		return nil, err
	}
	out := make([]byte, len(hdr)+len(payload))
	copy(out, hdr)
	copy(out[len(hdr):], payload)
	return out, nil
}

// HasUOAPrefix reports whether pkt starts with the "SSUO" magic and version 0x01.
func HasUOAPrefix(pkt []byte) bool {
	return len(pkt) >= 6 && bytes.Equal(pkt[0:4], UOAMagic[:]) && pkt[4] == UOAVersion
}

// UnwrapUOA parses and strips a UOA header if present.
// When pkt does not start with the UOA prefix, ok is false and payload is pkt unchanged.
func UnwrapUOA(pkt []byte) (ap netip.AddrPort, payload []byte, ok bool, err error) {
	if !HasUOAPrefix(pkt) {
		return netip.AddrPort{}, pkt, false, nil
	}
	switch pkt[5] {
	case UOAFamilyIPv4:
		if len(pkt) < uoaHeaderLenV4 {
			return netip.AddrPort{}, nil, false, errors.New("truncated UOA IPv4 frame")
		}
		var a4 [4]byte
		copy(a4[:], pkt[6:10])
		port := binary.BigEndian.Uint16(pkt[10:12])
		return netip.AddrPortFrom(netip.AddrFrom4(a4), port), pkt[uoaHeaderLenV4:], true, nil
	case UOAFamilyIPv6:
		if len(pkt) < uoaHeaderLenV6 {
			return netip.AddrPort{}, nil, false, errors.New("truncated UOA IPv6 frame")
		}
		var a16 [16]byte
		copy(a16[:], pkt[6:22])
		port := binary.BigEndian.Uint16(pkt[22:24])
		return netip.AddrPortFrom(netip.AddrFrom16(a16), port), pkt[uoaHeaderLenV6:], true, nil
	default:
		return netip.AddrPort{}, nil, false, fmt.Errorf("unsupported UOA family 0x%02x", pkt[5])
	}
}
