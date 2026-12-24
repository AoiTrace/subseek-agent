package forward

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
)

const (
	// TOAKindExperimental is the standard Linux/LVS experimental TCP Option Address kind.
	TOAKindExperimental uint8 = 254
	// TOAKindLegacy is the legacy TCP Option Address kind (commonly used by Aliyun/Tencent).
	TOAKindLegacy uint8 = 200

	toaOptionLenV4 = 8  // kind(1) + len(1) + port(2) + ipv4(4)
	toaOptionLenV6 = 20 // kind(1) + len(1) + port(2) + ipv6(16)
)

// EncodeTOAOption encodes a client IP:Port into a TCP Option Address TLV slice.
// kind must be TOAKindExperimental (254) or TOAKindLegacy (200).
func EncodeTOAOption(kind uint8, ap netip.AddrPort) ([]byte, error) {
	if kind != TOAKindExperimental && kind != TOAKindLegacy {
		return nil, fmt.Errorf("unsupported TOA option kind %d (want 254 or 200)", kind)
	}
	if !ap.IsValid() {
		return nil, errors.New("invalid TOA addr:port")
	}
	addr := ap.Addr().Unmap()
	if addr.Is4() {
		buf := make([]byte, toaOptionLenV4)
		buf[0] = kind
		buf[1] = toaOptionLenV4
		binary.BigEndian.PutUint16(buf[2:4], ap.Port())
		a4 := addr.As4()
		copy(buf[4:8], a4[:])
		return buf, nil
	}
	buf := make([]byte, toaOptionLenV6)
	buf[0] = kind
	buf[1] = toaOptionLenV6
	binary.BigEndian.PutUint16(buf[2:4], ap.Port())
	a16 := addr.As16()
	copy(buf[4:20], a16[:])
	return buf, nil
}

// DecodeTOAOption decodes a single TOA TLV option (kind 254 or 200).
func DecodeTOAOption(opt []byte) (kind uint8, ap netip.AddrPort, err error) {
	if len(opt) < 2 {
		return 0, netip.AddrPort{}, errors.New("TOA option too short")
	}
	kind = opt[0]
	if kind != TOAKindExperimental && kind != TOAKindLegacy {
		return 0, netip.AddrPort{}, fmt.Errorf("unexpected TOA option kind %d", kind)
	}
	optLen := int(opt[1])
	if optLen != len(opt) {
		return 0, netip.AddrPort{}, fmt.Errorf("TOA option length mismatch: header=%d actual=%d", optLen, len(opt))
	}
	port := binary.BigEndian.Uint16(opt[2:4])
	switch optLen {
	case toaOptionLenV4:
		var a4 [4]byte
		copy(a4[:], opt[4:8])
		return kind, netip.AddrPortFrom(netip.AddrFrom4(a4), port), nil
	case toaOptionLenV6:
		var a16 [16]byte
		copy(a16[:], opt[4:20])
		return kind, netip.AddrPortFrom(netip.AddrFrom16(a16), port), nil
	default:
		return 0, netip.AddrPort{}, fmt.Errorf("invalid TOA option length %d", optLen)
	}
}

// FindTOAOption scans raw TCP header options for the first TOA option (kind 254 or 200).
func FindTOAOption(tcpOptions []byte) (kind uint8, ap netip.AddrPort, ok bool, err error) {
	for i := 0; i < len(tcpOptions); {
		k := tcpOptions[i]
		if k == 0 { // End of Option List
			return 0, netip.AddrPort{}, false, nil
		}
		if k == 1 { // No-Operation padding
			i++
			continue
		}
		if i+1 >= len(tcpOptions) {
			return 0, netip.AddrPort{}, false, errors.New("truncated TCP option length")
		}
		optLen := int(tcpOptions[i+1])
		if optLen < 2 || i+optLen > len(tcpOptions) {
			return 0, netip.AddrPort{}, false, fmt.Errorf("invalid TCP option length %d at offset %d", optLen, i)
		}
		if k == TOAKindExperimental || k == TOAKindLegacy {
			dk, dap, derr := DecodeTOAOption(tcpOptions[i : i+optLen])
			if derr != nil {
				return 0, netip.AddrPort{}, false, derr
			}
			return dk, dap, true, nil
		}
		i += optLen
	}
	return 0, netip.AddrPort{}, false, nil
}

// resolveRealIPMode determines the active real IP propagation mode, falling back
// gracefully from "toa" to "proxy_v2" when IP_TRANSPARENT is unavailable.
func resolveRealIPMode(requested string, probeFn func() (bool, error)) (effective string, note string) {
	if requested != "toa" {
		return requested, ""
	}
	if probeFn == nil {
		probeFn = ProbeTransparentSupport
	}
	ok, err := probeFn()
	if ok && err == nil {
		return "toa", "IP_TRANSPARENT available"
	}
	if err != nil {
		return "proxy_v2", fmt.Sprintf("toa unavailable (%v), fell back to proxy_v2", err)
	}
	return "proxy_v2", "toa unavailable (missing CAP_NET_ADMIN/IP_TRANSPARENT), fell back to proxy_v2"
}
