//go:build linux

package forward

import "syscall"

// ipv6Transparent matches IPV6_TRANSPARENT (75) from Linux uapi/linux/in6.h,
// which Go's stdlib syscall package does not export.
const ipv6Transparent = 75

// ProbeTransparentSupport tests whether the current process has CAP_NET_ADMIN /
// permission to enable IP_TRANSPARENT on TCP sockets.
func ProbeTransparentSupport() (bool, error) {
	fd, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_STREAM|syscall.SOCK_CLOEXEC, 0)
	if err != nil {
		return false, err
	}
	defer syscall.Close(fd)
	if err := syscall.SetsockoptInt(fd, syscall.IPPROTO_IP, syscall.IP_TRANSPARENT, 1); err != nil {
		return false, err
	}
	return true, nil
}

// SetSocketTransparent enables IP_TRANSPARENT (IPv4) or IPV6_TRANSPARENT (IPv6).
func SetSocketTransparent(fd uintptr, isIPv6 bool) error {
	if isIPv6 {
		return syscall.SetsockoptInt(int(fd), syscall.IPPROTO_IPV6, ipv6Transparent, 1)
	}
	return syscall.SetsockoptInt(int(fd), syscall.IPPROTO_IP, syscall.IP_TRANSPARENT, 1)
}

// ControlTransparent returns a net.Dialer / net.ListenConfig Control callback
// that applies IP_TRANSPARENT / IPV6_TRANSPARENT to the underlying socket.
func ControlTransparent(isIPv6 bool) func(network, address string, c syscall.RawConn) error {
	return func(network, address string, c syscall.RawConn) error {
		var sockErr error
		if err := c.Control(func(fd uintptr) {
			sockErr = SetSocketTransparent(fd, isIPv6)
		}); err != nil {
			return err
		}
		return sockErr
	}
}
