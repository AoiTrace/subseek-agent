//go:build !linux

package forward

import (
	"errors"
	"syscall"
)

var errTransparentUnsupported = errors.New("IP_TRANSPARENT is only supported on linux")

// ProbeTransparentSupport always returns false on non-Linux platforms.
func ProbeTransparentSupport() (bool, error) {
	return false, errTransparentUnsupported
}

// SetSocketTransparent is unsupported on non-Linux platforms.
func SetSocketTransparent(uintptr, bool) error {
	return errTransparentUnsupported
}

// ControlTransparent returns a Control callback reporting lack of platform support.
func ControlTransparent(bool) func(network, address string, c syscall.RawConn) error {
	return func(string, string, syscall.RawConn) error {
		return errTransparentUnsupported
	}
}
