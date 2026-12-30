//go:build !linux && !windows

package nsdp

import "syscall"

// controlFunc returns a net.Dialer.Control callback applying dossier §5.4's
// SO_REUSEADDR for a fixed port, but not for one the system chooses (anyPort;
// see sockopts_linux.go). SO_BINDTODEVICE is explicitly Linux-only
// (dossier §5.3, and this file's build tag) so other systems skip it
// entirely; iface is accepted only for signature parity with the linux
// variant (sockopts_linux.go) and is otherwise unused here.
func controlFunc(iface string, anyPort bool) func(string, string, syscall.RawConn) error {
	_ = iface
	return func(_, _ string, c syscall.RawConn) error {
		var reuseErr error
		ctrlErr := c.Control(func(fd uintptr) {
			if !anyPort {
				reuseErr = syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_REUSEADDR, 1)
			}
		})
		if ctrlErr != nil {
			return ctrlErr
		}
		return reuseErr
	}
}
