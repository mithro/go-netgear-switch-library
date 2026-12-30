//go:build linux

package nsdp

import "syscall"

// controlFunc returns a net.Dialer.Control callback applying dossier
// §5.3/§5.4's socket options: SO_REUSEADDR for a fixed port (no suppression: a
// failure here propagates), and -- if iface is non-empty -- best-effort
// SO_BINDTODEVICE.
//
// anyPort says that the system chooses the port. SO_REUSEADDR would then let it
// choose one that another socket with the option already has, and the reply
// could go to that socket. Python sets it here too.
//
// SO_BINDTODEVICE needs CAP_NET_RAW/root, so its error is deliberately
// swallowed here (mirroring Python's `with contextlib.suppress(OSError)`)
// rather than surfaced: an unprivileged caller still attempts the query
// (succeeding on a directly-attached segment) rather than failing outright.
func controlFunc(iface string, anyPort bool) func(string, string, syscall.RawConn) error {
	return func(_, _ string, c syscall.RawConn) error {
		var reuseErr error
		ctrlErr := c.Control(func(fd uintptr) {
			if !anyPort {
				reuseErr = syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_REUSEADDR, 1)
			}
			if iface != "" {
				_ = syscall.SetsockoptString(int(fd), syscall.SOL_SOCKET, syscall.SO_BINDTODEVICE, iface)
			}
		})
		if ctrlErr != nil {
			return ctrlErr
		}
		return reuseErr
	}
}
