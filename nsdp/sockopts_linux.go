//go:build linux

package nsdp

import "syscall"

// controlFunc returns a net.ListenConfig.Control callback that binds the socket
// to iface, if one is named, as far as possible.
//
// SO_BINDTODEVICE needs CAP_NET_RAW/root, so its error is deliberately
// swallowed here (mirroring Python's `with contextlib.suppress(OSError)`)
// rather than surfaced: an unprivileged caller still attempts the query
// (succeeding on a directly-attached segment) rather than failing outright.
//
// SO_REUSEADDR is never set. With it Linux lets several sockets have the port,
// and gives a reply to one of them, not always the one that asked.
func controlFunc(iface string) func(string, string, syscall.RawConn) error {
	return func(_, _ string, c syscall.RawConn) error {
		return c.Control(func(fd uintptr) {
			if iface != "" {
				_ = syscall.SetsockoptString(int(fd), syscall.SOL_SOCKET, syscall.SO_BINDTODEVICE, iface)
			}
		})
	}
}
