package nsdp

import "syscall"

// controlFunc is sockopts_other.go's, with the type Windows has for a socket.
// Windows has no SO_BINDTODEVICE, so iface is unused.
func controlFunc(_ string) func(string, string, syscall.RawConn) error {
	return func(_, _ string, c syscall.RawConn) error {
		var reuseErr error
		ctrlErr := c.Control(func(fd uintptr) {
			reuseErr = syscall.SetsockoptInt(syscall.Handle(fd), syscall.SOL_SOCKET, syscall.SO_REUSEADDR, 1)
		})
		if ctrlErr != nil {
			return ctrlErr
		}
		return reuseErr
	}
}
