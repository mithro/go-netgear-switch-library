package nsdp

import "syscall"

// controlFunc sets nothing on Windows. With SO_REUSEADDR, two programs that
// both set it can hold the port at once, and either could lose its replies.
// Without it, the bind fails if another program holds the port on all
// addresses, which includes a second request from this library. Windows has no
// SO_BINDTODEVICE, so iface is unused.
func controlFunc(_ string, _ bool) func(string, string, syscall.RawConn) error {
	return nil
}
