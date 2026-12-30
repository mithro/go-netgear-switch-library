package nsdp

import "syscall"

// controlFunc sets nothing on Windows. There SO_REUSEADDR would let this client
// take a port that another NSDP program already has, and either could then lose
// its replies. Without it the second one fails with a clear error, which also
// goes for two requests at once from this library. Windows has no
// SO_BINDTODEVICE, so iface is unused.
func controlFunc(_ string) func(string, string, syscall.RawConn) error {
	return nil
}
