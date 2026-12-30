//go:build !linux

package nsdp

import "syscall"

// controlFunc sets nothing: SO_BINDTODEVICE is Linux only. SO_REUSEADDR is left
// off here too, as two programs that both set it could hold the port at once,
// and either could lose its replies.
func controlFunc(_ string) func(string, string, syscall.RawConn) error {
	return nil
}
