package resolve

import (
	"os"
	"syscall"
)

// isTerminal reports whether f is a console, which the null device is not.
func isTerminal(f *os.File) bool {
	var mode uint32
	return syscall.GetConsoleMode(syscall.Handle(f.Fd()), &mode) == nil
}
