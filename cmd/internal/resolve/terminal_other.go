//go:build !windows

package resolve

import (
	"io/fs"
	"os"
)

// isTerminal reports whether f is a character device other than the null device. That
// takes a few more for a terminal, such as /dev/zero, but nobody has a password there.
func isTerminal(f *os.File) bool {
	info, err := f.Stat()
	if err != nil || info.Mode()&fs.ModeCharDevice == 0 {
		return false
	}
	null, err := os.Stat(os.DevNull)
	return err != nil || !os.SameFile(info, null)
}
