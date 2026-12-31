package fastpath

import "golang.org/x/sys/unix"

// isExclusive reports whether a program has the terminal fd for itself (TIOCEXCL). A file
// that is none, or a kernel before 3.8, does not say, which counts as no.
var isExclusive = func(fd int) bool {
	yes, err := unix.IoctlGetInt(fd, unix.TIOCGEXCL)
	return err == nil && yes != 0
}
