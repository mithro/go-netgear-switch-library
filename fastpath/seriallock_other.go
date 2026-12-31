//go:build !(linux || darwin || freebsd || openbsd)

package fastpath

// lockPort does nothing: Windows lets one program at a time open a serial port.
func lockPort(string) (release func(), err error) { return func() {}, nil }
