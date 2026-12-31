package fastpath

import (
	"errors"
	"os"
	"path/filepath"
	"syscall"
	"testing"

	"golang.org/x/sys/unix"
)

// Root can open a port that another program has for itself, so the lock asks.
func TestPortOfAnotherProgramForRoot(t *testing.T) {
	line, err := os.OpenFile("/dev/ptmx", os.O_RDWR|syscall.O_NOCTTY, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = line.Close() }()
	fd := int(line.Fd())
	if isExclusive(fd) {
		t.Error("a new terminal is exclusive")
	}
	if err := unix.IoctlSetInt(fd, unix.TIOCEXCL, 0); err != nil {
		t.Fatal(err)
	}
	if !isExclusive(fd) {
		t.Error("TIOCEXCL is not seen")
	}

	was := isExclusive
	isExclusive = func(int) bool { return true }
	defer func() { isExclusive = was }()
	port := filepath.Join(t.TempDir(), "tty")
	if err := os.WriteFile(port, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := lockPort(port); !errors.Is(err, ErrConsoleInUse) {
		t.Errorf("lockPort = %v", err)
	}
}
