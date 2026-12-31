//go:build linux || darwin || freebsd || openbsd

package fastpath

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
)

// serialLockDir is where minicom, picocom, cu and ser2net leave a file with their process
// id for each port they use.
var serialLockDir = "/var/lock"

// lockPort makes sure that no other program uses the port, before anything about it is
// changed, and keeps others away that ask for the same lock. Opening the port then keeps
// all others away but root (TIOCEXCL, by go.bug.st/serial). It leaves no file of its own
// in serialLockDir, which would stay behind if this program was killed.
func lockPort(device string) (release func(), err error) {
	name := device
	if target, err := filepath.EvalSymlinks(device); err == nil { // such as /dev/serial/by-id
		name = target
	}
	lock := filepath.Join(serialLockDir, "LCK.."+filepath.Base(name))
	if text, err := os.ReadFile(lock); err == nil {
		pid, err := strconv.Atoi(strings.Fields(string(text) + " ?")[0])
		if err != nil || pid <= 0 {
			return nil, fmt.Errorf("%w: %s says that another program has the port", ErrConsoleInUse, lock)
		}
		if err := syscall.Kill(pid, 0); err == nil || errors.Is(err, syscall.EPERM) {
			return nil, fmt.Errorf("%w: another program has the port, process %d by %s", ErrConsoleInUse, pid, lock)
		} // else it has ended
	}
	port, err := os.OpenFile(device, os.O_RDWR|syscall.O_NOCTTY|syscall.O_NONBLOCK, 0)
	if errors.Is(err, syscall.EBUSY) {
		return nil, fmt.Errorf("%w: another program has the port: %w", ErrConsoleInUse, err)
	}
	if err != nil {
		return nil, err
	}
	fail := func(err error) (func(), error) {
		_ = port.Close()
		return nil, err
	}
	raw, err := port.SyscallConn()
	if err != nil {
		return fail(err)
	}
	var locked error
	var exclusive bool
	if err := raw.Control(func(fd uintptr) {
		exclusive = isExclusive(int(fd))
		locked = syscall.Flock(int(fd), syscall.LOCK_EX|syscall.LOCK_NB)
	}); err != nil {
		return fail(err)
	}
	if exclusive { // which stops everybody but root from opening it
		return fail(fmt.Errorf("%w: another program has the port for itself", ErrConsoleInUse))
	}
	if errors.Is(locked, syscall.EWOULDBLOCK) {
		return fail(fmt.Errorf("%w: another program has locked the port", ErrConsoleInUse))
	}
	if locked != nil {
		return fail(fmt.Errorf("locking the port: %w", locked))
	}
	return func() { _ = port.Close() }, nil
}
