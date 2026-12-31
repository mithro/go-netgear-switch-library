package virtual

import (
	"errors"
	"fmt"
	"os"
	"syscall"
	"unsafe"
)

// openPTY makes a pseudo-terminal that stands in for a serial line. path is the end for a
// client. held keeps it open, so that the line outlives a client; close both.
func openPTY() (master, held *os.File, path string, err error) {
	// Non-blocking, so that closing it ends a read.
	fd, err := syscall.Open("/dev/ptmx", syscall.O_RDWR|syscall.O_NOCTTY|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, nil, "", fmt.Errorf("opening a pseudo-terminal: %w", err)
	}
	master = os.NewFile(uintptr(fd), "/dev/ptmx")
	var unlock, number int32
	for request, arg := range map[uintptr]*int32{syscall.TIOCSPTLCK: &unlock, syscall.TIOCGPTN: &number} {
		if _, _, errno := syscall.Syscall(syscall.SYS_IOCTL, uintptr(fd), request, uintptr(unsafe.Pointer(arg))); errno != 0 { //nolint:gosec // the ioctl takes a pointer
			_ = master.Close()
			return nil, nil, "", fmt.Errorf("opening a pseudo-terminal: %w", errno)
		}
	}
	path = fmt.Sprintf("/dev/pts/%d", number)
	held, err = os.OpenFile(path, os.O_RDWR|syscall.O_NOCTTY, 0)
	if err != nil {
		_ = master.Close()
		return nil, nil, "", err
	}
	// Raw, as a serial line is, or what the switch prints would come back as typed.
	var mode syscall.Termios
	if err := termios(held, syscall.TCGETS, &mode); err != nil {
		return nil, nil, "", errors.Join(err, master.Close(), held.Close())
	}
	mode.Iflag, mode.Oflag, mode.Lflag = 0, 0, 0
	if err := termios(held, syscall.TCSETS, &mode); err != nil {
		return nil, nil, "", errors.Join(err, master.Close(), held.Close())
	}
	return master, held, path, nil
}

func termios(f *os.File, request uintptr, mode *syscall.Termios) error {
	if _, _, errno := syscall.Syscall(syscall.SYS_IOCTL, f.Fd(), request, uintptr(unsafe.Pointer(mode))); errno != 0 { //nolint:gosec // the ioctl takes a pointer
		return fmt.Errorf("setting up a pseudo-terminal: %w", errno)
	}
	return nil
}
