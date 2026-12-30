//go:build !windows

package nsdp

import (
	"errors"
	"syscall"
)

// portInUse reports whether a bind failed because another socket has the port.
func portInUse(err error) bool { return errors.Is(err, syscall.EADDRINUSE) }
