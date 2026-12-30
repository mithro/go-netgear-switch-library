package nsdp

import (
	"errors"
	"syscall"
)

// wsaEADDRINUSE is what Windows returns. syscall.EADDRINUSE is a number that Go
// made up there.
const wsaEADDRINUSE = syscall.Errno(10048)

// portInUse reports whether a bind failed because another socket has the port.
func portInUse(err error) bool { return errors.Is(err, wsaEADDRINUSE) }
