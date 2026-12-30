package nsdp

import (
	"context"
	"net"
	"syscall"
	"testing"
)

func TestControlFunc_SharesOnlyAFixedPort(t *testing.T) {
	for _, anyPort := range []bool{false, true} {
		lc := net.ListenConfig{Control: controlFunc("", anyPort)}
		conn, err := lc.ListenPacket(context.Background(), "udp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		raw, err := conn.(*net.UDPConn).SyscallConn()
		if err != nil {
			t.Fatal(err)
		}
		var reuse int
		var optErr error
		if err := raw.Control(func(fd uintptr) {
			reuse, optErr = syscall.GetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_REUSEADDR)
		}); err != nil || optErr != nil {
			t.Fatal(err, optErr)
		}
		if shares := reuse != 0; shares == anyPort {
			t.Errorf("anyPort %t: SO_REUSEADDR set = %t", anyPort, shares)
		}
		_ = conn.Close()
	}
}
