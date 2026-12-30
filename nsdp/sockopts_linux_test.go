package nsdp

import (
	"context"
	"net"
	"syscall"
	"testing"
)

func TestControlFunc_NeverSharesThePort(t *testing.T) {
	lc := net.ListenConfig{Control: controlFunc("")}
	conn, err := lc.ListenPacket(context.Background(), "udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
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
	if reuse != 0 {
		t.Error("SO_REUSEADDR is set")
	}
}
