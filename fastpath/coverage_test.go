package fastpath

// coverage_test.go: direct unit tests for small helpers and the serial
// transport's byte plumbing that the higher-level tests don't drive on every
// branch. Real assertions, not coverage theater.

import (
	"context"
	"errors"
	"io"
	"net"
	"os"
	"testing"
	"time"
)

func TestTelnetConn_WriteEscapesIAC(t *testing.T) {
	c1, c2 := net.Pipe()
	defer func() { _ = c1.Close() }()
	defer func() { _ = c2.Close() }()
	got := make(chan []byte, 1)
	go func() {
		buf, _ := io.ReadAll(c2)
		got <- buf
	}()
	tc := &telnetConn{conn: c1}
	// Data with a literal 0xFF must be doubled (IAC IAC) on the wire.
	n, err := tc.Write([]byte{tnIAC, 'a', tnIAC})
	if err != nil {
		t.Fatalf("Write: %v", err)
	}
	if n != 3 {
		t.Fatalf("Write returned n=%d, want 3 (caller byte count, not escaped)", n)
	}
	_ = c1.Close()
	wire := <-got
	// 0xFF 'a' 0xFF -> 0xFF 0xFF 'a' 0xFF 0xFF (each IAC doubled).
	want := []byte{tnIAC, tnIAC, 'a', tnIAC, tnIAC}
	if string(wire) != string(want) {
		t.Fatalf("wire bytes = % x, want % x", wire, want)
	}
}

func TestDefaultSleep_ZeroReturnsImmediately(t *testing.T) {
	if err := defaultSleep(context.Background(), 0); err != nil {
		t.Fatalf("defaultSleep(0): %v", err)
	}
	if err := defaultSleep(context.Background(), -time.Second); err != nil {
		t.Fatalf("defaultSleep(negative): %v", err)
	}
}

func TestDefaultSleep_PositiveDurationSleeps(t *testing.T) {
	start := time.Now()
	if err := defaultSleep(context.Background(), 2*time.Millisecond); err != nil {
		t.Fatalf("defaultSleep(2ms): %v", err)
	}
	if time.Since(start) < time.Millisecond {
		t.Fatalf("defaultSleep(2ms) returned too fast")
	}
}

func TestDefaultSleep_CancelledContext(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := defaultSleep(ctx, 0); err == nil {
		t.Fatalf("defaultSleep(0, cancelled): want ctx err, got nil")
	}
	if err := defaultSleep(ctx, time.Hour); err == nil {
		t.Fatalf("defaultSleep(1h, cancelled): want ctx err, got nil")
	}
}

func TestFormatPointerHelpers(t *testing.T) {
	if got := derefOrEmpty(nil); got != "" {
		t.Fatalf("derefOrEmpty(nil) = %q, want \"\"", got)
	}
	s := "hi"
	if got := derefOrEmpty(&s); got != "hi" {
		t.Fatalf("derefOrEmpty(&s) = %q, want \"hi\"", got)
	}
	if got := formatIntPtr(nil); got != "none" {
		t.Fatalf("formatIntPtr(nil) = %q, want \"none\"", got)
	}
	n := 42
	if got := formatIntPtr(&n); got != "42" {
		t.Fatalf("formatIntPtr(&42) = %q, want \"42\"", got)
	}
	if got := formatStrPtr(nil); got != "none" {
		t.Fatalf("formatStrPtr(nil) = %q, want \"none\"", got)
	}
	if got := formatStrPtr(&s); got != `"hi"` {
		t.Fatalf("formatStrPtr(&s) = %q, want quoted", got)
	}
	if got := formatIntList([]int{1, 2, 3}); got != "[1, 2, 3]" {
		t.Fatalf("formatIntList([1,2,3]) = %q", got)
	}
	if got := formatIntList(nil); got != "[]" {
		t.Fatalf("formatIntList(nil) = %q, want \"[]\"", got)
	}
}

func TestShellDriver_CancelledContextErrorPaths(t *testing.T) {
	tr := &fakeTransport{}
	d := NewShellDriver(tr, ShellDriverConfig{})
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := d.Setup(ctx); err == nil {
		t.Fatalf("Setup(cancelled): want ctx error, got nil")
	}
	if _, err := d.Run(ctx, "show version"); err == nil {
		t.Fatalf("Run(cancelled): want ctx error, got nil")
	}
	if _, err := d.RunSCPCopy(ctx, "copy scp://x y", "pw"); err == nil {
		t.Fatalf("RunSCPCopy(cancelled): want ctx error, got nil")
	}
	if _, err := d.RunWriteMemory(ctx, "write memory", false); err == nil {
		t.Fatalf("RunWriteMemory(cancelled): want ctx error, got nil")
	}
}

func TestShellDriver_RunNoPromptBeforeEOFErrors(t *testing.T) {
	// The transport returns text that never contains a prompt, then EOF: Run's
	// readUntil must surface an ErrCliTransport-wrapped error, not hang or
	// return the garbage as success.
	tr := &fakeTransport{responder: func(string) string { return "garbage without any prompt\n" }}
	d := NewShellDriver(tr, ShellDriverConfig{})
	if _, err := d.Run(context.Background(), "show version"); err == nil {
		t.Fatalf("Run with no prompt before EOF: want error, got nil")
	} else if !errors.Is(err, ErrCliTransport) {
		t.Fatalf("Run error = %v, want wrapping ErrCliTransport", err)
	}
}

func TestNewSSHTransport_DialErrorWrapsErrCliTransport(t *testing.T) {
	// Port 1 on loopback is (essentially always) closed: the dial fails,
	// exercising NewSSHTransport's connect + error-wrapping path.
	_, err := NewSSHTransport(SSHConfig{
		Host: "127.0.0.1", Port: 1, Username: "admin", Password: "x",
		Timeout: 500 * time.Millisecond,
	})
	if err == nil {
		t.Fatalf("NewSSHTransport to a closed port: want error, got nil")
	}
	if !errors.Is(err, ErrCliTransport) {
		t.Fatalf("NewSSHTransport error = %v, want wrapping ErrCliTransport", err)
	}
}

func TestNewTelnetTransport_DialErrorWrapsErrCliTransport(t *testing.T) {
	_, err := NewTelnetTransport(TelnetConfig{
		Host: "127.0.0.1", Port: 1, Username: "admin", Password: "x",
		Timeout: 500 * time.Millisecond,
	})
	if err == nil {
		t.Fatalf("NewTelnetTransport to a closed port: want error, got nil")
	}
	if !errors.Is(err, ErrCliTransport) {
		t.Fatalf("NewTelnetTransport error = %v, want wrapping ErrCliTransport", err)
	}
}

func TestNewSerialTransport_OpenErrorWrapsErrCliTransport(t *testing.T) {
	// A nonexistent device path makes serial.Open fail, exercising
	// NewSerialTransport's config/mode/open + error-wrapping path (the
	// real-device success path needs actual hardware, deferred to slice 11).
	_, err := NewSerialTransport(SerialConfig{
		Device:   "/dev/nonexistent-fastpath-cli-test-tty",
		Username: "admin",
		Password: "x",
	})
	if err == nil {
		t.Fatalf("NewSerialTransport on a bogus device: want error, got nil")
	}
	if !errors.Is(err, ErrCliTransport) {
		t.Fatalf("NewSerialTransport error = %v, want wrapping ErrCliTransport", err)
	}
}

func TestSerialTransport_WriteReadCloseViaFakePort(t *testing.T) {
	port := &fakeSerialPort{}
	tr := &serialTransport{port: port}

	n, err := tr.Write([]byte("show version\r\n"))
	if err != nil || n == 0 {
		t.Fatalf("serialTransport.Write: n=%d err=%v", n, err)
	}
	if len(port.writes) != 1 || port.writes[0] != "show version\r\n" {
		t.Fatalf("fake port did not receive the write: %v", port.writes)
	}

	// The fake's (0, nil) is a read that timed out.
	buf := make([]byte, 8)
	if rn, rerr := tr.Read(buf); rn != 0 || !errors.Is(rerr, os.ErrDeadlineExceeded) {
		t.Fatalf("pre-Close Read: want a timeout, got (%d,%v)", rn, rerr)
	}

	if err := tr.Close(); err != nil {
		t.Fatalf("serialTransport.Close: %v", err)
	}
	if !port.closed {
		t.Fatalf("Close did not close the underlying port")
	}
}
