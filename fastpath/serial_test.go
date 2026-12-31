package fastpath

import (
	"errors"
	"io"
	"os"
	"strings"
	"testing"
	"time"

	"go.bug.st/serial"
)

// TestSerialModeDefaults asserts serialMode reproduces console.py:21,63-65's
// "NETGEAR console ports default to 115200 8N1" -- baud defaults to 115200
// when SerialConfig.Baud is zero, and data bits/parity/stop bits are always
// 8/None/One regardless of Baud, matching pyserial's own library defaults
// for the fields console.py never passes explicitly.
func TestSerialModeDefaults(t *testing.T) {
	mode := serialMode(SerialConfig{})
	if mode.BaudRate != defaultSerialBaud {
		t.Errorf("BaudRate = %d, want %d (default 115200)", mode.BaudRate, defaultSerialBaud)
	}
	if mode.DataBits != 8 {
		t.Errorf("DataBits = %d, want 8", mode.DataBits)
	}
	if mode.Parity != serial.NoParity {
		t.Errorf("Parity = %v, want NoParity", mode.Parity)
	}
	if mode.StopBits != serial.OneStopBit {
		t.Errorf("StopBits = %v, want OneStopBit", mode.StopBits)
	}
}

// TestSerialModeExplicitBaud asserts a non-zero SerialConfig.Baud overrides
// the 115200 default while framing (8N1) stays fixed.
func TestSerialModeExplicitBaud(t *testing.T) {
	mode := serialMode(SerialConfig{Baud: 9600})
	if mode.BaudRate != 9600 {
		t.Errorf("BaudRate = %d, want 9600 (explicit override)", mode.BaudRate)
	}
	if mode.DataBits != 8 || mode.Parity != serial.NoParity || mode.StopBits != serial.OneStopBit {
		t.Errorf("framing changed with explicit baud: DataBits=%d Parity=%v StopBits=%v, want 8/NoParity/OneStopBit",
			mode.DataBits, mode.Parity, mode.StopBits)
	}
}

// TestSerialTimeoutDefault asserts serialTimeout mirrors console.py:22's
// `_DEFAULT_TIMEOUT = 20.0` for zero/negative SerialConfig.Timeout, and
// passes a positive value through unchanged.
func TestSerialTimeoutDefault(t *testing.T) {
	tests := []struct {
		name string
		cfg  SerialConfig
		want time.Duration
	}{
		{"zero", SerialConfig{}, defaultSerialTimeout},
		{"negative", SerialConfig{Timeout: -1 * time.Second}, defaultSerialTimeout},
		{"explicit", SerialConfig{Timeout: 5 * time.Second}, 5 * time.Second},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := serialTimeout(tt.cfg); got != tt.want {
				t.Errorf("serialTimeout(%+v) = %s, want %s", tt.cfg, got, tt.want)
			}
		})
	}
}

// fakeConsole is a serial line whose other end answers each line typed with the
// entry in answers, or with nothing. It hands out one byte at a time, and a read
// with nothing to read has timed out.
type fakeConsole struct {
	answers map[string][]string
	typed   string
	line    string
	pending string
	writeAt int // the write that fails, from 1
	writes  int
}

func (c *fakeConsole) Read(p []byte) (int, error) {
	if c.pending == "" {
		return 0, nil
	}
	n := copy(p[:1], c.pending)
	c.pending = c.pending[n:]
	return n, nil
}

func (c *fakeConsole) Write(data []byte) (int, error) {
	if c.writes++; c.writes == c.writeAt {
		return 0, errors.New("boom")
	}
	c.typed += string(data)
	for _, b := range string(data) {
		switch b {
		case '\r':
			if a := c.answers[c.line]; len(a) > 0 {
				c.pending += a[0]
				c.answers[c.line] = a[1:]
			}
			c.line = ""
		case '\n':
		default:
			c.line += string(b)
		}
	}
	return len(data), nil
}

func (c *fakeConsole) Close() error                       { return nil }
func (c *fakeConsole) SetReadTimeout(time.Duration) error { return nil }

func TestSerialLoginTypesOnlyWhatIsAskedFor(t *testing.T) {
	const stack = "Are you sure you want to reload the stack? (y/n) "
	for name, tt := range map[string]struct {
		screen   string // after the first Enter
		username string // after the user name
		typed    string
		says     string // in the error, or "" for none
	}{
		"login":                {"\r\n\r\nUser:", "admin\r\nPassword:", "\radmin\rs3cret\r", ""},
		"another wording":      {"\r\nUser Name : ", "admin\r\npassword: ", "\radmin\rs3cret\r", ""},
		"logged in":            {"\r\n(SW) #", "", "\r\r", ""},
		"logged in, no enable": {"\r\n(SW) >", "", "\r\r", ""},
		"configuration mode":   {"\r\n(SW) (Config)#", "", "\r\r", ""},
		"question":             {"\r\nReset all settings? (y/n) ", "", "\r", `waiting for an answer to "Reset all settings? (y/n)"`},
		"open question":        {"\r\nReset all settings?", "", "\r", "Reset all settings"},
		"known question":       {"\r\n" + stack, "", "\r", "reload the stack"},
		"like a prompt":        {"\r\n<189> neighbour x) #", "", "\r", "neighbour x"},
		"boot":                 {"\r\nPress a key to stop the boot", "", "\r", "Press a key"},
		"silence":              {"", "", "\r", `shows ""`},
		"mail":                 {"\r\nUser: root logged in", "", "\r", "root logged in"},
		"no password asked":    {"\r\nUser:", "admin\r\n(SW) >", "\radmin\r", "no login or command prompt"},
		"new password":         {"\r\nUser:", "admin\r\nEnter new password:", "\radmin\r", "Enter new password:"},
		"password prompt":      {"\r\nPassword:", "", "\r", "Password:"},
		"password on screen":   {"\r\ns3cret\r\nlogin failed", "", "\r", "***"},
	} {
		t.Run(name, func(t *testing.T) {
			c := &fakeConsole{answers: map[string][]string{"": {tt.screen}, "admin": {tt.username}}}
			err := serialLogin(c, "admin", "s3cret", time.Second)
			if (err == nil) != (tt.says == "") || err != nil && !strings.Contains(err.Error(), tt.says) {
				t.Errorf("serialLogin = %v, want an error with %q", err, tt.says)
			}
			if err != nil && strings.Contains(err.Error(), "s3cret") {
				t.Errorf("the error shows the password: %v", err)
			}
			if c.typed != tt.typed {
				t.Errorf("typed %q, want %q", c.typed, tt.typed)
			}
		})
	}
}

// chattyConsole never stops printing.
type chattyConsole struct{ fakeConsole }

func (c *chattyConsole) Read(p []byte) (int, error) {
	time.Sleep(time.Millisecond)
	return copy(p, "<189> trapmgr: link up\r\n"), nil
}

func TestSerialLoginGivesUpOnAConsoleThatKeepsPrinting(t *testing.T) {
	c := &chattyConsole{}
	if err := serialLogin(c, "admin", "s3cret", 5*time.Millisecond); err == nil || !strings.Contains(err.Error(), "not logged in within 50ms") {
		t.Errorf("serialLogin = %v, want it to give up", err)
	}
	if c.typed != "\r" {
		t.Errorf("typed %q, want only Enter", c.typed)
	}
}

func TestSerialLoginStopsAtAFailedWrite(t *testing.T) {
	for n := 1; n <= 3; n++ {
		c := &fakeConsole{answers: map[string][]string{"": {"User:"}, "admin": {"Password:"}}, writeAt: n}
		if err := serialLogin(c, "admin", "s3cret", time.Second); err == nil || err.Error() != "boom" || c.writes != n {
			t.Errorf("write %d fails: serialLogin = %v after %d writes", n, err, c.writes)
		}
	}
}

// A serial line has no end, so silence is not one.
func TestSerialSilenceIsATimeout(t *testing.T) {
	n, err := newSerialTransport(&fakeSerialPort{}).Read(make([]byte, 4))
	if n != 0 || !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Errorf("Read = %d, %v, want os.ErrDeadlineExceeded", n, err)
	}
}

// fakeSerialPort is a minimal in-memory serialPort fake for testing
// serialTransport's Read/Write/Close plumbing (in particular the post-Close
// io.EOF translation) without a real or PTY-backed serial device.
type fakeSerialPort struct {
	writes      []string
	readErr     error
	readTimeout time.Duration
	closeErr    error
	closed      bool
}

func (p *fakeSerialPort) Read(_ []byte) (int, error) {
	if p.readErr != nil {
		return 0, p.readErr
	}
	return 0, nil // mirrors a timed-out serial read: (0, nil), no data.
}

func (p *fakeSerialPort) Write(buf []byte) (int, error) {
	p.writes = append(p.writes, string(buf))
	return len(buf), nil
}

func (p *fakeSerialPort) Close() error {
	p.closed = true
	return p.closeErr
}

func (p *fakeSerialPort) SetReadTimeout(t time.Duration) error {
	p.readTimeout = t
	return nil
}

// TestSerialTransportReadAfterCloseIsBareIOEOF is the serial analogue of
// ssh_test.go/telnet_test.go's post-Close bare-io.EOF assertion
// (session.go's Transport contract, session.go:242/362/416's `err !=
// io.EOF` comparisons): go.bug.st/serial's real Read on an already-closed
// port returns *serial.PortError{code: PortClosed}, not io.EOF, so
// serialTransport must translate. Modeled here with a fake port whose Read
// returns an arbitrary non-nil error post-close (the exact library error
// type can only be produced by a real/PTY-backed port, a documented gap --
// see serial.go's file-level doc comment) to prove the translation itself,
// independent of the specific error go.bug.st/serial happens to return.
func TestSerialTransportReadAfterCloseIsBareIOEOF(t *testing.T) {
	fp := &fakeSerialPort{readErr: errors.New("port closed (library-specific error)")}
	tr := newSerialTransport(fp)

	if err := tr.Close(); err != nil {
		t.Fatalf("Close() error = %v", err)
	}
	if !fp.closed {
		t.Fatal("Close() did not close the underlying port")
	}

	buf := make([]byte, 16)
	n, err := tr.Read(buf)
	if !errors.Is(err, io.EOF) {
		t.Errorf("Read() after Close() = (%d, %v), want (_, io.EOF) [bare, via == not just errors.Is]", n, err)
	}
}

// TestSerialTransportReadBeforeCloseDoesNotTranslate asserts the io.EOF
// translation only applies AFTER this transport's own Close has run -- an
// error surfacing on a still-open port (e.g. a genuine unplug) is passed
// through unmodified, not silently turned into a clean-close signal.
func TestSerialTransportReadBeforeCloseDoesNotTranslate(t *testing.T) {
	wantErr := errors.New("read failed, port still open")
	fp := &fakeSerialPort{readErr: wantErr}
	tr := newSerialTransport(fp)

	buf := make([]byte, 16)
	_, err := tr.Read(buf)
	if !errors.Is(err, wantErr) {
		t.Errorf("Read() before Close() = %v, want it to pass through %v unmodified", err, wantErr)
	}
}
