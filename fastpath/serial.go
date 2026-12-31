// serial.go ports src/netgear_switch/transport/cli/console.py (103 lines)
// at pin b26eb1f -- the serial/console byte transport for FASTPATH's CLI
// over a physical RS-232 line, built on
// go.bug.st/serial (spec line 236). Scope mirrors ssh.go/telnet.go: this
// file only produces the byte-level Transport (io.ReadWriteCloser) Task 5's
// ShellDriver/NewShellDriver consumes.
//
// Fidelity notes (Python -> Go):
//
//   - Framing/baud (console.py:21-23,63-65): "NETGEAR console ports default
//     to 115200 8N1." pyserial's `serial.Serial(device, baudrate=...,
//     timeout=...)` passes ONLY baudrate/timeout explicitly, so 8 data
//     bits / no parity / 1 stop bit / no flow control come from pyserial's
//     OWN library defaults, not an explicit choice in the pin. This file
//     sets them explicitly on go.bug.st/serial's Mode (which has no
//     implicit-default equivalent -- its zero value already happens to be
//     8N1 via Go's zero-value DataBits==0 being invalid, so BOTH
//     DataBits=8 and Parity/StopBits are set explicitly here) to match the
//     RESULT of pyserial's defaults byte-for-byte, documented as an
//     explicit choice rather than left to chance.
//   - Login (Python d4e885d's `_login` and `_wait_for`): one Enter, since a
//     console shows nothing until a key is pressed, and then each credential
//     only at the prompt that asks for it. See serialLogin.
//   - Per-read timeout (console.py:63-65's `timeout=self._timeout`,
//     default 20s per `_DEFAULT_TIMEOUT = 20.0`, console.py:22): unlike
//     ssh.go/telnet.go (which re-arm a net.Conn deadline before every
//     single Read), go.bug.st/serial's SetReadTimeout is STICKY -- set once
//     after Open, it applies to every subsequent Port.Read call
//     automatically, exactly matching pyserial's `timeout=` constructor
//     argument (also a persistent per-read bound, not re-armed per call).
//     On timeout with no bytes received, go.bug.st/serial's Read returns
//     (0, nil), which would read as the end of the stream. A serial line has
//     none, so serialTransport.Read makes it an os.ErrDeadlineExceeded, as
//     Python's _recv raises TimeoutError.
//   - Bare io.EOF on OUR OWN Close (the one case session.go's Transport
//     contract cares about, mirroring ssh.go/telnet.go): go.bug.st/serial's
//     Read on an already-closed port returns *serial.PortError{code:
//     PortClosed}, NOT io.EOF (unlike net.Conn). serialTransport tracks its
//     own closed flag and translates any post-Close Read error to bare
//     io.EOF (see serialTransport.Read) rather than pattern-matching on the
//     library's specific error type, which keeps the translation
//     unit-testable against a fake port (serial_test.go) without a real or
//     PTY-backed serial.Port. A spontaneous mid-session disconnect NOT
//     caused by our own Close() is passed through unmodified -- exercising
//     that path needs real (or PTY) hardware, a documented gap for Task
//     14/slice 11 (see this file's package doc note and the task report).

package fastpath

import (
	"errors"
	"fmt"
	"io"
	"os"
	"regexp"
	"slices"
	"strings"
	"sync/atomic"
	"time"

	"github.com/mithro/go-netgear-switch-library/internal/hidden"
	"go.bug.st/serial"
)

// defaultSerialBaud/defaultSerialTimeout mirror console.py:21-22's
// `_DEFAULT_BAUD = 115200` and `_DEFAULT_TIMEOUT = 20.0`.
const (
	defaultSerialBaud    = 115200
	defaultSerialTimeout = 20 * time.Second
)

// SerialConfig holds the parameters of [NewSerialTransport].
type SerialConfig struct {
	// Device is the path of the serial port, such as "/dev/ttyUSB0". There is
	// no default.
	Device string
	// Baud is the line speed. Zero means 115200. The line is always 8 data
	// bits, no parity, 1 stop bit.
	Baud int
	// Username is the login name. There is no default.
	Username string
	// Password is the login password.
	Password string
	// Timeout limits each read, and ten times as long limits the login. Zero or
	// negative means 20 seconds.
	Timeout time.Duration
}

// serialMode mirrors console.py:63-65's `serial.Serial(device,
// baudrate=self._baudrate, timeout=self._timeout)`: pyserial's own library
// defaults for the fields it doesn't pass explicitly are 8 data bits, no
// parity, 1 stop bit, no flow control ("NETGEAR console ports default to
// 115200 8N1", console.py:21) -- set explicitly here since
// go.bug.st/serial's Mode has no such implicit-default behavior of its own.
func serialMode(cfg SerialConfig) *serial.Mode {
	baud := cfg.Baud
	if baud == 0 {
		baud = defaultSerialBaud
	}
	return &serial.Mode{
		BaudRate: baud,
		DataBits: 8,
		Parity:   serial.NoParity,
		StopBits: serial.OneStopBit,
	}
}

// serialTimeout applies SerialConfig.Timeout's zero/negative -> default
// fallback (console.py:22's `_DEFAULT_TIMEOUT = 20.0`), factored out as a
// pure function so it is unit-testable without opening a real port.
func serialTimeout(cfg SerialConfig) time.Duration {
	if cfg.Timeout <= 0 {
		return defaultSerialTimeout
	}
	return cfg.Timeout
}

// consoleUserRE matches the prompt for the user name. "User:" is recorded over
// telnet; that the console asks the same is ASSUMED.
var consoleUserRE = regexp.MustCompile(`(?i)^(?:user(?:\s*name)?|login)\s*:$`)

// consolePasswordRE matches a line that asks for the password to log in with, and
// no other one: "Enter new password:" wants something else typed.
var consolePasswordRE = regexp.MustCompile(`(?i)^(?:enter )?password\s*:$`)

const (
	// serialSettle is how long the console must be quiet before the line it shows
	// is taken for a prompt: a read may return half of a longer line.
	serialSettle = 300 * time.Millisecond
	// serialLoginTimeouts is how many times the read timeout the login may take,
	// however often the console prints something.
	serialLoginTimeouts = 10
)

// serialLogin logs in, typing each credential only where it is asked for.
//
// The line may be in any state, a (y/n) question included, and a user name or
// password typed into that would answer it. Enter alone makes the switch show
// where it is, and a silent line shows nothing without it. So that one Enter
// cannot be avoided: it runs a command somebody left half typed, and accepts the
// default of a question that has one.
//
// Each line ends with a CR alone. A console that took the LF of a CR LF for a
// second Enter would answer "Password:" with nothing and ask for the user again,
// perhaps just as the password is typed.
func serialLogin(port serialPort, username, password string, timeout time.Duration) error {
	deadline := time.Now().Add(serialLoginTimeouts * timeout)
	send := func(text string) error { _, err := port.Write([]byte(text)); return err }

	if err := send("\r"); err != nil {
		return err
	}
	found, err := serialWaitFor(port, password, timeout, deadline, promptRE, consoleUserRE)
	if err != nil {
		return err
	}
	if found == promptRE {
		return send("\r") // logged in already: a prompt for Setup to read
	}
	if err := send(username + "\r"); err != nil {
		return err
	}
	if _, err := serialWaitFor(port, password, timeout, deadline, consolePasswordRE); err != nil {
		return err
	}
	return send(password + "\r")
}

// serialWaitFor reads until the console waits on a line that one of wanted
// matches, and returns that one. The error quotes the screen, without password.
func serialWaitFor(port serialPort, password string, timeout time.Duration, deadline time.Time, wanted ...*regexp.Regexp) (*regexp.Regexp, error) {
	quote := func(text string) string {
		if password != "" { // as the screen would show it
			text = strings.ReplaceAll(text, decodeLatin1([]byte(password)), "***")
		}
		return quoteEnd(text)
	}
	screen := ""
	chunk := make([]byte, recvChunkSize)
	for {
		line := pendingLine(screen)
		wait := timeout
		at := slices.IndexFunc(wanted, func(re *regexp.Regexp) bool { return re.MatchString(line) })
		if at >= 0 {
			wait = min(wait, serialSettle)
		}
		left := time.Until(deadline)
		if left <= 0 {
			return nil, fmt.Errorf("not logged in within %s; the console shows %s", serialLoginTimeouts*timeout, quote(screen))
		}
		if err := port.SetReadTimeout(min(wait, left)); err != nil {
			return nil, err
		}
		n, err := port.Read(chunk)
		switch {
		case n > 0:
			screen += decodeLatin1(chunk[:n])
		case err != nil:
			return nil, err
		case at >= 0:
			return wanted[at], nil
		case isQuestion(line):
			return nil, fmt.Errorf("the console is waiting for an answer to %s; no user name or password was typed into it. Answer it at the console first", quote(line))
		default:
			return nil, fmt.Errorf("no login or command prompt on the console; it shows %s", quote(screen))
		}
	}
}

// serialPort is the minimal subset of go.bug.st/serial's Port interface
// serialTransport needs -- narrowed from the library's full Port interface
// (which also has SetMode/Drain/ResetInputBuffer/ResetOutputBuffer/SetDTR/
// SetRTS/GetModemStatusBits/Break) so tests can substitute a fake
// implementing just this subset, without a real or PTY-backed serial
// device.
type serialPort interface {
	io.ReadWriteCloser
	SetReadTimeout(t time.Duration) error
}

// serialTransport adapts a serialPort to the Transport interface
// (io.ReadWriteCloser), mirroring console.py:71-77's `send=ser.write,
// recv=ser.read` wiring (pyserial's `.read(n)` blocks up to `timeout`
// seconds returning fewer bytes or none, matching the Callable[[int],
// bytes] recv contract directly -- unlike telnet's lambda wrapper, no
// framing translation is needed here).
type serialTransport struct {
	port   serialPort
	closed atomic.Bool
}

func newSerialTransport(port serialPort) *serialTransport {
	return &serialTransport{port: port}
}

// Read implements Transport. go.bug.st/serial's read timeout is set once, in
// NewSerialTransport, and bounds every call. A read that ran out of time is an
// error, because a serial line has no end of stream. If this transport's own
// Close has already run, whatever error the port now reports becomes bare
// io.EOF, see the file-level doc comment.
func (t *serialTransport) Read(p []byte) (int, error) {
	n, err := t.port.Read(p)
	switch {
	case err != nil && t.closed.Load():
		return n, io.EOF
	case err == nil && n == 0 && len(p) > 0:
		return 0, fmt.Errorf("nothing received on the serial line: %w", os.ErrDeadlineExceeded)
	}
	return n, err
}

// Write implements Transport.
func (t *serialTransport) Write(p []byte) (int, error) {
	return t.port.Write(p)
}

// Close implements Transport, mirroring console.py:98-103's close() (a
// single ser.close() call) -- like ssh.go/telnet.go, NOT suppressing the
// error (see ssh.go's file-level doc comment for why).
func (t *serialTransport) Close() error {
	t.closed.Store(true)
	return t.port.Close()
}

// NewSerialTransport opens a switch's serial console and logs in. Pass the
// result to [NewShellDriver].
//
// A console may be in any state. The call presses Enter once and looks at the
// line the switch then waits on. At "User:" it types the user name, and only at
// the "Password:" that follows the password. At a command prompt, whatever its
// mode, it types neither. At anything else, a (y/n) question for instance, it
// types nothing and returns an error that quotes the screen. That Enter cannot be
// avoided: it runs a command that somebody left half typed, and accepts the
// default answer of a question that has one. While the switch boots it can stop
// the automatic boot or choose from a boot menu, so do not call this then. Leave a
// console at an EXEC prompt or logged out: in a configuration mode the switch
// refuses some commands.
//
// The call cannot tell whether the password was right; if not, [ShellDriver.Setup]
// fails. A user name or password containing a control character gives an error
// wrapping [model.ErrCredential]; other errors wrap [ErrCliTransport].
//
// Closing the transport ends nothing at the switch: it stays logged in, and an
// answer that is still on its way reaches whoever opens the line next. No switch's
// console was captured. That it asks for the login as telnet does is assumed, and
// the tests use a simulated switch on a pseudo-terminal.
//
// A read waits in a system call. A program built with Go 1.26 or 1.27 can then, seldom,
// stand still for a minute or two (https://go.dev/issue/81759, which also has a way
// around it). This package does nothing against that.
func NewSerialTransport(cfg SerialConfig) (Transport, error) {
	if err := errors.Join(checkLogin("user name", cfg.Username), checkLogin("password", cfg.Password)); err != nil {
		return nil, err
	}
	mode := serialMode(cfg)
	timeout := serialTimeout(cfg)

	port, err := serial.Open(cfg.Device, mode)
	if err != nil {
		return nil, fmt.Errorf("%w: console open/login failed: %w", ErrCliTransport, err)
	}
	err = serialLogin(port, cfg.Username, cfg.Password, timeout)
	if err == nil {
		err = port.SetReadTimeout(timeout)
	}
	if err != nil {
		_ = port.Close()
		return nil, fmt.Errorf("%w: console open/login failed: %w", ErrCliTransport, err)
	}
	return newSerialTransport(port), nil
}

// String hides the password from fmt, which does not call it for a value in an
// unexported field of another struct.
func (c SerialConfig) String() string { return fmt.Sprintf("%+v", c.shown()) }

// GoString hides the password from fmt.
func (c SerialConfig) GoString() string { return fmt.Sprintf("%#v", c.shown()) }

func (c SerialConfig) shown() any {
	type plain SerialConfig
	p := plain(c)
	p.Password = hidden.Text(p.Password)
	return p
}
