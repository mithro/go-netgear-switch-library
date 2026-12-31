// serial.go is the serial console: a local port, or a raw TCP port of a console server.
// It started as a port of src/netgear_switch/transport/cli/console.py. What it adds to
// Python's: it takes the port for itself, listens before it types, refuses a session that
// is already open, sees a refused password, and logs out at the end.
//
// No login on a switch's console was ever captured by either project. The line speed is
// NETGEAR's (see SerialConfig.Baud); "logout", "exit" and Ctrl-U are from the M4300's CLI
// manual, 202-11585; all the rest is ASSUMED to be as over telnet.
//
// A console differs from SSH and telnet in two ways that shape this file. It has no
// connection: silence is no end, and a session outlives the program. And it is shared: what
// is on the line may be somebody else's.

package fastpath

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/mithro/go-netgear-switch-library/internal/hidden"
	"github.com/mithro/go-netgear-switch-library/model"
	"go.bug.st/serial"
)

// The first two are Python's.
const (
	defaultSerialBaud    = 115200
	defaultSerialTimeout = 20 * time.Second

	tcpScheme = "tcp://"
)

// SerialConfig holds the parameters of [NewSerialTransport].
type SerialConfig struct {
	// Device is the path of the serial port, such as "/dev/ttyUSB0", or
	// "tcp://HOST:PORT" for a TCP port of a console server that passes on every byte
	// as it is, as ser2net does with "tcp" as the accepter, not "telnet". Nothing is
	// encrypted on the way to that one. There is no default.
	Device string
	// Baud is the line speed. Zero means 115200, which NETGEAR gives for its managed
	// switches; it says that some older ones have 9600, and that it is printed next to
	// the port. The line is always 8 data bits, no parity, 1 stop bit. It must be zero for
	// a console server, which sets the speed itself.
	Baud int
	// Username is the login name. There is no default.
	Username string
	// Password is the login password.
	Password string
	// Timeout limits each read, and ten times as long limits the login. Zero or
	// negative means 20 seconds.
	Timeout time.Duration
	// UseOpenSession allows the use of a session that is already logged in. Whoever
	// left it is logged out at the end. One in a configuration mode is refused all the
	// same.
	UseOpenSession bool
	// Trace, if not nil, is called with everything that is sent and received, the
	// password included. The data is only valid during the call.
	Trace func(sent bool, data []byte)
}

// CheckConsole returns an error wrapping [model.ErrConfig] if device and baud cannot be
// those of a [SerialConfig]. It opens nothing.
func CheckConsole(device string, baud int) error {
	wrong := func(format string, args ...any) error {
		return fmt.Errorf("console %q: %s: %w", device, fmt.Sprintf(format, args...), model.ErrConfig)
	}
	address, remote := strings.CutPrefix(device, tcpScheme)
	switch {
	case device == "":
		return fmt.Errorf("no console is given: %w", model.ErrConfig)
	case baud < 0:
		return wrong("the speed cannot be %d", baud)
	case !remote && strings.Contains(device, "://"):
		return wrong("only %sHOST:PORT is known, or the path of a serial port", tcpScheme)
	case !remote:
		return nil
	case baud != 0:
		return wrong("the console server sets the speed, so none can be given")
	}
	host, port, err := net.SplitHostPort(address)
	if err != nil || host == "" || port == "" {
		return wrong("it must be %sHOST:PORT", tcpScheme)
	}
	return model.CheckHost(host)
}

// serialMode is 8N1, which pyserial has as its default.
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

// modePromptRE matches a prompt with a mode, such as "(GSM7252PS) (Config)#".
var modePromptRE = regexp.MustCompile(`^[*!]? ?\(.+?\) ?\([^()]*\) ?#$`)

// All of these are chosen, not measured.
const (
	// serialSettle is how long the console must be quiet before the line it shows
	// is taken for a prompt: a read may return half of a longer line.
	serialSettle = 300 * time.Millisecond
	// serialListen is how long to listen before anything is typed, and serialBusy how
	// long it must then be quiet if something came: it may be the text of a boot, which
	// a key can stop.
	serialListen = time.Second
	serialBusy   = 5 * time.Second
	// serialEmpty is how long the cursor may stand on an empty line, as it does after a
	// log line, before Enter is pressed again.
	serialEmpty = 2 * time.Second
	// serialEnters is how often that is done.
	serialEnters = 3
	// serialLoginTimeouts is how many times the read timeout the login may take,
	// however often the console prints something.
	serialLoginTimeouts = 10
	// serialLogout limits the logout at the end.
	serialLogout = 10 * time.Second
	// maxSerialUnread is how much is kept for a caller that does not read.
	maxSerialUnread = 1 << 20
	maxSerialTail   = 4096 // no prompt or question is longer

	// clearLine deletes what is typed already ("Ctrl-U, X: Delete to beginning of
	// line"), so that Enter does not run what somebody left there. That it works on other
	// models than the M4300, and at the login, is ASSUMED. Where it does not, it makes the
	// rest of that line an unknown command.
	clearLine = "\x15"
)

// ErrConsoleInUse is wrapped by the error of [NewSerialTransport] if another program has
// the port, or somebody is logged in on the console.
var ErrConsoleInUse = errors.New("the console is in use")

// serialTransport is a [Transport] over a serial line. One goroutine reads the port all
// the time, so that Close can take over the line from a Read that is under way.
type serialTransport struct {
	screen
	port    io.ReadWriteCloser
	release func() // gives up the lock on the port
	timeout time.Duration
	trace   func(sent bool, data []byte)
	secret  string // not to be shown

	mu      sync.Mutex
	changed chan struct{} // closed and replaced whenever something below changes
	unread  []byte
	tail    string // what came since something was last typed
	err     error  // of the port, which gives no more
	closing bool
	// loggedIn is true from typing the password, until the switch is seen to ask for a user
	// again: it logs out by itself after a while without a key.
	loggedIn bool
	// rebooting is true once a reboot was confirmed. Nothing is typed into a boot.
	rebooting bool
}

func newSerialTransport(port io.ReadWriteCloser, cfg SerialConfig) *serialTransport {
	t := &serialTransport{
		port: port, release: func() {}, timeout: serialTimeout(cfg), trace: cfg.Trace,
		secret: decodeLatin1([]byte(cfg.Password)), changed: make(chan struct{}),
	}
	t.of("console " + cfg.Device)
	go t.pump()
	return t
}

// announce tells those that wait that something changed. Call it with t.mu held.
func (t *serialTransport) announce() {
	close(t.changed)
	t.changed = make(chan struct{})
}

func (t *serialTransport) pump() {
	chunk := make([]byte, recvChunkSize)
	for {
		n, err := t.port.Read(chunk)
		if n > 0 && t.trace != nil {
			t.trace(false, chunk[:n])
		}
		t.mu.Lock()
		t.unread = append(t.unread, chunk[:n]...)
		t.tail += decodeLatin1(chunk[:n])
		t.tail = t.tail[max(0, len(t.tail)-maxSerialTail):]
		if err != nil {
			// Only a switch can hang up, and it cannot do that here.
			if errors.Is(err, io.EOF) {
				err = errors.New("the console server closed the connection")
			}
			t.err = err
		}
		t.announce()
		for len(t.unread) > maxSerialUnread && !t.closing {
			changed := t.changed
			t.mu.Unlock()
			<-changed
			t.mu.Lock()
		}
		t.mu.Unlock()
		if err != nil {
			return
		}
	}
}

// take returns up to most bytes of what came and was not read yet. It waits for them
// until ctx ends or for as long as wait.
func (t *serialTransport) take(ctx context.Context, most int, wait time.Duration, closing bool) ([]byte, error) {
	timer := time.NewTimer(wait)
	defer timer.Stop()
	for {
		t.mu.Lock()
		changed := t.changed
		var data []byte
		var err error
		switch {
		case t.closing && !closing:
			err = io.EOF
		case len(t.unread) > 0:
			n := min(most, len(t.unread))
			data = slices.Clone(t.unread[:n])
			t.unread = t.unread[n:]
			t.announce()
		default:
			err = t.err
		}
		t.mu.Unlock()
		if data != nil || err != nil {
			return data, err
		}
		select {
		case <-changed:
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-timer.C:
			return nil, os.ErrDeadlineExceeded
		}
	}
}

// Read implements Transport. Silence is an error, because a serial line has no end of
// stream. After Close it returns io.EOF.
func (t *serialTransport) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	data, err := t.take(context.Background(), len(p), t.timeout, false)
	if errors.Is(err, os.ErrDeadlineExceeded) {
		err = fmt.Errorf("nothing received on the serial line: %w", err)
	}
	return copy(p, data), err
}

// Write implements Transport.
func (t *serialTransport) Write(p []byte) (int, error) {
	t.mu.Lock()
	closing, tail := t.closing, t.tail
	loggedOut := t.loggedIn && consoleUserRE.MatchString(pendingLine(tail))
	if loggedOut {
		t.loggedIn = false
	}
	t.mu.Unlock()
	switch {
	case closing:
		return 0, os.ErrClosed
	case loggedOut: // a command would be taken for a user name
		return 0, errors.New("the switch has ended the session on the console, which asks for a login")
	}
	return t.send(p)
}

func (t *serialTransport) send(p []byte) (int, error) {
	t.mu.Lock()
	t.tail = ""
	t.mu.Unlock()
	if t.trace != nil {
		t.trace(true, p)
	}
	return t.port.Write(p)
}

func (t *serialTransport) typeKeys(keys string) error {
	_, err := t.send([]byte(keys))
	return err
}

// quote quotes the screen without the password, unless it can have other secrets.
func (t *serialTransport) quote(text string) string {
	if t.hidden() {
		return notQuoted
	}
	if t.secret != "" {
		text = strings.ReplaceAll(text, t.secret, "***")
	}
	return quoteEnd(text)
}

var (
	telnetRE  = regexp.MustCompile("\u00ff[\u00fa-\u00fe]")
	garbageRE = regexp.MustCompile(`[^\t\r\n\x00\x07\x08\x0f\x1b -~]`)
)

// hint says what may be wrong if the screen cannot be read.
func hint(screen string) string {
	switch {
	case telnetRE.MatchString(screen):
		return "; this looks like the telnet protocol, but a console server must pass on every byte as it is"
	case garbageRE.MatchString(screen):
		return "; if that cannot be read, the speed is another, perhaps 9600"
	case screen == "":
		return "; is the cable at the right switch, is the switch on, and is the speed right?"
	}
	return ""
}

// login logs in. It types each credential only where it is asked for, and leaves the
// command prompt for the caller to read.
func (t *serialTransport) login(ctx context.Context, username, password string, useOpen bool) error {
	ctx, cancel := context.WithTimeoutCause(ctx, serialLoginTimeouts*t.timeout, fmt.Errorf("not logged in within %s", serialLoginTimeouts*t.timeout))
	defer cancel()

	screen, err := t.listen(ctx)
	if err != nil {
		return err
	}
	start := []*regexp.Regexp{promptRE, consoleUserRE, consolePasswordRE}
	found := matching(pendingLine(screen), start)
	if found == nil {
		if line := pendingLine(screen); line != "" {
			return fmt.Errorf("the console shows %s, which is no prompt that is known, so nothing was typed%s", t.quote(line), hint(screen))
		}
		// A console shows nothing until a key is pressed.
		if screen, found, err = t.press(ctx, clearLine+"\r", start...); err != nil {
			return err
		}
	}
	if found == consolePasswordRE {
		// Somebody typed a name there and left. Only an empty password gets out of that.
		if screen, found, err = t.press(ctx, "\r", promptRE, consoleUserRE); err != nil {
			return err
		}
		if found == promptRE {
			t.setLoggedIn(true)
			return fmt.Errorf("the console asked for the password of a name that somebody else had typed, and an empty one was right; that session is not used, and logged out")
		}
	}
	if found == promptRE {
		line := pendingLine(screen)
		if modePromptRE.MatchString(line) {
			return fmt.Errorf("%w: somebody is logged in, in a configuration mode, at %s. No command was sent. Leave that mode and log out there first", ErrConsoleInUse, t.quote(line))
		}
		if !useOpen {
			return fmt.Errorf("%w: somebody is logged in, at %s. No command was sent. Log out there first, or allow the use of that session, which logs it out at the end", ErrConsoleInUse, t.quote(line))
		}
		t.setLoggedIn(true)
		t.unreadAgain(screen)
		return nil
	}
	if _, _, err := t.press(ctx, username+"\r", consolePasswordRE); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	t.setLoggedIn(true) // or not, but Close has to look
	if screen, found, err = t.press(ctx, password+"\r", promptRE, consoleUserRE, consolePasswordRE); err != nil {
		return err
	}
	if found != promptRE {
		t.setLoggedIn(false)
		return errors.New("the switch refused the user name or the password: it asks for the login again")
	}
	t.unreadAgain(screen)
	return nil
}

func (t *serialTransport) setLoggedIn(yes bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.loggedIn = yes
}

func (t *serialTransport) unreadAgain(screen string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	back := make([]byte, 0, len(screen))
	for _, c := range screen {
		back = append(back, byte(c)) // decodeLatin1 made it
	}
	t.unread = append(back, t.unread...)
	t.announce()
}

func matching(line string, wanted []*regexp.Regexp) *regexp.Regexp {
	for _, re := range wanted {
		if re.MatchString(line) {
			return re
		}
	}
	return nil
}

// listen returns what the console shows by itself. Text that keeps coming may be a boot.
func (t *serialTransport) listen(ctx context.Context) (screen string, err error) {
	wait := serialListen
	for {
		data, err := t.take(ctx, recvChunkSize, wait, false)
		switch {
		case len(data) > 0:
			screen = lastPart(screen + decodeLatin1(data))
			wait = serialBusy
		case ctx.Err() != nil:
			return "", fmt.Errorf("%w; the console never was quiet, so nothing was typed. Perhaps the switch is starting. It shows %s%s", context.Cause(ctx), t.quote(screen), hint(screen))
		case errors.Is(err, os.ErrDeadlineExceeded):
			return screen, nil
		default:
			return "", fmt.Errorf("%w; the console shows %s", err, t.quote(screen))
		}
	}
}

func lastPart(screen string) string { return screen[max(0, len(screen)-maxSerialUnread):] }

// press types keys and reads until the console waits on a line that one of wanted
// matches. It returns that one, and what came. It presses Enter again if a log line has
// moved the cursor to an empty line, but not while a password is being asked for, where
// Enter would answer.
func (t *serialTransport) press(ctx context.Context, keys string, wanted ...*regexp.Regexp) (screen string, found *regexp.Regexp, err error) {
	if err := t.typeKeys(keys); err != nil {
		return "", nil, err
	}
	enters := 0
	if slices.Contains(wanted, promptRE) {
		enters = serialEnters
	}
	for {
		line := pendingLine(screen)
		wait := t.timeout
		again := line == "" && screen != "" && enters > 0
		found = matching(line, wanted)
		switch {
		case found != nil:
			wait = min(wait, serialSettle)
		case again:
			wait = min(wait, serialEmpty)
		}
		data, err := t.take(ctx, recvChunkSize, wait, false)
		switch {
		case len(data) > 0:
			screen = lastPart(screen + decodeLatin1(data))
		case ctx.Err() != nil:
			return "", nil, fmt.Errorf("%w; the console shows %s%s", context.Cause(ctx), t.quote(screen), hint(screen))
		case !errors.Is(err, os.ErrDeadlineExceeded):
			return "", nil, fmt.Errorf("%w; the console shows %s", err, t.quote(screen))
		case found != nil:
			return screen, found, nil
		case again:
			enters--
			if err := t.typeKeys("\r"); err != nil {
				return "", nil, err
			}
		case isQuestion(line):
			return "", nil, fmt.Errorf("the console is waiting for an answer to %s; no user name or password was typed into it. Answer it at the console first", t.quote(line))
		default:
			return "", nil, fmt.Errorf("no login or command prompt on the console; it shows %s%s", t.quote(screen), hint(screen))
		}
	}
}

// willReboot is called just before the reboot of the switch is confirmed.
func (t *serialTransport) willReboot() {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.rebooting = true
}

// Close logs out and gives up the port. The error says that somebody may still be logged
// in there.
func (t *serialTransport) Close() error {
	t.mu.Lock()
	if t.closing {
		t.mu.Unlock()
		return nil
	}
	t.closing = true
	t.announce()
	loggedIn, rebooting := t.loggedIn && !consoleUserRE.MatchString(pendingLine(t.tail)), t.rebooting
	t.mu.Unlock()

	var err error
	switch {
	case !loggedIn:
	case rebooting: // even a prompt can be text of the boot
		err = fmt.Errorf("%w: the restart of the switch was confirmed, so nothing more was typed. If it does not restart, the console may still be logged in; log out there by hand", ErrCliTransport)
	default:
		err = t.logout()
	}
	err = errors.Join(err, t.port.Close())
	t.release()
	return err
}

// logout ends the session from any prompt. It types nothing anywhere else, except "n" at
// the question whether to save.
func (t *serialTransport) logout() error {
	ctx, cancel := context.WithTimeout(context.Background(), serialLogout)
	defer cancel()
	left := map[string]int{"exit\r": 5, "logout\r": 1, "n": 1, "\r": 2}
	sent := false
	for {
		t.mu.Lock()
		tail, changed, err := t.tail, t.changed, t.err
		t.mu.Unlock()

		line := pendingLine(tail)
		keys, wait := "", serialSettle
		switch {
		case consoleUserRE.MatchString(line):
			return nil
		case modePromptRE.MatchString(line): // from an operation that was cut short
			keys = "exit\r"
		case promptRE.MatchString(line):
			keys = "logout\r"
		case saveQuestionRE.MatchString(line): // ASSUMED, as for "reload"
			keys = "n"
		case consolePasswordRE.MatchString(line): // of "enable", cut short
			keys = "\r"
		case line == "" && (sent || tail != ""): // after a log line
			keys, wait = "\r", serialEmpty
		case isQuestion(line):
			wait = serialEmpty
		default:
			wait = serialLogout
		}
		if err != nil {
			return fmt.Errorf("%w: the console may still be logged in: %w", ErrCliTransport, err)
		}
		timer := time.NewTimer(wait)
		select {
		case <-changed:
			timer.Stop()
			continue
		case <-ctx.Done():
			timer.Stop()
			return fmt.Errorf("%w: the console may still be logged in; log out there by hand. It shows %s", ErrCliTransport, t.quote(tail))
		case <-timer.C:
		}
		if left[keys]--; left[keys] < 0 { // "" has none
			return fmt.Errorf("%w: the console may still be logged in, since logging out did not work; log out there by hand. It shows %s", ErrCliTransport, t.quote(tail))
		}
		if err := t.typeKeys(keys); err != nil {
			return fmt.Errorf("%w: the console may still be logged in: %w", ErrCliTransport, err)
		}
		sent = sent || keys == "logout\r"
	}
}

// NewSerialTransport opens a switch's serial console and logs in. Pass the
// result to [NewShellDriver], and close that at the end: this logs out.
//
// The port is taken for this program alone, with flock and TIOCEXCL. If another one has it,
// or somebody is logged in, the error wraps [ErrConsoleInUse]. A program that takes no lock is not noticed.
// A lock file /var/lock/LCK..NAME of another program is respected, but none is left: a
// program that looks for nothing else does not notice this one until it opens the port,
// which fails unless it runs as root.
//
// A console may be in any state, so the call first listens for a second. While
// the console prints something it types nothing: the switch may be starting. Then it
// presses Ctrl-U, which deletes a line that somebody left half typed, and Enter, and looks
// at the line the switch then waits on. At "User:" it types the user name, and only at the
// "Password:" that follows the password. At anything else, a (y/n) question for instance,
// it types nothing and returns an error that quotes the screen. That Enter cannot be
// avoided, and accepts the default answer of a question that has one. A switch that starts
// and is silent for longer than the call listens cannot be told from one that waits: the
// keys can then stop the automatic boot or choose from a boot menu, so do not call this
// while the switch starts.
//
// It never tries a login twice. A user name or password containing a control character
// gives an error wrapping [model.ErrCredential], a Device or Baud that cannot be one
// wrapping [model.ErrConfig]; other errors wrap [ErrCliTransport].
//
// Closing the transport leaves a configuration mode, sends "logout" and waits up to 10
// seconds for the login prompt. It answers "n" if the switch asks to save. If that fails
// the error says that the console may still be logged in. After a confirmed reboot
// nothing is sent, and the error says so, unless the switch asks for a login by then. A
// program that is killed leaves the console logged in; the M4300 ends that after 5
// minutes unless set otherwise, by its manual.
//
// No switch's console was captured. That it asks for the login as telnet does is assumed,
// and so is that "logout" keeps unsaved changes: they are part of the running
// configuration, but the M4300's help says of it "Any unsaved changes are lost". The tests
// use a simulated switch on a pseudo-terminal.
//
// Reading a device waits in a system call. A program built with Go 1.26 or 1.27 can then,
// seldom, stand still for a minute or two (https://go.dev/issue/81759, which also has a
// way around it). This package does nothing against that.
func NewSerialTransport(cfg SerialConfig) (Transport, error) {
	return dialSerial(context.Background(), cfg)
}

// dialSerial is NewSerialTransport, but gives up when ctx ends.
func dialSerial(ctx context.Context, cfg SerialConfig) (Transport, error) {
	if err := errors.Join(checkLogin("user name", cfg.Username), checkLogin("password", cfg.Password)); err != nil {
		return nil, err
	}
	if err := CheckConsole(cfg.Device, cfg.Baud); err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	port, release, err := openConsole(ctx, cfg)
	if err != nil {
		return nil, fmt.Errorf("%w: console %q: %w", ErrCliTransport, cfg.Device, err)
	}
	t := newSerialTransport(port, cfg)
	t.release = release
	if err := t.login(ctx, cfg.Username, cfg.Password, cfg.UseOpenSession); err != nil {
		return nil, fmt.Errorf("%w: console %q: %w", ErrCliTransport, cfg.Device, errors.Join(err, t.Close()))
	}
	return t, nil
}

// openConsole opens the port or connects to the console server.
func openConsole(ctx context.Context, cfg SerialConfig) (port io.ReadWriteCloser, release func(), err error) {
	if address, remote := strings.CutPrefix(cfg.Device, tcpScheme); remote {
		conn, err := (&net.Dialer{Timeout: serialTimeout(cfg)}).DialContext(ctx, "tcp", address)
		return conn, func() {}, err // the server lets one client in at a time, or should
	}
	release, err = lockPort(cfg.Device)
	if err != nil {
		return nil, nil, err
	}
	opened, err := serial.Open(cfg.Device, serialMode(cfg))
	if err != nil {
		release()
		var portErr *serial.PortError
		if errors.As(err, &portErr) && portErr.Code() == serial.PortBusy {
			err = fmt.Errorf("%w: another program has the port: %w", ErrConsoleInUse, err)
		}
		return nil, nil, err
	}
	return opened, release, nil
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
