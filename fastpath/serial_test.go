package fastpath

import (
	"context"
	"errors"
	"io"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/mithro/go-netgear-switch-library/model"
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

// fakeLine is a serial line whose other end is a test.
type fakeLine struct {
	mu       sync.Mutex
	answer   func(line string) string // to what came before an Enter
	typed    string
	line     string
	pending  chan string
	closed   chan struct{}
	writes   int
	writeAt  int // the write that fails, from 1
	closeErr error
	readErr  error // instead of anything to read
}

func newFakeLine(answer func(string) string) *fakeLine {
	return &fakeLine{answer: answer, pending: make(chan string, 1000), closed: make(chan struct{})}
}

// Read hands out one byte at a time.
func (c *fakeLine) Read(p []byte) (int, error) {
	if c.readErr != nil {
		return 0, c.readErr
	}
	select {
	case text := <-c.pending:
		return copy(p, text), nil
	case <-c.closed:
		return 0, errors.New("the port's own error for a closed port")
	}
}

func (c *fakeLine) print(text string) {
	for _, b := range []byte(text) {
		c.pending <- string([]byte{b})
	}
}

func (c *fakeLine) Write(data []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.writes++; c.writes == c.writeAt {
		return 0, errors.New("boom")
	}
	c.typed += string(data)
	for _, b := range string(data) {
		c.line += string(b)
		if b == '\r' || b == 'n' && c.line == "n" {
			c.print(c.answer(c.line))
			c.line = ""
		}
	}
	return len(data), nil
}

func (c *fakeLine) Close() error {
	select {
	case <-c.closed:
	default:
		close(c.closed)
	}
	return c.closeErr
}

func (c *fakeLine) keys() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.typed
}

// inTurn answers each line with the next of its entries, and then with nothing.
func inTurn(answers map[string][]string) func(string) string {
	return func(line string) string {
		a := answers[line]
		if len(a) == 0 {
			return ""
		}
		answers[line] = a[1:]
		return a[0]
	}
}

const firstKeys = "\x15\r"

func loginOn(t *testing.T, c *fakeLine, useOpen bool) (*serialTransport, error) {
	t.Helper()
	tr := newSerialTransport(c, SerialConfig{Password: "s3cret", Timeout: 3 * time.Second})
	err := tr.login(t.Context(), "admin", "s3cret", useOpen)
	return tr, err
}

func TestSerialLoginTypesOnlyWhatIsAskedFor(t *testing.T) {
	const (
		stack = "Are you sure you want to reload the stack? (y/n) "
		full  = firstKeys + "admin\rs3cret\r"
	)
	for name, tt := range map[string]struct {
		before   string // printed before anything is typed
		screen   string // after the first Enter
		enter    string // after the second one
		username string // after the user name
		password string // after the password
		useOpen  bool
		typed    string
		says     string // in the error, or "" for none
	}{
		"login":                {"", "\r\n\r\nUser:", "", "admin\r\nPassword:", "******\r\n(SW) >", false, full, ""},
		"another wording":      {"", "\r\nUser Name : ", "", "admin\r\npassword: ", "\r\n(SW) >", false, full, ""},
		"prompt shown already": {"\r\nUser:", "", "", "admin\r\nPassword:", "\r\n(SW) >", false, "admin\rs3cret\r", ""},
		"log line after it":    {"", "\r\nUser:<189> link up\r\n", "\r\nUser:", "admin\r\nPassword:", "\r\n(SW) >", false, firstKeys + "\radmin\rs3cret\r", ""},
		"log after the login":  {"", "\r\nUser:", "\r\n(SW) >", "admin\r\nPassword:", "\r\n(SW) ><189> admin in\r\n", false, full + "\r", ""},
		"log at the password":  {"", "\r\nUser:", "", "admin\r\nPassword:<189> link up\r\n", "", false, firstKeys + "admin\r", "link up"},
		"refused":              {"", "\r\nUser:", "", "admin\r\nPassword:", "******\r\nUser:", false, full, "refused the user name or the password"},
		"password again":       {"", "\r\nUser:", "", "admin\r\nPassword:", "******\r\nPassword:", false, full, "refused the user name or the password"},
		"logged in":            {"", "\r\n(SW) #", "", "", "", false, firstKeys, "somebody is logged in"},
		"logged in, allowed":   {"", "\r\n(SW) #", "", "", "", true, firstKeys, ""},
		"no enable, allowed":   {"", "\r\n(SW) >", "", "", "", true, firstKeys, ""},
		"configuration mode":   {"", "\r\n(SW) (Config)#", "", "", "", true, firstKeys, "in a configuration mode"},
		"question":             {"", "\r\nReset all settings? (y/n) ", "", "", "", true, firstKeys, `waiting for an answer to "Reset all settings? (y/n)"`},
		"question before":      {"\r\nReset all settings? (y/n) ", "", "", "", "", true, "", "nothing was typed"},
		"open question":        {"", "\r\nReset all settings?", "", "", "", false, firstKeys, "Reset all settings"},
		"known question":       {"", "\r\n" + stack, "", "", "", false, firstKeys, "reload the stack"},
		"like a prompt":        {"", "\r\n<189> neighbour x) #", "", "", "", false, firstKeys, "neighbour x"},
		"boot":                 {"\r\nPress a key to stop the boot", "", "", "", "", false, "", "nothing was typed"},
		"silence":              {"", "", "", "", "", false, firstKeys, "is the cable at the right switch"},
		"another speed":        {"", "\xf8\x80x\xfe", "", "", "", false, firstKeys, "the speed is another"},
		"telnet protocol":      {"\xff\xfb\x01\xff\xfb\x03", "", "", "", "", false, "", "looks like the telnet protocol"},
		"mail":                 {"", "\r\nUser: root logged in", "", "", "", false, firstKeys, "root logged in"},
		"no password asked":    {"", "\r\nUser:", "", "admin\r\n(SW) >", "", false, firstKeys + "admin\r", "no login or command prompt"},
		"new password":         {"", "\r\nUser:", "", "admin\r\nEnter new password:", "", false, firstKeys + "admin\r", "Enter new password:"},
		"named already":        {"", "\r\nPassword:", "\r\nUser:", "admin\r\nPassword:", "\r\n(SW) >", false, firstKeys + "\radmin\rs3cret\r", ""},
		"empty password right": {"", "\r\nPassword:", "\r\n(SW) >", "", "", true, firstKeys + "\r", "an empty one was right"},
		"password on screen":   {"", "\r\ns3cret\r\nlogin failed", "", "", "", false, firstKeys, "***"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			c := newFakeLine(inTurn(map[string][]string{firstKeys: {tt.screen}, "\r": {tt.enter}, "admin\r": {tt.username}, "s3cret\r": {tt.password}}))
			c.print(tt.before)
			tr, err := loginOn(t, c, tt.useOpen)
			if (err == nil) != (tt.says == "") || err != nil && !strings.Contains(err.Error(), tt.says) {
				t.Errorf("login = %v, want an error with %q", err, tt.says)
			}
			if err != nil && strings.Contains(err.Error(), "s3cret") {
				t.Errorf("the error shows the password: %v", err)
			}
			if c.keys() != tt.typed {
				t.Errorf("typed %q, want %q", c.keys(), tt.typed)
			}
			if err != nil {
				return
			}
			all := ""
			for buf := make([]byte, 100); !promptRE.MatchString(pendingLine(all)); {
				n, err := tr.Read(buf)
				if err != nil {
					t.Fatalf("no prompt is left to read: %q, %v", all, err)
				}
				all += string(buf[:n])
			}
		})
	}
}

// While a switch starts, a key can stop it.
func TestSerialLoginTypesNothingWhileTheConsolePrints(t *testing.T) {
	c := newFakeLine(inTurn(map[string][]string{firstKeys: {"User:"}, "admin\r": {"Password:"}, "s3cret\r": {"\r\n(SW) >"}}))
	go func() {
		for range 4 {
			c.print("loading\r\n")
			time.Sleep(serialListen * 3 / 2)
			if c.keys() != "" {
				t.Errorf("typed %q", c.keys())
			}
		}
	}()
	tr := newSerialTransport(c, SerialConfig{Timeout: 3 * time.Second})
	if err := tr.login(t.Context(), "admin", "s3cret", false); err != nil {
		t.Error(err)
	}

	c = newFakeLine(inTurn(nil))
	done := make(chan struct{})
	defer close(done)
	go func() {
		for {
			select {
			case <-done:
				return
			case c.pending <- "<189> trapmgr: link up\r\n":
				time.Sleep(time.Millisecond)
			}
		}
	}()
	tr = newSerialTransport(c, SerialConfig{Timeout: 50 * time.Millisecond})
	if err := tr.login(t.Context(), "admin", "s3cret", false); err == nil || !strings.Contains(err.Error(), "not logged in within 500ms") || c.keys() != "" {
		t.Errorf("login = %v after %q, want it to give up", err, c.keys())
	}
}

func TestSerialLoginStopsAtAFailedWrite(t *testing.T) {
	t.Parallel()
	for n := 1; n <= 3; n++ {
		c := newFakeLine(inTurn(map[string][]string{firstKeys: {"User:"}, "admin\r": {"Password:"}}))
		c.writeAt = n
		if _, err := loginOn(t, c, false); err == nil || err.Error() != "boom" || c.writes != n {
			t.Errorf("write %d fails: login = %v after %d writes", n, err, c.writes)
		}
	}
}

func TestSerialLoginEndsWithItsContext(t *testing.T) {
	for name, screen := range map[string]string{"at the user": "User:", "at the password": "Password:"} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			ctx, cancel := context.WithCancel(t.Context())
			c := newFakeLine(func(line string) string {
				if line == firstKeys && screen != "User:" {
					return "User:"
				}
				cancel()
				return screen
			})
			tr := newSerialTransport(c, SerialConfig{Timeout: 3 * time.Second})
			if err := tr.login(ctx, "admin", "s3cret", false); !errors.Is(err, context.Canceled) || strings.Contains(c.keys(), "s3cret") {
				t.Errorf("login = %v after %q", err, c.keys())
			}
		})
	}
}

func TestSerialClose(t *testing.T) {
	const prompt, config, user = "\r\n(SW) #", "\r\n(SW) (Interface 1/0/1)#", "\r\nUser:"
	for name, tt := range map[string]struct {
		shows   string
		answers map[string][]string
		prepare func(*serialTransport)
		typed   string
		says    string
	}{
		"at a prompt":          {prompt, map[string][]string{"logout\r": {user}}, nil, "logout\r", ""},
		"in a mode":            {config, map[string][]string{"exit\r": {"\r\n(SW) (Config)#", prompt}, "logout\r": {user}}, nil, "exit\rexit\rlogout\r", ""},
		"in a mode for ever":   {config, map[string][]string{"exit\r": {config, config, config, config, config, config}}, nil, "exit\rexit\rexit\rexit\rexit\r", "may still be logged in"},
		"asks to save":         {prompt, map[string][]string{"logout\r": {"\r\nWould you like to save them now? (y/n) "}, "n": {user}}, nil, "logout\rn", ""},
		"asks something else":  {prompt, map[string][]string{"logout\r": {"\r\nErase everything? (y/n) "}}, nil, "logout\r", "Erase everything"},
		"at a question":        {"\r\nErase everything? (y/n) ", nil, nil, "", "Erase everything"},
		"shows nothing after":  {prompt, map[string][]string{"\r": {user}}, nil, "logout\r\r", ""},
		"stays":                {prompt, map[string][]string{"logout\r": {prompt}}, nil, "logout\r", "may still be logged in"},
		"after a log line":     {prompt + "<189> link up\r\n", map[string][]string{"\r": {prompt}, "logout\r": {user}}, nil, "\rlogout\r", ""},
		"asked by enable":      {"\r\nPassword:", map[string][]string{"\r": {prompt}, "logout\r": {user}}, nil, "\rlogout\r", ""},
		"logged out by others": {prompt + "logout" + user, nil, nil, "", ""},
		"never logged in":      {prompt, nil, func(t *serialTransport) { t.setLoggedIn(false) }, "", ""},
		"told to reboot":       {prompt, nil, (*serialTransport).willReboot, "", "may still be logged in"},
		"rebooted":             {"\r\nboot\r\n\r\nUser:", nil, (*serialTransport).willReboot, "", ""},
		"the line fails":       {prompt, nil, func(t *serialTransport) { _ = t.port.Close() }, "", "may still be logged in"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			c := newFakeLine(inTurn(tt.answers))
			c.print(tt.shows)
			tr := newSerialTransport(c, SerialConfig{})
			tr.setLoggedIn(true)
			time.Sleep(50 * time.Millisecond) // for the text to arrive
			if tt.prepare != nil {
				tt.prepare(tr)
			}
			err := tr.Close()
			if (err == nil) != (tt.says == "") || err != nil && !strings.Contains(err.Error(), tt.says) {
				t.Errorf("Close = %v, want an error with %q", err, tt.says)
			}
			if c.keys() != tt.typed {
				t.Errorf("typed %q, want %q", c.keys(), tt.typed)
			}
			if _, err := tr.Write([]byte("x")); err == nil || c.keys() != tt.typed {
				t.Error("it can still be written to")
			}
			if _, err := tr.Read(make([]byte, 1)); err != io.EOF { //nolint:errorlint // the contract is a bare io.EOF
				t.Errorf("Read = %v, want io.EOF", err)
			}
			if err := tr.Close(); err != nil {
				t.Errorf("the second Close = %v", err)
			}
		})
	}
}

// ShellDriver has a Read under way nearly always.
func TestSerialCloseEndsARead(t *testing.T) {
	c := newFakeLine(inTurn(map[string][]string{"logout\r": {"\r\nUser:"}}))
	tr := newSerialTransport(c, SerialConfig{})
	tr.unreadAgain("(SW) #")
	tr.tail = "(SW) #"
	tr.setLoggedIn(true)
	if _, err := tr.Read(make([]byte, 100)); err != nil {
		t.Fatal(err)
	}
	ended := make(chan error, 1)
	go func() { _, err := tr.Read(make([]byte, 100)); ended <- err }()
	time.Sleep(20 * time.Millisecond)
	if err := tr.Close(); err != nil {
		t.Error(err)
	}
	if err := <-ended; !errors.Is(err, io.EOF) {
		t.Errorf("Read = %v, want io.EOF and none of the text of the logout", err)
	}
}

// A serial line has no end, so silence is not one, and neither is a lost connection.
func TestSerialReadErrors(t *testing.T) {
	c := newFakeLine(nil)
	if n, err := newSerialTransport(c, SerialConfig{Timeout: time.Millisecond}).Read(make([]byte, 4)); n != 0 || !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Errorf("Read = %d, %v, want os.ErrDeadlineExceeded", n, err)
	}
	boom := errors.New("unplugged")
	for failed, says := range map[error]string{io.EOF: "the console server closed the connection", boom: "unplugged"} {
		c := newFakeLine(nil)
		c.readErr = failed
		if _, err := newSerialTransport(c, SerialConfig{}).Read(make([]byte, 4)); err == nil || errors.Is(err, io.EOF) || !strings.Contains(err.Error(), says) {
			t.Errorf("Read = %v, want %q and not io.EOF", err, says)
		}
	}
	c = newFakeLine(nil)
	c.closeErr = boom
	if err := newSerialTransport(c, SerialConfig{}).Close(); !errors.Is(err, boom) {
		t.Errorf("Close = %v", err)
	}
}

// A console that prints while nobody reads must not fill the memory.
func TestSerialKeepsOnlySoMuch(t *testing.T) {
	c := newFakeLine(nil)
	tr := newSerialTransport(c, SerialConfig{})
	tr.mu.Lock()
	tr.unread = make([]byte, maxSerialUnread)
	tr.mu.Unlock()
	c.print("abc")
	time.Sleep(20 * time.Millisecond)
	if left := len(c.pending); left != 2 {
		t.Errorf("%d bytes are left on the line, want 2", left)
	}
	if err := tr.Close(); err != nil {
		t.Error(err)
	}
}

func TestSerialTrace(t *testing.T) {
	var mu sync.Mutex
	var sent, came string
	c := newFakeLine(inTurn(map[string][]string{"x\r": {"yz"}}))
	tr := newSerialTransport(c, SerialConfig{Trace: func(out bool, data []byte) {
		mu.Lock()
		defer mu.Unlock()
		if out {
			sent += string(data)
		} else {
			came += string(data)
		}
	}})
	if _, err := tr.Write([]byte("x\r")); err != nil {
		t.Fatal(err)
	}
	for got := ""; got != "yz"; {
		buf := make([]byte, 9)
		n, err := tr.Read(buf)
		if err != nil {
			t.Fatal(err)
		}
		got += string(buf[:n])
	}
	mu.Lock()
	defer mu.Unlock()
	if sent != "x\r" || came != "yz" {
		t.Errorf("sent %q, came %q", sent, came)
	}
}

func TestCheckConsole(t *testing.T) {
	for _, tt := range []struct {
		device string
		baud   int
		says   string
	}{
		{"/dev/ttyUSB0", 0, ""}, {"/dev/ttyUSB0", 9600, ""}, {"COM3", 0, ""}, {"tcp://192.0.2.1:2001", 0, ""}, {"tcp://[2001:db8::1]:2001", 0, ""},
		{"", 0, "no console"}, {"/dev/ttyUSB0", -1, "cannot be -1"}, {"telnet://192.0.2.1:2001", 0, "only tcp://"},
		{"tcp://192.0.2.1:2001", 9600, "sets the speed"}, {"tcp://192.0.2.1", 0, "HOST:PORT"}, {"tcp://:2001", 0, "HOST:PORT"}, {"tcp://h:", 0, "HOST:PORT"},
		{"tcp://admin@h:1", 0, "@"},
	} {
		err := CheckConsole(tt.device, tt.baud)
		if (err == nil) != (tt.says == "") || err != nil && (!errors.Is(err, model.ErrConfig) || !strings.Contains(err.Error(), tt.says)) {
			t.Errorf("CheckConsole(%q, %d) = %v, want %q", tt.device, tt.baud, err, tt.says)
		}
		if err != nil {
			if _, err := NewSerialTransport(SerialConfig{Device: tt.device, Baud: tt.baud}); !errors.Is(err, model.ErrConfig) {
				t.Errorf("NewSerialTransport(%q, %d) = %v", tt.device, tt.baud, err)
			}
		}
	}
}

// A console that logged itself out would take a command for a user name.
func TestSerialWritesNothingAtALoginPrompt(t *testing.T) {
	c := newFakeLine(inTurn(map[string][]string{firstKeys: {"\r\nUser:"}, "admin\r": {"\r\nPassword:"}, "s3cret\r": {"\r\n(SW) >"}}))
	tr, err := loginOn(t, c, false)
	if err != nil {
		t.Fatal(err)
	}
	typed := c.keys()
	c.print("\r\nSession timed out\r\n\r\nUser:")
	for shown, buf := "", make([]byte, 100); !strings.HasSuffix(shown, "User:"); {
		n, err := tr.Read(buf)
		if err != nil {
			t.Fatal(err)
		}
		shown += string(buf[:n])
	}
	if _, err := tr.Write([]byte("show vlan\r")); err == nil || !strings.Contains(err.Error(), "ended the session") || c.keys() != typed {
		t.Errorf("Write = %v, typed %q", err, strings.TrimPrefix(c.keys(), typed))
	}
	if err := tr.Close(); err != nil || c.keys() != typed { // nothing to log out of
		t.Errorf("Close = %v, typed %q", err, strings.TrimPrefix(c.keys(), typed))
	}
}

// That session is not to be used, but it is open, so it is logged out.
func TestSerialLogsOutWhereAnEmptyPasswordWasRight(t *testing.T) {
	c := newFakeLine(inTurn(map[string][]string{firstKeys: {"\r\nPassword:"}, "\r": {"\r\n(SW) >"}, "logout\r": {"\r\nUser:"}}))
	tr, err := loginOn(t, c, true)
	if err == nil || !strings.Contains(err.Error(), "an empty one was right") {
		t.Errorf("login = %v", err)
	}
	if err := tr.Close(); err != nil || c.keys() != firstKeys+"\rlogout\r" {
		t.Errorf("Close = %v after %q", err, c.keys())
	}
}
