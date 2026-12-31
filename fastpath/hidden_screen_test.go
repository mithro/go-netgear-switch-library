package fastpath

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/synctest"

	"github.com/mithro/go-netgear-switch-library/model"
)

// brokenSwitch is a switch with communities on a line that breaks once, after so many
// bytes of what it sends from the first command that has or shows their names.
type brokenSwitch struct {
	mu       sync.Mutex
	commands *communitySwitch
	// fault is what happens then: "hang up"; "stall", which only ends with the connection; or
	// "repeat": from then on every Enter and every new session gets the next few bytes.
	fault    string
	after    int
	broken   bool
	counting bool
	rest     string // what did not get through
	line     string
	wrap     string // sent in the echo where a line of 80 columns is full
	host     string // in the prompt, or "" for SW
	asks     string // "user", "password" or "" for a command; a console keeps it
}

// brokenLine is one connection to it.
type brokenLine struct {
	sw       *brokenSwitch
	data     chan []byte
	hungUp   chan struct{}
	closed   chan struct{}
	silenced bool
}

func (s *brokenSwitch) open(console bool) *brokenLine {
	s.mu.Lock()
	defer s.mu.Unlock()
	l := &brokenLine{sw: s, data: make(chan []byte, 10_000), hungUp: make(chan struct{}), closed: make(chan struct{})}
	s.line = ""
	if !console {
		s.asks, s.commands.config = "", false
		l.data <- []byte("\r\n(SW) >")
	} else if s.rest != "" { // the console goes on where it was
		l.data <- []byte(s.rest)
	}
	return l
}

func (l *brokenLine) Read(p []byte) (int, error) {
	select {
	case data := <-l.data:
		return copy(p, data), nil
	default:
	}
	select {
	case data := <-l.data:
		return copy(p, data), nil
	case <-l.hungUp:
		return 0, io.EOF
	case <-l.closed:
		return 0, errors.New("closed")
	}
}

func (l *brokenLine) Close() error {
	select {
	case <-l.closed:
	default:
		close(l.closed)
	}
	return nil
}

func (l *brokenLine) Write(p []byte) (int, error) {
	l.sw.mu.Lock()
	defer l.sw.mu.Unlock()
	for _, c := range string(p) {
		switch c {
		case '\x15':
			l.sw.line = ""
		case '\n':
		case '\r':
			line := l.sw.line
			l.sw.line = ""
			l.send(l.sw.answer(line))
		default:
			l.sw.line += string(c)
		}
	}
	return len(p), nil
}

func (s *brokenSwitch) prompt() string {
	switch {
	case s.asks == "user":
		return "\r\nUser:"
	case s.asks == "password":
		return "\r\nPassword:"
	case s.commands.config:
		return "\r\n(" + cmp.Or(s.host, "SW") + ") (Config)#"
	}
	return "\r\n(" + cmp.Or(s.host, "SW") + ") #"
}

func (s *brokenSwitch) answer(line string) string {
	out, echo := "", line
	if at := 80 - len(strings.TrimPrefix(s.prompt(), "\r\n")); s.wrap != "" && len(line) > at {
		echo = line[:at] + s.wrap + line[at:]
	}
	switch {
	case s.asks == "user" && line != "":
		s.asks = "password"
	case s.asks == "password":
		s.asks, echo = "", ""
	case line == "logout":
		s.asks = "user"
	case line == "" || line == "enable" || line == "terminal length 0":
	default:
		s.counting = s.counting || hasSecrets(line)
		s.commands.calls = append(s.commands.calls, line)
		out = "\r\n" + strings.ReplaceAll(s.commands.do(line), "\n", "\r\n")
	}
	return echo + out + s.prompt()
}

func (l *brokenLine) send(text string) {
	s := l.sw
	switch {
	case s.broken && s.fault == "repeat":
		text = s.rest
	case l.silenced:
		return
	case s.counting && !s.broken && len(text) > s.after:
		s.broken, l.silenced = true, true
		text, s.rest = text[:s.after], text[s.after:]
		if s.fault == "repeat" {
			s.rest = s.rest[:min(15, len(s.rest))]
		}
		defer func() {
			if s.fault == "hang up" {
				close(l.hungUp)
			}
		}()
	case s.counting && !s.broken:
		s.after -= len(text)
	}
	if text != "" {
		l.data <- []byte(text)
	}
}

// renewing opens sessions as the root package does, and keeps every error.
type renewing struct {
	open func() (*ShellDriver, error)
	d    *ShellDriver
	lost error
	errs []error
}

func (r *renewing) note(err error) error {
	r.errs = append(r.errs, err)
	return err
}

func (r *renewing) Run(ctx context.Context, command string) (string, error) {
	if r.lost != nil {
		return "", r.note(fmt.Errorf("%w: the session has failed: %w", ErrNotSent, r.lost))
	}
	if r.d == nil {
		d, err := r.open()
		if r.note(err) != nil {
			return "", err
		}
		r.d = d
	}
	out, err := r.d.Run(ctx, command)
	if errors.Is(err, ErrCliTransport) {
		_ = r.Close()
		r.lost = err
	}
	return out, r.note(err)
}

func (r *renewing) Renew(cause error) {
	if errors.Is(cause, ErrCliWrongAnswer) {
		_ = r.Close()
	}
	r.lost = nil
}

func (r *renewing) Close() error {
	if r.d == nil {
		return nil
	}
	d := r.d
	r.d = nil
	return r.note(d.Close())
}

func (r *renewing) RunSCPCopy(context.Context, string, string) (string, error)   { panic("unused") }
func (r *renewing) RunWriteMemory(context.Context, string, bool) (string, error) { panic("unused") }
func (r *renewing) RunReload(context.Context, string) error                      { panic("unused") }

// The line breaks at each byte of what the switch sends while a table or a change is under
// way. Neither that, nor the logout, nor the next session gives away a name or part of one.
func TestNoErrorShowsACommunityWhereverTheLineBreaks(t *testing.T) {
	m, err := model.GetModel("m4300-24x")
	if err != nil {
		t.Fatal(err)
	}
	operations := map[string]func(context.Context, *Writer) error{
		"read": func(ctx context.Context, w *Writer) error { _, err := w.reader.GetSNMPAccess(ctx); return err },
		"log":  func(ctx context.Context, w *Writer) error { _, err := w.savedLogLines(ctx); return err },
		"add": func(ctx context.Context, w *Writer) error {
			_, err := w.AddSNMPCommunity(ctx, model.NewSNMPCommunityName("Zzqx-new"), writeNet, true)
			return err
		},
		"change": func(ctx context.Context, w *Writer) error {
			_, err := w.ChangeSNMPCommunity(ctx, second, readNet, true)
			return err
		},
		"remove": func(ctx context.Context, w *Writer) error {
			_, err := w.RemoveSNMPCommunity(ctx, second, true)
			return err
		},
	}
	for _, over := range []string{"console", "network"} {
		for _, fault := range []string{"hang up", "stall", "repeat"} {
			for name, operation := range operations {
				t.Run(over+"/"+fault+"/"+name, func(t *testing.T) {
					t.Parallel()
					device := "/dev/" + strings.ReplaceAll(t.Name(), " ", "-")
					for after := 0; ; after++ {
						more := true
						synctest.Test(t, func(t *testing.T) { more = breakAt(t, m, device, over == "console", fault, after, operation) })
						if !more || t.Failed() {
							if after < 100 {
								t.Errorf("only %d places", after)
							}
							return
						}
					}
				})
			}
		}
	}
}

// breakAt reports whether the operation got to that byte.
func breakAt(t *testing.T, m *model.SwitchModel, device string, console bool, fault string, after int, operation func(context.Context, *Writer) error) bool {
	commands := &communitySwitch{fresh: community("", model.SNMPReadOnly, "0.0.0.0", "0.0.0.0"), log: "<190> snmp-server community mode Zzqx-one\n<190> snmp-server community rw Zzqx-two",
		list: []model.SNMPCommunity{community("Zzqx-one", model.SNMPReadOnly, "0.0.0.0", "0.0.0.0"), community("Zzqx-two", model.SNMPReadWrite, "192.0.2.0", "255.255.255.0")}}
	sw := &brokenSwitch{commands: commands, fault: fault, after: after}
	if console {
		sw.asks = "user"
	}
	line := "network " + device
	if console {
		line = "console " + device
	}
	brokenScreens.Delete(line)
	session := &renewing{}
	session.open = func() (*ShellDriver, error) {
		var transport Transport = sw.open(console)
		if console {
			serial := newSerialTransport(transport, SerialConfig{Device: device, Password: "s3cret"})
			if err := serial.login(t.Context(), "admin", "s3cret", false); err != nil {
				return nil, errors.Join(err, serial.Close())
			}
			transport = serial
		} else {
			network := &struct {
				screen
				Transport
			}{Transport: transport}
			network.of(line)
			transport = network
		}
		d := NewShellDriver(transport, ShellDriverConfig{})
		if err := d.Setup(t.Context()); err != nil {
			return nil, errors.Join(err, transport.Close())
		}
		return d, nil
	}
	w, err := NewWriter(session, m)
	if err != nil {
		t.Fatal(err)
	}
	err = session.note(operation(t.Context(), w))
	if !sw.broken {
		if err != nil {
			t.Errorf("without a fault: %v", err)
		}
		_ = session.Close()
		return false
	}
	_ = session.Close()
	// Another Switch of the same program.
	session.lost = nil
	_, _ = session.Run(t.Context(), "show hosts")
	_ = session.Close()
	// Somebody logs out there by hand, and then nothing is hidden any more.
	session.lost = nil
	sw.fault, sw.rest, commands.config = "", "", false
	if console {
		sw.asks = "user"
	}
	_, err = session.Run(t.Context(), "show hosts")
	_ = session.Close()
	if _, still := brokenScreens.Load(line); err != nil || still {
		t.Errorf("byte %d: after a login that worked: still hidden %v, %v", after, still, err)
	}
	var texts []string
	for _, err := range session.errs {
		texts = append(texts, everyText(err)...)
	}
	for _, text := range texts {
		if strings.Contains(text, "Zz") || strings.Contains(text, "qx") || strings.Contains(text, "-one") || strings.Contains(text, "-two") {
			t.Errorf("byte %d: a name is in %s", after, text)
		}
	}
	if sent := commands.changes(); len(slices.Compact(slices.Sorted(slices.Values(sent)))) != len(sent) {
		t.Errorf("byte %d: a command was sent twice: %q", after, sent)
	}
	return true
}

// The longest commands do not fit in 80 columns with the prompt. The echo is still found if
// the switch breaks the line, in any of these ways. If it draws the line again in part, the
// change stops, and what the switch has is read.
func TestLongCommunityCommandsOnANarrowConsole(t *testing.T) {
	m, err := model.GetModel("m4300-24x")
	if err != nil {
		t.Fatal(err)
	}
	const name = "Zzqx-16-letters_"
	for wrap, works := range map[string]bool{"\r\n": true, "\n": true, "\r": true, " \r": true, " \b": true, "\x1b[K\r\n": true, "\r(M4300-24X) $": false} {
		synctest.Test(t, func(t *testing.T) {
			commands := &communitySwitch{fresh: community("", model.SNMPReadOnly, "0.0.0.0", "0.0.0.0")}
			sw := &brokenSwitch{commands: commands, after: 1 << 30, asks: "user", wrap: wrap, host: "M4300-24X"}
			serial := newSerialTransport(sw.open(true), SerialConfig{Device: "/dev/" + t.Name(), Password: "s3cret"})
			if err := serial.login(t.Context(), "admin", "s3cret", false); err != nil {
				t.Fatal(err)
			}
			d := NewShellDriver(serial, ShellDriverConfig{})
			if err := d.Setup(t.Context()); err != nil {
				t.Fatal(err)
			}
			w, err := NewWriter(d, m)
			if err != nil {
				t.Fatal(err)
			}
			_, err = w.AddSNMPCommunity(t.Context(), model.NewSNMPCommunityName(name), model.SNMPCommunitySettings{Access: model.SNMPReadWrite, AllowFrom: "192.100.200.128/25"}, false)
			long := slices.ContainsFunc(commands.changes(), func(c string) bool { return len("(M4300-24X) (Config)#"+c) > 80 })
			if !long || (err == nil) != works || works && !commands.list[0].Active() || !works && commands.list[0].Active() {
				t.Errorf("%q: %v, a long command %v, and the switch has %v", wrap, err, long, commands.list)
			}
			for _, text := range append(everyText(err), everyText(d.Close())...) {
				if strings.Contains(text, "Zz") {
					t.Errorf("%q: a name is in %s", wrap, text)
				}
			}
		})
	}
}

// everyText is what err and all that it wraps say.
func everyText(err error) []string {
	if err == nil {
		return nil
	}
	out := []string{fmt.Sprintf("%v %+v %#v", err, err, err)}
	switch e := err.(type) { //nolint:errorlint // each layer is looked at
	case interface{ Unwrap() error }:
		out = append(out, everyText(e.Unwrap())...)
	case interface{ Unwrap() []error }:
		for _, err := range e.Unwrap() {
			out = append(out, everyText(err)...)
		}
	}
	return out
}
