package fastpath

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"net"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/mithro/go-netgear-switch-library/internal/cli"
	gossh "golang.org/x/crypto/ssh"
)

// logging is a switch that prints a log line every few milliseconds, whatever else it
// says. Its reads end when it is closed, as those of the real transports do.
type logging struct {
	answer func(written string) string
	every  time.Duration // 0 is a switch that says nothing by itself

	mu     sync.Mutex
	writes []string
	text   chan string
	closed chan struct{}
}

func newLogging(answer func(string) string) *logging {
	return &logging{answer: answer, every: 5 * time.Millisecond, text: make(chan string, 100), closed: make(chan struct{})}
}

func (l *logging) Read(p []byte) (int, error) {
	var tick <-chan time.Time
	if l.every > 0 {
		tick = time.After(l.every)
	}
	select {
	case text := <-l.text:
		return copy(p, text), nil
	case <-l.closed:
		return 0, io.EOF
	case <-tick:
		return copy(p, "<189> Link up\r\n"), nil
	}
}

func (l *logging) Write(p []byte) (int, error) {
	l.mu.Lock()
	l.writes = append(l.writes, strings.TrimSpace(string(p)))
	l.mu.Unlock()
	if text := l.answer(strings.TrimSpace(string(p))); text != "" {
		l.text <- text
	}
	return len(p), nil
}

func (l *logging) Close() error { close(l.closed); return nil }

func (l *logging) sent() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return strings.Join(l.writes, "|")
}

// logIn returns a driver on l that knows its prompt, with short limits.
func logIn(l *logging) *ShellDriver {
	d := NewShellDriver(l, ShellDriverConfig{})
	d.shell = shell{echoes: true}
	d.shell.learn("(SW)")
	const long = time.Minute
	d.limits = limits{answer: long, login: long, copying: long, reload: long, cancelShow: 20 * time.Millisecond, cancelChange: 60 * time.Millisecond, cancelCopy: 60 * time.Millisecond, bytes: 1 << 20}
	return d
}

// within fails the test if what takes longer than a few seconds.
func within(t *testing.T, name string, what func() error) error {
	t.Helper()
	ended := make(chan error, 1)
	go func() { ended <- what() }()
	select {
	case err := <-ended:
		return err
	case <-time.After(5 * time.Second):
		t.Fatalf("%s: still waiting", name)
		return nil
	}
}

// waits are the commands that wait for a switch.
var waits = map[string]func(context.Context, *ShellDriver) error{
	"show":   func(ctx context.Context, d *ShellDriver) error { _, err := d.Run(ctx, "show x"); return err },
	"change": func(ctx context.Context, d *ShellDriver) error { _, err := d.Run(ctx, "vlan 5"); return err },
	"write memory": func(ctx context.Context, d *ShellDriver) error {
		_, err := d.RunWriteMemory(ctx, "write memory", false)
		return err
	},
	"copy": func(ctx context.Context, d *ShellDriver) error {
		_, err := d.RunSCPCopy(ctx, "copy scp://a@b/c nvram:x", "pw")
		return err
	},
	"reload": func(ctx context.Context, d *ShellDriver) error { return d.RunReload(ctx, "reload") },
}

// A switch that answers without a prompt, but goes on logging, or that says nothing at
// all, holds up nobody whose context has ended, nor anybody for longer than the limit.
func TestWaitsEnd(t *testing.T) {
	for name, wait := range waits {
		for _, every := range []time.Duration{0, 5 * time.Millisecond} {
			for _, cancelled := range []bool{true, false} {
				what := fmt.Sprintf("%s, a line every %s, cancelled %v", name, every, cancelled)
				l := newLogging(func(command string) string { return command + "\r\n" })
				l.every = every
				d := logIn(l)
				ctx, cancel := context.WithCancel(t.Context())
				if cancelled {
					time.AfterFunc(20*time.Millisecond, cancel)
				} else {
					d.limits.answer, d.limits.copying, d.limits.reload = 50*time.Millisecond, 50*time.Millisecond, 50*time.Millisecond
				}
				err := within(t, what, func() error { return wait(ctx, d) })
				cancel()
				if !errors.Is(err, ErrCliTransport) || errors.Is(err, ErrNotSent) || errors.Is(err, context.Canceled) != cancelled {
					t.Errorf("%s: %v", what, err)
				}
				doubt := strings.Contains(err.Error(), "whether it was carried out is not known") || strings.Contains(err.Error(), "outcome unknown")
				if doubt != (name != "show") {
					t.Errorf("%s: %v", what, err)
				}
				before := l.sent()
				if _, err := d.Run(t.Context(), "exit"); !errors.Is(err, ErrNotSent) || l.sent() != before || strings.Contains(before, "|") {
					t.Errorf("%s: afterwards %v, sent %q", what, err, l.sent())
				}
				_ = d.Close()
			}
		}
	}
}

// An answer that comes soon after the context has ended still counts, and the session can
// go on, so that a write can leave its mode and turn things on again.
func TestAnswerSoonAfterTheContextEnded(t *testing.T) {
	for name, wait := range waits {
		if name == "reload" { // never answers a question then
			continue
		}
		var l *logging
		ctx, cancel := context.WithCancel(t.Context())
		l = newLogging(func(command string) string {
			if command == "exit" {
				return "exit\r\n(SW) #"
			}
			cancel()
			time.AfterFunc(20*time.Millisecond, func() { l.text <- command + "\r\nbytes transferred\r\n(SW) #" })
			return ""
		})
		l.every = 0
		d := logIn(l)
		d.limits.cancelShow, d.limits.cancelChange, d.limits.cancelCopy = 3*time.Second, 3*time.Second, 3*time.Second
		if err := within(t, name, func() error { return wait(ctx, d) }); err != nil {
			t.Errorf("%s: %v", name, err)
		}
		if _, err := d.Run(context.WithoutCancel(ctx), "exit"); err != nil {
			t.Errorf("%s: then %v", name, err)
		}
		_ = d.Close()
	}
}

// A long answer that keeps coming is not cut off by the number of reads.
func TestLongAnswerInSmallPieces(t *testing.T) {
	l := newLogging(func(string) string { return "" })
	l.every, l.text = 0, make(chan string, 20_000)
	l.text <- "show x\r\n"
	for range 15_000 {
		l.text <- "row\r\n"
	}
	l.text <- "(SW) #"
	d := logIn(l)
	var out string
	err := within(t, "long answer", func() (err error) { out, err = d.Run(t.Context(), "show x"); return err })
	if err != nil || strings.Count(out, "row") != 15_000 {
		t.Errorf("%d rows, %v", strings.Count(out, "row"), err)
	}
}

// A copy may go on for as long as it prints something, but the prompt must follow its end.
func TestCopyThatMakesProgress(t *testing.T) {
	for _, prompt := range []bool{true, false} {
		var l *logging
		l = newLogging(func(command string) string {
			go func() {
				for range 30 {
					time.Sleep(5 * time.Millisecond)
					l.text <- "."
				}
				l.text <- "\r\n100 bytes transferred\r\n"
				if prompt {
					l.text <- "(SW) #"
				}
			}()
			return command + "\r\n"
		})
		l.every = 0
		d := logIn(l)
		d.limits.answer, d.limits.login = 50*time.Millisecond, 100*time.Millisecond
		err := within(t, "copy", func() error { return waits["copy"](t.Context(), d) })
		if prompt && err != nil || !prompt && !errors.Is(err, errCutOff) {
			t.Errorf("prompt %v: %v", prompt, err)
		}
		_ = d.Close()
	}
}

// The login ends at its limit and with the context, whatever the switch goes on printing.
func TestSetupEnds(t *testing.T) {
	for name, answer := range map[string]func(string) string{
		"no prompt": func(string) string { return "" },
		"no prompt after enable": func(command string) string {
			if command == "" {
				return "(SW) >"
			}
			return ""
		},
		"a prompt that cannot be learned": func(command string) string {
			return map[string]string{"": "(SW) >", "enable": "enable\r\n(SW) #", "terminal length 0": "odd\r\n(OTHER) #\r\n<189> x\r\n"}[command]
		},
	} {
		for _, cancelled := range []bool{true, false} {
			l := newLogging(answer)
			if banner := answer(""); banner != "" {
				l.text <- banner
			}
			d := NewShellDriver(l, ShellDriverConfig{EnablePassword: "geheim"})
			ctx, cancel := context.WithCancel(t.Context())
			if cancelled {
				time.AfterFunc(50*time.Millisecond, cancel)
			} else {
				d.limits.login = 50 * time.Millisecond
			}
			err := within(t, name, func() error { return d.Setup(ctx) })
			cancel()
			if !errors.Is(err, ErrCliTransport) || !errors.Is(err, errCutOff) || errors.Is(err, context.Canceled) != cancelled {
				t.Errorf("%s, cancelled %v: %v", name, cancelled, err)
			}
			if asks := strings.Contains(err.Error(), howToReport("")); asks == cancelled {
				t.Errorf("%s, cancelled %v: %v", name, cancelled, err)
			}
			_ = d.Close()
		}
	}
}

// telnetServer serves one connection and tells what it was sent.
func telnetServer(t *testing.T, serve func(net.Conn)) (cfg TelnetConfig, received func() string) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	all := make(chan string, 1)
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			all <- ""
			return
		}
		defer func() { _ = conn.Close() }()
		go serve(conn)
		text, _ := io.ReadAll(conn)
		all <- string(text)
	}()
	return TelnetConfig{Host: "127.0.0.1", Port: ln.Addr().(*net.TCPAddr).Port, Username: "admin", Password: "geheim"},
		func() string { _ = ln.Close(); return <-all }
}

// logTo prints log lines until the connection ends.
func logTo(conn net.Conn) {
	for {
		if _, err := conn.Write([]byte("<189> Link up\r\n")); err != nil {
			return
		}
		time.Sleep(time.Millisecond)
	}
}

// A telnet server that never asks for the user holds up the login neither beyond its limit
// nor once the context has ended.
func TestTelnetLoginHasALimit(t *testing.T) {
	usual := chosenLimits.login
	defer func() { chosenLimits.login = usual }()
	for _, cancelled := range []bool{true, false} {
		cfg, received := telnetServer(t, logTo)
		ctx, cancel := context.WithCancel(t.Context())
		chosenLimits.login = time.Minute
		if cancelled {
			time.AfterFunc(50*time.Millisecond, cancel)
		} else {
			chosenLimits.login = 50 * time.Millisecond
		}
		err := within(t, "telnet", func() error { _, err := dialTelnet(ctx, cfg); return err })
		if !errors.Is(err, ErrCliTransport) || !strings.Contains(err.Error(), "cut short") || errors.Is(err, context.Canceled) != cancelled {
			t.Errorf("cancelled %v: %v", cancelled, err)
		}
		if got := received(); got != "" {
			t.Errorf("sent %q", got)
		}
		cancel()
	}

	chosenLimits.login = usual
	cfg, received := telnetServer(t, func(conn net.Conn) {
		for _, part := range []string{"Us", "er:", "Pass", "word:"} {
			_, _ = conn.Write([]byte(part))
			time.Sleep(20 * time.Millisecond)
		}
	})
	tr, err := NewTelnetTransport(cfg)
	if err != nil {
		t.Fatalf("in pieces: %v", err)
	}
	_ = tr.Close()
	if got := received(); got != "admin\r\ngeheim\r\n" {
		t.Errorf("sent %q", got)
	}
}

// endsWhen writes to a connection as usual, but ends a context first when told so.
type endsWhen struct {
	net.Conn
	read func() // called after each read
}

func (c endsWhen) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	c.read()
	return n, err
}

// A question that came at the moment the context ended is not answered.
func TestTelnetLoginSendsNothingAfterTheEnd(t *testing.T) {
	for i, want := range []string{"", "admin\r\n"} { // the question at which the context ends
		server, client := net.Pipe()
		sent := make(chan string, 1)
		go func() {
			_, _ = server.Write([]byte("User:"))
			_ = server.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
			buf := make([]byte, 100)
			n, _ := server.Read(buf)
			if n > 0 {
				_, _ = server.Write([]byte("Password:"))
				more, _ := server.Read(buf[n:])
				n += more
			}
			sent <- string(buf[:n])
		}()
		ctx, cancel := context.WithCancel(t.Context())
		reads := 0
		conn := endsWhen{client, func() {
			if reads == i {
				cancel()
			}
			reads++
		}}
		err := telnetLogin(ctx, &telnetTransport{tc: newTelnetConn(conn), conn: conn}, "admin", "geheim")
		if got := <-sent; !errors.Is(err, context.Canceled) || got != want {
			t.Errorf("question %d: %v, sent %q", i, err, got)
		}
		_, _ = server.Close(), client.Close()
	}
}

// An SSH server that says nothing, or whose key exchange the context does not outlive, gets
// no password and holds up nobody.
func TestSSHLoginEndsWithTheContext(t *testing.T) {
	cfg, _ := telnetServer(t, func(net.Conn) {})
	ctx, cancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
	defer cancel()
	err := within(t, "silent", func() error {
		_, err := dialSSH(ctx, SSHConfig{Host: cfg.Host, Port: cfg.Port, Username: "admin", Password: "geheim"})
		return err
	})
	if !errors.Is(err, ErrCliTransport) || !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("silent: %v", err)
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	_, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	hostKey, err := gossh.NewSignerFromKey(private)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel = context.WithCancel(t.Context())
	defer cancel()
	config := &gossh.ServerConfig{
		BannerCallback: func(gossh.ConnMetadata) string { cancel(); return "" },
		PasswordCallback: func(gossh.ConnMetadata, []byte) (*gossh.Permissions, error) {
			t.Error("the password was sent after the end")
			return nil, nil
		},
	}
	config.AddHostKey(hostKey)
	served := make(chan struct{})
	go func() {
		defer close(served)
		if conn, err := ln.Accept(); err == nil {
			_, _, _, _ = gossh.NewServerConn(conn, config)
			_ = conn.Close()
		}
	}()
	err = within(t, "after the key exchange", func() error {
		_, err := dialSSH(ctx, SSHConfig{Host: "127.0.0.1", Port: ln.Addr().(*net.TCPAddr).Port, Username: "admin", Password: "geheim"})
		return err
	})
	if !errors.Is(err, context.Canceled) {
		t.Errorf("after the key exchange: %v", err)
	}
	<-served
}

// How long a command may go on depends on what it does.
func TestGraceOfEachCommand(t *testing.T) {
	const short, long, copying = 1, 2, 3
	const at = 40 * time.Millisecond // when the answer comes
	for _, c := range []struct {
		what  string
		grace int
		run   func(context.Context, *ShellDriver) error
	}{
		{"show", short, waits["show"]},
		{"exit", short, func(ctx context.Context, d *ShellDriver) error { _, err := d.Run(ctx, "exit"); return err }},
		{"paging", short, func(ctx context.Context, d *ShellDriver) error { _, err := d.Run(ctx, "terminal length 0"); return err }},
		{"change", long, waits["change"]},
		{"write memory", long, waits["write memory"]},
		{"copy", copying, waits["copy"]},
	} {
		for grace := short; grace <= copying; grace++ { // the only one that is long enough
			ctx, cancel := context.WithCancel(t.Context())
			var l *logging
			l = newLogging(func(command string) string {
				cancel()
				time.AfterFunc(at, func() { l.text <- command + "\r\nbytes transferred\r\n(SW) #" })
				return ""
			})
			l.every = 0
			d := logIn(l)
			d.limits.cancelShow, d.limits.cancelChange, d.limits.cancelCopy = time.Millisecond, time.Millisecond, time.Millisecond
			*map[int]*time.Duration{short: &d.limits.cancelShow, long: &d.limits.cancelChange, copying: &d.limits.cancelCopy}[grace] = time.Minute
			err := within(t, c.what, func() error { return c.run(ctx, d) })
			if (err == nil) != (grace == c.grace) {
				t.Errorf("%s with grace %d: %v", c.what, grace, err)
			}
			_ = d.Close()
		}
	}
}

// A program that has to stop does not leave the copy its 2 minutes.
func TestHurryCutsACopyShort(t *testing.T) {
	for _, first := range []bool{true, false} { // before the context ends, or after
		l := newLogging(func(command string) string { return command + "\r\n" })
		d := logIn(l)
		d.limits.cancelCopy = time.Minute
		hurry := make(chan struct{})
		ctx, cancel := context.WithCancel(cli.WithHurry(t.Context(), hurry))
		if first {
			close(hurry)
			time.AfterFunc(20*time.Millisecond, cancel)
		} else {
			cancelled := time.AfterFunc(20*time.Millisecond, cancel)
			defer cancelled.Stop()
			time.AfterFunc(50*time.Millisecond, func() { close(hurry) })
		}
		if err := within(t, "copy", func() error { return waits["copy"](ctx, d) }); !errors.Is(err, context.Canceled) || !errors.Is(err, errCutOff) {
			t.Errorf("first %v: %v", first, err)
		}
		_ = d.Close()
	}
}

func TestCopyThatPrintsTooMuch(t *testing.T) {
	d := logIn(newLogging(func(command string) string { return command + "\r\n" }))
	d.limits.bytes = 500
	err := within(t, "copy", func() error { return waits["copy"](t.Context(), d) })
	if !errors.Is(err, errCutOff) || !strings.Contains(err.Error(), "carried out is not known") || !strings.Contains(err.Error(), "bytes") {
		t.Errorf("%v", err)
	}
	_ = d.Close()
}

// A reload that is cut off at a question which may not be complete yet did not happen.
func TestReloadCutOffAtAQuestion(t *testing.T) {
	l := newLogging(func(command string) string { return command + "\r\nReally do it?" })
	l.every = 0
	d := logIn(l)
	ctx, cancel := context.WithCancel(t.Context())
	time.AfterFunc(50*time.Millisecond, cancel)
	err := within(t, "reload", func() error { return waits["reload"](ctx, d) })
	if err == nil || !strings.Contains(err.Error(), "not rebooted") || !strings.Contains(err.Error(), "Really do it?") || l.sent() != "reload" {
		t.Errorf("%v, sent %q", err, l.sent())
	}
	_ = d.Close()
}

// The read that a cancelled command leaves behind ends with the session.
func TestCancelledWaitLeavesNoGoroutine(t *testing.T) {
	reads := func() int {
		stacks := make([]byte, 1<<20)
		return strings.Count(string(stacks[:runtime.Stack(stacks, true)]), "(*logging).Read(")
	}
	none := func(when string) {
		t.Helper()
		for end := time.Now().Add(5 * time.Second); reads() != 0; time.Sleep(5 * time.Millisecond) {
			if time.Now().After(end) {
				t.Fatalf("%s: a read goes on", when)
			}
		}
	}
	none("after the earlier tests")
	l := newLogging(func(string) string { return "" })
	l.every = 0
	d := logIn(l)
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Millisecond)
	defer cancel()
	_ = within(t, "show", func() error { return waits["show"](ctx, d) })
	ended, end := context.WithCancel(t.Context())
	end()
	late := logIn(l)
	if _, err := late.read(ended, make([]byte, recvChunkSize)); !errors.Is(err, errCutOff) || late.pending != nil {
		t.Errorf("%v; another read began: %v", err, late.pending != nil)
	}
	if n := reads(); n != 1 {
		t.Errorf("%d reads under way, want the one left behind", n)
	}
	_ = d.Close()
	none("after Close")
}

func TestLeavingAModeHasALimit(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	s := &scriptedSession{runFn: func(ctx context.Context, _ string) (string, error) {
		if end, limited := ctx.Deadline(); ctx.Err() != nil || !limited || time.Until(end) > chosenLimits.cancelChange-chosenLimits.cancelShow {
			t.Errorf("err %v, deadline %v", ctx.Err(), end)
		}
		return "", nil
	}}
	_ = leaveMode(ctx, s, "exit", 2)
	if len(s.calls) != 2 {
		t.Errorf("sent %q", s.calls)
	}
}

// What the limits must allow: a MAC table of 16,000 rows of 60 characters at 9600 baud.
func TestLimitsAllowALongTableOnASlowConsole(t *testing.T) {
	const table = 16_000 * 60
	if took := table / 960 * time.Second; took > chosenLimits.answer || table > chosenLimits.bytes {
		t.Errorf("it takes %s; limits %+v", took, chosenLimits)
	}
	if chosenLimits.cancelChange < defaultTelnetTimeout {
		t.Error("a cancelled change gets less time than a silent switch")
	}
}
