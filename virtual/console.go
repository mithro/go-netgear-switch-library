package virtual

// console.go is the serial console. No switch's console was captured: everything in this
// file about what a switch does is ASSUMED, except where a manual is named.

import (
	"bufio"
	"context"
	"errors"
	"io"
	"net"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/mithro/go-netgear-switch-library/fastpath"
	"github.com/mithro/go-netgear-switch-library/model"
)

// ConsoleFace is the fake's serial console: the same command line as [SSHFace]
// and [TelnetFace], on whatever stands in for the serial line, such as a
// pseudo-terminal. It shows nothing until a key is pressed. A session stays open
// when the client leaves the line, until "logout" ends it.
//
// ASSUMED: no console was captured. That it asks for the login as telnet does, and
// asks again after a wrong password, are guesses. "logout" and Ctrl-U, which deletes the
// line typed so far, are in the M4300's CLI manual.
type ConsoleFace struct {
	state    *State
	spec     *fastpath.CliModelSpec
	username string
	password string

	// Prints is printed at once, as by a boot or for a log, before anything is read.
	Prints string
	// Screen is what the first Enter shows instead of a login prompt or a command
	// prompt: the question of a command that somebody left there. The console then
	// says nothing more.
	Screen string
	// LoggedIn starts at a command prompt, where somebody left it.
	LoggedIn bool
	// NamedAlready starts at the password prompt: somebody typed a user name and left.
	NamedAlready bool
	// HalfTyped is what somebody typed there without an Enter.
	HalfTyped string
	// Before are commands that were run before that, such as "configure terminal".
	Before []string
	// LogAfterLogin is printed after the first "User:", as a log line can be.
	LogAfterLogin string
	// LFIsEnter makes an LF after a CR a second Enter.
	LFIsEnter bool
	// KeepsCtrlU makes Ctrl-U a character like any other.
	KeepsCtrlU bool
}

// NewConsoleFace returns a console with nobody logged in.
func NewConsoleFace(state *State, spec *fastpath.CliModelSpec, username, password string) *ConsoleFace {
	return &ConsoleFace{state: state, spec: spec, username: username, password: password}
}

// Serve answers what comes over line until reading or writing it fails, or a reboot has
// ended the session of a switch that does not restart (see RestartSim). After a restart
// Enter shows the login again. Its error is that of a login or of Before.
func (f *ConsoleFace) Serve(ctx context.Context, line io.ReadWriter) error {
	serial := &bootLine{Reader: line, state: f.state, boot: f.state.bootNow()}
	in := &cliInput{r: bufio.NewReader(serial), lfIsEnter: f.LFIsEnter, keepsCtrlU: f.KeepsCtrlU, typed: f.HalfTyped, serial: serial}
	err := f.serveAsLeft(ctx, line, in)
	for errors.Is(err, errRestarted) || errors.Is(err, errSessionEnded) {
		_, _ = in.r.Discard(in.r.Buffered()) // typed ahead; what came after the restart is in serial
		serial.next()
		in.skipLF = false
		if _, err = in.line(); err == nil {
			err = f.serveLogins(ctx, line, in, nil, false, "")
		}
	}
	return err
}

// serveAsLeft serves a console on which somebody may have left something. Its error is
// errRestarted or errSessionEnded if the switch restarts.
func (f *ConsoleFace) serveAsLeft(ctx context.Context, line io.ReadWriter, in *cliInput) error {
	write := func(text string) { _, _ = io.WriteString(line, text) }
	write(f.Prints)
	face := f.session(in, line)
	for _, command := range f.Before {
		if _, err := face.Run(ctx, command); err != nil {
			return err
		}
	}
	if !f.NamedAlready {
		command, err := in.line()
		if err != nil {
			return err
		}
		if f.LoggedIn && command != "" { // the end of what somebody typed
			answer, err := face.answer(command)
			if err != nil {
				return err
			}
			write("\r\n" + answer)
		}
	}
	if f.Screen != "" {
		write(f.Screen)
		_, err := io.Copy(io.Discard, in.r)
		if errors.Is(err, errRestarted) {
			return err
		}
		return nil
	}
	if !f.LoggedIn {
		face = nil
	}
	return f.serveLogins(ctx, line, in, face, f.NamedAlready, f.LogAfterLogin)
}

// serveLogins serves one session after another, the first in face if that is not nil.
func (f *ConsoleFace) serveLogins(ctx context.Context, line io.ReadWriter, in *cliInput, face *CliFace, named bool, logLine string) error {
	write := func(text string) { _, _ = io.WriteString(line, text) }
	f.state.LockState()
	modelKey := f.state.ModelKey
	f.state.UnlockState()
	for ; ; face = nil {
		for face == nil {
			user := ""
			if !named {
				write("\r\nUser:" + logLine)
				logLine = ""
				var err error
				if user, err = in.line(); err != nil {
					return err
				}
				if user == "" {
					continue
				}
				write(user + "\r\nPassword:")
			}
			named = false
			f.state.received.userNames.Add(1)
			password, err := in.line()
			if err != nil {
				return err
			}
			f.state.received.passwords.Add(1)
			write(strings.Repeat("*", len(password)) + "\r\n")
			if user == f.username && password == f.password {
				face = f.session(in, line)
			}
		}
		write("\r\n")
		loggedOut := cliServe(ctx, line, in, face, modelKey)
		if in.serial.restarted() {
			return errRestarted
		}
		if !loggedOut {
			return nil
		}
	}
}

// session is a new one of the boot that in belongs to.
func (f *ConsoleFace) session(in *cliInput, line io.ReadWriter) *CliFace {
	face := NewCliFace(f.state, f.spec)
	face.boot, face.over = in.serial.boot, model.BackendConsole
	if l, ok := line.(*sharedLine); ok {
		face.hangUp = l.hangUp
	}
	return face
}

// consoleServer is a console on a pseudo-terminal, where there are any, and another one
// on a TCP port, which passes on every byte as it is, as a console server does.
type consoleServer struct {
	path     string
	port     int
	close    []io.Closer
	stop     context.CancelFunc
	finished sync.WaitGroup
}

func startConsoles(face func() *ConsoleFace, host string) (*consoleServer, error) {
	ctx, stop := context.WithCancel(context.Background())
	c := &consoleServer{stop: stop}
	serve := func(line io.ReadWriter) {
		c.finished.Go(func() { _ = face().Serve(ctx, line) })
	}
	if runtime.GOOS == "linux" {
		master, held, path, err := openPTY()
		if err != nil {
			return nil, err
		}
		c.path, c.close = path, append(c.close, master, held)
		serve(master)
	}
	listener, err := (&net.ListenConfig{}).Listen(context.Background(), "tcp", net.JoinHostPort(host, "0"))
	if err != nil {
		return nil, errors.Join(err, c.Stop())
	}
	c.port = listener.Addr().(*net.TCPAddr).Port
	line := newSharedLine()
	c.close = append(c.close, listener, line)
	c.finished.Go(func() {
		for {
			client, err := listener.Accept()
			if err != nil {
				return
			}
			c.finished.Go(func() { line.attach(client) })
		}
	})
	serve(line)
	return c, nil
}

// Stop ends the clients too.
func (c *consoleServer) Stop() error {
	c.stop()
	var errs []error
	for _, closer := range c.close {
		errs = append(errs, closer.Close())
	}
	c.finished.Wait()
	return errors.Join(errs...)
}

// sharedLine is a serial line that one client at a time can use over TCP.
type sharedLine struct {
	*io.PipeReader // what clients type
	typed          *io.PipeWriter

	mu     sync.Mutex
	client net.Conn
	closed bool
}

func newSharedLine() *sharedLine {
	l := &sharedLine{}
	l.PipeReader, l.typed = io.Pipe()
	return l
}

// attach serves client until it leaves. ser2net 4.6.4 refuses a second one in these
// words. One that comes right after another has left waits until that is noticed.
func (l *sharedLine) attach(client net.Conn) {
	defer func() { _ = client.Close() }()
	l.mu.Lock()
	for range 20 {
		if l.client == nil || l.closed {
			break
		}
		l.mu.Unlock()
		time.Sleep(10 * time.Millisecond)
		l.mu.Lock()
	}
	if l.client != nil || l.closed {
		l.mu.Unlock()
		_, _ = io.WriteString(client, "Port already in use\r\n")
		return
	}
	l.client = client
	l.mu.Unlock()
	_, _ = io.Copy(l.typed, client)
	l.mu.Lock()
	l.client = nil
	l.mu.Unlock()
}

// Write loses what is printed while there is no client, as a serial line does.
func (l *sharedLine) Write(p []byte) (int, error) {
	l.mu.Lock()
	client, closed := l.client, l.closed
	l.mu.Unlock()
	if closed {
		return 0, io.ErrClosedPipe
	}
	if client != nil {
		_, _ = client.Write(p)
	}
	return len(p), nil
}

// hangUp closes the connection of the client, as a console server can. The session goes on.
func (l *sharedLine) hangUp() {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.client != nil {
		_ = l.client.Close()
	}
}

func (l *sharedLine) Close() error {
	l.mu.Lock()
	client := l.client
	l.closed = true
	l.mu.Unlock()
	if client != nil {
		_ = client.Close()
	}
	_ = l.typed.Close()
	return l.PipeReader.Close()
}
