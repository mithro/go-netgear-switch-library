package recording

import (
	"context"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/mithro/go-netgear-switch-library/fastpath"
	"github.com/mithro/go-netgear-switch-library/internal/cli"
)

// Event is one piece of a session, as it went over the connection.
type Event struct {
	At   time.Time // when it was read or written
	Sent bool      // by this program, not by the switch
	Data []byte    // as it was read or written
}

// Stream collects the bytes of a session.
type Stream struct {
	mu     sync.Mutex
	events []Event
}

// Add appends a copy of data.
func (s *Stream) Add(sent bool, data []byte) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.events = append(s.events, Event{time.Now(), sent, append([]byte(nil), data...)})
}

// Events returns what was added so far.
func (s *Stream) Events() []Event {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]Event(nil), s.events...)
}

const (
	quietTime  = 500 * time.Millisecond // a prompt followed by so much silence is the end
	silentTime = 30 * time.Second
	maxOutput  = 16 << 20 // of one session
	maxTail    = 4096     // a prompt or question is shorter
)

var (
	promptRE   = regexp.MustCompile(`^[*!]? ?\((.+?)\) ?(?:\([^()]*\) ?)?[>#] ?$`)
	passwordRE = regexp.MustCompile(`(?i)^\s*password: ?$`)
	loginRE    = regexp.MustCompile(`(?i)^\s*(?:user(?: ?name)?|login): ?$`)
	// moreRE is ASSUMED: no pager of these switches was ever recorded.
	moreRE     = regexp.MustCompile(`(?i)^\s*-+ ?more ?-+`)
	questionRE = regexp.MustCompile(`(?i)\(y(?:es)? ?/ ?n(?:o)?\)|\?\s*$`)
	ansiRE     = regexp.MustCompile("\x1b\\[[0-9;?]*[A-Za-z]")
)

// lastLine is the line that the cursor is in, as a terminal shows it.
func lastLine(text string) string {
	text = text[strings.LastIndexByte(text, '\n')+1:]
	text = strings.ReplaceAll(ansiRE.ReplaceAllString(text, ""), "\x00", "")
	text = strings.TrimRight(text, "\r")
	text = text[strings.LastIndexByte(text, '\r')+1:]
	var line []byte
	for i := range len(text) {
		if text[i] != '\b' {
			line = append(line, text[i])
		} else if len(line) > 0 {
			line = line[:len(line)-1]
		}
	}
	return string(line)
}

// shellGuard lets only the plan through to a switch: its commands in their order, each
// at a prompt, the password once at the question that enable asks, and a space at the
// pager's. It looks for itself at what the switch sent, and at the form of a command,
// whatever the plan says.
type shellGuard struct {
	fastpath.Transport
	commands []string
	password string
	newline  string
	stream   *Stream // nil if the transport records by itself

	mu           sync.Mutex
	tail         string // received since the last write
	last         string // command
	passwordSent bool
	stopped      bool
}

func (g *shellGuard) Read(p []byte) (int, error) {
	n, err := g.Transport.Read(p)
	if n > 0 {
		if g.stream != nil {
			g.stream.Add(false, p[:n])
		}
		g.mu.Lock()
		g.tail = cutTail(g.tail + string(p[:n]))
		g.mu.Unlock()
	}
	return n, err
}

func cutTail(text string) string { return text[max(0, len(text)-maxTail):] }

func (g *shellGuard) Write(p []byte) (int, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	line, isLine := strings.CutSuffix(string(p), g.newline)
	at := lastLine(g.tail)
	switch {
	case g.stopped:
		return 0, fmt.Errorf("%w: nothing more is sent after trouble", ErrTrouble)
	case string(p) == " " && moreRE.MatchString(at):
	case isLine && line == g.password && g.last == enableCommand && !g.passwordSent && passwordRE.MatchString(at):
		g.passwordSent = true
	case isLine && len(g.commands) > 0 && line == g.commands[0] && allowedCommand(line) && promptRE.MatchString(at):
		g.last, g.commands = line, g.commands[1:]
	default: // without the text, which may be a password
		g.stopped = true
		return 0, fmt.Errorf("%w: the guard refused to send what is not allowed at this place", ErrTrouble)
	}
	g.tail = ""
	if g.stream != nil {
		g.stream.Add(true, p)
	}
	return g.Transport.Write(p)
}

func (g *shellGuard) stop() {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.stopped = true
}

func (g *shellGuard) wantsPassword(line string) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.last == enableCommand && !g.passwordSent && passwordRE.MatchString(line)
}

// Timing says how slowly to go.
type Timing struct {
	Pause  time.Duration // between two requests
	Row    time.Duration // between two SNMP rows
	Quiet  time.Duration // after a prompt; zero means half a second
	Silent time.Duration // without any answer; zero means 30 seconds
}

// Wait waits for d, or until ctx ends.
func Wait(ctx context.Context, d time.Duration) error {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return fmt.Errorf("%w: %w", ErrTrouble, ctx.Err())
	case <-timer.C:
		return nil
	}
}

// Shell runs commands on transport, which is logged in, and hangs up, or logs out on a
// console. stream gets the
// bytes; it is nil if the transport records them by itself.
func Shell(ctx context.Context, transport fastpath.Transport, commands []string, password string, stream *Stream, timing Timing, secrets *Secrets) (err error) {
	d := &dialogue{
		guard: &shellGuard{Transport: transport, commands: commands, password: password, newline: cli.Newline(transport), stream: stream},
		data:  make(chan []byte), failed: make(chan error, 1), done: make(chan struct{}),
		quiet: quietTime, silent: silentTime, secrets: secrets,
	}
	if timing.Quiet > 0 {
		d.quiet = timing.Quiet
	}
	if timing.Silent > 0 {
		d.silent = timing.Silent
	}
	go d.pump()
	defer func() {
		d.guard.stop()
		close(d.done)
		closed := transport.Close()                   // the switch may have hung up first
		if closed != nil && d.guard.newline == "\r" { // a console
			err = errors.Join(err, fmt.Errorf("%w: %w", ErrTrouble, closed)) // it cannot
		}
	}()

	if _, err := d.wait(ctx, false); err != nil {
		return fmt.Errorf("after the login: %w", err)
	}
	for _, command := range commands {
		if err := Wait(ctx, timing.Pause); err != nil {
			return err
		}
		if err := d.send(command + d.guard.newline); err != nil {
			return err
		}
		ended, err := d.wait(ctx, command == exitCommand)
		if err != nil {
			return fmt.Errorf("after %q: %w", command, err)
		}
		if ended {
			return nil
		}
	}
	return nil // still a prompt after two exits, so hang up
}

type dialogue struct {
	guard         *shellGuard
	data          chan []byte
	failed        chan error
	done          chan struct{}
	quiet, silent time.Duration
	secrets       *Secrets

	tail     string
	name     string // in the prompt
	received int
}

// pump reads until the connection ends, so that wait can have a time limit.
func (d *dialogue) pump() {
	buf := make([]byte, 4096)
	for {
		n, err := d.guard.Read(buf)
		if n > 0 {
			select {
			case d.data <- append([]byte(nil), buf[:n]...):
			case <-d.done:
				return
			}
		}
		if err != nil {
			d.failed <- err
			return
		}
	}
}

func (d *dialogue) send(text string) error {
	d.tail = ""
	if _, err := d.guard.Write([]byte(text)); err != nil {
		return fmt.Errorf("%w: %w", ErrTrouble, err)
	}
	return nil
}

// wait reads until the next prompt, and goes on at the pager and at the password
// question of enable. While leaving, a hang-up or a question also ends the session:
// the question is recorded and gets no answer.
func (d *dialogue) wait(ctx context.Context, leaving bool) (ended bool, err error) {
	silent := time.Now().Add(d.silent)
	for {
		timer := time.NewTimer(d.quiet)
		select {
		case <-ctx.Done():
			timer.Stop()
			return false, fmt.Errorf("%w: %w", ErrTrouble, ctx.Err())
		case err := <-d.failed:
			timer.Stop()
			if leaving && errors.Is(err, io.EOF) {
				return true, nil
			}
			return false, fmt.Errorf("%w: the session ended: %w", ErrTrouble, err)
		case data := <-d.data:
			timer.Stop()
			if d.received += len(data); d.received > maxOutput {
				return false, fmt.Errorf("%w: the switch sent more than %d bytes", ErrTrouble, maxOutput)
			}
			d.tail = cutTail(d.tail + string(data))
			silent = time.Now().Add(d.silent)
			continue
		case <-timer.C:
		}

		line := lastLine(d.tail)
		prompt := promptRE.FindStringSubmatch(line)
		answer := ""
		switch {
		case prompt != nil && (d.name == "" || d.name == prompt[1]):
			d.name = prompt[1]
			return false, nil
		case moreRE.MatchString(line):
			answer = " "
		case d.guard.wantsPassword(line):
			answer = d.guard.password + d.guard.newline
		case d.name == "" && (loginRE.MatchString(line) || passwordRE.MatchString(line)):
			return false, fmt.Errorf("%w: %w and asks again", ErrTrouble, ErrLoginRefused)
		case prompt != nil || questionRE.MatchString(line) || passwordRE.MatchString(line) || loginRE.MatchString(line):
			if leaving {
				return true, nil
			}
			return false, fmt.Errorf("%w: the switch asks something unexpected: %q", ErrTrouble, d.secrets.Text(line))
		case !time.Now().Before(silent):
			return false, fmt.Errorf("%w: no prompt, and nothing more for %s; the last line is %q", ErrTrouble, d.silent, d.secrets.Text(line))
		default:
			continue
		}
		if err := d.send(answer); err != nil {
			return false, err
		}
		silent = time.Now().Add(d.silent)
	}
}
