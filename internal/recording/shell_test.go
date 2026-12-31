package recording

import (
	"context"
	"errors"
	"io"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

var quick = Timing{Pause: time.Millisecond, Row: time.Microsecond, Quiet: 20 * time.Millisecond, Silent: 300 * time.Millisecond}

// scripted is a switch that answers each line it gets.
type scripted struct {
	mu      sync.Mutex
	pending chan string
	rest    string
	written []string
	answer  func(line string) string // "HANGUP" ends the connection
	closed  bool
}

func newScripted(greeting string, answer func(string) string) *scripted {
	s := &scripted{pending: make(chan string, 100), answer: answer}
	s.pending <- greeting
	return s
}

func (s *scripted) Read(p []byte) (int, error) {
	if s.rest == "" {
		text, ok := <-s.pending
		if !ok || text == "HANGUP" {
			return 0, io.EOF
		}
		s.rest = text
	}
	n := copy(p[:1], s.rest) // byte by byte
	s.rest = s.rest[n:]
	return n, nil
}

func (s *scripted) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.written = append(s.written, string(p))
	s.pending <- s.answer(string(p))
	return len(p), nil
}

func (s *scripted) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.closed {
		s.closed = true
		close(s.pending)
	}
	return nil
}

func (s *scripted) sent() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.written)
}

const testSecret = "hunter2+x"

var testCommands = []string{"enable", "show a", "terminal length 0", "show b", "exit", "exit"}

// usual is a switch without surprises, with a pager and a password for enable.
func usual(line string) string {
	switch line {
	case "enable\r\n":
		return "enable\r\nPassword:"
	case testSecret + "\r\n":
		return "\r\n(SW) #"
	case "show a\r\n":
		return "show a\r\none\r\n--More-- or (q)uit"
	case " ":
		return "\r                  \rtwo\r\n*(SW) #"
	case "exit\r\n":
		return "HANGUP"
	default:
		return line + "text\r\n(SW) #"
	}
}

func runScript(t *testing.T, answer func(string) string, commands ...string) (*scripted, *Stream, error) {
	t.Helper()
	secrets, stream := &Secrets{}, &Stream{}
	secrets.Add("admin password", testSecret)
	s := newScripted("\r\nWelcome\r\n(SW) >", answer)
	err := Shell(context.Background(), s, commands, testSecret, stream, quick, secrets)
	if err != nil && strings.Contains(err.Error(), testSecret) {
		t.Errorf("the error has the password: %v", err)
	}
	if !s.closed {
		t.Error("the connection is still open")
	}
	return s, stream, err
}

func TestShellPagerAndPassword(t *testing.T) {
	s, stream, err := runScript(t, usual, testCommands...)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"enable\r\n", testSecret + "\r\n", "show a\r\n", " ", "terminal length 0\r\n", "show b\r\n", "exit\r\n"}
	if got := s.sent(); !slices.Equal(got, want) {
		t.Errorf("sent %q, want %q", got, want)
	}
	var sent []string
	received := ""
	for _, event := range stream.Events() {
		if event.Sent {
			sent = append(sent, string(event.Data))
		} else {
			received += string(event.Data)
		}
	}
	if !slices.Equal(sent, want) || !strings.HasPrefix(received, "\r\nWelcome\r\n(SW) >enable\r\nPassword:") || !strings.Contains(received, "\r                  \rtwo") {
		t.Errorf("recorded %q and %q", sent, received)
	}
}

// Whatever is not expected ends the session, and nothing more is sent.
func TestShellStopsAtTrouble(t *testing.T) {
	for name, tt := range map[string]struct {
		at, answer string
		says       string
	}{
		"question":        {"show a\r\n", "show a\r\nReally? (y/n) ", "asks something unexpected"},
		"another prompt":  {"show a\r\n", "show a\r\n(OTHER) #", "asks something unexpected"},
		"silence":         {"show a\r\n", "show a\r\none", "nothing more for"},
		"hang-up":         {"show a\r\n", "HANGUP", "the session ended"},
		"second password": {testSecret + "\r\n", "\r\nPassword:", "asks something unexpected"},
		"echoed password": {"show a\r\n", testSecret + " ok? ", "[REMOVED]"},
	} {
		s, _, err := runScript(t, func(line string) string {
			if line == tt.at {
				return tt.answer
			}
			return usual(line)
		}, testCommands...)
		if !errors.Is(err, ErrTrouble) || !strings.Contains(err.Error(), tt.says) || Harmless(err) {
			t.Errorf("%s: %v", name, err)
		}
		if sent := s.sent(); sent[len(sent)-1] != tt.at {
			t.Errorf("%s: sent %q after the trouble", name, sent)
		}
	}
}

// A question at the end, such as for unsaved changes, is recorded and not answered.
func TestShellQuestionAtExit(t *testing.T) {
	s, stream, err := runScript(t, func(line string) string {
		if line == "exit\r\n" {
			return "exit\r\nThe system has unsaved changes. Would you like to save them now? (y/n) "
		}
		return usual(line)
	}, testCommands...)
	sent := s.sent()
	if err != nil || sent[len(sent)-1] != "exit\r\n" {
		t.Errorf("sent %q, %v", sent, err)
	}
	events, asked := stream.Events(), ""
	for _, event := range events {
		asked += string(event.Data)
	}
	if !strings.HasSuffix(asked, "(y/n) ") {
		t.Errorf("the question was not recorded: %q", asked)
	}
}

func TestShellRefusedLogin(t *testing.T) {
	secrets := &Secrets{}
	s := newScripted("\r\nLogin incorrect\r\nUser:", usual)
	err := Shell(context.Background(), s, testCommands, testSecret, &Stream{}, quick, secrets)
	if !Harmless(err) || len(s.sent()) != 0 {
		t.Errorf("%v, sent %q", err, s.sent())
	}
}

func TestShellCancelled(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	s := newScripted("(SW) >", usual)
	if err := Shell(ctx, s, testCommands, testSecret, &Stream{}, quick, &Secrets{}); !errors.Is(err, context.Canceled) || len(s.sent()) != 0 {
		t.Errorf("%v, sent %q", err, s.sent())
	}
}

// Whatever a mistake puts in the list, the guard alone keeps it from the switch.
func TestShellGuardRefuses(t *testing.T) {
	for _, bad := range []string{
		"configure", "conf t", "reload", "write memory", "show ?", "?", "show a?", "show a\r\nreload",
		"show a ; reload", "show a | reload", "Show a", " show a", "show", "clear counters", "no show a", "copy a b",
		"terminal length 24", "show a\t", "y", "",
	} {
		s, _, err := runScript(t, usual, "enable", bad, "show b")
		if !errors.Is(err, ErrTrouble) || !strings.Contains(err.Error(), "guard refused") {
			t.Errorf("%q: %v", bad, err)
		}
		if sent := s.sent(); !slices.Equal(sent, []string{"enable\r\n", testSecret + "\r\n"}) {
			t.Errorf("%q: sent %q", bad, sent)
		}
	}
}

// The guard does not rely on the dialogue above it either.
func TestShellGuardByItself(t *testing.T) {
	for name, tt := range map[string]struct {
		shown string
		write string
	}{
		"not at a prompt":         {"text", "show a\r\n"},
		"at a question":           {"Sure? (y/n) ", "show a\r\n"},
		"another than the next":   {"(SW) #", "show b\r\n"},
		"password at a prompt":    {"(SW) #", testSecret + "\r\n"},
		"password without enable": {"Password:", testSecret + "\r\n"},
		"space without a pager":   {"(SW) #", " "},
		"answer to a question":    {"Sure? (y/n) ", "y"},
		"without a line end":      {"(SW) #", "show a"},
		"two at once":             {"(SW) #", "show a\r\nshow b\r\n"},
	} {
		s := newScripted(tt.shown, usual)
		g := &shellGuard{Transport: s, commands: []string{"show a", "show b"}, password: testSecret, newline: "\r\n"}
		for range len(tt.shown) {
			if _, err := g.Read(make([]byte, 1)); err != nil {
				t.Fatal(err)
			}
		}
		if _, err := g.Write([]byte(tt.write)); !errors.Is(err, ErrTrouble) || len(s.sent()) != 0 || strings.Contains(err.Error(), testSecret) {
			t.Errorf("%s: %v, sent %q", name, err, s.sent())
		}
		if _, err := g.Write([]byte("show a\r\n")); err == nil {
			t.Errorf("%s: the guard goes on", name)
		}
	}
}

func TestLastLine(t *testing.T) {
	for text, want := range map[string]string{
		"a\r\n(SW) #":                "(SW) #",
		"--More--\r        \r(SW) #": "(SW) #",
		"--More--\b\b\b\b\b\b\b\bab": "ab",
		"\x1b[2K(SW) #\x00":          "(SW) #",
	} {
		if got := lastLine(text); got != want {
			t.Errorf("%q: %q, want %q", text, got, want)
		}
	}
}
