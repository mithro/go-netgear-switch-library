package fastpath

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strings"
	"syscall"
	"testing"
	"time"
)

// scriptedReads is a Transport whose reads are given: a string, or an error.
type scriptedReads struct {
	reads  []any
	sent   []string
	onRead func(left int)
	fail   string // the write that fails
}

func (s *scriptedReads) Read(p []byte) (int, error) {
	if s.onRead != nil {
		s.onRead(len(s.reads))
	}
	if len(s.reads) == 0 {
		return 0, errors.New("the driver read more than it should")
	}
	read := s.reads[0]
	s.reads = s.reads[1:]
	switch v := read.(type) {
	case string:
		return copy(p, v), nil
	case error:
		return 0, v
	}
	return 0, nil // no more output
}

func (s *scriptedReads) Write(p []byte) (int, error) {
	if string(p) == s.fail {
		return 0, errors.New("boom")
	}
	s.sent = append(s.sent, string(p))
	return len(p), nil
}

func (s *scriptedReads) Close() error { return nil }

func reload(reads ...any) (sent string, err error) {
	s := &scriptedReads{reads: reads}
	err = NewShellDriver(s, ShellDriverConfig{}).RunReload(context.Background(), "reload")
	return strings.Join(s.sent, "|"), err
}

const (
	stackQuestion  = "Are you sure you want to reload the stack? (y/n) "
	systemQuestion = "Are you sure you would like to reset the system? (y/n) "
	saveQuestion   = "The system has unsaved changes.\r\nWould you like to save them now? (y/n) "
)

var (
	// The first two shapes are what net and x/crypto/ssh return.
	errTimedOut     error = &net.OpError{Op: "read", Err: os.ErrDeadlineExceeded}
	errReset        error = &net.OpError{Op: "read", Err: os.NewSyscallError("read", syscall.ECONNRESET)}
	errResetWindows error = &net.OpError{Op: "read", Err: os.NewSyscallError("wsarecv", wsaConnReset)}
)

// wantUnknown checks for an error that says that the switch may be rebooting.
func wantUnknown(t *testing.T, err error, says string) {
	t.Helper()
	if !errors.Is(err, ErrCliTransport) || errors.Is(err, ErrNotSent) || errors.Is(err, ErrCliCommandRejected) ||
		!strings.Contains(err.Error(), "outcome unknown, so the switch may be rebooting") || !strings.Contains(err.Error(), says) {
		t.Errorf("err = %v, want an unknown outcome and %q", err, says)
	}
}

// wantNotRebooted checks for an error that says that the switch did not reboot.
func wantNotRebooted(t *testing.T, err error, says string) {
	t.Helper()
	if !errors.Is(err, ErrCliCommandRejected) || errors.Is(err, ErrCliTransport) ||
		!strings.Contains(err.Error(), "the switch was not rebooted") || !strings.Contains(err.Error(), says) {
		t.Errorf("err = %v, want a refusal and %q", err, says)
	}
}

func TestOnlyAHangUpAfterTheQuestionIsAReboot(t *testing.T) {
	for _, end := range []error{io.EOF, errReset, errResetWindows} {
		sent, err := reload("reload\r\n", "Are you sure you want to reload the stack? (y/", "n) ", "y\r\n", end)
		if err != nil || sent != "reload\r|y" {
			t.Errorf("%v: sent %q, err = %v, want a reboot", end, sent, err)
		}
		sent, err = reload("reload\r\n", end)
		wantUnknown(t, err, "closed before the switch was told to reboot")
		if sent != "reload\r" {
			t.Errorf("sent %q", sent)
		}
	}
	for _, end := range []any{errTimedOut, nil, io.ErrUnexpectedEOF, errors.New("no route to host")} {
		sent, err := reload(stackQuestion, "y\r\n", end)
		wantUnknown(t, err, "it said")
		if sent != "reload\r|y" {
			t.Errorf("sent %q", sent)
		}
	}
}

func TestAPromptIsNotAReboot(t *testing.T) {
	_, err := reload("reload\r\n% Invalid input\r\n\r\n(SW) #")
	wantNotRebooted(t, err, `with "% Invalid input" and a new prompt`)
	_, err = reload(stackQuestion, "y\r\nNot now.\r\n\r\n(SW) #")
	wantNotRebooted(t, err, "Not now.")
}

func TestAnUnknownQuestionIsQuotedAndNotAnswered(t *testing.T) {
	for _, question := range []string{
		"Reset to factory settings? (y/n) ",
		"Reset all settings? (y/n) ",
		"Reload and wipe the switch? (y/n) ",
		"<189> Jan 1 00:00:00 trapmgr: link reset on 1/0/3\r\nAre you sure? (y/n) ",
		"\x07Are you sure? (y/n) ",
		"\x9bAre you sure? (y/n) ",
		"Are you sure? (y/n) ",
		"Erase everything. " + stackQuestion,
		"Do you want to reload? (yes/no) ",
		"Continue? [Y/N] ",
		"Reset to factory settings?", // it never says how to answer
	} {
		for _, silence := range []any{errTimedOut, nil} {
			sent, err := reload("reload\r\n"+question, silence)
			last := question[strings.LastIndex(question, "\n")+1:]
			wantNotRebooted(t, err, fmt.Sprintf("%q", strings.TrimSpace(strings.TrimPrefix(strings.TrimPrefix(last, "\x07"), "\x9b"))))
			if sent != "reload\r" {
				t.Errorf("%q: sent %q, want no answer", question, sent)
			}
		}
	}
}

func TestAKnownReloadQuestionIsAnsweredWhereverItIsCut(t *testing.T) {
	for _, question := range []string{
		stackQuestion,
		systemQuestion,
		"ARE YOU SURE  you want to\x07 reload the stack?(Y/N)",
		"\x1b[1mAre you sure you want to reload the stack? (y/n)\x1b[0m",
		"<189> Jan 1 00:00:00 trapmgr: link reset on 1/0/3\r\n" + stackQuestion,
	} {
		raw := "reload\r\n" + question
		for cut := 1; cut < len(raw); cut++ {
			if strings.HasSuffix(raw[:cut], ")") {
				continue // whole already; the rest arrives after the answer
			}
			if sent, err := reload(raw[:cut], raw[cut:], "y\r\n", io.EOF); err != nil || sent != "reload\r|y" {
				t.Fatalf("%q cut at %d: sent %q, err = %v", question, cut, sent, err)
			}
		}
	}
}

func TestAnOfferToSaveIsDeclined(t *testing.T) {
	for _, question := range []string{
		saveQuestion,
		"The system has unsaved changes. Would you like to save them now? (y/n) ",
		"Save the configuration? (y/n)",
	} {
		// The status line that follows mentions saving too, and asks nothing.
		sent, err := reload("reload\r\n"+question, "n\r\nConfiguration Not Saved!\r\n"+stackQuestion, "y\r\n", io.EOF)
		if err != nil || sent != "reload\r|n|y" {
			t.Errorf("%q: sent %q, err = %v", question, sent, err)
		}
	}
}

func TestAQuestionAskedAgainIsNotAnsweredAgain(t *testing.T) {
	for question, key := range map[string]string{saveQuestion: "n", stackQuestion: "y"} {
		sent, err := reload(question, question, question)
		wantNotRebooted(t, err, "asked again")
		if sent != "reload\r|"+key {
			t.Errorf("sent %q, want one %q", sent, key)
		}
	}
}

func TestReloadGivesUpOnASwitchThatKeepsSending(t *testing.T) {
	reads := make([]any, maxReads)
	for i := range reads {
		reads[i] = "still working\r\n"
	}
	_, err := reload(reads...)
	wantUnknown(t, err, "kept sending")
	if len(err.Error()) > 1000 {
		t.Errorf("the error is %d bytes long", len(err.Error()))
	}
}

func TestReloadThatWasNotSent(t *testing.T) {
	ctx := context.Background()
	s := &scriptedReads{fail: "reload\r"}
	if err := NewShellDriver(s, ShellDriverConfig{}).RunReload(ctx, "reload"); !errors.Is(err, ErrNotSent) || !strings.Contains(err.Error(), "not rebooted") {
		t.Errorf("failed write: err = %v, want ErrNotSent", err)
	}
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	s = &scriptedReads{}
	if err := NewShellDriver(s, ShellDriverConfig{}).RunReload(cancelled, "reload"); !errors.Is(err, context.Canceled) || len(s.sent) != 0 {
		t.Errorf("cancelled: err = %v, sent %q", err, s.sent)
	}
	// An answer that fails leaves the outcome open: reload itself was sent.
	s = &scriptedReads{reads: []any{stackQuestion}, fail: "y"}
	wantUnknown(t, NewShellDriver(s, ShellDriverConfig{}).RunReload(ctx, "reload"), "boom")
}

func TestReloadCancelledBeforeTheAnswer(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	s := &scriptedReads{reads: []any{stackQuestion}, onRead: func(int) { cancel() }}
	err := NewShellDriver(s, ShellDriverConfig{}).RunReload(ctx, "reload")
	if !errors.Is(err, context.Canceled) || !strings.Contains(err.Error(), "not rebooted") || len(s.sent) != 1 {
		t.Errorf("err = %v, sent %q, want no answer", err, s.sent)
	}
}

// Close makes a read end just as a switch does that hangs up.
func TestReloadCutShortByCloseIsNotAReboot(t *testing.T) {
	s := &scriptedReads{reads: []any{stackQuestion, io.EOF}}
	d := NewShellDriver(s, ShellDriverConfig{})
	s.onRead = func(left int) {
		if left == 1 {
			_ = d.Close()
		}
	}
	wantUnknown(t, d.RunReload(context.Background(), "reload"), "closed on this side")
}

func TestAReloadEndsTheSession(t *testing.T) {
	for _, end := range []any{io.EOF, errTimedOut} {
		s := &scriptedReads{reads: []any{stackQuestion, end}}
		d := NewShellDriver(s, ShellDriverConfig{})
		_ = d.RunReload(context.Background(), "reload")
		if _, err := d.Run(context.Background(), "show version"); !errors.Is(err, ErrNotSent) {
			t.Errorf("after %v: Run = %v, want ErrNotSent", end, err)
		}
	}
}

// Over SSH, a timeout must not look like the switch hanging up.
func TestSSHTimeoutIsNotAHangUp(t *testing.T) {
	host, port := newLegacySSHTestServer(t, "admin", "s3cret", nil)
	transport, err := NewSSHTransport(SSHConfig{Host: host, Port: port, Username: "admin", Password: "s3cret", Timeout: 2 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = transport.Close() }()
	buf := make([]byte, 64)
	for range 100 {
		if _, err = transport.Read(buf); err != nil {
			break
		}
	}
	if !errors.Is(err, os.ErrDeadlineExceeded) || errors.Is(err, io.EOF) {
		t.Errorf("Read = %v, want a timeout", err)
	}
}
