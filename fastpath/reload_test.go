package fastpath

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	gliderssh "github.com/gliderlabs/ssh"
	gossh "golang.org/x/crypto/ssh"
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
	_, err = reload(saveQuestion, "n\r\nNot now.\r\n\r\n(SW) #")
	wantNotRebooted(t, err, "Not now.")
}

// Once "y" was sent, what the switch prints proves nothing.
func TestAfterTheYesNothingSaysThatItDidNotReboot(t *testing.T) {
	for name, tt := range map[string]struct{ said, quoted string }{
		"a prompt":               {"y\r\nReloading all switches.\r\n\r\n(SW) #", "Reloading all switches."},
		"boot text":              {"y\r\n(Unit 1 - Waiting to select management unit)>", "Waiting to select management unit"},
		"another question":       {"y\r\nErase the logs? (y/n) ", "Erase the logs? (y/n)"},
		"redrawn before the y":   {"\r" + stackQuestion, "reload the stack"},
		"an unfinished question": {"y\r\nStart from the backup image?", "backup image"},
	} {
		s := &scriptedReads{reads: []any{stackQuestion, tt.said, errTimedOut}}
		d := NewShellDriver(s, ShellDriverConfig{})
		err := d.RunReload(context.Background(), "reload")
		wantUnknown(t, err, tt.quoted)
		if strings.Contains(err.Error(), "not rebooted") || len(s.sent) != 2 {
			t.Errorf("%s: err = %v, sent %q", name, err, s.sent)
		}
		if _, err := d.Run(context.Background(), "show version"); !errors.Is(err, ErrNotSent) {
			t.Errorf("%s: the next command = %v, want ErrNotSent", name, err)
		}
	}
	sent, err := reload(stackQuestion, "y\r\n"+saveQuestion, "n\r\n", io.EOF)
	if err != nil || sent != "reload\r|y|n" {
		t.Errorf("save question after the yes: sent %q, err = %v", sent, err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	s := &scriptedReads{reads: []any{stackQuestion, saveQuestion}, onRead: func(left int) {
		if left == 1 {
			cancel()
		}
	}}
	err = NewShellDriver(s, ShellDriverConfig{}).RunReload(ctx, "reload")
	wantUnknown(t, err, "save them now")
	if !errors.Is(err, context.Canceled) || len(s.sent) != 2 {
		t.Errorf("cancelled after the yes: err = %v, sent %q", err, s.sent)
	}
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
	sent, err := reload(saveQuestion, saveQuestion, saveQuestion)
	wantNotRebooted(t, err, "already answered once")
	if sent != "reload\r|n" {
		t.Errorf("sent %q, want one n", sent)
	}
	sent, err = reload(stackQuestion, stackQuestion, stackQuestion)
	wantUnknown(t, err, "left without an answer")
	if sent != "reload\r|y" {
		t.Errorf("sent %q, want one y", sent)
	}
}

func TestReloadGivesUpOnASwitchThatKeepsSending(t *testing.T) {
	reads := make([]any, maxReloadText/recvChunkSize+1)
	for i := range reads {
		reads[i] = strings.Repeat("still working...\r\n", recvChunkSize)[:recvChunkSize]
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

// flippedConn damages the last byte of what the server sends, once told to.
type flippedConn struct {
	net.Conn
	flip *atomic.Bool
}

func (c flippedConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if n > 0 && c.flip.Load() {
		p[n-1] ^= 1
	}
	return n, err
}

// Nor must a connection that this side gives up: the switch is still there. If
// the shell or the whole connection closes, that is a hang-up.
func TestSSHProtocolErrorIsNotAHangUp(t *testing.T) {
	for _, end := range []string{"damaged", "shell closed", "connection closed"} {
		damaged := end == "damaged"
		leave := make(chan struct{})
		host, port := newLegacySSHTestServerWithHandler(t, "admin", "s3cret", func(s gliderssh.Session) {
			<-leave
			_, _ = io.WriteString(s, "Reloading all switches.\r\n")
		})
		var flip atomic.Bool
		cut := make(chan struct{})
		listener, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		go func() {
			client, err := listener.Accept()
			if err != nil {
				return
			}
			server, err := net.Dial("tcp", net.JoinHostPort(host, strconv.Itoa(port)))
			if err != nil {
				return
			}
			go func() { _, _ = io.Copy(server, client); _ = server.Close() }()
			go func() { <-cut; _ = client.Close() }()
			_, _ = io.Copy(client, flippedConn{server, &flip})
			_ = client.Close()
		}()
		transport, err := NewSSHTransport(SSHConfig{
			Host: "127.0.0.1", Port: listener.Addr().(*net.TCPAddr).Port, Username: "admin", Password: "s3cret", Timeout: 5 * time.Second,
		})
		if err != nil {
			t.Fatal(err)
		}
		flip.Store(damaged)
		if end == "connection closed" {
			close(cut)
		} else {
			close(leave)
		}
		buf := make([]byte, 64)
		for err == nil {
			_, err = transport.Read(buf)
		}
		if isHangUp(err) == damaged || errors.Is(err, os.ErrDeadlineExceeded) {
			t.Errorf("%s: Read = %v", end, err)
		}
		if end == "connection closed" {
			st := transport.(*sshTransport)
			<-st.ended
			if why := st.endErr; !errors.Is(why, io.EOF) {
				t.Errorf("the connection ended with %v, want io.EOF", why)
			}
			close(leave)
		} else {
			close(cut)
		}
		_ = transport.Close()
		_ = listener.Close()
	}
}

// closedByPeer knows a disconnect message only by its text, so the text here comes
// from x/crypto/ssh itself.
func TestClosedByPeer(t *testing.T) {
	disconnect := errors.Unwrap(sshErrorAfter(t, func(conn net.Conn) {
		payload := gossh.Marshal(struct {
			Reason            uint32 `sshtype:"1"`
			Message, Language string
		}{11, "going down", ""})
		padding := 8 - (5+len(payload))%8 + 8 // at least 4, and whole blocks of 8
		packet := binary.BigEndian.AppendUint32(nil, uint32(1+len(payload)+padding))
		packet = append(append(packet, byte(padding)), payload...)
		_, _ = conn.Write(append(packet, make([]byte, padding)...))
	}))
	if disconnect == nil || !strings.Contains(disconnect.Error(), "going down") {
		t.Fatalf("err = %v, want the switch's disconnect message", disconnect)
	}
	for _, tt := range []struct {
		err  error
		want bool
	}{
		{disconnect, true},
		{io.EOF, true},
		{io.ErrUnexpectedEOF, true}, // in the middle of a packet
		{nil, true},
		{errors.New("ssh: MAC failure"), false},
		{errTimedOut, false},
	} {
		if got := closedByPeer(tt.err); got != tt.want {
			t.Errorf("closedByPeer(%v) = %v, want %v", tt.err, got, tt.want)
		}
	}
}

// sshErrorAfter returns the error of an SSH handshake with a server that gives its
// version, does what send does, and closes the connection.
func sshErrorAfter(t *testing.T, send func(net.Conn)) error {
	t.Helper()
	client, server := net.Pipe()
	defer func() { _ = client.Close() }()
	go func() {
		go func() { _, _ = io.Copy(io.Discard, server) }()
		_, _ = io.WriteString(server, "SSH-2.0-fake\r\n")
		send(server)
		_ = server.Close()
	}()
	_, _, _, err := gossh.NewClientConn(client, "fake", &gossh.ClientConfig{HostKeyCallback: gossh.InsecureIgnoreHostKey()}) //nolint:gosec // a fake server
	if err == nil {
		t.Fatal("the handshake succeeded")
	}
	return err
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
