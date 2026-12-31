package fastpath

import (
	"context"
	"errors"
	"io"
	"net"
	"os"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mithro/go-netgear-switch-library/model"
)

// readyDriver is a driver after Setup on a switch that echoes, whose next answers are
// answers. Each is cut into reads of one byte, or is one read.
func readyDriver(t *testing.T, bytewise bool, answers ...string) (*ShellDriver, *fakeTransport) {
	t.Helper()
	queue := &responseQueue{responses: append([]string{"enable\r\n(SW) #", "terminal length 0\r\n(SW) #"}, answers...)}
	transport := &fakeTransport{pending: []byte("\r\n(SW) >"), responder: queue.respond}
	if bytewise {
		transport.chunkSize = 1
	}
	d := NewShellDriver(transport, ShellDriverConfig{})
	if err := d.Setup(context.Background()); err != nil {
		t.Fatal(err)
	}
	if !d.shell.echoes {
		t.Fatal("the echo was not noticed")
	}
	return d, transport
}

func TestAnswerIsBoundToTheEcho(t *testing.T) {
	const command = "show vlan 1"
	for name, tt := range map[string]struct {
		text, want string
		err        error
	}{
		"plain":                   {"show vlan 1\r\none\r\n(SW) #", "one", nil},
		"empty":                   {"show vlan 1\r\n(SW) (Config)#", "", nil},
		"broken line":             {"show vl\r\nan 1\r\none\r\n(SW) #", "one", nil},
		"control characters":      {"\x1b[0Kshow vlan\x07 1\r\none\r\n\x1b[1m(SW) #\x1b[0m ", "one", nil},
		"empty line first":        {"\r\n\r\nshow vlan 1\r\none\r\n(SW) #", "one", nil},
		"log line first":          {"\r\n<189> link up\r\nshow vlan 1\r\none\r\n(SW) #", "one", nil},
		"two Enters":              {"\r\n(SW) #show vlan 1\r\none\r\n(SW) #", "one", nil},
		"two prompts after it":    {"show vlan 1\r\none\r\n(SW) #\r\n(SW) #", "one", nil},
		"like a prompt":           {"show vlan 1\r\nx) #\r\n(other) #\r\n1 (SW) #\r\n(SW) #", "x) #\n(other) #\n1 (SW) #", nil},
		"rest of another":         {"\r\nshow vlan 2\r\ntwo\r\n(SW) #show vlan 1\r\none\r\n(SW) #", "", ErrCliWrongAnswer},
		"refusal of another":      {"% Invalid input\r\n(SW) #show vlan 1\r\none\r\n(SW) #", "", ErrCliWrongAnswer},
		"answer of another only":  {"show vlan 2\r\ntwo\r\n(SW) #", "", ErrCliWrongAnswer},
		"rest of another only":    {"two\r\n(SW) #\r\n(SW) #", "", ErrCliWrongAnswer},
		"only a prompt":           {"\r\n(SW) #", "", ErrCliTransport},
		"drawn again":             {"show vl\b\b\b\b$lan 1\r\none\r\n(SW) #", "one", nil},
		"prompt drawn again":      {"show vl\r(SW) #$vl 1\r\none\r\n(SW) #", "one", nil},
		"unknown echo, new line":  {"\r\n<show>\r\none\r\n(SW) #", "<show>\none", nil},
		"a mark":                  {"show vlan 1\r\none\r\n*(SW) #", "one", nil},
		"other prompt at the end": {"show vlan 1\r\none\r\n(SW2) #", "", ErrCliTransport},
	} {
		for _, bytewise := range []bool{false, true} {
			d, transport := readyDriver(t, bytewise, "show vlan 2\r\ntwo\r\n(SW) #", tt.text)
			if _, err := d.Run(context.Background(), "show vlan 2"); err != nil {
				t.Fatal(err)
			}
			got, err := d.Run(context.Background(), command)
			if got != tt.want || !errors.Is(err, tt.err) {
				t.Errorf("%s: %q, %v, want %q, %v", name, got, err, tt.want, tt.err)
			}
			sent := transport.writeCount()
			if _, err := d.Run(context.Background(), "show version"); tt.err != nil && (!errors.Is(err, ErrNotSent) || transport.writeCount() != sent) {
				t.Errorf("%s: the session takes another command: %v", name, err)
			}
		}
	}
	// All at once, the prompt in the middle can be seen.
	d, _ := readyDriver(t, false, "show vlan 1\r\none\r\n(SW) #\r\ntwo\r\n(SW) #")
	if got, err := d.Run(context.Background(), command); got != "" || !errors.Is(err, ErrCliWrongAnswer) {
		t.Errorf("a prompt in the middle: %q, %v", got, err)
	}
}

// Without an echo only the prompt shows that "configure" was carried out.
func TestConfigureWithoutAnEcho(t *testing.T) {
	for answer, want := range map[string]error{"\r\n(SW) (Config)#": nil, "\r\n(SW) #": ErrCliWrongAnswer} {
		queue := &responseQueue{responses: []string{"\r\n(SW) #", "\r\n(SW) #", answer}}
		d := NewShellDriver(&fakeTransport{pending: []byte("\r\n(SW) >"), responder: queue.respond, chunkSize: 1}, ShellDriverConfig{})
		if err := d.Setup(context.Background()); err != nil || d.shell.echoes {
			t.Fatalf("Setup: %v, echo %v", err, d.shell.echoes)
		}
		if _, err := d.Run(context.Background(), "configure"); !errors.Is(err, want) {
			t.Errorf("%q: %v, want %v", answer, err, want)
		}
	}
}

// A prompt left from before must not pass for a saved configuration, a copied file or a
// refused reload.
func TestDialoguesOutOfStep(t *testing.T) {
	const left = "two\r\n(SW) #"
	ctx := context.Background()
	for _, bytewise := range []bool{false, true} {
		for _, prestuff := range []bool{false, true} {
			d, _ := readyDriver(t, bytewise, left+"write memory\r\nSave? (y/n) ", "y\r\nSaved!\r\n(SW) #")
			if out, err := d.RunWriteMemory(ctx, "write memory", prestuff); err == nil {
				t.Errorf("write memory: %q", out)
			}
		}
		d, _ := readyDriver(t, bytewise, left)
		if out, err := d.RunSCPCopy(ctx, "copy scp://u@h/f nvram:x", "p"); !errors.Is(err, ErrCliWrongAnswer) {
			t.Errorf("copy: %q, %v", out, err)
		}
		d, transport := readyDriver(t, bytewise, left+"reload\r\nAre you sure you want to reload the stack? (y/n) ")
		if err := d.RunReload(ctx, "reload"); !errors.Is(err, ErrCliWrongAnswer) || !strings.Contains(err.Error(), "not rebooted") {
			t.Errorf("reload: %v", err)
		}
		if writes := transport.writesSnapshot(); writes[len(writes)-1] != "reload\r" {
			t.Errorf("reload: typed %q", writes[len(writes)-1])
		}
		d, _ = readyDriver(t, bytewise, left+"reload\r\nrefused\r\n(SW) #")
		if err := d.RunReload(ctx, "reload"); !errors.Is(err, ErrCliWrongAnswer) || !strings.Contains(err.Error(), "not rebooted") {
			t.Errorf("reload, refused: %v", err)
		}
	}
	// "Host key" in the report of a success is no question about the SCP server's key.
	for _, bytewise := range []bool{false, true} {
		d, transport := readyDriver(t, bytewise,
			"copy scp://u@h/f nvram:sshkey-rsa2\r\nThe authenticity of host can't be established.\r\nContinue connecting (yes/no)? ",
			"yes\r\nRemote Password:", "\r\nData Type... SSH RSA2 key\r\nAre you sure you want to start? (y/n) ",
			"y\r\nHost key file transfer operation completed successfully.\r\n\r\n(SW) #")
		if out, err := d.RunSCPCopy(ctx, "copy scp://u@h/f nvram:sshkey-rsa2", "p"); err != nil || !strings.Contains(out, "completed successfully") {
			t.Errorf("host key: %q, %v", out, err)
		}
		if writes := transport.writesSnapshot(); !slices.Equal(writes[len(writes)-4:], []string{"copy scp://u@h/f nvram:sshkey-rsa2\r\n", "yes\r\n", "p\r\n", "y"}) {
			t.Errorf("host key: typed %q", writes)
		}
		d, _ = readyDriver(t, bytewise, "copy scp://u@h/f nvram:sshkey-rsa2\r\nKey file not valid!\r\n\r\n(SW) #")
		if _, err := d.RunSCPCopy(ctx, "copy scp://u@h/f nvram:sshkey-rsa2", "p"); !refused(err) || !strings.Contains(err.Error(), "Key file not valid!") {
			t.Errorf("bad host key: %v", err)
		}
	}
	// In step, they work with an echo.
	d, _ := readyDriver(t, true, "write memory\r\nSave? (y/n) ", "y\r\nSaved!\r\n(SW) #")
	if out, err := d.RunWriteMemory(ctx, "write memory", false); err != nil || !strings.Contains(out, "Saved!") {
		t.Errorf("write memory in step: %q, %v", out, err)
	}
}

// The switch asks for the enable password after "enable", and a banner before the login
// prompt may look like one.
func TestSetupWithAnEnablePassword(t *testing.T) {
	queue := &responseQueue{responses: []string{"enable\r\nPassword:", "******\r\n(SW) #", "terminal length 0\r\n(SW) #", "show x\r\none\r\n(SW) #"}}
	d := NewShellDriver(&fakeTransport{pending: []byte("(x) y\r\n(SW) >"), responder: queue.respond, chunkSize: 1}, ShellDriverConfig{EnablePassword: "secret"})
	if err := d.Setup(context.Background()); err != nil {
		t.Fatal(err)
	}
	if out, err := d.Run(context.Background(), "show x"); out != "one" || err != nil {
		t.Errorf("%q, %v", out, err)
	}
}

// A switch may echo in a way that no test here knows. The error must then show it.
func TestUnknownEchoIsShown(t *testing.T) {
	d, _ := readyDriver(t, true, "sh vl 1 (expanded)\r\none\r\n(SW) #")
	if out, err := d.Run(context.Background(), "show vlan 1"); out != "one" || err != nil {
		t.Errorf("another echo of a show command: %q, %v", out, err)
	}
	d, _ = readyDriver(t, true, "sh vl 1 (expanded)\r\none\r\n") // and no prompt
	if _, err := d.Run(context.Background(), "show vlan 1"); !errors.Is(err, ErrCliTransport) || !strings.Contains(err.Error(), `in place of this one came "sh vl 1 (expanded)`) {
		t.Errorf("another echo without a prompt: %v", err)
	}
	for _, command := range []string{"configure", "write memory"} {
		d, _ := readyDriver(t, true, "conf (expanded)\r\n(SW) (Config)#", "")
		var err error
		if command == "configure" {
			_, err = d.Run(context.Background(), command)
		} else {
			_, err = d.RunWriteMemory(context.Background(), command, true)
		}
		if !errors.Is(err, ErrCliTransport) || errors.Is(err, ErrNotSent) || !strings.Contains(err.Error(), "not known") ||
			!strings.Contains(err.Error(), `"conf (expanded)"`) || !strings.Contains(err.Error(), "by hand") {
			t.Errorf("another echo of %s: %v", command, err)
		}
	}
	for name, tt := range map[string]struct {
		answers []string
		says    string // "" for a session that works, without needing the echo
	}{
		"only the first echo":   {[]string{"enable\r\n(SW) #", "terminal...\r\n(SW) #"}, ""},
		"echo in another form":  {[]string{"<enable>\r\n(SW) #", "<terminal length 0>\r\n(SW) #"}, ""},
		"echo without a prompt": {[]string{"\r\nenable\r\n(SW) #", "\r\nterminal length 0\r\n(SW) #"}, ""},
		"another prompt":        {[]string{"\r\nswitch#", "\r\nswitch#"}, "no CLI prompt"},
	} {
		queue := &responseQueue{responses: append(tt.answers, "show x\r\none\r\n(SW) #")}
		d := NewShellDriver(&fakeTransport{pending: []byte("\r\n(SW) >"), responder: queue.respond, chunkSize: 1}, ShellDriverConfig{EnablePassword: "s3cret"})
		err := d.Setup(context.Background())
		if (err == nil) != (tt.says == "") {
			t.Errorf("%s: Setup: %v, want %q", name, err, tt.says)
		}
		for _, part := range []string{tt.says, "switch#", "please report this to github.com/"} {
			if err != nil && !strings.Contains(err.Error(), part) {
				t.Errorf("%s: Setup: %v, without %q", name, err, part)
			}
		}
		if err == nil {
			if out, err := d.Run(context.Background(), "show x"); out != "one" || err != nil || d.shell.echoes {
				t.Errorf("%s: %q, %v", name, out, err)
			}
		}
	}
}

// A refused "hostname" must not teach the driver a new prompt.
func TestRefusedHostname(t *testing.T) {
	for _, bytewise := range []bool{false, true} {
		d, _ := readyDriver(t, bytewise, "hostname new\r\n% Invalid input\r\n(SW) (Config)#", "show x\r\none\r\n(new) #\r\n(SW) #")
		if out, err := d.Run(context.Background(), "hostname new"); !strings.Contains(out, "Invalid input") || err != nil {
			t.Errorf("a refused hostname: %q, %v", out, err)
		}
		if out, err := d.Run(context.Background(), "show x"); out != "one\n(new) #" || err != nil {
			t.Errorf("after it: %q, %v", out, err)
		}
	}
}

// Without an echo, a prompt alone does not say that the configuration was saved.
func TestSavingWithoutAnEcho(t *testing.T) {
	for answer, want := range map[string]error{"\r\nSaved!\r\n(SW) #": nil, "\r\n(SW) #": ErrCliWrongAnswer} {
		for _, prestuff := range []bool{false, true} {
			queue := &responseQueue{responses: []string{"\r\n(SW) #", "\r\n(SW) #", answer}}
			d := NewShellDriver(&fakeTransport{pending: []byte("\r\n(SW) >"), responder: queue.respond, chunkSize: 1}, ShellDriverConfig{})
			if err := d.Setup(context.Background()); err != nil {
				t.Fatal(err)
			}
			if out, err := d.RunWriteMemory(context.Background(), "write memory", prestuff); !errors.Is(err, want) {
				t.Errorf("%q, prestuff %v: %q, %v, want %v", answer, prestuff, out, err, want)
			}
		}
	}
}

func TestSetupErrorHidesTheEnablePassword(t *testing.T) {
	queue := &responseQueue{responses: []string{"enable\r\nPassword:", "s3cret\r\nno prompt"}}
	d := NewShellDriver(&fakeTransport{pending: []byte("\r\n(SW) >"), responder: queue.respond}, ShellDriverConfig{EnablePassword: "s3cret"})
	if err := d.Setup(context.Background()); err == nil || strings.Contains(err.Error(), "s3cret") || !strings.Contains(err.Error(), "no prompt") {
		t.Errorf("Setup: %v", err)
	}
}

// Whatever comes unasked shows that the session is out of step.
func TestCheckQuiet(t *testing.T) {
	quiet := readySlow(&slowTransport{came: make(chan string), limit: time.Second})
	if err := quiet.CheckQuiet(); err != nil {
		t.Errorf("a quiet switch: %v", err)
	}
	d, transport := readyDriver(t, false, "terminal length 0\r\n(SW) #")
	if _, err := d.Run(context.Background(), "terminal length 0"); err != nil {
		t.Fatal(err)
	}
	transport.mu.Lock()
	transport.pending = []byte("terminal length 0\r\n(SW) #configure\r\n(SW) (Config)#")
	transport.mu.Unlock()
	if err := d.CheckQuiet(); !errors.Is(err, ErrCliWrongAnswer) {
		t.Errorf("a copied dialogue: %v", err)
	}
	if _, err := d.Run(context.Background(), "configure"); !errors.Is(err, ErrNotSent) {
		t.Errorf("the session goes on: %v", err)
	}
}

// slowTransport gives each text after a delay, and times out like a real transport.
type slowTransport struct {
	came  chan string
	limit time.Duration
	reads atomic.Int32
}

func (s *slowTransport) Read(p []byte) (int, error) {
	s.reads.Add(1)
	select {
	case text := <-s.came:
		return copy(p, text), nil
	case <-time.After(s.limit):
		return 0, os.ErrDeadlineExceeded
	}
}
func (s *slowTransport) Write(p []byte) (int, error) { return len(p), nil }
func (s *slowTransport) Close() error                { return nil }

// A read that began while nothing was asked must neither lose what it gets nor end the
// next command with its own time-out.
func TestReadLeftFromAQuietCheck(t *testing.T) {
	slow := &slowTransport{came: make(chan string), limit: 600 * time.Millisecond}
	d := NewShellDriver(slow, ShellDriverConfig{})
	d.shell = shell{echoes: true}
	d.shell.learn("(SW)")
	if err := d.CheckQuiet(); err != nil {
		t.Fatal(err)
	}
	go func() {
		time.Sleep(600 * time.Millisecond) // the first read is over by then, the next is not
		slow.came <- "show x\r\none\r\n(SW) #"
	}()
	if out, err := d.Run(context.Background(), "show x"); out != "one" || err != nil {
		t.Errorf("%q, %v", out, err)
	}
	if slow.reads.Load() != 2 {
		t.Errorf("%d reads, want the one left over and one more", slow.reads.Load())
	}
}

// The echo is noticed although a log line came before it. Without an echo the driver
// would have less to go by.
func TestEchoIsLearnedAfterALogLine(t *testing.T) {
	queue := &responseQueue{responses: []string{"enable\r\n(SW) #\r\n<189> Link up\r\n", "terminal length 0\r\n(SW) #"}}
	d := NewShellDriver(&fakeTransport{pending: []byte("\r\n(SW) >"), responder: queue.respond, chunkSize: 1}, ShellDriverConfig{})
	if err := d.Setup(context.Background()); err != nil || !d.shell.echoes {
		t.Errorf("echo %v, %v", d.shell.echoes, err)
	}
}

// Without an echo, prompts in a banner make Setup come to an end too early. What is left
// must not answer the next command.
func TestPromptsInABannerWithoutAnEcho(t *testing.T) {
	for _, banner := range []string{"(SW) >\r\n(SW) >\r\n", "(ban) >\r\n(ban) >\r\n(ban) >\r\n"} {
		queue := &responseQueue{responses: []string{"\r\n(SW) #", "\r\n(SW) #", "\r\none\r\n(SW) #"}}
		d := NewShellDriver(&fakeTransport{pending: []byte(banner + "(SW) >"), responder: queue.respond, chunkSize: 1}, ShellDriverConfig{})
		if err := d.Setup(context.Background()); err != nil {
			t.Errorf("%q: %v", banner, err)
			continue
		}
		if out, err := d.Run(context.Background(), "show x"); out != "one" || err != nil {
			t.Errorf("%q: %q, %v", banner, out, err)
		}
	}
	d := NewShellDriver(&fakeTransport{}, ShellDriverConfig{})
	if d.learnPrompt("(ban) >\r\n(SW) >\r\n(SW) #", "\r\n(SW) #") {
		t.Error("two prompts of a name were enough")
	}
}

// The check before a write is always the same command, so a name with line breaks can
// hold a copy of its echo too, and of the whole write. A session with the rest of such a
// list must not pass the check.
func TestCopyOfADialogueDoesNotPassTheCheck(t *testing.T) {
	const check, end = "terminal length 0", "\r\n(SW) #"
	list := func(copied string) string { return "\r\nport 1  x" + end + copied + end + "\r\nport 2  y" + end }
	for _, copied := range []string{
		check + end + "configure\r\n(SW) (Config)#vlan 3999\r\n(SW) (Config)#",
		"\r\n(SW) (Config)#\r\n(SW) (Config)#", // for a switch without an echo
	} {
		for _, echo := range []bool{false, true} {
			for _, bytewise := range []bool{false, true} {
				say := func(command string) string {
					if echo {
						return command
					}
					return ""
				}
				queue := &responseQueue{responses: []string{say("enable") + end, say(check) + end, say("show x") + list(copied), say(check) + end}}
				transport := &fakeTransport{pending: []byte("\r\n(SW) >"), responder: queue.respond}
				if bytewise {
					transport.chunkSize = 1
				}
				d := NewShellDriver(transport, ShellDriverConfig{})
				if err := d.Setup(context.Background()); err != nil {
					t.Fatal(err)
				}
				_, _ = d.Run(context.Background(), "show x")
				_, err := d.Run(context.Background(), check)
				if err == nil {
					err = d.CheckQuiet()
				}
				if err == nil {
					t.Errorf("echo %v, bytewise %v, %q: the check passed", echo, bytewise, copied)
				}
			}
		}
	}
}

// chatter is a switch without an echo that prints a log line all the time.
type chatter struct {
	fakeTransport
	every time.Duration
	chats atomic.Bool
}

func (c *chatter) Read(p []byte) (int, error) {
	n, err := c.fakeTransport.Read(p)
	if n == 0 && c.chats.Load() {
		time.Sleep(c.every)
		return copy(p, "\r\n<189> Link up\r\n"), nil
	}
	return n, err
}

// However much a switch prints by itself, Setup and the check before a write end soon.
func TestSetupOnASwitchThatNeverIsQuiet(t *testing.T) {
	const log = "\r\n<189> Link up\r\n" // here in one piece with the prompt
	for _, every := range []time.Duration{0, 50 * time.Millisecond} {
		queue := &responseQueue{responses: []string{"\r\n(SW) #" + log, "\r\n(SW) #"}}
		c := &chatter{fakeTransport: fakeTransport{pending: []byte("\r\n(SW) >"), responder: queue.respond}, every: every}
		d := NewShellDriver(c, ShellDriverConfig{})
		c.chats.Store(true)
		start := time.Now()
		if err := d.Setup(context.Background()); err != nil {
			t.Errorf("every %s: %v", every, err)
		}
		if took := time.Since(start); took > 3*settleTime {
			t.Errorf("every %s: Setup took %s", every, took)
		}
		start = time.Now()
		if err := d.CheckQuiet(); !errors.Is(err, ErrCliWrongAnswer) {
			t.Errorf("every %s: %v", every, err)
		}
		if took := time.Since(start); took > 2*quietTime {
			t.Errorf("every %s: the check took %s", every, took)
		}
	}
}

// Searching a flood would take longer than reading it.
func TestFloodIsCut(t *testing.T) {
	c := &chatter{}
	c.chats.Store(true)
	text, err := NewShellDriver(c, ShellDriverConfig{}).unread(context.Background())
	if err != nil || len(text) > maxSettle+recvChunkSize {
		t.Errorf("%d bytes, %v", len(text), err)
	}
}

func TestSetupEndsWithItsContext(t *testing.T) {
	queue := &responseQueue{responses: []string{"\r\n(SW) #", "\r\n(SW) #"}}
	c := &chatter{fakeTransport: fakeTransport{pending: []byte("\r\n(SW) >"), responder: queue.respond}, every: 50 * time.Millisecond}
	c.chats.Store(true)
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	start := time.Now()
	if err := NewShellDriver(c, ShellDriverConfig{}).Setup(ctx); !errors.Is(err, context.DeadlineExceeded) || time.Since(start) > settleTime/2 {
		t.Errorf("after %s: %v", time.Since(start), err)
	}
}

// With an echo there is nothing to wait for at the end of Setup.
func TestSetupDoesNotWaitAfterAnEcho(t *testing.T) {
	slow := &slowTransport{came: make(chan string, 9), limit: 10 * time.Second}
	for _, text := range []string{"(SW) >", "enable\r\n(SW) #", "terminal length 0\r\n(SW) #"} {
		slow.came <- text
	}
	d := NewShellDriver(slow, ShellDriverConfig{})
	if err := d.Setup(context.Background()); err != nil {
		t.Fatal(err)
	}
	if d.pending != nil || slow.reads.Load() != 3 {
		t.Errorf("%d reads, one still waiting: %v", slow.reads.Load(), d.pending != nil)
	}
}

// readySlow is a session on slow that has learned its prompt.
func readySlow(slow *slowTransport) *ShellDriver {
	d := NewShellDriver(slow, ShellDriverConfig{})
	d.shell = shell{echoes: true}
	d.shell.learn("(SW)")
	return d
}

// A switch that hung up is silent too, but no change may be sent to it.
func TestCheckQuietAfterTheSwitchHungUp(t *testing.T) {
	d, _ := readyDriver(t, false) // its Read gives io.EOF
	if err := d.CheckQuiet(); !errors.Is(err, ErrCliTransport) {
		t.Errorf("%v, want ErrCliTransport", err)
	}
	if _, err := d.Run(context.Background(), "configure"); !errors.Is(err, ErrNotSent) {
		t.Errorf("the session goes on: %v", err)
	}
}

// A read that was left over long ago and has timed out says nothing about now.
func TestCheckQuietAfterAnOldTimeout(t *testing.T) {
	slow := &slowTransport{came: make(chan string), limit: quietTime + 50*time.Millisecond}
	d := readySlow(slow)
	if err := d.CheckQuiet(); err != nil {
		t.Fatal(err)
	}
	time.Sleep(150 * time.Millisecond) // that read is over
	go func() {
		time.Sleep(quietTime / 4)
		slow.came <- "late"
	}()
	if err := d.CheckQuiet(); !errors.Is(err, ErrCliWrongAnswer) {
		t.Errorf("%v, want the text that came during the check", err)
	}
}

// A switch that is dead after the check costs one time-out, not two.
func TestDeadSwitchAfterTheCheck(t *testing.T) {
	slow := &slowTransport{came: make(chan string), limit: 3 * time.Second}
	d := readySlow(slow)
	if err := d.CheckQuiet(); err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	if _, err := d.Run(context.Background(), "show x"); !errors.Is(err, os.ErrDeadlineExceeded) || time.Since(start) > slow.limit*3/2 {
		t.Errorf("after %s: %v", time.Since(start), err)
	}
}

// "gngsw record" must be told which interface to use.
func TestHowToReportNamesTheInterface(t *testing.T) {
	const byHand = "typed by hand"
	for over, want := range map[model.Backend]string{
		model.BackendSSH: `"gngsw --backend ssh record DIRECTORY"`, model.BackendTelnet: `"gngsw --backend telnet record DIRECTORY"`,
		model.BackendConsole: `"gngsw --backend console --console DEVICE record DIRECTORY"`, "": byHand,
	} {
		if got := howToReport(over); !strings.Contains(got, want) || strings.Contains(got, "unencrypted") != (over == model.BackendTelnet) {
			t.Errorf("over %q: %s", over, got)
		}
	}
}

// telnetTo makes a connection for a telnetTransport of a fakeTransport.
type telnetTo struct {
	net.Conn
	t *fakeTransport
}

func (c telnetTo) Read(p []byte) (int, error)      { return c.t.Read(p) }
func (c telnetTo) Write(p []byte) (int, error)     { return c.t.Write(p) }
func (c telnetTo) SetReadDeadline(time.Time) error { return nil }

// Each error about an unknown prompt or echo names the interface in use.
func TestUnknownPromptNamesTheInterface(t *testing.T) {
	const want = "gngsw --backend telnet record"
	overTelnet := func(answers ...string) *ShellDriver {
		queue := &responseQueue{responses: answers}
		conn := telnetTo{t: &fakeTransport{pending: []byte("\r\n(SW) >"), responder: queue.respond}}
		return NewShellDriver(&telnetTransport{tc: newTelnetConn(conn), conn: conn}, ShellDriverConfig{})
	}
	if err := overTelnet("\r\nswitch#", "\r\nswitch#").Setup(context.Background()); err == nil || !strings.Contains(err.Error(), want) {
		t.Errorf("Setup: %v", err)
	}
	for command, run := range map[string]func(*ShellDriver, string) (string, error){
		"configure": func(d *ShellDriver, command string) (string, error) { return d.Run(context.Background(), command) },
		"write memory": func(d *ShellDriver, command string) (string, error) {
			return d.RunWriteMemory(context.Background(), command, true)
		},
	} {
		d := overTelnet("enable\r\n(SW) #", "terminal length 0\r\n(SW) #", "another echo\r\none\r\n(SW) #")
		if err := d.Setup(context.Background()); err != nil {
			t.Fatal(err)
		}
		if _, err := run(d, command); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v", command, err)
		}
	}
}

// The question about the SCP server's key gets one "yes", wherever the switch's output is
// split, and other words about a host key get none.
func TestSCPServerKeyIsAcceptedOnce(t *testing.T) {
	const intro = "\r\nThe authenticity of host 'h' can't be established.\r\nRSA host key fingerprint is ab:cd.\r\n"
	for _, dest := range []string{scpServerDest, scpHostKeyDest} {
		command := "copy scp://u@h/f " + dest
		typed := []string{command + "\r\n", "yes\r\n", "p\r\n", "y"}
		for _, question := range []string{
			"Are you sure you want to continue connecting (yes/no)? ",
			"Are you sure you want to continue connecting (yes/no/[fingerprint])? ",
			"Continue connecting? (yes/no) ",
			"Continue connecting [yes/no]: ",
			"Continue connecting? ",
		} {
			says := []string{ // after each of typed
				command + intro + question,
				"yes\r\nWarning: host key of h added.\r\nRemote Password:",
				"\r\nOverwrite? (y/n) ",
				"y\r\nHost key file transfer operation completed successfully.\r\n\r\n(SW) #",
			}
			for i, text := range says {
				for at := range text {
					transport := &splitTransport{says: says, split: i, at: at}
					_, err := NewShellDriver(transport, ShellDriverConfig{}).RunSCPCopy(context.Background(), command, "p")
					if err != nil || !slices.Equal(transport.typed, typed) {
						t.Errorf("%s, split before %q: typed %q, %v", dest, text[at:], transport.typed, err)
					}
				}
			}
		}
		// OpenSSH's words for a changed key ask nothing.
		d, transport := readyDriver(t, false, command+"\r\nRSA host key for h has changed.\r\nHost key verification failed.\r\n\r\n(SW) #")
		if _, err := d.RunSCPCopy(context.Background(), command, "p"); !refused(err) || !strings.Contains(err.Error(), "Host key verification failed.") {
			t.Errorf("%s, changed key: %v", dest, err)
		}
		if writes := transport.writesSnapshot(); writes[len(writes)-1] != command+"\r\n" {
			t.Errorf("%s, changed key: typed %q", dest, writes)
		}
		// These words without a question mark or colon ask nothing.
		plain := &splitTransport{says: []string{command + "\r\nYou can continue connecting\r\n"}}
		if _, err := NewShellDriver(plain, ShellDriverConfig{}).RunSCPCopy(context.Background(), command, "p"); err == nil || !slices.Equal(plain.typed, typed[:1]) {
			t.Errorf("%s, no question: typed %q, %v", dest, plain.typed, err)
		}
		// Nothing is answered after a failure.
		for _, question := range []string{"Continue connecting (yes/no)? ", "Remote Password:", "Try again? (y/n) "} {
			fails := &splitTransport{says: []string{command + "\r\nTransfer failed\r\n" + question}}
			if _, err := NewShellDriver(fails, ShellDriverConfig{}).RunSCPCopy(context.Background(), command, "p"); err == nil || !slices.Equal(fails.typed, typed[:1]) {
				t.Errorf("%s, %q after a failure: typed %q, %v", dest, question, fails.typed, err)
			}
		}
		// A second question is not answered, and the session takes no more commands.
		again := &splitTransport{says: []string{command + "\r\nContinue connecting (yes/no)? ", "yes\r\nReally (yes/no)? "}}
		d = NewShellDriver(again, ShellDriverConfig{})
		if _, err := d.RunSCPCopy(context.Background(), command, "p"); !errors.Is(err, ErrCliTransport) {
			t.Errorf("%s, asked twice: %v", dest, err)
		}
		if _, err := d.Run(context.Background(), "show version"); !errors.Is(err, ErrNotSent) || !slices.Equal(again.typed, typed[:2]) {
			t.Errorf("%s, asked twice: typed %q, %v", dest, again.typed, err)
		}
	}
}

// splitTransport answers the nth write with says[n]. Each answer is one read, but
// says[split] is two, the second from the byte at.
type splitTransport struct {
	says      []string
	split, at int
	typed     []string
	reads     []string
}

func (s *splitTransport) Write(p []byte) (int, error) {
	if n := len(s.typed); n < len(s.says) {
		text := s.says[n]
		if n == s.split && s.at > 0 {
			s.reads = append(s.reads, text[:s.at])
			text = text[s.at:]
		}
		s.reads = append(s.reads, text)
	}
	s.typed = append(s.typed, string(p))
	return len(p), nil
}

func (s *splitTransport) Read(p []byte) (int, error) {
	if len(s.reads) == 0 {
		return 0, io.EOF
	}
	n := copy(p, s.reads[0])
	s.reads = s.reads[1:]
	return n, nil
}

func (s *splitTransport) Close() error { return nil }

// "Host key" in a line that ends as a question without "(yes/no" counts once nothing
// follows, and never in a line that has ended, nor after the password.
func TestSCPServerKeyInOtherWords(t *testing.T) {
	for _, dest := range []string{scpServerDest, scpHostKeyDest} {
		for line, asks := range map[string]bool{
			"Host key not found. Accept it? ": true, "Unknown host key, accept:": true,
			"Host key not found?\r\n": false, "Host key found": false, "Remote Password:": false,
		} {
			t.Run(dest+" "+line, func(t *testing.T) {
				t.Parallel()
				command := "copy scp://u@h/f " + dest
				l := newLogging(func(typed string) string {
					switch typed {
					case command:
						return command + "\r\n" + line
					case "p":
						return "\r\nHost key file:"
					}
					return ""
				})
				l.every = 0
				d := logIn(l)
				ctx, cancel := context.WithTimeout(t.Context(), 3*unclearTime/2)
				defer cancel()
				_, err := d.RunSCPCopy(ctx, command, "p")
				if got := strings.HasSuffix(l.sent(), "|yes"); err == nil || got != asks {
					t.Errorf("typed %q, %v", l.sent(), err)
				}
				_ = d.Close()
			})
		}
	}
}

// A question that is left open is in the error of a real timeout, without the password.
func TestSCPQuestionLeftOpen(t *testing.T) {
	for name, tc := range map[string]struct {
		after       string // the password
		says, never string
	}{
		"other words": {"geheim2\r\nTrust geheim2 at this server? ", `Trust *** at this server?"`, "said nothing"},
		"a second":    {"\r\nContinue connecting (yes/no)? ", `Continue connecting (yes/no)?"`, "said nothing"},
		"nothing":     {"", "after this library's last answer the switch said nothing", "serial console"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			const command = "copy scp://u@h/f nvram:sshkey-rsa2"
			cfg, _ := telnetServer(t, func(conn net.Conn) {
				for _, text := range []string{"User:", "Password:", command + "\r\nContinue connecting (yes/no)? ", "yes\r\nRemote Password:", tc.after} {
					_, _ = conn.Write([]byte(text))
					time.Sleep(200 * time.Millisecond) // each comes after what is typed for the one before
				}
			})
			cfg.Timeout = time.Second
			transport, err := NewTelnetTransport(cfg)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = transport.Close() }()
			_, err = NewShellDriver(transport, ShellDriverConfig{}).RunSCPCopy(t.Context(), command, "geheim2")
			if !errors.Is(err, os.ErrDeadlineExceeded) || !errors.Is(err, ErrCliTransport) || !strings.Contains(err.Error(), tc.says) ||
				strings.Contains(err.Error(), tc.never) || strings.Contains(err.Error(), "geheim2") || strings.Contains(err.Error(), "serial console") == (name == "nothing") {
				t.Errorf("%v", err)
			}
		})
	}
}

// Only known words mean that nothing was copied.
func TestSCPKnownRefusals(t *testing.T) {
	const command = "copy scp://u@h/f nvram:sshkey-rsa2"
	for said, known := range map[string]bool{
		"Key file not valid!": true, "% Invalid input detected at '^' marker.": true, "Transfer failed": true,
		"SSH key file received and stored.": false, "": false,
	} {
		d, _ := readyDriver(t, false, command+"\r\n"+said+"\r\n\r\n(SW) #")
		_, err := d.RunSCPCopy(context.Background(), command, "p")
		var refusal copyRefusedError
		if !refused(err) || errors.As(err, &refusal) != known {
			t.Errorf("%q: %v", said, err)
		}
	}
}

// A line about a "host key" that goes on within the second was no question.
func TestSCPHostKeyLineThatGoesOn(t *testing.T) {
	t.Parallel()
	const command = "copy scp://u@h/f nvram:sshkey-rsa2"
	l := newLogging(func(string) string { return "" })
	l.every = 0
	d := logIn(l)
	l.text <- command + "\r\nRSA host key fingerprint is ab:"
	time.AfterFunc(unclearTime/4, func() { l.text <- "cd\r\n" })
	ctx, cancel := context.WithTimeout(t.Context(), 2*unclearTime)
	defer cancel()
	if _, err := d.RunSCPCopy(ctx, command, "p"); err == nil || l.sent() != command {
		t.Errorf("typed %q, %v", l.sent(), err)
	}
	_ = d.Close()
}
