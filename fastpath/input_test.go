package fastpath

import (
	"context"
	"errors"
	"net"
	"strings"
	"testing"

	"github.com/mithro/go-netgear-switch-library/model"
)

func TestShellDriverBlamesNoArgument(t *testing.T) {
	// Part of a command can be a name that the switch gave.
	for _, command := range []string{"show a\nreload", "show ?", "show (x)#"} {
		_, err := NewShellDriver(nil, ShellDriverConfig{}).Run(context.Background(), command)
		if !errors.Is(err, ErrCliCommandRejected) || errors.Is(err, model.ErrConfig) {
			t.Errorf("%q: %v, want ErrCliCommandRejected and not ErrConfig", command, err)
		}
	}
}

// TestCallerTextCannotCarryACommand gives every write that takes text from the
// caller the characters a shell acts on. Each must be refused with nothing at
// all sent.
func TestCallerTextCannotCarryACommand(t *testing.T) {
	ctx := context.Background()
	anywhere := map[string]string{
		"line feed":       "a\nreload",
		"carriage return": "a\rreload",
		"help":            "a?",
		"tab":             "a\tb",
		"escape":          "a\x1b[A",
		"backspace":       "a\x08b",
		"delete":          "a\x7fb",
		"null":            "a\x00b",
		"interrupt":       "a\x03b",
		"non-ASCII":       "a\u00e9b",
		"invalid UTF-8":   "a\xffb",
		"prompt":          "(x)#",
	}
	word := map[string]string{"space": "a b", "single quote": "a'b", "double quote": `a"b`, "empty": ""}
	for name, op := range map[string]struct {
		run  func(w *Writer, text string) error
		also map[string]string
	}{
		"VLAN name":   {func(w *Writer, s string) error { return w.CreateVLAN(ctx, 5, s) }, word},
		"hostname":    {func(w *Writer, s string) error { return w.SetHostname(ctx, s, true) }, word},
		"syslog host": {func(w *Writer, s string) error { return w.AddSyslogCollector(ctx, s, 514, 6, true) }, word},
		"description": {func(w *Writer, s string) error { return w.SetPortDescription(ctx, 1, s, true) }, map[string]string{"quote": "a' b"}},
		"address":     {func(w *Writer, s string) error { return w.SetMgmtIP(ctx, s, "255.255.255.0", "192.0.2.1", true) }, word},
		"netmask":     {func(w *Writer, s string) error { return w.SetMgmtIP(ctx, "192.0.2.2", s, "192.0.2.1", true) }, word},
		"gateway":     {func(w *Writer, s string) error { return w.SetMgmtIP(ctx, "192.0.2.2", "255.255.255.0", s, true) }, map[string]string{"IPv6": "2001:db8::1"}},
		"SCP source": {func(w *Writer, s string) error {
			return DeployCertificateSCP(ctx, w.session, w.model, s, "pw", "/d", "b", false)
		}, word},
		"SCP directory": {func(w *Writer, s string) error {
			return DeployCertificateSCP(ctx, w.session, w.model, "u@h", "pw", s, "b", false)
		}, map[string]string{"space": "/a b", "quote": "/a'b"}},
		"SCP file prefix": {func(w *Writer, s string) error {
			return DeployCertificateSCP(ctx, w.session, w.model, "u@h", "pw", "/d", s, false)
		}, word},
	} {
		for _, texts := range []map[string]string{anywhere, op.also} {
			for what, text := range texts {
				sess := &restSession{}
				err := op.run(mustNewWriter(t, sess, mustGetModel(t, "gsm7252ps")), text)
				if err == nil {
					t.Errorf("%s with %s (%q) was accepted", name, what, text)
				}
				if len(sess.calls) != 0 {
					t.Errorf("%s with %s (%q): sent %v, want nothing", name, what, text, sess.calls)
				}
			}
		}
	}
}

// TestShellDriverSendsOnlyPlainOneLineCommands covers callers that use a
// Session directly.
func TestShellDriverSendsOnlyPlainOneLineCommands(t *testing.T) {
	ctx := context.Background()
	for name, send := range map[string]func(*ShellDriver) error{
		"Run":            func(d *ShellDriver) error { _, err := d.Run(ctx, "show version\r\nreload"); return err },
		"Run help":       func(d *ShellDriver) error { _, err := d.Run(ctx, "flowcontrol ?"); return err },
		"RunWriteMemory": func(d *ShellDriver) error { _, err := d.RunWriteMemory(ctx, "write memory\nreload", true); return err },
		"RunSCPCopy":     func(d *ShellDriver) error { _, err := d.RunSCPCopy(ctx, "copy scp://x\n y", "pw"); return err },
		"RunSCPCopy prompt in the command": func(d *ShellDriver) error {
			_, err := d.RunSCPCopy(ctx, "copy scp://u@password:/x y", "pw")
			return err
		},
	} {
		transport := &fakeTransport{pending: []byte("(SW) #")}
		err := send(NewShellDriver(transport, ShellDriverConfig{}))
		if !errors.Is(err, ErrCliCommandRejected) || transport.writeCount() != 0 {
			t.Errorf("%s = %v after %d writes, want a refusal and no writes", name, err, transport.writeCount())
		}
	}
}

// TestLineBreakInAPasswordIsRefused: the part after it would be run as a
// command. The error must not show the password.
func TestLineBreakInAPasswordIsRefused(t *testing.T) {
	const password = "hunter2\r\nreload"
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	port := ln.Addr().(*net.TCPAddr).Port
	enable := &fakeTransport{
		pending:   []byte("(SW) >"),
		responder: (&responseQueue{responses: []string{"Password: ", "(SW) #", "(SW) #"}}).respond,
	}
	copying := &fakeTransport{}
	for name, login := range map[string]func() error{
		"telnet": func() error {
			_, err := NewTelnetTransport(TelnetConfig{Host: "127.0.0.1", Port: port, Username: "admin", Password: password})
			return err
		},
		"telnet user": func() error {
			_, err := NewTelnetTransport(TelnetConfig{Host: "127.0.0.1", Port: port, Username: password})
			return err
		},
		"console": func() error {
			_, err := NewSerialTransport(SerialConfig{Device: "/nonexistent", Username: "admin", Password: password})
			return err
		},
		"enable": func() error {
			return NewShellDriver(enable, ShellDriverConfig{EnablePassword: password}).Setup(context.Background())
		},
		"SCP": func() error {
			_, err := NewShellDriver(copying, ShellDriverConfig{}).RunSCPCopy(context.Background(), "copy scp://x y", password)
			return err
		},
	} {
		err := login()
		if !errors.Is(err, model.ErrCredential) {
			t.Errorf("%s = %v, want ErrCredential", name, err)
		}
		if err != nil && strings.Contains(err.Error(), "hunter2") {
			t.Errorf("%s: the error shows the password: %v", name, err)
		}
	}
	if sent := strings.Join(append(enable.writesSnapshot(), copying.writesSnapshot()...), ""); strings.Contains(sent, "reload") {
		t.Errorf("sent %q", sent)
	}
}

func TestPasswordInTheSCPSourceIsNotShown(t *testing.T) {
	ctx := context.Background()
	m := mustGetModel(t, "gsm7252ps")
	const command = "copy scp://user:hun@ter2@host/b nvram:sslpem-server"
	deploy := func(source string) error {
		return DeployCertificateSCP(ctx, newHTTPSSession(), m, source, "pw", "/d", "b", false)
	}
	drive := func(command, answer string) error {
		_, err := NewShellDriver(&fakeTransport{pending: []byte(answer)}, ShellDriverConfig{}).RunSCPCopy(ctx, command, "pw")
		return err
	}
	for name, err := range map[string]error{
		"space":           deploy("user:hunter2 x@host"),
		"question mark":   deploy("user:hunter2?@host"),
		"prompt":          deploy("user:hunter2(x)#@host"),
		"command refused": drive(command+"?", ""),
		"switch's words":  drive("copy scp://user:hunter2password:@host/b x", ""),
		"copy failed":     drive(command, command+"\r\nscp://user:hun@ter2@host/b: transfer failed\r\n(SW) #"),
		"session died":    drive(command, command),
	} {
		if err == nil || strings.Contains(err.Error(), "ter2") {
			t.Errorf("%s: %v, want an error without the password", name, err)
		}
	}
	if got := HideSCPPassword("copy scp://user@host:22/b x"); got != "copy scp://user@host:22/b x" {
		t.Errorf("HideSCPPassword changed a source without a password: %q", got)
	}
}
