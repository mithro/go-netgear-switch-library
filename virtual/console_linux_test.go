package virtual

import (
	"context"
	"errors"
	"os"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/mithro/go-netgear-switch-library/fastpath"
	"github.com/mithro/go-netgear-switch-library/model"
)

// recordedLine records what is typed at a console.
type recordedLine struct {
	*os.File
	mu    sync.Mutex
	typed strings.Builder
}

func (l *recordedLine) Read(p []byte) (int, error) {
	n, err := l.File.Read(p)
	l.mu.Lock()
	defer l.mu.Unlock()
	l.typed.Write(p[:n])
	return n, err
}

func (l *recordedLine) keys() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.typed.String()
}

// startConsole serves a console on a pseudo-terminal, never a real serial port,
// and returns the path of its other end.
func startConsole(t *testing.T, face *ConsoleFace) (path string, line *recordedLine) {
	t.Helper()
	master, held, path, err := openPTY()
	if err != nil {
		t.Fatal(err)
	}
	line = &recordedLine{File: master}
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = face.Serve(context.Background(), line)
	}()
	t.Cleanup(func() {
		_ = master.Close()
		_ = held.Close()
		<-done
	})
	return path, line
}

func TestRebootOverAConsoleIsUnknownAtBest(t *testing.T) {
	for name, c := range reloadCases {
		if c.kind == nil {
			c.kind, c.says, c.silent = fastpath.ErrCliTransport, "outcome unknown, so the switch may be rebooting", true
		}
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			checkReboot(t, "m4300-24x", func(t *testing.T, st *State, m *model.SwitchModel, timeout time.Duration) *fastpath.ShellDriver {
				t.Helper()
				path, _ := startConsole(t, NewConsoleFace(st, fastpath.CLISpecs[m.Key], "admin", "s3cret"))
				tr, err := fastpath.NewSerialTransport(fastpath.SerialConfig{Device: path, Username: "admin", Password: "s3cret", Timeout: timeout})
				return shellOver(t, tr, err)
			}, c)
		})
	}
}

func TestConsoleLogin(t *testing.T) {
	const (
		wrong   = "not-this-one"
		enter   = "\x15\r"
		login   = "admin\rs3cret\r"
		session = "enable\rterminal length 0\rshow version\rlogout\r"
	)
	for name, tt := range map[string]struct {
		prepare  func(*ConsoleFace)
		password string
		useOpen  bool
		keys     string // all that is typed
		says     string
	}{
		"nobody logged in":   {func(*ConsoleFace) {}, "s3cret", false, enter + login + session, ""},
		"LF is Enter too":    {func(f *ConsoleFace) { f.LFIsEnter = true }, "s3cret", false, enter + login + session, ""},
		"a boot has ended":   {func(f *ConsoleFace) { f.Prints = "Loading\r\nStarted\r\n" }, "s3cret", false, enter + login + session, ""},
		"a log line":         {func(f *ConsoleFace) { f.LogAfterLogin = "<189> link up\r\n" }, "s3cret", false, enter + "\r" + login + session, ""},
		"a name left there":  {func(f *ConsoleFace) { f.NamedAlready = true }, "s3cret", false, enter + login + session, ""},
		"half a line":        {func(f *ConsoleFace) { f.LoggedIn, f.HalfTyped = true, "hostname other" }, "s3cret", true, enter + session, ""},
		"no Ctrl-U":          {func(f *ConsoleFace) { f.LoggedIn, f.HalfTyped, f.KeepsCtrlU = true, "configure", true }, "s3cret", true, enter + session, ""},
		"already logged in":  {func(f *ConsoleFace) { f.LoggedIn = true }, "s3cret", false, enter, "somebody is logged in"},
		"that is allowed":    {func(f *ConsoleFace) { f.LoggedIn = true }, "s3cret", true, enter + session, ""},
		"configuration mode": {func(f *ConsoleFace) { f.LoggedIn, f.Before = true, []string{"configure terminal"} }, "s3cret", true, enter, "in a configuration mode"},
		"a question":         {func(f *ConsoleFace) { f.Screen = "\r\nErase everything? (y/n) " }, "s3cret", true, enter, "Erase everything? (y/n)"},
		"booting":            {func(f *ConsoleFace) { f.Prints = "\r\nLoading" }, "s3cret", true, "", "Loading"},
		"wrong password":     {func(*ConsoleFace) {}, wrong, false, enter + "admin\r" + wrong + "\r", "refused the user name or the password"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			st := SeedM4300_24X()
			host := st.Hostname
			face := NewConsoleFace(st, fastpath.CLISpecs["m4300-24x"], "admin", "s3cret")
			tt.prepare(face)
			path, line := startConsole(t, face)
			tr, err := fastpath.NewSerialTransport(fastpath.SerialConfig{Device: path, Username: "admin", Password: tt.password, UseOpenSession: tt.useOpen, Timeout: 2 * time.Second})
			if err == nil {
				d := fastpath.NewShellDriver(tr, fastpath.ShellDriverConfig{})
				if err = d.Setup(context.Background()); err == nil {
					var out string
					out, err = d.Run(context.Background(), "show version")
					if !strings.Contains(out, "M4300") {
						t.Errorf("show version = %q", out)
					}
				}
				if closed := d.Close(); closed != nil {
					t.Errorf("Close = %v", closed)
				}
			}
			if tt.says == "" && err != nil {
				t.Errorf("err = %v", err)
			}
			if tt.says != "" && (!errors.Is(err, fastpath.ErrCliTransport) || !strings.Contains(err.Error(), tt.says) || strings.Contains(err.Error(), tt.password)) {
				t.Errorf("err = %v, want ErrCliTransport with %q and no password", err, tt.says)
			}
			if line.keys() != tt.keys {
				t.Errorf("typed %q, want %q", line.keys(), tt.keys)
			}
			st.LockState()
			defer st.UnlockState()
			if st.Hostname != host {
				t.Errorf("what somebody had left half typed was run: %q", st.Hostname)
			}
		})
	}
}

func consoleConfig(device string) fastpath.SerialConfig {
	return fastpath.SerialConfig{Device: device, Username: "admin", Password: "password", Timeout: 5 * time.Second}
}

// Both consoles of a started switch, each used twice, by one program at a time.
func TestConsoleOfAVirtualSwitch(t *testing.T) {
	vsw, err := NewVirtualSwitch("gsm7252ps", WithConsole())
	if err != nil {
		t.Fatal(err)
	}
	if err := vsw.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := vsw.Stop(); err != nil || vsw.ConsolePath != "" || vsw.ConsolePort != 0 {
			t.Errorf("Stop = %v, console %q and %d", err, vsw.ConsolePath, vsw.ConsolePort)
		}
	}()
	vsw.State.LockState()
	vsw.State.Shell.LogoutAsks = true
	vsw.State.Hostname = "unsaved"
	vsw.State.UnlockState()
	for _, device := range []string{vsw.ConsolePath, "tcp://127.0.0.1:" + strconv.Itoa(vsw.ConsolePort)} {
		for range 2 {
			tr, err := fastpath.NewSerialTransport(consoleConfig(device))
			if err != nil {
				t.Fatalf("%s: %v", device, err)
			}
			if _, err := fastpath.NewSerialTransport(consoleConfig(device)); err == nil || !strings.Contains(err.Error(), "in use") {
				t.Errorf("%s: a second program got %v", device, err)
			}
			if err := tr.Close(); err != nil {
				t.Errorf("%s: %v", device, err)
			}
		}
	}
	vsw.State.LockState()
	defer vsw.State.UnlockState()
	if !vsw.State.Unsaved() {
		t.Error("the logout saved the configuration")
	}
}

func TestConsoleThatAnotherProgramHas(t *testing.T) {
	_, held, path, err := openPTY()
	if err != nil {
		t.Fatal(err)
	}
	refused := func(what string) {
		t.Helper()
		if _, err := fastpath.NewSerialTransport(consoleConfig(path)); !errors.Is(err, fastpath.ErrConsoleInUse) || !errors.Is(err, fastpath.ErrCliTransport) {
			t.Errorf("%s: %v, want ErrConsoleInUse", what, err)
		}
	}
	if err := syscall.Flock(int(held.Fd()), syscall.LOCK_EX); err != nil {
		t.Fatal(err)
	}
	refused("locked")
	if err := syscall.Flock(int(held.Fd()), syscall.LOCK_UN); err != nil {
		t.Fatal(err)
	}
	if os.Getuid() == 0 {
		t.Skip("TIOCEXCL does not keep root away")
	}
	if _, _, errno := syscall.Syscall(syscall.SYS_IOCTL, held.Fd(), syscall.TIOCEXCL, 0); errno != 0 {
		t.Fatal(errno)
	}
	refused("exclusive")
}

func TestNamesThatAreNotASCIIOverAConsole(t *testing.T) {
	checkTextThatIsNotASCII(t, "m4300-24x", func(t *testing.T, st *State, m *model.SwitchModel) fastpath.Session {
		t.Helper()
		path, _ := startConsole(t, NewConsoleFace(st, fastpath.CLISpecs[m.Key], "admin", "s3cret"))
		tr, err := fastpath.NewSerialTransport(fastpath.SerialConfig{Device: path, Username: "admin", Password: "s3cret", Timeout: 20 * time.Second})
		return shellOver(t, tr, err)
	})
}

func TestSaveConfigOverAConsole(t *testing.T) {
	for _, st := range []*State{SeedM4300_24X(), SeedM4300_16X(), SeedGSM7252PS(), SeedGSM7228PS()} {
		t.Run(st.ModelKey, func(t *testing.T) {
			t.Parallel()
			m, err := model.GetModel(st.ModelKey)
			if err != nil {
				t.Fatal(err)
			}
			st.Hostname = "changed"
			path, line := startConsole(t, NewConsoleFace(st, fastpath.CLISpecs[m.Key], "admin", "s3cret"))
			tr, err := fastpath.NewSerialTransport(fastpath.SerialConfig{Device: path, Username: "admin", Password: "s3cret", Timeout: 5 * time.Second})
			w, err := fastpath.NewWriter(shellOver(t, tr, err), m)
			if err != nil {
				t.Fatal(err)
			}
			got, err := w.SaveConfig(t.Context(), false)
			if err != nil || got.Said != "Configuration Saved!" || got.Confirmed != st.SaveConfig.Logs {
				t.Errorf("%+v, %v", got, err)
			}
			st.LockState()
			defer st.UnlockState()
			if n := strings.Count(line.keys(), "write memory"); n != 1 || st.Unsaved() {
				t.Errorf("sent %d times, unsaved %v", n, st.Unsaved())
			}
		})
	}
}
