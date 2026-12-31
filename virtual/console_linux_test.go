package virtual

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
	"unsafe"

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
	// Non-blocking, so that closing it ends a read.
	fd, err := syscall.Open("/dev/ptmx", syscall.O_RDWR|syscall.O_NOCTTY|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	master := os.NewFile(uintptr(fd), "/dev/ptmx")
	ioctl := func(request uintptr, arg *int32) {
		if _, _, errno := syscall.Syscall(syscall.SYS_IOCTL, uintptr(fd), request, uintptr(unsafe.Pointer(arg))); errno != 0 { //nolint:gosec // the ioctl takes a pointer
			t.Fatal(errno)
		}
	}
	var unlock, number int32
	ioctl(syscall.TIOCSPTLCK, &unlock)
	ioctl(syscall.TIOCGPTN, &number)
	path = fmt.Sprintf("/dev/pts/%d", number)
	// Held open, so that the line outlives the client's end of it.
	held, err := os.OpenFile(path, os.O_RDWR|syscall.O_NOCTTY, 0)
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
	const wrong = "not-this-one"
	for name, tt := range map[string]struct {
		prepare  func(*ConsoleFace)
		password string
		keys     string // what is typed first, or all of it if the login fails
		says     string
	}{
		"nobody logged in":   {func(*ConsoleFace) {}, "s3cret", "\radmin\rs3cret\renable\rterminal length 0\rshow version\r", ""},
		"LF is Enter too":    {func(f *ConsoleFace) { f.LFIsEnter = true }, "s3cret", "\radmin\rs3cret\renable\rterminal length 0\rshow version\r", ""},
		"already logged in":  {func(f *ConsoleFace) { f.LoggedIn = true }, "s3cret", "\r\renable\rterminal length 0\rshow version\r", ""},
		"configuration mode": {func(f *ConsoleFace) { f.LoggedIn, f.Before = true, []string{"configure terminal"} }, "s3cret", "\r\renable\rterminal length 0\rshow version\r", ""},
		"a question":         {func(f *ConsoleFace) { f.Screen = "\r\nErase everything? (y/n) " }, "s3cret", "\r", "Erase everything? (y/n)"},
		"booting":            {func(f *ConsoleFace) { f.Screen = "\r\nLoading" }, "s3cret", "\r", "Loading"},
		"wrong password":     {func(*ConsoleFace) {}, wrong, "\radmin\r" + wrong + "\r", "nothing received"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			face := NewConsoleFace(SeedM4300_24X(), fastpath.CLISpecs["m4300-24x"], "admin", "s3cret")
			tt.prepare(face)
			path, line := startConsole(t, face)
			tr, err := fastpath.NewSerialTransport(fastpath.SerialConfig{Device: path, Username: "admin", Password: tt.password, Timeout: 2 * time.Second})
			if err == nil {
				d := fastpath.NewShellDriver(tr, fastpath.ShellDriverConfig{})
				defer func() { _ = d.Close() }()
				if err = d.Setup(context.Background()); err == nil {
					var out string
					out, err = d.Run(context.Background(), "show version")
					if !strings.Contains(out, "M4300") {
						t.Errorf("show version = %q", out)
					}
				}
			}
			if tt.says == "" {
				if err != nil || !strings.HasPrefix(line.keys(), tt.keys) {
					t.Errorf("err = %v; typed %q, want it to start with %q", err, line.keys(), tt.keys)
				}
				return
			}
			if !errors.Is(err, fastpath.ErrCliTransport) || !strings.Contains(err.Error(), tt.says) || strings.Contains(err.Error(), tt.password) {
				t.Errorf("err = %v, want ErrCliTransport with %q and no password", err, tt.says)
			}
			if line.keys() != tt.keys {
				t.Errorf("typed %q, want %q", line.keys(), tt.keys)
			}
		})
	}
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
