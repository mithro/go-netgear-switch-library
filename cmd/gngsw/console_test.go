package main

import (
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/mithro/go-netgear-switch-library/cmd/internal/safety"
	"github.com/mithro/go-netgear-switch-library/virtual"
)

func startConsole(t *testing.T, key string) (vsw *virtual.VirtualSwitch, device string) {
	t.Helper()
	vsw, err := virtual.NewVirtualSwitch(key, virtual.WithConsole())
	if err != nil {
		t.Fatal(err)
	}
	if err := vsw.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = vsw.Stop() })
	return vsw, fmt.Sprintf("tcp://127.0.0.1:%d", vsw.ConsolePort)
}

// runWithEnv runs gngsw as a user does, with the resolver.
func runWithEnv(env map[string]string, argv ...string) (code int, out, errOut string) {
	var stdout, stderr bytes.Buffer
	app := &App{Stdout: &stdout, Stderr: &stderr, Stdin: strings.NewReader(""), Env: func(name string) (string, bool) {
		value, ok := env[name]
		return value, ok
	}}
	code = Run(argv, app)
	return code, stdout.String(), stderr.String()
}

func TestConsoleByFlagEnvironmentAndInventory(t *testing.T) {
	_, device := startConsole(t, "m4300-24x")
	inventory := filepath.Join(t.TempDir(), "switches.toml")
	text := fmt.Sprintf("[switches.a]\nmodel = \"m4300-24x\"\nhost = \"192.0.2.1\"\nhttp.password = \"${PASSWORD}\"\nconsole.device = %q\n", device)
	if err := os.WriteFile(inventory, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	password := filepath.Join(t.TempDir(), "password")
	if err := os.WriteFile(password, []byte("password\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	flags := []string{"--model", "m4300-24x", "--http-password-file", password, "--backend", "console"}
	from := []string{"--config", inventory, "--switch", "a", "--backend", "console"}
	secret := map[string]string{"PASSWORD": "password"}
	for name, tt := range map[string]struct {
		env  map[string]string
		args []string
		says string // in the error, or "" for none
	}{
		"flag":                 {nil, append(flags, "--console", device), ""},
		"flag and a host":      {nil, append(flags, "--console", device, "--host", "192.0.2.1"), ""},
		"environment":          {map[string]string{"NGSW_CONSOLE": device}, flags, ""},
		"inventory":            {secret, from, ""},
		"flag over inventory":  {secret, append(from, "--console", "/dev/not-there"), "/dev/not-there"},
		"environment agrees":   {map[string]string{"PASSWORD": "password", "NGSW_CONSOLE": device}, from, ""},
		"environment does not": {map[string]string{"PASSWORD": "password", "NGSW_CONSOLE": "/dev/not-there"}, from, "say which with --console"},
		"nowhere":              {nil, flags, "needs --console DEVICE"},
		"nowhere, with a host": {nil, append(flags, "--host", "192.0.2.1"), "needs --console DEVICE"},
		"another backend":      {nil, []string{"--model", "m4300-24x", "--host", "192.0.2.1", "--console", device}, "are for --backend console"},
		"no command line":      {nil, []string{"--model", "gs305ep", "--backend", "console", "--console", device}, "no command line"},
	} {
		code, out, errOut := runWithEnv(tt.env, append(tt.args, "vlans")...)
		if (code == safety.ExitOK) != (tt.says == "") || !strings.Contains(errOut, tt.says) || tt.says == "" && (errOut != "" || !strings.Contains(out, "1")) {
			t.Errorf("%s: exit %d\n%s\n%s", name, code, out, errOut)
		}
	}
}

func TestConsoleWrites(t *testing.T) {
	vsw, device := startConsole(t, "m4300-24x")
	flags := []string{"--model", "m4300-24x", "--http-password", "password", "--backend", "console", "--console", device}
	code, _, errOut := runWithEnv(nil, append(flags, "pvid", "3", "1", "--yes")...)
	if code != safety.ExitOK || !strings.Contains(errOut, "over console this puts the port in switchport mode general") || !strings.Contains(errOut, "Any unsaved changes are lost") {
		t.Errorf("pvid: exit %d\n%s", code, errOut)
	}
	if code, out, errOut := runWithEnv(nil, append(flags, "describe", "3", "by console", "--yes")...); code != safety.ExitOK {
		t.Errorf("describe: exit %d\n%s\n%s", code, out, errOut)
	}
	const lost = "Any unsaved changes are lost"
	for line, warnings := range map[string]int{
		"describe 3 again --yes": 1, "describe 3 again --yes --json": 1, "describe 3 again --dry-run": 0, "vlans": 0, "save-config --yes": 0, "set-service http off --yes": 1,
	} {
		_, out, errOut := runWithEnv(nil, append(flags, strings.Fields(line)...)...)
		if strings.Count(errOut, lost) != warnings || strings.Contains(out, lost) {
			t.Errorf("%s: %d warnings, want %d\n%s\n%s", line, strings.Count(errOut, lost), warnings, out, errOut)
		}
	}
	if code, _, errOut := runWithEnv(nil, append(flags, "describe", "3", "by console", "--yes")...); code != safety.ExitOK {
		t.Errorf("exit %d\n%s", code, errOut)
	}
	vsw.State.LockState()
	defer vsw.State.UnlockState()
	if got := vsw.State.Ports[3].Description; got == nil || *got != "by console" {
		t.Errorf("description %v", got)
	}
}

func TestMain(m *testing.M) {
	if args := os.Getenv("GNGSW_TEST_ARGS"); args != "" { // this program as gngsw
		os.Exit(Run(strings.Split(args, "\n"), defaultApp()))
	}
	os.Exit(m.Run())
}

// Ctrl-C must not leave the console logged in: not in the login, a read or the logout.
func TestInterruptedReadLogsOut(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("no signals there")
	}
	for after := 600 * time.Millisecond; after < 3*time.Second; after += 300 * time.Millisecond {
		t.Run(after.String(), func(t *testing.T) {
			t.Parallel()
			_, device := startConsole(t, "gsm7252ps")
			flags := []string{"--model", "gsm7252ps", "--http-password", "password", "--backend", "console", "--console", device, "ports"}
			cmd := exec.CommandContext(t.Context(), os.Args[0]) //nolint:gosec // this test program
			cmd.Env = append(os.Environ(), "GNGSW_TEST_ARGS="+strings.Join(flags, "\n"))
			var said bytes.Buffer
			cmd.Stderr = &said
			if err := cmd.Start(); err != nil {
				t.Fatal(err)
			}
			time.Sleep(after)
			_ = cmd.Process.Signal(os.Interrupt) // which fails if it has ended
			_ = cmd.Wait()
			if code, _, errOut := runWithEnv(nil, flags...); code != safety.ExitOK {
				t.Errorf("the console was not logged out: exit %d\n%s\nbefore: %s", code, errOut, said.String())
			}
		})
	}
}
