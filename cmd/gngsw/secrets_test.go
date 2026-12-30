package main

import (
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	netgearswitch "github.com/mithro/go-netgear-switch-library"
	"github.com/mithro/go-netgear-switch-library/cmd/internal/resolve"
	"github.com/mithro/go-netgear-switch-library/cmd/internal/safety"
	"github.com/mithro/go-netgear-switch-library/virtual"
)

func secretFile(t *testing.T, text string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "secret")
	if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// given runs argv and returns what the switch would have been made from.
func given(t *testing.T, stdin string, argv ...string) (p resolve.Params, asked bool, code int, stderr string) {
	t.Helper()
	code, stdout, stderr := runCLI(argv, stdin, func(got resolve.Params) (*netgearswitch.Switch, error) {
		p, asked = got, true
		return nil, errors.New("no switch")
	})
	if strings.Contains(stdout+stderr, "hunter") {
		t.Errorf("%q: a secret in the output:\n%s%s", argv, stdout, stderr)
	}
	return p, asked, code, stderr
}

func TestSecretsComeFromFiles(t *testing.T) {
	p, _, _, stderr := given(t, "", "ports", "--community-file", secretFile(t, "hunter-r\n"),
		"--write-community-file", secretFile(t, "hunter-w\r\n"), "--http-password-file", secretFile(t, "hunter-p"))
	if p.Community != "hunter-r" || p.WriteCommunity != "hunter-w" || p.HTTPPassword != "hunter-p" || strings.Contains(stderr, "warning") {
		t.Errorf("%+v, %s", p, stderr)
	}
	p, _, _, _ = given(t, "hunter-p\n", "ports", "--http-password-file", "-")
	if p.HTTPPassword != "hunter-p" {
		t.Errorf("from standard input: %+v", p)
	}
}

func TestSecretsAmongTheArgumentsGiveAWarning(t *testing.T) {
	for flag, instead := range map[string]string{
		"--community": "--community-file", "--write-community": "--write-community-file", "--http-password": "--http-password-file",
	} {
		_, asked, _, stderr := given(t, "", "ports", flag, "hunter2")
		if want := "can see what is given with " + flag + " in the list of processes; use " + instead + " FILE\n"; !asked || strings.Count(stderr, want) != 1 ||
			strings.Count(stderr, "warning") != 1 {
			t.Errorf("%s: %s", flag, stderr)
		}
	}
	for _, argv := range [][]string{{"ports"}, {"ports", "--community", "public"}} {
		if _, _, _, stderr := given(t, "", argv...); strings.Contains(stderr, "warning") {
			t.Errorf("%q: %s", argv, stderr)
		}
	}
	if _, _, _, stderr := given(t, "", "ports", "--write-community", "public"); !strings.Contains(stderr, "--write-community-file") {
		t.Errorf("a write community: %s", stderr)
	}

	argv := []string{"upload-certificate-scp", "--dry-run", "--scp-password-file", secretFile(t, "hunter2\n"), "--scp-source"}
	for source, warned := range map[string]bool{"user@host": false, "user@host:22": false, "user:hunter2@host": true} {
		code, stdout, stderr := runCLI(append(argv, source), "", dummySwitchFactory(t, "gsm7252ps"))
		if code != safety.ExitOK || strings.Contains(stderr, "given with --scp-source") != warned || strings.Contains(stdout+stderr, "hunter2") {
			t.Errorf("%s: exit %d, %s%s", strings.Replace(source, "hunter2", "***", 1), code, stdout, stderr)
		}
	}
}

func TestSecretFlagsThatCannotBeUsed(t *testing.T) {
	file := secretFile(t, "hunter2\n")
	for name, tt := range map[string]struct {
		argv []string
		code int
		says string
	}{
		"both forms":       {[]string{"--http-password", "hunter2", "--http-password-file", file}, safety.ExitUsage, "http-password-file"},
		"standard input 2": {[]string{"--community-file", "-", "--http-password-file", "-"}, safety.ExitUsage, "only one secret"},
		"no name":          {[]string{"--http-password-file", ""}, safety.ExitUsage, "is empty"},
		"name is a secret": {[]string{"--http-password-file", "hunter2"}, safety.ExitError, "--http-password-file names a file that cannot be read"},
		"empty file":       {[]string{"--write-community-file", secretFile(t, "\n")}, safety.ExitError, "--write-community-file is empty"},
	} {
		if _, asked, code, stderr := given(t, "hunter1\nhunter2\n", append([]string{"ports"}, tt.argv...)...); asked || code != tt.code || !strings.Contains(stderr, tt.says) {
			t.Errorf("%s: exit %d, a switch was made: %v, %s", name, code, asked, stderr)
		}
	}
	argv := []string{"upload-certificate-scp", "--scp-source", "user@host", "--scp-password-file", "-", "--http-password-file", "-"}
	if code, _, stderr := runCLI(argv, "hunter1\nhunter2\n", dummySwitchFactory(t, "gsm7252ps")); code != safety.ExitUsage || !strings.Contains(stderr, "only one secret") {
		t.Errorf("SCP: exit %d, %s", code, stderr)
	}
}

// These need no password, so nothing is read.
func TestNoSecretIsReadWithoutALogin(t *testing.T) {
	if p, asked, _, stderr := given(t, "", "https-certificate", "--http-password-file", "/nonexistent"); !asked || p.HTTPPassword != "" {
		t.Errorf("%+v, %s", p, stderr)
	}
}

// The first line is the password, and the second answers the question.
func TestPasswordAndAnswerOnStandardInput(t *testing.T) {
	const secret = "hunter2" //nolint:gosec // of a fake
	vsw, err := virtual.NewVirtualSwitch("gs110emx", virtual.WithHTTPPassword(secret))
	if err != nil {
		t.Fatal(err)
	}
	if err := vsw.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = vsw.Stop() })
	for _, tt := range []struct {
		stdin string
		code  int
		name  string
	}{
		{secret + "\n", safety.ExitError, "without-answer"},
		{secret + "\nn\n", safety.ExitError, "no"},
		{secret + "\ny\n", safety.ExitOK, "yes"},
	} {
		code, stdout, stderr := runCLI([]string{"--host", vsw.Host + ":" + strconv.Itoa(vsw.HTTPPort), "--model", "gs110emx", "--backend", "http",
			"--http-password-file", "-", "hostname", "set", tt.name}, tt.stdin, nil)
		vsw.State.LockState()
		changed := vsw.State.Hostname == tt.name
		vsw.State.UnlockState()
		if code != tt.code || changed != (tt.code == safety.ExitOK) || strings.Contains(stdout+stderr, secret) {
			t.Errorf("%s: exit %d, changed %v, %s%s", tt.name, code, changed, stdout, stderr)
		}
	}
}
