package resolve

import (
	"bufio"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/mithro/go-netgear-switch-library/model"
)

// readSecretFile is Read where nothing has to be waited for.
func readSecretFile(flag, path string, stdin *bufio.Reader) (secret, warning string, err error) {
	return SecretFiles{Stdin: stdin, Notice: func(text string) { panic("waited: " + text) }}.Read(flag, path)
}

func TestReadSecretFile(t *testing.T) {
	for _, tt := range []struct {
		name, text   string
		want         string
		refused      string
		spaceWarning bool
	}{
		{"line break", "hunter2\n", "hunter2", "", false},
		{"from Windows", "hunter2\r\n", "hunter2", "", false},
		{"no line break", "hunter2", "hunter2", "", false},
		{"blank lines after it", "hunter2\n\n", "hunter2", "", false},
		{"space inside", "hunter 2\n", "hunter 2", "", false},
		{"space at the end", "hunter2 \n", "hunter2 ", "", true},
		{"space at the start", " hunter2\n", " hunter2", "", true},
		{"tab at the end", "hunter2\t\n", "hunter2\t", "", true},
		{"no-break space at the end", "hunter2\u00a0\n", "hunter2\u00a0", "", true},
		{"not UTF-8", "hunter\xe9\n", "hunter\xe9", "", false},
		{"empty", "", "", "is empty", false},
		{"only a line break", "\n", "", "is empty", false},
		{"only spaces", "   \n", "", "is empty", false},
		{"two lines", "hunter2\nmore\n", "", "more than one line", false},
		{"byte order mark", "\ufeffhunter2\n", "", "byte order mark", false},
		{"UTF-16", "h\x00u\x00\n\x00", "", "plain text", false},
		{"too long", strings.Repeat("hunter2", 1000), "", "longer than", false},
		{"longest", strings.Repeat("h", maxSecret) + "\r\n", strings.Repeat("h", maxSecret), "", false},
	} {
		path := filepath.Join(t.TempDir(), "secret")
		if err := os.WriteFile(path, []byte(tt.text), 0o600); err != nil {
			t.Fatal(err)
		}
		got, warning, err := readSecretFile("--x-file", path, nil)
		if got != tt.want || (warning != "") != tt.spaceWarning || (err != nil) != (tt.refused != "") {
			t.Errorf("%s: %q, warning %q, %v", tt.name, got, warning, err)
		}
		if err != nil && (!errors.Is(err, model.ErrConfig) || !strings.Contains(err.Error(), tt.refused) || !strings.HasPrefix(err.Error(), "--x-file ")) {
			t.Errorf("%s: %v, want %q", tt.name, err, tt.refused)
		}
		if strings.Contains(warning, "hunter") || err != nil && strings.Contains(err.Error(), "hunter") {
			t.Errorf("%s: the secret is in %q or %v", tt.name, warning, err)
		}
	}
}

func TestReadSecretFileThatOthersCanUse(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Go does not show permissions there")
	}
	path := filepath.Join(t.TempDir(), "secret")
	if err := os.WriteFile(path, []byte("hunter2 \n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for mode, open := range map[os.FileMode]bool{0o600: false, 0o400: false, 0o640: true, 0o604: true, 0o620: true, 0o602: true} {
		if err := os.Chmod(path, mode); err != nil {
			t.Fatal(err)
		}
		got, warning, err := readSecretFile("--x-file", path, nil)
		if err != nil || got != "hunter2 " || strings.Contains(warning, "readable by you alone") != open || !strings.Contains(warning, "white space") {
			t.Errorf("%#o: %q, %q, %v", mode, got, warning, err)
		}
	}
}

// People type the password where the name of the file belongs.
func TestReadSecretFileDoesNotRepeatTheName(t *testing.T) {
	_, _, err := readSecretFile("--x-file", "hunter2", nil)
	if !errors.Is(err, os.ErrNotExist) || !errors.Is(err, model.ErrConfig) || strings.Contains(err.Error(), "hunter2") {
		t.Errorf("%v", err)
	}
	dir := t.TempDir()
	if _, _, err := readSecretFile("--x-file", dir, nil); err == nil || strings.Contains(err.Error(), dir) {
		t.Errorf("a directory: %v", err)
	}
}

func TestReadSecretFileFromStandardInput(t *testing.T) {
	in := bufio.NewReader(strings.NewReader("hunter2\r\ny\n"))
	if got, warning, err := readSecretFile("--x-file", "-", in); got != "hunter2" || warning != "" || err != nil {
		t.Errorf("%q, %q, %v", got, warning, err)
	}
	if rest, _ := in.ReadString('\n'); rest != "y\n" {
		t.Errorf("left %q for the question", rest)
	}
	if _, _, err := readSecretFile("--x-file", "-", in); err == nil || !strings.Contains(err.Error(), "is empty") {
		t.Errorf("at the end: %v", err)
	}
	endless := bufio.NewReader(strings.NewReader(strings.Repeat("x", 100000)))
	if _, _, err := readSecretFile("--x-file", "-", endless); err == nil || !strings.Contains(err.Error(), "longer than") {
		t.Errorf("too long: %v", err)
	}
}

// Standard input can be a file too, as with "<pw.txt".
func TestReadSecretFileOnStandardInput(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Go does not show permissions there")
	}
	path := filepath.Join(t.TempDir(), "secret")
	if err := os.WriteFile(path, []byte("hunter2\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for mode, open := range map[os.FileMode]bool{0o600: false, 0o644: true} {
		if err := os.Chmod(path, mode); err != nil {
			t.Fatal(err)
		}
		f, err := os.Open(path)
		if err != nil {
			t.Fatal(err)
		}
		files := SecretFiles{Stdin: bufio.NewReader(f), StdinFile: f, Notice: func(text string) { t.Errorf("waited: %s", text) }}
		got, warning, err := files.Read("--x-file", "-")
		_ = f.Close()
		if err != nil || got != "hunter2" || strings.Contains(warning, "standard input") != open {
			t.Errorf("%#o: %q, %q, %v", mode, got, warning, err)
		}
	}
}

// /dev/zero stands for a terminal: a character device that is not the null device.
func TestReadSecretFileAtATerminal(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("a test has no console there")
	}
	for device, asked := range map[string]bool{"/dev/zero": true, os.DevNull: false} {
		f, err := os.Open(device) //nolint:gosec // one of the two
		if err != nil {
			t.Fatal(err)
		}
		var notices []string
		files := SecretFiles{Stdin: bufio.NewReader(strings.NewReader("")), StdinFile: f, Notice: func(text string) { notices = append(notices, text) }}
		if _, _, err := files.Read("--x-file", "-"); err == nil {
			t.Error("nothing was typed, and there is no error")
		}
		_ = f.Close()
		if !asked && len(notices) != 0 || asked && (len(notices) != 1 || !strings.Contains(notices[0], "--x-file") || !strings.Contains(notices[0], "SHOWN")) {
			t.Errorf("%s: notices %q, want one that says what is typed is shown: %v", device, notices, asked)
		}
	}
}

// The null device is nothing to type into, on any system.
func TestNullDeviceIsNoTerminal(t *testing.T) {
	f, err := os.Open(os.DevNull)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	if isTerminal(f) {
		t.Error("it is taken for a terminal")
	}
}

// readInTime is files.Read, which would wait for ever if the notice did not come.
func readInTime(t *testing.T, files SecretFiles, flag, path string) (secret, warning string, err error) {
	t.Helper()
	done := make(chan struct{})
	go func() {
		defer close(done)
		secret, warning, err = files.Read(flag, path)
	}()
	select {
	case <-done:
		return secret, warning, err
	case <-time.After(30 * time.Second):
		t.Fatal("it still waits, and said nothing")
		return "", "", nil
	}
}

// Standard input that says nothing, as from a program that asks a question of its own.
func TestReadSecretFileWaitsForStandardInput(t *testing.T) {
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = r.Close() }()
	var notices []string
	files := SecretFiles{Stdin: bufio.NewReader(r), StdinFile: r, Notice: func(text string) {
		notices = append(notices, text)
		_, _ = w.WriteString("hunter2\n")
		_ = w.Close()
	}}
	got, warning, err := readInTime(t, files, "--x-file", "-")
	if err != nil || got != "hunter2" || warning != "" || len(notices) != 1 || !strings.Contains(notices[0], "standard input, for --x-file") {
		t.Errorf("%q, %q, %v, notices %q", got, warning, err, notices)
	}
}
