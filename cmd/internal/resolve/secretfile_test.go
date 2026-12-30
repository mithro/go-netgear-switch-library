package resolve

import (
	"bufio"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/mithro/go-netgear-switch-library/model"
)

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
		got, warning, err := ReadSecretFile("--x-file", path, nil)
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
		got, warning, err := ReadSecretFile("--x-file", path, nil)
		if err != nil || got != "hunter2 " || strings.Contains(warning, "chmod 600") != open || !strings.Contains(warning, "a space") {
			t.Errorf("%#o: %q, %q, %v", mode, got, warning, err)
		}
	}
}

// People type the password where the name of the file belongs.
func TestReadSecretFileDoesNotRepeatTheName(t *testing.T) {
	_, _, err := ReadSecretFile("--x-file", "hunter2", nil)
	if !errors.Is(err, os.ErrNotExist) || !errors.Is(err, model.ErrConfig) || strings.Contains(err.Error(), "hunter2") {
		t.Errorf("%v", err)
	}
	dir := t.TempDir()
	if _, _, err := ReadSecretFile("--x-file", dir, nil); err == nil || strings.Contains(err.Error(), dir) {
		t.Errorf("a directory: %v", err)
	}
}

func TestReadSecretFileFromStandardInput(t *testing.T) {
	in := bufio.NewReader(strings.NewReader("hunter2\r\ny\n"))
	if got, warning, err := ReadSecretFile("--x-file", "-", in); got != "hunter2" || warning != "" || err != nil {
		t.Errorf("%q, %q, %v", got, warning, err)
	}
	if rest, _ := in.ReadString('\n'); rest != "y\n" {
		t.Errorf("left %q for the question", rest)
	}
	if _, _, err := ReadSecretFile("--x-file", "-", in); err == nil || !strings.Contains(err.Error(), "is empty") {
		t.Errorf("at the end: %v", err)
	}
	endless := bufio.NewReader(strings.NewReader(strings.Repeat("x", 100000)))
	if _, _, err := ReadSecretFile("--x-file", "-", endless); err == nil || !strings.Contains(err.Error(), "longer than") {
		t.Errorf("too long: %v", err)
	}
}
