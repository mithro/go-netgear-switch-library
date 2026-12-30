//go:build !windows

package resolve

import (
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

// Opening a named pipe waits for a program that writes. The name is not shown, since it
// can be the secret.
func TestReadSecretFileWaitsForANamedPipe(t *testing.T) {
	path := filepath.Join(t.TempDir(), "hunter1")
	if err := syscall.Mkfifo(path, 0o600); err != nil {
		t.Fatal(err)
	}
	var notices []string
	files := SecretFiles{Notice: func(text string) {
		notices = append(notices, text)
		go func() { _ = os.WriteFile(path, []byte("hunter2\n"), 0o600) }()
	}}
	got, warning, err := readInTime(t, files, "--x-file", path)
	if err != nil || got != "hunter2" || warning != "" {
		t.Errorf("%q, %q, %v", got, warning, err)
	}
	if len(notices) != 1 || !strings.Contains(notices[0], "--x-file") || strings.Contains(notices[0], "hunter") {
		t.Errorf("notices %q", notices)
	}
}
