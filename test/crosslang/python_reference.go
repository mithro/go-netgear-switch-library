//go:build crosslang

package crosslang

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"testing"
)

// pythonBinEnvVar names the directory holding the Python library's installed
// ngsw and python3, to test against a checkout other than the pinned one.
const pythonBinEnvVar = "NGSW_PYTHON_BIN"

// pythonBin returns the path of an executable of the reference Python library:
// from $NGSW_PYTHON_BIN, or the environment scripts/python-reference.sh builds
// at the commit named in PYTHON_COMMIT.
func pythonBin(name string) (string, error) {
	if dir := os.Getenv(pythonBinEnvVar); dir != "" {
		return filepath.Join(dir, name), nil
	}
	dir, err := referenceDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, ".venv", "bin", name), nil
}

// needPython is pythonBin for a test, which fails if there is no usable
// reference.
func needPython(t *testing.T, name string) string {
	t.Helper()
	path, err := pythonBin(name)
	if err != nil {
		t.Fatal(err)
	}
	return path
}

// referenceDir returns the reference checkout, refusing one that is not at
// PYTHON_COMMIT: testing against an old library would prove nothing.
var referenceDir = sync.OnceValues(func() (string, error) {
	dir, err := filepath.Abs(filepath.Join("..", "..", "tmp", "python-reference"))
	if err != nil {
		return "", err
	}
	want, err := os.ReadFile("PYTHON_COMMIT")
	if err != nil {
		return "", err
	}
	got, err := os.ReadFile(filepath.Join(dir, ".git", "HEAD"))
	if err != nil {
		return "", fmt.Errorf("no reference Python library; run make python-reference: %w", err)
	}
	if !bytes.Equal(bytes.TrimSpace(got), bytes.TrimSpace(want)) {
		return "", fmt.Errorf("the reference Python library is at %s, not %s; run make python-reference", bytes.TrimSpace(got), bytes.TrimSpace(want))
	}
	return dir, nil
})
