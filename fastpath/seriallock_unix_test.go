//go:build linux || darwin || freebsd || openbsd

package fastpath

import (
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"testing"
)

func TestLockFilesOfOtherPrograms(t *testing.T) {
	dir := t.TempDir()
	was := serialLockDir
	serialLockDir = dir
	defer func() { serialLockDir = was }()
	device := filepath.Join(dir, "ttyTEST")
	link := filepath.Join(dir, "by-id")
	if err := errors.Join(os.WriteFile(device, nil, 0o600), os.Symlink(device, link)); err != nil {
		t.Fatal(err)
	}
	for text, inUse := range map[string]bool{
		"        " + strconv.Itoa(os.Getpid()) + "\n":     true,
		strconv.Itoa(os.Getpid()) + " minicom somebody\n": true,
		"1\n":          true, // not ours to signal
		"2147483646\n": false,
		"":             true,
		"-1":           true,
	} {
		if err := os.WriteFile(filepath.Join(dir, "LCK..ttyTEST"), []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
		for _, name := range []string{device, link} {
			release, err := lockPort(name)
			if errors.Is(err, ErrConsoleInUse) != inUse || !inUse && err != nil {
				t.Errorf("%q: %v", text, err)
			}
			if err != nil {
				continue
			}
			if _, err := lockPort(name); !errors.Is(err, ErrConsoleInUse) {
				t.Errorf("the lock was given twice: %v", err)
			}
			release()
		}
	}
}
