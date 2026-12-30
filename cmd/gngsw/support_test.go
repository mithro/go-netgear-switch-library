package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mithro/go-netgear-switch-library/cmd/internal/fmtx"
	"github.com/mithro/go-netgear-switch-library/cmd/internal/safety"
)

func TestIsTerminal(t *testing.T) {
	device, err := os.Open(os.DevNull) // a character device, like a terminal
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = device.Close() }()
	file, err := os.Create(filepath.Join(t.TempDir(), "file"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = file.Close() }()
	if !isTerminal(device) || isTerminal(file) || isTerminal(&strings.Builder{}) {
		t.Errorf("device %t, file %t, buffer %t", isTerminal(device), isTerminal(file), isTerminal(&strings.Builder{}))
	}
}

// terminal is a writer that looks like a terminal and keeps what it gets.
type terminal struct{ strings.Builder }

func (*terminal) Stat() (os.FileInfo, error) { return os.Stat(os.DevNull) }

// The notes are wrapped on a terminal, and one line each in a pipe.
func TestSupportWrapsOnATerminal(t *testing.T) {
	longest := func(out string) int {
		most := 0
		for line := range strings.Lines(out) {
			if strings.HasPrefix(line, "[") || strings.HasPrefix(line, " ") {
				most = max(most, len(strings.TrimRight(line, "\n")))
			}
		}
		return most
	}
	var term terminal
	code := Run([]string{"support", "gs305ep"}, &App{Stdout: &term, Stderr: &term})
	if n := longest(term.String()); code != 0 || n == 0 || n > 80 {
		t.Errorf("on a terminal: exit %d, longest line of the notes %d", code, n)
	}
	if _, out, _ := runCLI([]string{"support", "gs305ep"}, "", nil); longest(out) <= 80 {
		t.Errorf("in a pipe the longest line of the notes is %d", longest(out))
	}
}

func TestSupportCommand(t *testing.T) {
	code, out, errOut := runCLI([]string{"support", "gs305ep"}, "", nil)
	if code != 0 || !strings.HasPrefix(out, "operation  ") || !strings.Contains(out, "use the HTTP backend for PoE") {
		t.Errorf("exit %d, %q %q", code, out, errOut)
	}
	code, out, _ = runCLI([]string{"support", "gs305ep", "--backend", "HTTP", "--json"}, "", nil)
	var rows []fmtx.SupportRow
	if err := json.Unmarshal([]byte(out), &rows); err != nil || code != 0 || len(rows) == 0 {
		t.Fatalf("exit %d, %v: %q", code, err, out)
	}
	for _, row := range rows {
		if row.Backend != "http" {
			t.Errorf("--backend http shows %+v", row)
		}
	}
	for _, tc := range []struct {
		args string
		code int
		want string
	}{
		{"support", safety.ExitUsage, "arg"},
		{"support none", safety.ExitError, `"gngsw models"`},
		{"support gs305ep --backend snmp", safety.ExitError, "no snmp backend"},
	} {
		code, out, errOut := runCLI(strings.Fields(tc.args), "", nil)
		if code != tc.code || out != "" || !strings.Contains(errOut, tc.want) {
			t.Errorf("%s: exit %d, %q %q", tc.args, code, out, errOut)
		}
	}
}
