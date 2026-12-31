package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The host is printed as a heading, in the dry run and in the prompt, so one with
// a password in it is refused before any of them.
func TestAHostWithAPasswordIsNeitherUsedNorShown(t *testing.T) {
	const host = "admin:hunter2@192.0.2.1"
	inventory := filepath.Join(t.TempDir(), "inventory.toml")
	if err := os.WriteFile(inventory, []byte("[switches.a]\nmodel = \"gsm7252ps\"\nhost = \""+host+"\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, target := range [][]string{
		{"--host", host, "--model", "gsm7252ps", "--community", "c"},
		{"--config", inventory, "--switch", "a", "--community", "c"},
	} {
		for _, command := range [][]string{
			{"ports"}, {"identify"}, {"capture", filepath.Join(t.TempDir(), "out")}, {"hostname", "set", "x", "--dry-run"}, {"hostname", "set", "x"},
		} {
			code, out, errOut := runCLI(append(append([]string{}, target...), command...), "n\n", nil)
			if code == 0 || strings.Contains(out+errOut, "hunter2") || strings.Contains(out+errOut, "DRY-RUN: would") ||
				strings.Contains(out+errOut, "About to") || !strings.Contains(errOut, "a host cannot have a user name or password in it") {
				t.Errorf("%v %v: exit %d, stdout %q, stderr %q", target[0], command, code, out, errOut)
			}
		}
	}
}
