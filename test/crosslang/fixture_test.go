//go:build crosslang

package crosslang

import (
	"bytes"
	"os"
	"os/exec"
	"testing"
)

// TestCapabilityFixture holds the copy of Python's capability table that the
// capabilities package tests against to the library these tests run.
func TestCapabilityFixture(t *testing.T) {
	const fixture = "../../capabilities/testdata/python_matrix.json"
	saved, err := os.ReadFile(fixture)
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(needPython(t, "python3"), "-m", "netgear_switch.parity")
	cmd.Stderr = os.Stderr
	current, err := cmd.Output()
	if err != nil {
		t.Fatalf("exporting Python's capability table: %v", err)
	}
	if !bytes.Equal(saved, current) {
		t.Errorf("%s is out of date; copy parity/capabilities.json from the Python library over it", fixture)
	}
}
