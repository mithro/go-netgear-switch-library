package virtual

import (
	"errors"
	"strings"
	"testing"

	"github.com/mithro/go-netgear-switch-library/fastpath"
)

// The fake itself refuses a copy of a host key while SSH is on.
func TestCopyOfAHostKeyNeedsSSHOff(t *testing.T) {
	vsw, err := NewVirtualSwitch("m4300-24x")
	if err != nil {
		t.Fatal(err)
	}
	state := vsw.State
	face, _ := newTestCliFace(t, "m4300-24x", state)
	const source = "scp://a@192.0.2.5/k"
	state.ScpFiles = map[string]string{source: "no key"}
	for _, on := range []bool{true, false} {
		state.Services["ssh"] = ServiceSim{Enabled: on, Present: "None"}
		_, err := face.RunSCPCopy(t.Context(), "copy "+source+" "+hostKeyDest, "p")
		if want := map[bool]string{true: cliSSHMustBeOff, false: cliKeyNotValid}[on]; !errors.Is(err, fastpath.ErrCliCommandRejected) || !strings.Contains(err.Error(), want) {
			t.Errorf("SSH on %v: %v, want %q", on, err, want)
		}
	}
}
