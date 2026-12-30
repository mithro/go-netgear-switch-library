package main

import (
	"strings"
	"testing"
)

// Numbers no switch can have. The host is a test address, so the command would
// fail differently if it sent anything.
func TestNumbersOutOfRangeAreRefused(t *testing.T) {
	const tooBig = "99999999999999999999"
	target := []string{"--host", "192.0.2.1", "--model", "gsm7252ps", "--http-password", "p", "--backend", "ssh"}
	for _, tt := range []struct {
		args []string
		want string
	}{
		{[]string{"pvid", "--yes", "1", "4095"}, "VLAN id must be 1-4094"},
		{[]string{"pvid", "--yes", "--", "1", "-1"}, "VLAN id must be 1-4094"},
		{[]string{"pvid", "--yes", "1", tooBig}, "invalid vlan"},
		{[]string{"pvid", "--yes", tooBig, "1"}, "invalid port"},
		{[]string{"pvid", "--yes", "53", "1"}, "port 53 is outside 1-52"},
		{[]string{"speed", "--yes", "1", "2305843009213693962G"}, "not a port rate"}, // 10000 if it wrapped round
		{[]string{"speed", "--yes", "--", "1", "-1G"}, "not a port rate"},
		{[]string{"speed", "--dry-run", "1", "0"}, "not a port rate"},
		{[]string{"speed", "--dry-run", "--", "1", "-100"}, "not a port rate"},
	} {
		code, out, errOut := runCLI(append(append([]string{}, target...), tt.args...), "", nil)
		if code == 0 || !strings.Contains(errOut, tt.want) {
			t.Errorf("%v: exit %d, stdout %q, stderr %q, want %q", tt.args, code, out, errOut, tt.want)
		}
	}
}
