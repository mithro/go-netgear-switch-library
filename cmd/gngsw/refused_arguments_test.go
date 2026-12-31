package main

import (
	"strings"
	"testing"

	"github.com/mithro/go-netgear-switch-library/cmd/internal/safety"
)

// What a backend refuses whatever the state of the switch is refused before anybody is
// asked, and by a dry run. Nobody listens at the address, so nothing can have been sent.
func TestRefusedArgumentsAreNotAskedAbout(t *testing.T) {
	for _, tc := range []struct {
		model, backend string
		args           []string
		want           string // "" for arguments that are taken
	}{
		{"gsm7228ps", "http", []string{"describe", "2", "a&b"}, "no captured page"},
		{"gsm7228ps", "http", []string{"describe", "2", strings.Repeat("x", 64)}, ""},
		{"gs110emx", "http", []string{"describe", "2", strings.Repeat("x", 21)}, "takes 20"},
		{"gs305ep", "http", []string{"describe", "2", ""}, ""},
		{"m4300-24x", "http", []string{"describe", "2", "x"}, "no description"},
		{"m4300-24x", "ssh", []string{"describe", "2", "it's"}, "single quote"},
		{"m4300-24x", "telnet", []string{"describe", "2", "a&b"}, ""},
		{"gsm7228ps", "snmp", []string{"describe", "2", "a&b"}, ""},
		{"m4300-24x", "console", []string{"describe", "2", "it's"}, "single quote"},
		{"m4300-24x", "console", []string{"describe", "2", "a&b"}, ""},
		{"m4300-24x", "console", []string{"speed", "2", "auto"}, ""},
		{"gs110emx", "http", []string{"speed", "2", "100"}, "can only set auto"},
		{"gs110emx", "http", []string{"speed", "2", "auto"}, ""},
		{"gs105pe", "http", []string{"speed", "2", "1000"}, "not 1000M"},
		{"gs728tpp", "http", []string{"speed", "2", "10G"}, "offers no"},
		{"gs728tpp", "http", []string{"speed", "2", "1000"}, ""},
	} {
		argv := append([]string{"--host", "127.0.0.1", "--model", tc.model, "--backend", tc.backend, "--community", "public"}, tc.args...)
		if tc.backend == "console" { // which needs no --host
			argv = append([]string{"--console", "tcp://127.0.0.1:1"}, argv[2:]...)
		}
		code, out, errOut := runCLI(append(argv[:len(argv):len(argv)], "--dry-run"), "", closedPorts(t))
		if refused := strings.Contains(errOut, "DRY-RUN: this would be refused"); refused != (tc.want != "") || refused == (code == safety.ExitOK) || !strings.Contains(errOut, tc.want) {
			t.Errorf("%s %s %q, dry run: exit %d, %q %q", tc.model, tc.backend, tc.args, code, out, errOut)
		}
		code, out, errOut = runCLI(argv, "n\n", closedPorts(t)) // which asks, unless it is refused
		if asked := strings.Contains(out+errOut, "[y/N]"); asked != (tc.want == "") || code != safety.ExitError || !strings.Contains(errOut, tc.want) {
			t.Errorf("%s %s %q: exit %d, asked %v, %q %q", tc.model, tc.backend, tc.args, code, asked, out, errOut)
		}
	}
}
