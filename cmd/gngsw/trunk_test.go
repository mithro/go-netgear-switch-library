package main

import (
	"slices"
	"strings"
	"testing"

	netgearswitch "github.com/mithro/go-netgear-switch-library"
	"github.com/mithro/go-netgear-switch-library/cmd/internal/safety"
)

func TestWriteOnATrunkPort(t *testing.T) {
	const warning = "WARNING: over ssh this puts the port in switchport mode general"
	for name, args := range map[string][]string{
		"pvid":     {"pvid", "1", "5"},
		"vlan set": {"vlan", "set", "5", "1", "untagged"},
	} {
		t.Run(name, func(t *testing.T) {
			vsw := startVirtualSwitch(t, "m4300-24x")
			run := func(flags ...string) (int, string, string) {
				return runCLI(append(append([]string{}, args...), flags...), "", snmpSwitchFactory(cliBackedSwitch(t, vsw, "m4300-24x")))
			}

			code, out, stderr := run("--dry-run")
			if code != safety.ExitOK || !strings.HasPrefix(out, "DRY-RUN: ") || !strings.Contains(stderr, warning) {
				t.Errorf("--dry-run = %d, stdout %q, stderr %q", code, out, stderr)
			}
			code, out, stderr = run("--yes")
			if code != safety.ExitProtected || out != "" || !strings.HasPrefix(stderr, "error: port 1 looks like a trunk (tagged in VLANs [") {
				t.Errorf("without --force = %d, stdout %q, stderr %q", code, out, stderr)
			}
			if mode := vsw.State.SwitchportMode[1]; mode != 2 {
				t.Errorf("the refused write left the port in mode %d, want 2, trunk", mode)
			}
			if code, out, stderr = run("--yes", "--force"); code != safety.ExitOK || !strings.HasPrefix(out, "ok: ") {
				t.Errorf("with --force = %d, stdout %q, stderr %q", code, out, stderr)
			}
		})
	}
}

func TestGeneralModeWarning(t *testing.T) {
	const refused, unchecked = "is refused without --force.", "With --force that is not checked"
	for _, tc := range []struct {
		model      string
		cli, force bool
		want       string // "" for no warning
	}{
		{"m4300-24x", true, false, "known to be a trunk " + refused},
		{"m4300-24x", true, true, unchecked},
		{"gsm7228ps", true, false, "tagged in a VLAN " + refused},
		{"gsm7228ps", true, true, unchecked},
		{"m4300-24x", false, false, ""},
		{"gsm7252ps", true, false, ""}, // no switchport modes
		{"gsm7252ps", true, true, ""},
	} {
		m, err := netgearswitch.GetModel(tc.model)
		if err != nil {
			t.Fatal(err)
		}
		backend := netgearswitch.BackendSNMP
		if tc.cli {
			backend = netgearswitch.BackendTelnet
		}
		sw, err := netgearswitch.New(m, "192.0.2.1", netgearswitch.WithBackend(backend))
		if err != nil {
			t.Fatal(err)
		}
		got := generalModeWarning(sw, tc.force)
		if (got == "") != (tc.want == "") || !strings.Contains(got, tc.want) || (strings.Contains(got, refused) && tc.force) {
			t.Errorf("%+v: warning %q", tc, got)
		}
	}
}

func TestConfirmationPromptWarnsOfGeneralMode(t *testing.T) {
	vsw := startVirtualSwitch(t, "m4300-24x")
	for _, args := range [][]string{{"pvid", "1", "5"}, {"vlan", "set", "5", "1", "untagged"}} {
		for flag, want := range map[string]string{"--force=false": "refused without --force", "--force": "With --force that is not checked"} {
			code, _, stderr := runCLI(append(slices.Clone(args), flag), "n\n", snmpSwitchFactory(cliBackedSwitch(t, vsw, "m4300-24x")))
			before, _, asked := strings.Cut(stderr, "\nAbout to ")
			if code != safety.ExitError || !asked || !strings.HasPrefix(before, "WARNING: ") || !strings.Contains(before, want) {
				t.Errorf("%q = %d, stderr %q, want a warning with %q above the question", args, code, stderr, want)
			}
		}
	}
	if mode := vsw.State.SwitchportMode[1]; mode != 2 {
		t.Errorf("mode %d, want 2, trunk", mode)
	}
}

// A GS110EMX port that is turned on loses its fixed speed.
func TestPortUpWarnsOfSpeed(t *testing.T) {
	for _, tc := range []struct {
		model, state string
		want         bool
	}{
		{"gs110emx", "up", true},
		{"gs110emx", "down", false},
		{"gsm7252ps", "up", false},
	} {
		m, err := netgearswitch.GetModel(tc.model)
		if err != nil {
			t.Fatal(err)
		}
		sw, err := netgearswitch.New(m, "192.0.2.1", netgearswitch.WithBackend(netgearswitch.BackendHTTP), netgearswitch.WithHTTPPassword("x"))
		if err != nil {
			t.Fatal(err)
		}
		_, _, asked := runCLI([]string{"port", "3", tc.state}, "n\n", snmpSwitchFactory(sw))
		_, _, dry := runCLI([]string{"port", "3", tc.state, "--dry-run"}, "", snmpSwitchFactory(sw))
		for _, stderr := range []string{asked, dry} {
			if got := strings.Contains(stderr, "WARNING: if the port is off, this also sets its speed to auto."); got != tc.want {
				t.Errorf("%s, port %s: stderr %q, want the warning: %v", tc.model, tc.state, stderr, tc.want)
			}
		}
	}
}

// Speed and flow control interrupt the link, and the question and a dry run say so.
func TestPortSettingsWarnOfTheLink(t *testing.T) {
	m, err := netgearswitch.GetModel("gsm7252ps")
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		args []string
		want string
	}{
		{[]string{"speed", "3", "100"}, "WARNING: the link of port 3 drops, and stays down if the other end does not match. If you reach the switch through this port, you may lock yourself out."},
		{[]string{"flow-control", "3", "on"}, "WARNING: the link of port 3 may drop for a moment."},
	} {
		sw, err := netgearswitch.New(m, "192.0.2.1", netgearswitch.WithBackend(netgearswitch.BackendSSH), netgearswitch.WithHTTPPassword("x"))
		if err != nil {
			t.Fatal(err)
		}
		_, _, asked := runCLI(tc.args, "n\n", snmpSwitchFactory(sw))
		_, _, dry := runCLI(append(tc.args, "--dry-run"), "", snmpSwitchFactory(sw))
		for _, stderr := range []string{asked, dry} {
			if !strings.Contains(stderr, tc.want) {
				t.Errorf("%v: stderr %q, want %q", tc.args, stderr, tc.want)
			}
		}
	}
}
