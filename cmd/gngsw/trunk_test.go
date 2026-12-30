package main

import (
	"strings"
	"testing"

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

func TestGeneralModeWarningOnlyWhereItApplies(t *testing.T) {
	for _, model := range []string{"gsm7252ps", "m4300-24x"} {
		vsw := startVirtualSwitch(t, model)
		sw := snmpSwitch(t, vsw, model)
		if model == "gsm7252ps" {
			sw = cliBackedSwitch(t, vsw, model) // no switchport modes
		}
		if got := generalModeWarning(sw, false); got != "" {
			t.Errorf("%s: warning %q", model, got)
		}
	}
}
