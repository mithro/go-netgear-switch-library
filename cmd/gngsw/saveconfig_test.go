package main

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	netgearswitch "github.com/mithro/go-netgear-switch-library"
	"github.com/mithro/go-netgear-switch-library/virtual"
)

// saveFake starts a gsm7252ps fake with its save behaviour set by prepare, and
// returns a function that runs save-config on it.
func saveFake(t *testing.T, prepare func(*virtual.SaveConfigSim)) (requests func() int, run func(stdin string, args ...string) (int, string, string)) {
	t.Helper()
	vsw := startVirtualSwitch(t, "gsm7252ps")
	vsw.State.LockState()
	defer vsw.State.UnlockState()
	vsw.State.SaveConfig.InProcess = 2 * time.Second // long enough to be seen on a busy machine
	if prepare != nil {
		prepare(&vsw.State.SaveConfig)
	}
	requests = func() int {
		vsw.State.LockState()
		defer vsw.State.UnlockState()
		return vsw.State.SaveConfig.Requests
	}
	run = func(stdin string, args ...string) (int, string, string) {
		return runCLI(append([]string{"save-config"}, args...), stdin, snmpSwitchFactory(snmpSwitch(t, vsw, "gsm7252ps")))
	}
	return requests, run
}

func TestSaveConfigCommandSendsNothingUntilAgreed(t *testing.T) {
	requests, run := saveFake(t, nil)
	code, out, _ := run("", "--dry-run")
	if code != 0 || !strings.HasPrefix(out, "DRY-RUN: would save the running configuration to non-volatile memory on ") {
		t.Errorf("--dry-run: exit %d, stdout %q", code, out)
	}
	code, out, errOut := run("n\n")
	if code != 1 || out != "" || !strings.Contains(errOut, "aborted: no changes made") {
		t.Errorf("declined: exit %d, stdout %q, stderr %q", code, out, errOut)
	}
	if n := requests(); n != 0 {
		t.Errorf("%d save requests, want none", n)
	}
}

func TestSaveConfigCommandConfirmed(t *testing.T) {
	requests, run := saveFake(t, nil)
	code, out, errOut := run("y\n", "--force")
	if code != 0 || requests() != 1 {
		t.Fatalf("exit %d after %d requests: %s", code, requests(), errOut)
	}
	for _, want := range []string{"\nCONFIRMED", "SAVING_IN_PROCESS -> SAVING_COMPLETE", "this write is not verified"} {
		if !strings.Contains(out, want) {
			t.Errorf("stdout does not say %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "ok:") || strings.Contains(out, "NOT CONFIRMED") {
		t.Errorf("stdout:\n%s", out)
	}
}

// A save nothing confirmed must not look like a success.
func TestSaveConfigCommandUnconfirmed(t *testing.T) {
	_, run := saveFake(t, func(c *virtual.SaveConfigSim) { c.InProcess = 0 })
	code, out, _ := run("", "--yes", "--json")
	var got map[string]any
	if err := json.Unmarshal([]byte(out), &got); err != nil {
		t.Fatalf("%v: %q", err, out)
	}
	if code != 3 || got["confirmed"] != false || got["status_before"] != "SAVING_COMPLETE" || len(got) != 6 {
		t.Errorf("exit %d, %v; want exit 3 and not confirmed", code, got)
	}
	code, out, _ = run("", "--yes")
	if code != 3 || !strings.Contains(out, "NOT CONFIRMED") || strings.Contains(out, "ok:") {
		t.Errorf("exit %d, stdout:\n%s", code, out)
	}
}

func TestSaveConfigCommandErrors(t *testing.T) {
	_, run := saveFake(t, func(c *virtual.SaveConfigSim) { c.StatusOnSave = netgearswitch.SaveFailed })
	code, out, errOut := run("", "--yes")
	if code != 3 || out != "" || !strings.Contains(errOut, "save FAILED") {
		t.Errorf("failed save: exit %d, stdout %q, stderr %q; want exit 3", code, out, errOut)
	}

	_, run = saveFake(t, func(c *virtual.SaveConfigSim) { c.Refuse = true })
	code, out, errOut = run("", "--yes")
	if code != 1 || out != "" || !strings.Contains(errOut, "NOT known to be saved") {
		t.Errorf("refused SET: exit %d, stdout %q, stderr %q; want exit 1", code, out, errOut)
	}

	vsw := startVirtualSwitch(t, "gs728tpp")
	code, out, errOut = runCLI([]string{"save-config", "--yes"}, "", snmpSwitchFactory(snmpSwitch(t, vsw, "gs728tpp")))
	if code != 1 || out != "" || !strings.Contains(errOut, "only supported on gsm7228ps, gsm7252ps") {
		t.Errorf("gs728tpp: exit %d, stdout %q, stderr %q; want exit 1", code, out, errOut)
	}
}

func TestSaveConfigCommandHelpExplainsExitCodes(t *testing.T) {
	code, out, _ := runCLI([]string{"save-config", "--help"}, "", nil)
	if code != 0 || !strings.Contains(out, "Exit codes:") || !strings.Contains(out, "\n  3  not confirmed") {
		t.Errorf("exit %d, help:\n%s", code, out)
	}
}
