package main

import (
	"encoding/json"
	"fmt"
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
	if code != 3 || got["confirmed"] != false || got["status_before"] != "SAVING_COMPLETE" || len(got) != 7 || !strings.Contains(fmt.Sprint(got["unconfirmed"]), "read complete before the request") {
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

// An M4300 cannot save over SNMP, its default backend, and says so before it asks.
func TestSaveConfigCommandRefusesBeforeItAsks(t *testing.T) {
	vsw := startVirtualSwitch(t, "m4300-24x")
	for _, args := range [][]string{{"save-config"}, {"save-config", "--yes"}, {"save-config", "--dry-run"}} {
		code, out, errOut := runCLI(args, "y\n", snmpSwitchFactory(snmpSwitch(t, vsw, "m4300-24x")))
		if code != 1 || out != "" || !strings.Contains(errOut, "backend ssh or telnet") || strings.Contains(errOut, "[y/N]") || strings.Contains(errOut, "WARNING") {
			t.Errorf("%v: exit %d, stdout %q, stderr %q", args, code, out, errOut)
		}
	}
}

func TestSaveConfigCommandHelpExplainsExitCodes(t *testing.T) {
	code, out, _ := runCLI([]string{"save-config", "--help"}, "", nil)
	if code != 0 || !strings.Contains(out, "Exit codes:") || !strings.Contains(out, "\n  3  with a report on stdout: not confirmed") {
		t.Errorf("exit %d, help:\n%s", code, out)
	}
}

func TestUploadCertificateSCPHelpSaysWhatAnOpenSaveMeans(t *testing.T) {
	code, out, _ := runCLI([]string{"upload-certificate-scp", "--help"}, "", nil)
	if code != 0 || !strings.Contains(out, "Do not upload it again") || !strings.Contains(out, "write memory") {
		t.Errorf("exit %d, help:\n%s", code, out)
	}
}

func TestSaveConfigCommandOverTheCommandLine(t *testing.T) {
	vsw := startVirtualSwitch(t, "m4300-24x")
	m, err := netgearswitch.GetModel("m4300-24x")
	if err != nil {
		t.Fatal(err)
	}
	run := func(backend netgearswitch.Backend, stdin string, args ...string) (int, string, string) {
		sw, err := netgearswitch.New(m, vsw.Host, netgearswitch.WithCLIPassword("password"), netgearswitch.WithSSHPort(vsw.SSHPort), netgearswitch.WithBackend(backend))
		if err != nil {
			t.Fatal(err)
		}
		return runCLI(append([]string{"save-config"}, args...), stdin, snmpSwitchFactory(sw))
	}
	code, out, errOut := run(netgearswitch.BackendSSH, "y\n")
	if code != 3 || strings.Contains(errOut, "error:") || !strings.Contains(out, "the normal end on this model") || !strings.Contains(out, `the switch answered: "Configuration Saved!"`) || !strings.Contains(out, "NOT CONFIRMED") ||
		!strings.Contains(errOut, "including unsaved changes made by others") {
		t.Errorf("exit %d, stdout %q, stderr %q", code, out, errOut)
	}
	vsw.State.LockState()
	vsw.State.SaveConfig.Logs = true
	vsw.State.UnlockState()
	if code, out, errOut = run(netgearswitch.BackendSSH, "", "--yes"); code != 0 || !strings.Contains(out, "\nCONFIRMED") {
		t.Errorf("with a line in the log: exit %d, stdout %q, stderr %q", code, out, errOut)
	}
	if code, _, errOut = run(netgearswitch.BackendSNMP, "", "--yes"); code != 1 || !strings.Contains(errOut, "backend ssh or telnet") {
		t.Errorf("SNMP: exit %d, stderr %q", code, errOut)
	}
	vsw.State.LockState()
	vsw.State.SaveConfig.Refuse = true
	vsw.State.UnlockState()
	if code, out, errOut = run(netgearswitch.BackendSSH, "", "--yes"); code != 3 || out != "" || !strings.Contains(errOut, "error: ") || !strings.Contains(errOut, "NOT saved") {
		t.Errorf("a failure: exit %d, stdout %q, stderr %q", code, out, errOut)
	}
}
