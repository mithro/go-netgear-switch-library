package main

import (
	"encoding/json"
	"strings"
	"testing"

	netgearswitch "github.com/mithro/go-netgear-switch-library"
	"github.com/mithro/go-netgear-switch-library/cmd/internal/resolve"
)

func TestSetServiceCommand(t *testing.T) {
	vsw := startVirtualSwitch(t, "m4300-24x")
	on := func(service string) bool {
		vsw.State.LockState()
		defer vsw.State.UnlockState()
		return vsw.State.Services[service].Enabled
	}
	run := func(stdin string, args ...string) (int, string, string) {
		return runCLI(append([]string{"set-service"}, args...), stdin, func(resolve.Params) (*netgearswitch.Switch, error) {
			return cliBackedSwitch(t, vsw, "m4300-24x"), nil
		})
	}

	code, out, _ := run("", "http", "off", "--dry-run")
	if code != 0 || !strings.HasPrefix(out, "DRY-RUN: would turn http off on ") || !on("http") {
		t.Errorf("dry run: exit %d, %q", code, out)
	}
	code, _, errOut := run("n\n", "http", "off")
	if code != 1 || !strings.Contains(errOut, "this can cut off access") || !on("http") {
		t.Errorf("declined: exit %d, %q", code, errOut)
	}
	code, out, errOut = run("y\n", "http", "off")
	if code != 0 || !strings.HasPrefix(out, "ok: http is now off\nwarning: ") || !strings.Contains(out, "not saved") || on("http") {
		t.Errorf("off: exit %d, %q, %q", code, out, errOut)
	}
	code, out, _ = run("", "http", "off", "--yes")
	if code != 0 || out != "ok: http was off already; nothing was sent\n" {
		t.Errorf("again: exit %d, %q", code, out)
	}
	code, _, errOut = run("", "ssh", "off", "--yes")
	if code != 4 || !strings.Contains(errOut, "not known whether this session goes over ssh") || !on("ssh") {
		t.Errorf("ssh off: exit %d, %q", code, errOut)
	}
	code, out, _ = run("", "ssh", "off", "--yes", "--force", "--json")
	var got netgearswitch.SetServiceResult
	if err := json.Unmarshal([]byte(out), &got); err != nil || code != 0 || !got.Changed || got.After.Enabled || len(got.Warnings) == 0 || on("ssh") {
		t.Errorf("forced: exit %d, %v, %q", code, err, out)
	}
	for _, tc := range []struct {
		args []string
		code int
		says string
	}{
		{[]string{"ftp", "on"}, 2, `unknown service "ftp"`},
		{[]string{"http", "up"}, 2, "invalid state"},
		{[]string{"snmp", "off"}, 1, "none that turns SNMP on or off"},
		{[]string{"nsdp", "on"}, 1, "whether NSDP is on can be neither read nor changed"},
	} {
		if code, _, errOut := run("", append(tc.args, "--yes")...); code != tc.code || !strings.Contains(errOut, tc.says) {
			t.Errorf("%q: exit %d, %q", tc.args, code, errOut)
		}
	}
}

func TestInterruptedSetServiceSaysWhetherAnythingWasSent(t *testing.T) {
	for changed, want := range map[bool]string{true: "had been set", false: "nothing was sent"} {
		if got := interruptedSetService(netgearswitch.SetServiceResult{Changed: changed}).Error(); !strings.Contains(got, want) {
			t.Errorf("changed %v: %q", changed, got)
		}
	}
}
