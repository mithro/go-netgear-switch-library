package main

import (
	"fmt"
	"strings"
	"testing"

	netgearswitch "github.com/mithro/go-netgear-switch-library"
	"github.com/mithro/go-netgear-switch-library/cmd/internal/resolve"
	"github.com/mithro/go-netgear-switch-library/cmd/internal/safety"
	"github.com/mithro/go-netgear-switch-library/virtual"
)

func TestPoeBudgetCommand(t *testing.T) {
	for key, want := range map[string]string{
		"gsm7228ps": "1      on      -            128200        95          \n",
		"gs728tpp":  "1      on      384000       10000         95          \nUNCONFIRMED UNIT: ",
	} {
		sw := snmpSwitch(t, startVirtualSwitch(t, key), key)
		code, out, errOut := runCLI([]string{"poe-budget"}, "", snmpSwitchFactory(sw))
		if code != 0 || !strings.Contains(out, want) {
			t.Errorf("%s: exit %d, stdout %q, stderr %q; want %q", key, code, out, errOut, want)
		}
	}
	code, _, errOut := runCLI([]string{"--host", "192.0.2.1", "--model", "gs110emx", "poe-budget"}, "", nil)
	if code == 0 || !strings.Contains(errOut, "has no PoE") {
		t.Errorf("a model without PoE: exit %d, stderr %q", code, errOut)
	}
}

func TestSetPoEConfigCommand(t *testing.T) {
	vsw := startVirtualSwitch(t, "gsm7252ps")
	overSNMP := snmpSwitchFactory(snmpSwitch(t, vsw, "gsm7252ps", netgearswitch.WithProtectedPorts(2)))
	m, err := netgearswitch.GetModel("gsm7252ps")
	if err != nil {
		t.Fatal(err)
	}
	web, err := netgearswitch.New(m, fmt.Sprintf("%s:%d", vsw.Host, vsw.HTTPPort),
		netgearswitch.WithHTTPPassword("password"), netgearswitch.WithBackend(netgearswitch.BackendHTTP))
	if err != nil {
		t.Fatal(err)
	}
	config := func(port int) virtual.PoeConfigSim {
		vsw.State.LockState()
		defer vsw.State.UnlockState()
		return vsw.State.PoeConfig[port]
	}
	before := config(3)
	for _, tc := range []struct {
		args string
		sw   func(resolve.Params) (*netgearswitch.Switch, error)
		code int
		want string // in stdout or stderr
	}{
		{"3", overSNMP, safety.ExitUsage, "at least one setting"},
		{"x --priority high", overSNMP, safety.ExitUsage, "port"},
		{"3 --limit-mw much", overSNMP, safety.ExitUsage, "limit-mw"},
		{"3 --priority high --dry-run", overSNMP, safety.ExitOK, "DRY-RUN"},
		{"3 --limit-mw 7000 -y", overSNMP, safety.ExitError, "use the HTTP backend"},
		{"3 --priority= -y", overSNMP, safety.ExitError, `priority "" is not one`},
		{"2 --priority high -y", overSNMP, safety.ExitProtected, "protected"},
	} {
		code, out, errOut := runCLI(append([]string{"set-poe-config"}, strings.Fields(tc.args)...), "", tc.sw)
		if code != tc.code || !strings.Contains(out+errOut, tc.want) {
			t.Errorf("%s: exit %d, %q %q; want %d and %q", tc.args, code, out, errOut, tc.code, tc.want)
		}
	}
	if config(3) != before || config(2).Priority != "Low" {
		t.Fatalf("a refused change was made: %+v", config(3))
	}
	code, out, errOut := runCLI([]string{"set-poe-config", "3", "--priority", "high", "-y"}, "", overSNMP)
	if code != 0 || config(3).Priority != "High" || !strings.Contains(out, "ok: set PoE of port 3: priority high") {
		t.Errorf("over SNMP: exit %d, %q %q, %+v", code, out, errOut, config(3))
	}
	code, _, errOut = runCLI([]string{"set-poe-config", "3", "-y", "--power-mode", "802.3at", "--limit-type", "user",
		"--limit-mw", "7000", "--detection", "legacy only"}, "", snmpSwitchFactory(web))
	want := before
	want.Priority, want.PowerMode, want.LimitType, want.LimitMw, want.DetectionType = "High", "802.3at", "User", 7000, "Legacy Only"
	if code != 0 || config(3) != want {
		t.Errorf("over HTTP: exit %d, %q, %+v, want %+v", code, errOut, config(3), want)
	}
	code, _, errOut = runCLI([]string{"set-poe-config", "3", "-y", "--priority", "critical", "--detection", "802.3af 4point only"}, "", snmpSwitchFactory(web))
	want.Priority, want.DetectionType = "Critical", "802.3af 4point Only"
	if code != 0 || config(3) != want {
		t.Errorf("two over HTTP: exit %d, %q, %+v, want %+v", code, errOut, config(3), want)
	}
	ssh, err := netgearswitch.New(m, vsw.Host, netgearswitch.WithSSHPort(vsw.SSHPort), netgearswitch.WithBackend(netgearswitch.BackendSSH),
		netgearswitch.WithCLIUsername("admin"), netgearswitch.WithCLIPassword("password"))
	if err != nil {
		t.Fatal(err)
	}
	code, _, errOut = runCLI([]string{"set-poe-config", "3", "-y", "--priority", "medium"}, "", snmpSwitchFactory(ssh))
	if code != safety.ExitError || config(3) != want || !strings.Contains(errOut, `only "low", "high", "critical"`) {
		t.Errorf("medium over SSH: exit %d, %q", code, errOut)
	}
	code, _, errOut = runCLI([]string{"set-poe-config", "3", "-y", "--priority", "high", "--limit-mw", "8000"}, "", snmpSwitchFactory(ssh))
	want.Priority, want.LimitMw = "High", 8000
	if code != 0 || config(3) != want {
		t.Errorf("over SSH: exit %d, %q, %+v, want %+v", code, errOut, config(3), want)
	}
}
