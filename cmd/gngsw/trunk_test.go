package main

import (
	"fmt"
	"slices"
	"strings"
	"testing"

	netgearswitch "github.com/mithro/go-netgear-switch-library"
	"github.com/mithro/go-netgear-switch-library/cmd/internal/safety"
	"github.com/mithro/go-netgear-switch-library/fastpath"
	"github.com/mithro/go-netgear-switch-library/model"
	"github.com/mithro/go-netgear-switch-library/virtual"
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
			if code != safety.ExitProtected || out != "" || !strings.HasPrefix(stderr, warning) || !strings.Contains(stderr, "\nerror: port 1 looks like a trunk (tagged in VLANs [") {
				t.Errorf("without --force = %d, stdout %q, stderr %q", code, out, stderr)
			}
			if mode := vsw.State.SwitchportMode[1]; mode != 2 {
				t.Errorf("the refused write left the port in mode %d, want 2, trunk", mode)
			}
			if code, out, stderr = run("--yes", "--force"); code != safety.ExitOK || !strings.HasPrefix(out, "ok: ") || !strings.HasPrefix(stderr, warning) {
				t.Errorf("with --force = %d, stdout %q, stderr %q", code, out, stderr)
			}
		})
	}
}

// The warning is there over each command line that sends the command, and nowhere else.
func TestGeneralModeWarning(t *testing.T) {
	const refused, unchecked = "is refused without --force.", "With --force that is not checked"
	warned := 0
	for _, m := range model.Models() {
		for _, backend := range m.Backends {
			want := ""
			if backend == model.BackendSSH || backend == model.BackendTelnet {
				spec, err := fastpath.CLISpec(m)
				if err != nil {
					t.Fatal(err)
				}
				switch {
				case spec.SwitchportGeneralCmd == "":
				case spec.FilteringShowsTrunk:
					want = "known to be a trunk " + refused
				default:
					want = "tagged in a VLAN " + refused
				}
			}
			sw, err := netgearswitch.New(m, "192.0.2.1", netgearswitch.WithBackend(backend))
			if err != nil {
				t.Fatal(err)
			}
			for _, force := range []bool{false, true} {
				if want != "" {
					warned++
					if force {
						want = unchecked
					}
				}
				got := generalModeWarning(sw, force)
				if (got == "") != (want == "") || !strings.Contains(got, want) || (strings.Contains(got, refused) && force) {
					t.Errorf("%s over %s, force %t: warning %q, want %q", m.Key, backend, force, got, want)
				}
			}
		}
	}
	if warned != 10 { // the M4300s over ssh and telnet, and the S3300 over telnet
		t.Errorf("%d warnings, want 10", warned)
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
		backend      netgearswitch.Backend
		want         bool
	}{
		{"gs110emx", "up", netgearswitch.BackendHTTP, true},
		{"gs110emx", "up", netgearswitch.BackendNSDP, false}, // which cannot do it
		{"gs110emx", "down", netgearswitch.BackendHTTP, false},
		{"gsm7252ps", "up", netgearswitch.BackendHTTP, false},
	} {
		m, err := netgearswitch.GetModel(tc.model)
		if err != nil {
			t.Fatal(err)
		}
		sw, err := netgearswitch.New(m, "127.0.0.1:1", netgearswitch.WithBackend(tc.backend), netgearswitch.WithHTTPPassword("x"))
		if err != nil {
			t.Fatal(err)
		}
		_, _, asked := runCLI([]string{"port", "3", tc.state}, "n\n", snmpSwitchFactory(sw))
		_, _, dry := runCLI([]string{"port", "3", tc.state, "--dry-run"}, "", snmpSwitchFactory(sw))
		_, _, yes := runCLI([]string{"port", "3", tc.state, "--yes"}, "", snmpSwitchFactory(sw)) // nothing listens there
		_, _, both := runCLI([]string{"port", "3", tc.state, "--yes", "--dry-run"}, "", snmpSwitchFactory(sw))
		for _, stderr := range []string{asked, dry, yes, both} {
			got := strings.Count(stderr, "WARNING: unless the port is on already, this also sets its speed to auto.")
			if want := map[bool]int{true: 1}[tc.want]; got != want {
				t.Errorf("%s, port %s: stderr %q, want the warning: %v", tc.model, tc.state, stderr, tc.want)
			}
		}
	}
}

// Speed and flow control interrupt the link, which is always said.
func TestPortSettingsWarnOfTheLink(t *testing.T) {
	m, err := netgearswitch.GetModel("m4300-24x") // the GSM7252PS's page has no flow control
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
		sw, err := netgearswitch.New(m, "127.0.0.1:1", netgearswitch.WithBackend(netgearswitch.BackendHTTP), netgearswitch.WithHTTPPassword("x"))
		if err != nil {
			t.Fatal(err)
		}
		_, _, asked := runCLI(tc.args, "n\n", snmpSwitchFactory(sw))
		_, _, dry := runCLI(append(tc.args, "--dry-run"), "", snmpSwitchFactory(sw))
		_, _, yes := runCLI(append(tc.args, "--yes"), "", snmpSwitchFactory(sw)) // nothing listens there
		for _, stderr := range []string{asked, dry, yes} {
			if strings.Count(stderr, tc.want) != 1 {
				t.Errorf("%v: stderr %q, want %q once", tc.args, stderr, tc.want)
			}
		}
	}
}

// The GS305EP's request for speed and flow control may change the PoE priority.
func TestPortSettingsWarnOfThePriority(t *testing.T) {
	const warning = " The request also sends the priority 0, which may set the port's PoE priority to low; a port with another one is refused.\n"
	for _, tc := range []struct {
		model   string
		backend netgearswitch.Backend
		want    int
	}{
		{"gs305ep", netgearswitch.BackendHTTP, 1},
		{"gs305ep", netgearswitch.BackendNSDP, 0}, // which cannot do it
		{"gsm7252ps", netgearswitch.BackendHTTP, 0},
	} {
		m, err := netgearswitch.GetModel(tc.model)
		if err != nil {
			t.Fatal(err)
		}
		sw, err := netgearswitch.New(m, "127.0.0.1:1", netgearswitch.WithBackend(tc.backend), netgearswitch.WithHTTPPassword("x"))
		if err != nil {
			t.Fatal(err)
		}
		for _, args := range [][]string{{"speed", "3", "100"}, {"flow-control", "3", "on"}} {
			for _, flags := range [][]string{nil, {"--dry-run"}, {"--yes"}} { // nothing listens there
				_, _, stderr := runCLI(append(slices.Clone(args), flags...), "n\n", snmpSwitchFactory(sw))
				if strings.Count(stderr, warning) != tc.want {
					t.Errorf("%s over %s, %v %v: stderr %q, want the warning %d times", tc.model, tc.backend, args, flags, stderr, tc.want)
				}
			}
		}
	}
	for _, command := range []string{"speed", "flow-control"} {
		_, help, _ := runCLI([]string{command, "--help"}, "", nil)
		for _, want := range []string{"a port whose PoE priority\nis not low is refused", "A member of a LAG is refused without --force"} {
			if !strings.Contains(help, want) {
				t.Errorf("the help of %s does not say %q:\n%s", command, want, help)
			}
		}
	}
}

// Over http on the GSM7252PS nothing stops a change of an uplink but protected_ports.
func TestPVIDOverHTTPSaysThatATrunkIsNotChecked(t *testing.T) {
	const warning = "WARNING: over http on the GSM7252PS it is not checked whether the port is a trunk, nor is it over its other backends, and the port need not be in the VLAN"
	const note = "NOTE: whether port 45 is a trunk was not checked. Its untagged traffic now goes to VLAN 99."
	switches := map[string]*virtual.VirtualSwitch{"gsm7252ps": startVirtualSwitch(t, "gsm7252ps"), "gs110emx": startVirtualSwitch(t, "gs110emx")}
	run := func(key string, backend netgearswitch.Backend, args []string, flag, answer string) (int, string) {
		m, err := netgearswitch.GetModel(key)
		if err != nil {
			t.Fatal(err)
		}
		vsw := switches[key]
		port := vsw.HTTPPort
		if backend == netgearswitch.BackendSNMP {
			port = vsw.SnmpPort
		}
		sw, err := netgearswitch.New(m, fmt.Sprintf("%s:%d", vsw.Host, port), netgearswitch.WithBackend(backend),
			netgearswitch.WithHTTPPassword("password"), netgearswitch.WithSNMPCommunity("public"),
			netgearswitch.WithSNMPWriteCommunityResolver(func() (*string, error) { return model.Ptr("public"), nil }))
		if err != nil {
			t.Fatal(err)
		}
		args = append([]string{"pvid"}, args...)
		if flag != "" {
			args = append(args, flag)
		}
		code, _, stderr := runCLI(args, answer, snmpSwitchFactory(sw))
		return code, stderr
	}
	http, snmp := netgearswitch.BackendHTTP, netgearswitch.BackendSNMP
	for _, tc := range []struct {
		model        string
		backend      netgearswitch.Backend
		args         []string
		flag, answer string
		code         int
		warned, done int
	}{
		{"gsm7252ps", http, []string{"45", "99"}, "--dry-run", "", safety.ExitOK, 1, 0},
		{"gsm7252ps", http, []string{"45", "99"}, "", "n\n", safety.ExitError, 1, 0},
		{"gsm7252ps", http, []string{"45", "99"}, "", "y\n", safety.ExitOK, 1, 1},
		{"gsm7252ps", http, []string{"45", "99"}, "--yes", "", safety.ExitOK, 1, 1},
		{"gsm7252ps", http, []string{"50", "99"}, "--yes", "", safety.ExitError, 1, 0}, // in a LAG, so refused
		{"gsm7252ps", snmp, []string{"45", "99"}, "--yes", "", safety.ExitOK, 0, 0},
		{"gs110emx", http, []string{"9", "1"}, "--yes", "", safety.ExitOK, 0, 0},
	} {
		code, stderr := run(tc.model, tc.backend, tc.args, tc.flag, tc.answer)
		if code != tc.code || strings.Count(stderr, warning) != tc.warned || strings.Count(stderr, "NOTE: ") != tc.done || strings.Count(stderr, note) != tc.done {
			t.Errorf("%s %s %q %q %q = %d, stderr %q", tc.model, tc.backend, tc.args, tc.flag, tc.answer, code, stderr)
		}
		if before, _, asked := strings.Cut(stderr, "\nAbout to "); asked && !strings.Contains(before, warning) {
			t.Errorf("the warning is not above the question: %q", stderr)
		}
	}
	_, help, _ := runCLI([]string{"pvid", "--help"}, "", nil)
	if text := strings.Join(strings.Fields(help), " "); !strings.Contains(text, "No other backend checks whether the port is a trunk, and on the GSM7252PS none does. Over http on the GSM7252PS, a member of a LAG is refused, also with --force. The port need not be in the VLAN: untagged traffic then goes to the new VLAN at once. List uplinks in protected_ports.") {
		t.Errorf("the help does not say it:\n%s", help)
	}
}
