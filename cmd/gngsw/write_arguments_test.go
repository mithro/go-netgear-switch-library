package main

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/mithro/go-netgear-switch-library/cmd/internal/safety"
	"github.com/mithro/go-netgear-switch-library/virtual"
)

// TestWrite_ArgumentsReachTheSwitch gives every write command values other than
// its defaults, and more than one where there is a choice, and looks at what the
// switch then holds: "ok: turn port 3 off" proves nothing about the port.
// The steps of a command run in order on one switch.
func TestWrite_ArgumentsReachTheSwitch(t *testing.T) {
	password := filepath.Join(t.TempDir(), "password")
	if err := os.WriteFile(password, []byte("staging-password\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	type step struct {
		argv []string
		want string
	}
	membership := func(st *virtual.State) string {
		v := st.Vlans[20]
		return fmt.Sprintf("member %t untagged %t", v.Member[3], v.Untagged[3])
	}
	for _, tc := range []struct {
		name  string
		state func(st *virtual.State) string
		steps []step
	}{
		{"port", func(st *virtual.State) string { return fmt.Sprint(st.Ports[3].Admin, st.Ports[4].Admin) }, []step{
			{[]string{"port", "3", "down"}, "false true"},
			{[]string{"port", "3", "up"}, "true true"},
			{[]string{"port", "4", "down"}, "true false"},
		}},
		{"poe", func(st *virtual.State) string { return fmt.Sprint(st.Poe[3].Admin, st.Poe[4].Admin) }, []step{
			{[]string{"poe", "3", "off"}, "false true"},
			{[]string{"poe", "3", "on"}, "true true"},
			{[]string{"poe", "4", "off"}, "true false"},
		}},
		{"describe", func(st *virtual.State) string {
			if d := st.Ports[3].Description; d != nil {
				return *d
			}
			return ""
		}, []step{
			{[]string{"describe", "3", "north wall"}, "north wall"},
			{[]string{"describe", "3", "south wall"}, "south wall"},
			{[]string{"describe", "3", ""}, ""},
		}},
		{"speed", func(st *virtual.State) string { return st.Ports[3].PhysicalMode }, []step{
			{[]string{"speed", "3", "100", "--duplex", "half"}, "100 Half"},
			{[]string{"speed", "3", "100"}, "100 Full"},
			{[]string{"speed", "3", "10", "--duplex", "full"}, "10 Full"},
			{[]string{"speed", "3", "10g"}, "10G Full"},
			{[]string{"speed", "3", "auto"}, "Auto"},
		}},
		{"flow-control", func(st *virtual.State) string { return fmt.Sprint(st.Ports[3].FlowControl) }, []step{
			{[]string{"flow-control", "3", "on"}, "true"},
			{[]string{"flow-control", "3", "off"}, "false"},
		}},
		{"pvid", func(st *virtual.State) string { return fmt.Sprint(st.Pvids[3], st.Pvids[4]) }, []step{
			{[]string{"pvid", "3", "20"}, "20 90"},
			{[]string{"pvid", "4", "5"}, "20 5"},
		}},
		{"vlan-set", membership, []step{
			{[]string{"vlan", "set", "20", "3", "untagged"}, "member true untagged true"},
			{[]string{"vlan", "set", "20", "3", "tagged"}, "member true untagged false"},
			{[]string{"vlan", "set", "20", "3", "excluded"}, "member false untagged false"},
		}},
		{"vlan-create-delete", func(st *virtual.State) string {
			var out string
			for _, id := range []int{500, 501} {
				if v := st.Vlans[id]; v != nil {
					out += fmt.Sprintf("%d=%s;", id, v.Name)
				}
			}
			return out
		}, []step{
			{[]string{"vlan", "create", "500", "cameras"}, "500=cameras;"},
			{[]string{"vlan", "create", "501", "phones"}, "500=cameras;501=phones;"},
			{[]string{"vlan", "delete", "500"}, "501=phones;"},
		}},
		{"ip", func(st *virtual.State) string { return st.Mgmt.Address + " " + st.Mgmt.Netmask + " " + st.Mgmt.Gateway }, []step{
			{[]string{"ip", "set", "192.0.2.10", "255.255.255.128", "192.0.2.1", "--force"}, "192.0.2.10 255.255.255.128 192.0.2.1"},
		}},
		{"hostname", func(st *virtual.State) string { return st.Hostname }, []step{
			{[]string{"hostname", "set", "rack-7"}, "rack-7"},
		}},
		{"syslog-set", func(st *virtual.State) string { return fmt.Sprint(st.Syslog.AdminMode) }, []step{
			{[]string{"syslog", "set", "off"}, "2"},
			{[]string{"syslog", "set", "on"}, "1"},
		}},
		{"syslog-add-remove", func(st *virtual.State) string {
			var out string
			for _, c := range st.Syslog.Collectors {
				if c.Host != "10.1.5.1" { // the seed's
					out += fmt.Sprintf("%s:%d/%d;", c.Host, c.Port, c.Severity)
				}
			}
			return out
		}, []step{
			{[]string{"syslog", "add", "192.0.2.7", "--port", "1514", "--severity", "3"}, "192.0.2.7:1514/3;"},
			{[]string{"syslog", "add", "192.0.2.8"}, "192.0.2.7:1514/3;192.0.2.8:514/6;"},
			{[]string{"syslog", "remove", "192.0.2.7"}, "192.0.2.8:514/6;"},
		}},
		{"upload-certificate-scp", func(st *virtual.State) string {
			var out string
			for _, c := range st.ScpCertDeploy.Copies {
				out += c.Source + ";"
			}
			return out
		}, []step{
			{[]string{
				"upload-certificate-scp", "--scp-source", "certs@192.0.2.5", "--scp-password-file", password, "--force",
				"--remote-dir", "/here",
			}, "scp://certs@192.0.2.5/here/127-0-0-1-server.pem;"},
			{[]string{
				"upload-certificate-scp", "--scp-source", "certs@192.0.2.5", "--scp-password-file", password, "--force",
				"--remote-dir", "/there", "--chain",
			}, "scp://certs@192.0.2.5/here/127-0-0-1-server.pem;" +
				"scp://certs@192.0.2.5/there/127-0-0-1-server.pem;scp://certs@192.0.2.5/there/127-0-0-1-root.pem;"},
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			vsw := startVirtualSwitch(t, "gsm7252ps")
			factory := snmpSwitchFactory(cliBackedSwitch(t, vsw, "gsm7252ps"))
			for _, s := range tc.steps {
				code, _, errOut := runCLI(append(s.argv, "-y"), "", factory)
				if code != safety.ExitOK {
					t.Fatalf("%q: exit code = %d (stderr=%q)", s.argv, code, errOut)
				}
				vsw.State.LockState()
				got := tc.state(vsw.State)
				vsw.State.UnlockState()
				if got != s.want {
					t.Errorf("%q: the switch has %q, want %q", s.argv, got, s.want)
				}
			}
		})
	}
}

// 2.5G is on the M4300-16X alone, which is assumed.
func TestSpeed2500(t *testing.T) {
	vsw := startVirtualSwitch(t, "m4300-16x")
	code, _, errOut := runCLI([]string{"speed", "3", "2.5g", "-y"}, "", snmpSwitchFactory(cliBackedSwitch(t, vsw, "m4300-16x")))
	if got := vsw.State.Ports[3].PhysicalMode; code != safety.ExitOK || got != "2.5G Full" {
		t.Errorf("exit %d, the switch has %q: %s", code, got, errOut)
	}
}
