package main

import (
	"context"
	"fmt"
	"strings"
	"testing"

	netgearswitch "github.com/mithro/go-netgear-switch-library"
	"github.com/mithro/go-netgear-switch-library/cmd/internal/resolve"
	"github.com/mithro/go-netgear-switch-library/fastpath"
	"github.com/mithro/go-netgear-switch-library/virtual"
	"net/netip"
)

// useCommandLineOf makes every tool call reach vsw's command line, whatever
// host it names. Tests that use it must not run in parallel.
func useCommandLineOf(t *testing.T, vsw *virtual.VirtualSwitch, modelKey string) {
	t.Helper()
	before := newSwitch
	t.Cleanup(func() { newSwitch = before })
	newSwitch = func(resolve.Params, ...resolve.Option) (*netgearswitch.Switch, error) {
		m, err := netgearswitch.GetModel(modelKey)
		if err != nil {
			return nil, err
		}
		session, err := vsw.CliSession()
		if err != nil {
			return nil, err
		}
		return netgearswitch.New(m, vsw.Host,
			netgearswitch.WithCLIClient(session), netgearswitch.WithHTTPSPort(vsw.HTTPSPort), netgearswitch.WithBackend(netgearswitch.BackendSSH))
	}
}

// TestWriteTools_ArgumentsReachTheSwitch gives the write tools values other than
// their defaults, and more than one where there is a choice, and looks at what
// the switch then holds: {"ok":true} proves nothing about the port. The steps
// of a tool run in order on one switch.
func TestWriteTools_ArgumentsReachTheSwitch(t *testing.T) {
	type step struct {
		tool string
		args map[string]any
		want string
	}
	for _, tc := range []struct {
		name  string
		state func(st *virtual.State) string
		steps []step
	}{
		{"set_port_enabled", func(st *virtual.State) string { return fmt.Sprint(st.Ports[3].Admin, st.Ports[4].Admin) }, []step{
			{"set_port_enabled", map[string]any{"port": 3, "enabled": false}, "false true"},
			{"set_port_enabled", map[string]any{"port": 3, "enabled": true}, "true true"},
			{"set_port_enabled", map[string]any{"port": 4, "enabled": false}, "true false"},
		}},
		{"set_poe", func(st *virtual.State) string { return fmt.Sprint(st.Poe[3].Admin, st.Poe[4].Admin) }, []step{
			{"set_poe", map[string]any{"port": 3, "on": false}, "false true"},
			{"set_poe", map[string]any{"port": 3, "on": true}, "true true"},
			{"set_poe", map[string]any{"port": 4, "on": false}, "true false"},
		}},
		{"set_port_description", func(st *virtual.State) string {
			if d := st.Ports[3].Description; d != nil {
				return *d
			}
			return ""
		}, []step{
			{"set_port_description", map[string]any{"port": 3, "description": "north wall"}, "north wall"},
			{"set_port_description", map[string]any{"port": 3, "description": "south wall"}, "south wall"},
			{"set_port_description", map[string]any{"port": 3, "description": ""}, ""},
		}},
		{"set_port_speed", func(st *virtual.State) string { return st.Ports[3].PhysicalMode }, []step{
			{"set_port_speed", map[string]any{"port": 3, "rate": "100", "duplex": "half"}, "100 Half"},
			{"set_port_speed", map[string]any{"port": 3, "rate": "100"}, "100 Full"},
			{"set_port_speed", map[string]any{"port": 3, "rate": "10", "duplex": "full"}, "10 Full"},
			{"set_port_speed", map[string]any{"port": 3, "rate": "10g"}, "10G Full"},
			{"set_port_speed", map[string]any{"port": 3, "rate": "auto"}, "Auto"},
		}},
		{"set_flow_control", func(st *virtual.State) string { return fmt.Sprint(st.Ports[3].FlowControl) }, []step{
			{"set_flow_control", map[string]any{"port": 3, "enabled": true}, "true"},
			{"set_flow_control", map[string]any{"port": 3, "enabled": false}, "false"},
		}},
		{"set_pvid", func(st *virtual.State) string { return fmt.Sprint(st.Pvids[3], st.Pvids[4]) }, []step{
			{"set_pvid", map[string]any{"port": 3, "vlan": 20}, "20 90"},
			{"set_pvid", map[string]any{"port": 4, "vlan": 5}, "20 5"},
		}},
		{"set_vlan_membership", func(st *virtual.State) string {
			v := st.Vlans[20]
			return fmt.Sprintf("member %t untagged %t", v.Member[3], v.Untagged[3])
		}, []step{
			{"set_vlan_membership", map[string]any{"vlan": 20, "port": 3, "mode": "untagged"}, "member true untagged true"},
			{"set_vlan_membership", map[string]any{"vlan": 20, "port": 3, "mode": "tagged"}, "member true untagged false"},
			{"set_vlan_membership", map[string]any{"vlan": 20, "port": 3, "mode": "excluded"}, "member false untagged false"},
		}},
		{"create_and_delete_vlan", func(st *virtual.State) string {
			var out string
			for _, id := range []int{500, 501} {
				if v := st.Vlans[id]; v != nil {
					out += fmt.Sprintf("%d=%s;", id, v.Name)
				}
			}
			return out
		}, []step{
			{"create_vlan", map[string]any{"vlan": 500, "name": "cameras"}, "500=cameras;"},
			{"create_vlan", map[string]any{"vlan": 501, "name": "phones"}, "500=cameras;501=phones;"},
			{"delete_vlan", map[string]any{"vlan": 500}, "501=phones;"},
		}},
		{"set_mgmt_ip", func(st *virtual.State) string {
			return st.Mgmt.Address + " " + st.Mgmt.Netmask + " " + st.Mgmt.Gateway
		}, []step{
			{"set_mgmt_ip", map[string]any{
				"address": "192.0.2.10", "netmask": "255.255.255.128", "gateway": "192.0.2.1", "force": true,
			}, "192.0.2.10 255.255.255.128 192.0.2.1"},
		}},
		{"ipv6", func(st *virtual.State) string {
			out := fmt.Sprintf("on %t gateway %q", st.MgmtIPv6.Enabled, st.MgmtIPv6.Gateway)
			for _, a := range st.MgmtIPv6.Addresses {
				if a.Configured {
					out += fmt.Sprintf(" %s/%d", a.Address, a.PrefixLen)
				}
			}
			return out
		}, []step{
			{"set_ipv6_enabled", map[string]any{"enabled": false, "backend": "ssh"}, `on false gateway ""`},
			{"set_ipv6_enabled", map[string]any{"enabled": true, "backend": "ssh"}, `on true gateway ""`},
			{"set_ipv6_address", map[string]any{"address": "2001:DB8::2", "prefix_len": 48, "backend": "ssh"}, `on true gateway "" 2001:db8::2/48`},
			{"set_ipv6_address", map[string]any{"address": "2001:db8::3", "prefix_len": 64, "backend": "ssh"}, `on true gateway "" 2001:db8::2/48 2001:db8::3/64`},
			{"delete_ipv6_address", map[string]any{"address": "2001:db8::2", "prefix_len": 48, "backend": "ssh"}, `on true gateway "" 2001:db8::3/64`},
			{"set_ipv6_gateway", map[string]any{"gateway": "fe80::1", "backend": "ssh"}, `on true gateway "fe80::1" 2001:db8::3/64`},
			{"delete_ipv6_gateway", map[string]any{"backend": "ssh"}, `on true gateway "" 2001:db8::3/64`},
		}},
		{"set_hostname", func(st *virtual.State) string { return st.Hostname }, []step{
			{"set_hostname", map[string]any{"name": "rack-7"}, "rack-7"},
		}},
		{"set_syslog_enabled", func(st *virtual.State) string { return fmt.Sprint(st.Syslog.AdminMode) }, []step{
			{"set_syslog_enabled", map[string]any{"enabled": false}, "2"},
			{"set_syslog_enabled", map[string]any{"enabled": true}, "1"},
		}},
		{"add_and_remove_syslog_collector", func(st *virtual.State) string {
			var out string
			for _, c := range st.Syslog.Collectors {
				if c.Host != "10.1.5.1" { // the seed's
					out += fmt.Sprintf("%s:%d/%d;", c.Host, c.Port, c.Severity)
				}
			}
			return out
		}, []step{
			{"add_syslog_collector", map[string]any{"host_address": "192.0.2.7", "port": 1514, "severity": 3}, "192.0.2.7:1514/3;"},
			{"add_syslog_collector", map[string]any{"host_address": "192.0.2.8"}, "192.0.2.7:1514/3;192.0.2.8:514/6;"},
			{"remove_syslog_collector", map[string]any{"host_address": "192.0.2.7"}, "192.0.2.8:514/6;"},
		}},
		{"upload_certificate_scp", func(st *virtual.State) string {
			var out string
			for _, c := range st.ScpCertDeploy.Copies {
				out += c.Source + ";"
			}
			return out
		}, []step{
			{"upload_certificate_scp", map[string]any{
				"scp_source": "certs@192.0.2.5", "scp_password": "staging-password", "remote_dir": "/here", "force": true,
			}, "scp://certs@192.0.2.5/here/127-0-0-1-server.pem;"},
			{"upload_certificate_scp", map[string]any{
				"scp_source": "certs@192.0.2.5", "scp_password": "staging-password", "remote_dir": "/there", "chain": true, "force": true,
			}, "scp://certs@192.0.2.5/here/127-0-0-1-server.pem;" +
				"scp://certs@192.0.2.5/there/127-0-0-1-server.pem;scp://certs@192.0.2.5/there/127-0-0-1-root.pem;"},
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			vsw := startVirtualSwitch(t, "gsm7252ps")
			useCommandLineOf(t, vsw, "gsm7252ps")
			session := newTestSession(t, BuildServer(writeEnabledEnv(nil)))
			for _, s := range tc.steps {
				args := map[string]any{"host": vsw.Host, "model": "gsm7252ps"}
				for k, v := range s.args {
					args[k] = v
				}
				res := callTool(t, session, s.tool, args)
				if res.IsError || jsonObjectOf(t, res)["ok"] != true {
					t.Fatalf("%s %v = %s, want ok", s.tool, s.args, textOf(t, res))
				}
				vsw.State.LockState()
				got := tc.state(vsw.State)
				vsw.State.UnlockState()
				if got != s.want {
					t.Errorf("%s %v: the switch has %q, want %q", s.tool, s.args, got, s.want)
				}
			}
		})
	}
}

// 2.5G is on the M4300-16X alone, which is assumed.
func TestSetPortSpeed2500(t *testing.T) {
	vsw := startVirtualSwitch(t, "m4300-16x")
	useCommandLineOf(t, vsw, "m4300-16x")
	session := newTestSession(t, BuildServer(writeEnabledEnv(nil)))
	res := callTool(t, session, "set_port_speed", map[string]any{"host": vsw.Host, "model": "m4300-16x", "port": 3, "rate": "2.5G"})
	if got := vsw.State.Ports[3].PhysicalMode; res.IsError || got != "2.5G Full" {
		t.Errorf("the switch has %q: %s", got, textOf(t, res))
	}
}

// Over http on the GSM7252PS nothing stops a change of an uplink but protected_ports.
func TestSetPVIDSaysWhatItDoesNotRecognise(t *testing.T) {
	session := newTestSession(t, BuildServer(writeEnabledEnv(nil)))
	tools, err := session.ListTools(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, tool := range tools.Tools {
		if tool.Name != "set_pvid" {
			continue
		}
		for _, want := range []string{
			"No other backend checks whether the port is a trunk, and on the gsm7252ps none does.",
			"Over http on the gsm7252ps, a member of a LAG is refused, also with force, and the port need not be in the VLAN: untagged traffic then goes to the new VLAN at once. List uplinks in protected_ports, and pass any 'warnings' on to the user.",
		} {
			if !strings.Contains(tool.Description, want) {
				t.Errorf("set_pvid does not say %q: %s", want, tool.Description)
			}
		}
		return
	}
	t.Error("no set_pvid")
}

// The warning of gngsw is in the result too, but only if something was sent.
func TestSetPVIDWarnsThatATrunkWasNotChecked(t *testing.T) {
	const warning = "whether port 45 is a trunk was not checked. Its untagged traffic now goes to VLAN 99."
	for _, tc := range []struct {
		model, backend string
		port, vlan     int
		ok, warned     bool
	}{
		{"gsm7252ps", "http", 45, 99, true, true},
		{"gsm7252ps", "http", 45, 777, false, false}, // no such VLAN
		{"gsm7252ps", "http", 50, 99, false, false},  // in a LAG
		{"gsm7252ps", "snmp", 45, 99, true, false},
		{"gs110emx", "http", 9, 1, true, false},
	} {
		vsw := startVirtualSwitch(t, tc.model)
		before := newSwitch
		t.Cleanup(func() { newSwitch = before })
		newSwitch = func(p resolve.Params, opts ...resolve.Option) (*netgearswitch.Switch, error) {
			if tc.backend == "http" {
				p.Host = fmt.Sprintf("%s:%d", vsw.Host, vsw.HTTPPort)
			}
			sw, err := before(p, opts...)
			if err == nil {
				netgearswitch.WithHTTPPassword("password")(sw)
			}
			return sw, err
		}
		got := jsonObjectOf(t, callTool(t, newTestSession(t, BuildServer(writeEnabledEnv(nil))), "set_pvid", map[string]any{
			"host": fmt.Sprintf("%s:%d", vsw.Host, vsw.SnmpPort), "model": tc.model, "backend": tc.backend, "port": tc.port, "vlan": tc.vlan, "community": "public",
		}))
		warnings, _ := got["warnings"].([]any)
		if (got["ok"] == true) != tc.ok || (len(warnings) == 1 && warnings[0] == warning) != tc.warned || !tc.warned && got["warnings"] != nil {
			t.Errorf("%+v: %v", tc, got)
		}
		newSwitch = before
	}
}

// The descriptions of the tools say what the request does besides.
func TestPortSettingToolsSayWhatElseTheyDo(t *testing.T) {
	session := newTestSession(t, BuildServer(writeEnabledEnv(nil)))
	tools, err := session.ListTools(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	seen := 0
	for _, tool := range tools.Tools {
		if tool.Name != "set_port_speed" && tool.Name != "set_flow_control" {
			continue
		}
		seen++
		for _, want := range []string{"a port with another PoE priority is refused", "A member of a LAG is refused without force"} {
			if !strings.Contains(tool.Description, want) {
				t.Errorf("%s does not say %q: %s", tool.Name, want, tool.Description)
			}
		}
	}
	if seen != 2 {
		t.Errorf("%d tools found, want 2", seen)
	}
}

// overIPv6 is a session that says it goes to 2001:db8::7 from another network.
type overIPv6 struct{ fastpath.Session }

func (overIPv6) ConnectedTo() (local, remote netip.Addr) {
	return netip.MustParseAddr("2001:db8:5::1"), netip.MustParseAddr("2001:db8::7")
}

// force reaches the library, which asks for it if the server's own connection is at stake.
func TestIPv6ToolsAskForForce(t *testing.T) {
	for tool, args := range map[string]map[string]any{
		"set_ipv6_enabled": {"enabled": false}, "delete_ipv6_address": {"address": "2001:db8::7", "prefix_len": 64},
		"set_ipv6_gateway": {"gateway": "fe80::9"}, "delete_ipv6_gateway": {},
	} {
		vsw := startVirtualSwitch(t, "gsm7252ps")
		vsw.State.LockState()
		vsw.State.MgmtIPv6.Gateway = "fe80::1"
		vsw.State.MgmtIPv6.Addresses = append(vsw.State.MgmtIPv6.Addresses, virtual.IPv6AddressSim{Address: "2001:db8::7", PrefixLen: 64, Configured: true})
		vsw.State.UnlockState()
		before := newSwitch
		t.Cleanup(func() { newSwitch = before })
		newSwitch = func(resolve.Params, ...resolve.Option) (*netgearswitch.Switch, error) {
			m, err := netgearswitch.GetModel("gsm7252ps")
			if err != nil {
				return nil, err
			}
			session, err := vsw.CliSession()
			if err != nil {
				return nil, err
			}
			return netgearswitch.New(m, vsw.Host, netgearswitch.WithCLIClient(overIPv6{session}), netgearswitch.WithBackend(netgearswitch.BackendSSH))
		}
		session := newTestSession(t, BuildServer(writeEnabledEnv(nil)))
		args["host"], args["model"] = vsw.Host, "gsm7252ps"
		if got := textOf(t, callTool(t, session, tool, args)); !strings.Contains(got, `"error"`) || !strings.Contains(got, "force=true") {
			t.Errorf("%s without force: %s", tool, got)
		}
		args["force"] = true
		if got := textOf(t, callTool(t, session, tool, args)); !strings.Contains(got, `"changed"`) || strings.Contains(got, `"error"`) {
			t.Errorf("%s with force: %s", tool, got)
		}
	}
}
