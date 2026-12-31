package netgearswitch_test

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"

	netgearswitch "github.com/mithro/go-netgear-switch-library"
	"github.com/mithro/go-netgear-switch-library/capabilities"
	"github.com/mithro/go-netgear-switch-library/fastpath"
	"github.com/mithro/go-netgear-switch-library/model"
	"github.com/mithro/go-netgear-switch-library/nsdp"
)

// wrongArgument is a write with an argument that no switch takes.
type wrongArgument struct {
	op, what string
	call     osWrite
}

func wrongArguments() []wrongArgument {
	var out []wrongArgument
	add := func(op, what string, call osWrite) { out = append(out, wrongArgument{op, what, call}) }
	type (
		C = context.Context
		S = netgearswitch.Switch
		W = netgearswitch.Write
	)
	for _, port := range []int{-1, 0, 999} {
		what := fmt.Sprintf("port %d", port)
		add("set_port_enabled", what, func(c C, s *S, w W) error { return s.SetPortEnabled(c, port, true, w) })
		add("set_poe", what, func(c C, s *S, w W) error { return s.SetPoE(c, port, true, w) })
		add("set_poe_config", what, func(c C, s *S, w W) error {
			return s.SetPoEConfig(c, port, netgearswitch.PoEConfig{Priority: model.Ptr(netgearswitch.PoEPriorityHigh)}, w)
		})
		add("cycle_poe", what, func(c C, s *S, w W) error { return s.CyclePoE(c, port, w) })
		add("clear_poe_fault", what, func(c C, s *S, w W) error { return s.ClearPoEFault(c, port, w) })
		add("set_port_description", what, func(c C, s *S, w W) error { return s.SetPortDescription(c, port, "x", w) })
		add("set_port_speed", what, func(c C, s *S, w W) error { return s.SetPortSpeed(c, port, netgearswitch.AutoPortSpeed(), w) })
		add("set_flow_control", what, func(c C, s *S, w W) error { return s.SetFlowControl(c, port, true, w) })
		add("set_pvid", what, func(c C, s *S, w W) error { return s.SetPVID(c, port, 1, w) })
		add("set_vlan_membership", what, func(c C, s *S, w W) error {
			return s.SetVlanMembership(c, 1, port, netgearswitch.VlanTagged, w)
		})
	}
	for _, vlan := range []int{-1, 0, 4095} {
		what := fmt.Sprintf("VLAN %d", vlan)
		add("set_pvid", what, func(c C, s *S, w W) error { return s.SetPVID(c, 1, vlan, w) })
		add("set_vlan_membership", what, func(c C, s *S, w W) error {
			return s.SetVlanMembership(c, vlan, 1, netgearswitch.VlanTagged, w)
		})
		add("create_vlan", what, func(c C, s *S, w W) error { return s.CreateVlan(c, vlan, "x", w) })
		add("delete_vlan", what, func(c C, s *S, w W) error { return s.DeleteVlan(c, vlan, w) })
	}
	add("set_vlan_membership", "mode", func(c C, s *S, w W) error { return s.SetVlanMembership(c, 1, 1, "both", w) })
	for _, text := range []string{"", "two\nlines", "a\"quote", "a'quote", "(name) #", "what?", "é", strings.Repeat("x", 300)} {
		what := fmt.Sprintf("text %.12q", text)
		add("create_vlan", what, func(c C, s *S, w W) error { return s.CreateVlan(c, 300, text, w) })
		add("set_hostname", what, func(c C, s *S, w W) error { return s.SetHostname(c, text, w) })
		add("set_port_description", what, func(c C, s *S, w W) error { return s.SetPortDescription(c, 1, text, w) })
		add("add_syslog_collector", what, func(c C, s *S, w W) error { return s.AddSyslogCollector(c, text, 514, 6, w) })
	}
	for _, port := range []int{0, 65536} {
		add("add_syslog_collector", fmt.Sprintf("port %d", port), func(c C, s *S, w W) error { return s.AddSyslogCollector(c, "192.0.2.9", port, 6, w) })
	}
	for _, severity := range []int{-1, 8} {
		add("add_syslog_collector", fmt.Sprintf("severity %d", severity), func(c C, s *S, w W) error {
			return s.AddSyslogCollector(c, "192.0.2.9", 514, severity, w)
		})
	}
	for _, speed := range []netgearswitch.PortSpeed{{}, netgearswitch.ForcedPortSpeed(0, true)} {
		add("set_port_speed", speed.String(), func(c C, s *S, w W) error { return s.SetPortSpeed(c, 1, speed, w) })
	}
	for what, change := range map[string]netgearswitch.PoEConfig{
		"priority":       {Priority: model.Ptr(netgearswitch.PoEPriority("urgent"))},
		"power mode":     {PowerMode: model.Ptr(netgearswitch.PoEPowerMode("802.3xx"))},
		"limit type":     {LimitType: model.Ptr(netgearswitch.PoELimitType("dot3af"))},
		"detection type": {DetectionType: model.Ptr(netgearswitch.PoEDetectionType(""))},
		"power limit":    {PowerLimitMw: model.Ptr(-5)},
	} {
		add("set_poe_config", what, func(c C, s *S, w W) error { return s.SetPoEConfig(c, 1, change, w) })
	}
	add("set_poe_config", "nothing", func(c C, s *S, w W) error { return s.SetPoEConfig(c, 1, netgearswitch.PoEConfig{}, w) })
	add("set_mgmt_ip", "netmask", func(c C, s *S, w W) error { return s.SetMgmtIP(c, "192.0.2.9", "255.0.255.0", "192.0.2.1", w) })
	add("set_service", "name", func(c C, s *S, w W) error {
		_, err := s.SetService(c, "ftp", true, w)
		return err
	})
	add("generate_ssh_host_key", "type", func(c C, s *S, w W) error {
		_, err := s.GenerateSSHHostKey(c, "ecdsa", w)
		return err
	})
	add("delete_ssh_host_key", "type", func(c C, s *S, w W) error {
		_, err := s.DeleteSSHHostKey(c, "ecdsa", w)
		return err
	})
	for what, key := range map[string]netgearswitch.SCPHostKey{
		"key":    {Source: "user@192.0.2.5", File: "/k", KeyPEM: "x"},
		"no key": {Source: "user@192.0.2.5", File: "/k"},
		"source": {Source: "user@two words", File: "/k", PublicKey: publicKey()},
		"secret": {Source: "user:pw@192.0.2.5", File: "/k", PublicKey: publicKey()},
		"file":   {Source: "user@192.0.2.5", File: "k", PublicKey: publicKey()},
	} {
		add("upload_ssh_host_key_scp", what, func(c C, s *S, w W) error {
			_, err := s.UploadSSHHostKeySCP(c, key, w)
			return err
		})
	}
	name := netgearswitch.NewSNMPCommunityName("example")
	for what, settings := range map[string]netgearswitch.SNMPCommunitySettings{
		"access":  {Access: "all", AllowFrom: netgearswitch.AnySNMPAddress},
		"address": {Access: netgearswitch.SNMPReadOnly, AllowFrom: "here"},
	} {
		add("add_snmp_community", what, func(c C, s *S, w W) error {
			_, err := s.AddSNMPCommunity(c, name, settings, w)
			return err
		})
		add("change_snmp_community", what, func(c C, s *S, w W) error {
			_, err := s.ChangeSNMPCommunity(c, netgearswitch.SNMPCommunityRef{Name: name}, settings, w)
			return err
		})
	}
	add("add_snmp_community", "text name", func(c C, s *S, w W) error {
		settings := netgearswitch.SNMPCommunitySettings{Access: netgearswitch.SNMPReadOnly, AllowFrom: netgearswitch.AnySNMPAddress}
		_, err := s.AddSNMPCommunity(c, netgearswitch.NewSNMPCommunityName("two words"), settings, w)
		return err
	})
	expects := netgearswitch.SNMPCommunityRef{Name: name, Expect: netgearswitch.SNMPCommunityExpectation{Access: "all"}}
	add("change_snmp_community", "expectation", func(c C, s *S, w W) error {
		_, err := s.ChangeSNMPCommunity(c, expects, netgearswitch.SNMPCommunitySettings{Access: netgearswitch.SNMPReadOnly}, w)
		return err
	})
	add("remove_snmp_community", "expectation", func(c C, s *S, w W) error {
		_, err := s.RemoveSNMPCommunity(c, expects, w)
		return err
	})
	add("remove_snmp_community", "none", func(c C, s *S, w W) error {
		_, err := s.RemoveSNMPCommunity(c, netgearswitch.SNMPCommunityRef{}, w)
		return err
	})
	for _, address := range []string{"", "192.0.2.9", "::ffff:192.0.2.9", "ff02::1", "::", "::1", "fe80::1%eth0", "2001:db8::7/64", "2001:db8::7 eui64"} {
		add("set_ipv6_address", address, func(c C, s *S, w W) error { return second(s.SetIPv6Address(c, address, 64, w)) })
		add("delete_ipv6_address", address, func(c C, s *S, w W) error { return second(s.DeleteIPv6Address(c, address, 64, w)) })
		add("set_ipv6_gateway", address, func(c C, s *S, w W) error { return second(s.SetIPv6Gateway(c, address, w)) })
	}
	for _, length := range []int{-1, 0, 129} {
		add("set_ipv6_address", fmt.Sprint(length), func(c C, s *S, w W) error { return second(s.SetIPv6Address(c, "2001:db8::7", length, w)) })
		add("delete_ipv6_address", fmt.Sprint(length), func(c C, s *S, w W) error { return second(s.DeleteIPv6Address(c, "2001:db8::7", length, w)) })
	}
	add("upload_certificate", "text", func(c C, s *S, _ W) error { return s.UploadCertificate(c, "x", "x", true) })
	add("upload_certificate_scp", "source", func(c C, s *S, _ W) error {
		return s.UploadCertificateSCP(c, netgearswitch.SCPCertificate{Source: "user@two words", Password: "x", RemoteDir: "/x"}, true)
	})
	return out
}

var backendKinds = map[model.Backend]error{
	model.BackendSNMP: model.ErrSNMP, model.BackendNSDP: model.ErrNSDP, model.BackendHTTP: model.ErrHTTP,
	model.BackendSSH: fastpath.ErrCliCommandRejected, model.BackendTelnet: fastpath.ErrCliCommandRejected, model.BackendConsole: fastpath.ErrCliCommandRejected,
}

// noWrongArgument are the writes that wrongArguments leaves out.
var noWrongArgument = map[string]string{
	"save_config":                "has no argument",
	"generate_https_certificate": "has no argument",
	"delete_https_certificate":   "has no argument",
	"set_syslog_enabled":         "takes true or false",
	"set_ipv6_enabled":           "takes true or false",
	"delete_ipv6_gateway":        "has no argument",
	"remove_syslog_collector":    "looks for the host in the switch's list",
}

// textsSent has the texts of wrongArguments that are sent, or for which the switch is read
// first, by backend or model and by operation. Every other one must be refused, so a check
// that is gone fails the test. SNMP, NSDP and the page of the GS728TPP carry any text; the
// command line leaves the length to the switch.
// TestCallerTextCannotCarryACommand in package fastpath tries more texts there.
var textsSent = func() map[string][]string {
	anyText := []string{`""`, `"two\nlines"`, `"a\"quote"`, `"a'quote"`, `"(name) #"`, `"what?"`, `"é"`, long}
	noQuotes := []string{`""`, `"(name) #"`, `"what?"`}
	return map[string][]string{
		"snmp/create_vlan": anyText, "snmp/set_hostname": anyText, "snmp/set_port_description": anyText,
		"snmp/add_snmp_community": {"name"}, // refused after reading
		"nsdp/create_vlan":        anyText, "nsdp/set_hostname": anyText[1:], "nsdp/set_port_description": anyText,

		"cli/create_vlan": {long}, "cli/set_hostname": {long}, "cli/add_syslog_collector": {long},
		"cli/set_port_description": {`""`, `"a\"quote"`, long},

		"gs728tpp/create_vlan": anyText, "gs728tpp/set_hostname": anyText, "gs728tpp/set_port_description": anyText,
		"gs105pe/create_vlan": anyText, "gs305ep/create_vlan": anyText, "gsm7252ps/create_vlan": {`""`},
		"gs110emx/set_hostname":         {`"a\"quote"`, `"a'quote"`, `"(name) #"`, `"what?"`},
		"gs110emx/set_port_description": noQuotes, "gs305ep/set_port_description": noQuotes, "gsm7228ps/set_port_description": noQuotes,
	}
}()

const long = `"xxxxxxxxxxxx"` // the start of the text with 300

func textIsSent(m *model.SwitchModel, backend model.Backend, a wrongArgument) bool {
	from := string(backend)
	switch backend {
	case model.BackendHTTP:
		from = m.Key
	case model.BackendSSH, model.BackendTelnet, model.BackendConsole:
		from = "cli"
	}
	text, isText := strings.CutPrefix(a.what, "text ")
	return isText && slices.Contains(textsSent[from+"/"+a.op], text)
}

// An argument that is refused before anything is sent is an ErrConfig, on every model and
// backend, and matches the error of the protocol too where it always did.
func TestWrongArgumentsAreConfigErrors(t *testing.T) {
	arguments := wrongArguments()
	for _, op := range capabilities.WriteOperations {
		listed := slices.ContainsFunc(arguments, func(a wrongArgument) bool { return a.op == op.Name })
		if _, out := noWrongArgument[op.Name]; listed == out {
			t.Errorf("%s: add it to either wrongArguments or noWrongArgument", op.Name)
		}
	}
	for _, m := range model.Models() {
		backends := m.Backends
		if m.HasCommandLine() {
			backends = append(slices.Clone(backends), model.BackendConsole)
		}
		for _, backend := range backends {
			t.Run(m.Key+"/"+string(backend), func(t *testing.T) {
				t.Parallel()
				refused := map[string]bool{}
				for _, a := range arguments {
					support, err := capabilities.ForKey(m.Key, backend, a.op)
					if err != nil {
						t.Fatal(err)
					}
					if !support.Supported() {
						continue
					}
					c := &counter{}
					sw, err := netgearswitch.New(m, "127.0.0.1", netgearswitch.WithBackend(backend),
						netgearswitch.WithHTTPSPort(1), // closed: UploadCertificateSCP looks at the certificate first
						netgearswitch.WithSNMPClient(countSNMP{c}), netgearswitch.WithSNMPWriteClient(countSNMP{c}),
						netgearswitch.WithNSDPClient(countNSDP{c}), netgearswitch.WithNSDPPassword("p"),
						netgearswitch.WithHTTPClient(countWeb{c}), netgearswitch.WithCLIClient(countCLI{c}))
					if err != nil {
						t.Fatal(err)
					}
					what := fmt.Sprintf("%s over %s: %s with a wrong %s", m.Key, backend, a.op, a.what)
					err = a.call(t.Context(), sw, netgearswitch.Write{Force: true})
					if err == nil {
						t.Errorf("%s: no error", what)
						continue
					}
					if c.sent != 0 {
						if !textIsSent(m, backend, a) {
							t.Errorf("%s: %d requests, then %v", what, c.sent, err)
						}
						continue
					}
					if !errors.Is(err, model.ErrConfig) {
						t.Errorf("%s: %v, want ErrConfig", what, err)
					}
					number := strings.HasPrefix(a.what, "VLAN ") || strings.HasPrefix(a.what, "port ")
					if kind := backendKinds[backend]; number && backend != model.BackendHTTP && !errors.Is(err, kind) {
						t.Errorf("%s: %v, want %v too", what, err, kind)
					}
					refused[a.op] = true
				}
				for _, op := range capabilities.WriteOperations {
					if (backend == model.BackendSNMP || m.Key == "gs728tpp") && op.Name == "set_hostname" {
						continue // any text is sent
					}
					if support, _ := capabilities.ForKey(m.Key, backend, op.Name); support.Supported() && noWrongArgument[op.Name] == "" && !refused[op.Name] {
						t.Errorf("%s over %s: no wrong argument of %s was refused before anything was sent", m.Key, backend, op.Name)
					}
				}
			})
		}
	}
}

// These are refused by exported functions, or by the web page of some models only.
func TestOtherWrongArgumentsAreConfigErrors(t *testing.T) {
	second := func(_ any, err error) error { return err }
	m, err := model.GetModel("gsm7252ps")
	if err != nil {
		t.Fatal(err)
	}
	for what, err := range map[string]error{
		"VLANDestroyTLV":      second(nsdp.VLANDestroyTLV(65536)),
		"PortNameTLV":         second(nsdp.PortNameTLV(256, "x")),
		"PvidTLV port":        second(nsdp.PvidTLV(256, 1)),
		"PvidTLV VLAN":        second(nsdp.PvidTLV(1, 65536)),
		"VlanMembersTLV":      second(nsdp.VlanMembersTLV(65536, nil, nil, 8)),
		"IPv4TLV":             second(nsdp.IPv4TLV(nsdp.TagIPAddress, "here")),
		"IPv4TLV with IPv6":   second(nsdp.IPv4TLV(nsdp.TagIPAddress, "2001:db8::1")),
		"HostnameTLV":         second(nsdp.HostnameTLV("é")),
		"SyslogSeverityLabel": second(model.SyslogSeverityLabel(8)),
		"SyslogSeverityWord":  second(model.SyslogSeverityWord(8)),
	} {
		if !errors.Is(err, model.ErrConfig) {
			t.Errorf("%s: %v, want ErrConfig", what, err)
		}
	}
	c := &counter{}
	sw, err := netgearswitch.New(m, "127.0.0.1", netgearswitch.WithBackend(model.BackendHTTP), netgearswitch.WithHTTPClient(countWeb{c}))
	if err != nil {
		t.Fatal(err)
	}
	if err := sw.CreateVlan(t.Context(), 4094, "x", netgearswitch.Write{}); !errors.Is(err, model.ErrConfig) || !errors.Is(err, model.ErrHTTP) || c.sent != 0 {
		t.Errorf("VLAN 4094 on the web page: %d requests, %v", c.sent, err)
	}
}

// What the switch lacks, has already or refuses is no wrong argument.
func TestRefusalsThatAreNoConfigErrors(t *testing.T) {
	ctx, force := t.Context(), netgearswitch.Write{Force: true}
	for _, key := range []string{"gsm7252ps", "m4300-16x", "gs110emx", "gs728tpp"} {
		m, err := model.GetModel(key)
		if err != nil {
			t.Fatal(err)
		}
		for backend, sw := range newOSClients(t, startVirtualSwitch(t, key), m) {
			check := func(what string, err, kind error) {
				t.Helper()
				if err == nil || errors.Is(err, model.ErrConfig) || !errors.Is(err, kind) {
					t.Errorf("%s over %s, %s: %v, want %v and not ErrConfig", key, backend, what, err, kind)
				}
			}
			if support, _ := capabilities.ForKey(key, backend, "set_pvid"); support.Supported() {
				check("a VLAN that does not exist", sw.SetPVID(ctx, 1, 999, force), backendKinds[backend])
			}
			if key != "gs728tpp" { // its page offers 1000
				if support, _ := capabilities.ForKey(key, backend, "set_port_speed"); support.Supported() {
					check("forced 1000 Mbit/s", sw.SetPortSpeed(ctx, 1, netgearswitch.ForcedPortSpeed(1000, true), force), model.ErrUnsupportedCapability)
				}
			}
			if key == "gsm7252ps" {
				medium := netgearswitch.PoEConfig{Priority: model.Ptr(netgearswitch.PoEPriorityMedium)}
				check("the priority medium", sw.SetPoEConfig(ctx, 2, medium, force), model.ErrUnsupportedCapability)
			}
			if m.HasCommandLine() && (backend == model.BackendSSH || backend == model.BackendTelnet) {
				host := map[model.Backend]string{model.BackendSSH: "192.0.2.77", model.BackendTelnet: "192.0.2.78"}[backend]
				if err := sw.AddSyslogCollector(ctx, host, 514, 6, force); err != nil {
					t.Fatal(err)
				}
				check("a collector that is there", sw.AddSyslogCollector(ctx, host, 514, 6, force), fastpath.ErrCliCommandRejected)
				if key == "gsm7252ps" {
					check("a speed that the switch refuses", sw.SetPortSpeed(ctx, 1, netgearswitch.ForcedPortSpeed(2500, true), force), fastpath.ErrCliCommandRejected)
				}
			}
		}
	}
}

// A wrong port changes nothing on the web pages. One that the model could have and the page
// does not list, such as 27 on the M4300-24X, is refused after reading.
func TestWrongPortsOnTheWebPages(t *testing.T) {
	for _, m := range model.Models() {
		if !m.HasBackend(model.BackendHTTP) {
			continue
		}
		vsw := startVirtualSwitch(t, m.Key)
		sw := newOSClients(t, vsw, m)[model.BackendHTTP]
		settings := func() string {
			vsw.State.LockState()
			defer vsw.State.UnlockState()
			return fmt.Sprint(osSettings(vsw.State))
		}
		before := settings()
		for _, a := range wrongArguments() {
			support, _ := capabilities.ForKey(m.Key, model.BackendHTTP, a.op)
			if !support.Supported() || !strings.HasPrefix(a.what, "port ") || a.op == "add_syslog_collector" {
				continue
			}
			if err := a.call(t.Context(), sw, netgearswitch.Write{Force: true}); !errors.Is(err, model.ErrConfig) {
				t.Errorf("%s: %s with a wrong %s: %v, want ErrConfig", m.Key, a.op, a.what, err)
			}
		}
		if m.Key == "m4300-24x" {
			for what, err := range map[string]error{
				"enabled":     sw.SetPortEnabled(t.Context(), 27, false, netgearswitch.Write{Force: true}),
				"speed":       sw.SetPortSpeed(t.Context(), 27, netgearswitch.AutoPortSpeed(), netgearswitch.Write{Force: true}),
				"VLAN member": sw.SetVlanMembership(t.Context(), 1, 27, netgearswitch.VlanTagged, netgearswitch.Write{Force: true}),
			} {
				if !errors.Is(err, model.ErrConfig) || strings.Contains(err.Error(), "outside 1-") {
					t.Errorf("%s of port 27 of the M4300-24X: %v", what, err)
				}
			}
		}
		if settings() != before {
			t.Errorf("%s: a setting was changed", m.Key)
		}
	}
}
