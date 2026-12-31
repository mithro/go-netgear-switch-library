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
	add("upload_certificate", "text", func(c C, s *S, _ W) error { return s.UploadCertificate(c, "x", "x", true) })
	add("upload_certificate_scp", "source", func(c C, s *S, _ W) error {
		return s.UploadCertificateSCP(c, netgearswitch.SCPCertificate{Source: "user@two words", Password: "x", RemoteDir: "/x"}, true)
	})
	return out
}

// noWrongArgument are the writes that wrongArguments leaves out.
var noWrongArgument = map[string]string{
	"save_config":             "has no argument",
	"set_syslog_enabled":      "takes true or false",
	"remove_syslog_collector": "looks for the host in the switch's list",
}

// An argument that is refused before anything is sent is an ErrConfig, on every model and
// backend, and matches the error of the protocol too where it always did.
func TestWrongArgumentsAreConfigErrors(t *testing.T) {
	kinds := map[model.Backend]error{
		model.BackendSNMP: model.ErrSNMP, model.BackendNSDP: model.ErrNSDP,
		model.BackendSSH: fastpath.ErrCliCommandRejected, model.BackendTelnet: fastpath.ErrCliCommandRejected, model.BackendConsole: fastpath.ErrCliCommandRejected,
	}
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
						// Texts that this backend takes, and ports on the web pages, which list them.
						if !strings.HasPrefix(a.what, "text ") && (backend != model.BackendHTTP || !strings.HasPrefix(a.what, "port ")) {
							t.Errorf("%s: %d requests, then %v", what, c.sent, err)
						}
						continue
					}
					if !errors.Is(err, model.ErrConfig) {
						t.Errorf("%s: %v, want ErrConfig", what, err)
					}
					number := strings.HasPrefix(a.what, "VLAN ") || strings.HasPrefix(a.what, "port ")
					if kind := kinds[backend]; number && kind != nil && !errors.Is(err, kind) {
						t.Errorf("%s: %v, want %v too", what, err, kind)
					}
					refused[a.op] = true
				}
				for _, op := range capabilities.WriteOperations {
					if backend == model.BackendSNMP && op.Name == "set_hostname" {
						continue // any text is sent
					}
					if support, _ := capabilities.ForKey(m.Key, backend, op.Name); support.Supported() && noWrongArgument[op.Name] == "" &&
						!refused[op.Name] && backend != model.BackendHTTP {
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
	cli, err := netgearswitch.New(m, "127.0.0.1", netgearswitch.WithBackend(model.BackendSSH), netgearswitch.WithCLIClient(countCLI{&counter{}}))
	if err != nil {
		t.Fatal(err)
	}
	for what, err := range map[string]error{
		"forced 1000 Mbit/s":  cli.SetPortSpeed(t.Context(), 1, netgearswitch.ForcedPortSpeed(1000, true), netgearswitch.Write{}),
		"VLANDestroyTLV":      second(nsdp.VLANDestroyTLV(65536)),
		"PortNameTLV":         second(nsdp.PortNameTLV(256, "x")),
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

// The web pages list the ports, so a wrong one is refused only after reading.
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
		if settings() != before {
			t.Errorf("%s: a setting was changed", m.Key)
		}
	}
}
