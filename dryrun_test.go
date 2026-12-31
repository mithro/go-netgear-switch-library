package netgearswitch_test

import (
	"context"
	"errors"
	"fmt"
	"net"
	"slices"
	"strings"
	"testing"

	netgearswitch "github.com/mithro/go-netgear-switch-library"
	"github.com/mithro/go-netgear-switch-library/capabilities"
	"github.com/mithro/go-netgear-switch-library/model"
)

// goodArguments has every write once with arguments that a switch may take. Port 1 is
// protected in the tests.
func goodArguments(certPEM, keyPEM string) []wrongArgument {
	type (
		C = context.Context
		S = netgearswitch.Switch
		W = netgearswitch.Write
	)
	second := func(_ any, err error) error { return err }
	name, position := netgearswitch.NewSNMPCommunityName("example"), 1
	ref := netgearswitch.SNMPCommunityRef{Position: &position}
	settings := netgearswitch.SNMPCommunitySettings{Access: netgearswitch.SNMPReadOnly, AllowFrom: "192.0.2.7"}
	var out []wrongArgument
	add := func(op, what string, call osWrite) { out = append(out, wrongArgument{op, what, call}) }
	for _, port := range []int{1, 2} {
		what := fmt.Sprintf("good port %d", port)
		for _, on := range []bool{false, true} {
			add("set_port_enabled", what, func(c C, s *S, w W) error { return s.SetPortEnabled(c, port, on, w) })
			add("set_poe", what, func(c C, s *S, w W) error { return s.SetPoE(c, port, on, w) })
			add("set_flow_control", what, func(c C, s *S, w W) error { return s.SetFlowControl(c, port, on, w) })
		}
		add("set_poe_config", what, func(c C, s *S, w W) error {
			return s.SetPoEConfig(c, port, netgearswitch.PoEConfig{Priority: model.Ptr(netgearswitch.PoEPriorityHigh)}, w)
		})
		add("cycle_poe", what, func(c C, s *S, w W) error { return s.CyclePoE(c, port, w) })
		add("clear_poe_fault", what, func(c C, s *S, w W) error { return s.ClearPoEFault(c, port, w) })
		add("set_port_description", what, func(c C, s *S, w W) error { return s.SetPortDescription(c, port, "x", w) })
		for _, speed := range []netgearswitch.PortSpeed{netgearswitch.AutoPortSpeed(), netgearswitch.ForcedPortSpeed(100, true), netgearswitch.ForcedPortSpeed(1000, true)} {
			add("set_port_speed", what+" "+speed.String(), func(c C, s *S, w W) error { return s.SetPortSpeed(c, port, speed, w) })
		}
		add("set_pvid", what, func(c C, s *S, w W) error { return s.SetPVID(c, port, 1, w) })
		add("set_vlan_membership", what, func(c C, s *S, w W) error {
			return s.SetVlanMembership(c, 1, port, netgearswitch.VlanTagged, w)
		})
	}
	add("create_vlan", "good", func(c C, s *S, w W) error { return s.CreateVlan(c, 300, "x", w) })
	add("delete_vlan", "good", func(c C, s *S, w W) error { return s.DeleteVlan(c, 300, w) })
	add("set_hostname", "good", func(c C, s *S, w W) error { return s.SetHostname(c, "x", w) })
	add("set_mgmt_ip", "good", func(c C, s *S, w W) error {
		return s.SetMgmtIP(c, "192.0.2.9", "255.255.255.0", "192.0.2.1", w)
	})
	add("set_syslog_enabled", "good", func(c C, s *S, w W) error { return s.SetSyslogEnabled(c, true, w) })
	add("add_syslog_collector", "good", func(c C, s *S, w W) error { return s.AddSyslogCollector(c, "192.0.2.9", 514, 6, w) })
	add("remove_syslog_collector", "good", func(c C, s *S, w W) error { return s.RemoveSyslogCollector(c, "192.0.2.9", w) })
	add("save_config", "good", func(c C, s *S, w W) error { return second(s.SaveConfig(c, w)) })
	for _, service := range []netgearswitch.Service{"http", "ssh", "telnet", "snmp"} {
		add("set_service", "good "+string(service), func(c C, s *S, w W) error { return second(s.SetService(c, service, false, w)) })
	}
	add("generate_ssh_host_key", "good", func(c C, s *S, w W) error { return second(s.GenerateSSHHostKey(c, "rsa", w)) })
	add("delete_ssh_host_key", "good", func(c C, s *S, w W) error { return second(s.DeleteSSHHostKey(c, "rsa", w)) })
	add("generate_https_certificate", "good", func(c C, s *S, w W) error { return second(s.GenerateHTTPSCertificate(c, w)) })
	add("delete_https_certificate", "good", func(c C, s *S, w W) error { return second(s.DeleteHTTPSCertificate(c, w)) })
	add("add_snmp_community", "good", func(c C, s *S, w W) error { return second(s.AddSNMPCommunity(c, name, settings, w)) })
	add("change_snmp_community", "good", func(c C, s *S, w W) error { return second(s.ChangeSNMPCommunity(c, ref, settings, w)) })
	add("remove_snmp_community", "good", func(c C, s *S, w W) error { return second(s.RemoveSNMPCommunity(c, ref, w)) })
	add("upload_certificate", "good", func(c C, s *S, w W) error { return s.UploadCertificate(c, certPEM, keyPEM, w.Force) })
	add("upload_certificate_scp", "good", func(c C, s *S, w W) error {
		return s.UploadCertificateSCP(c, netgearswitch.SCPCertificate{Source: "user@host", Password: "x", RemoteDir: "/x"}, w.Force)
	})
	return out
}

// For every write, model and backend, with good and wrong arguments, with and without
// Force: a dry run gives the error of the change itself, if that came before the first
// request, and else none. It sends nothing and asks for no secret.
func TestDryRunAgreesWithTheChange(t *testing.T) {
	certPEM, keyPEM := newKeyPair(t)
	good := goodArguments(certPEM, keyPEM)
	for _, op := range capabilities.WriteOperations {
		if !slices.ContainsFunc(good, func(a wrongArgument) bool { return a.op == op.Name }) {
			t.Errorf("%s: add it to goodArguments", op.Name)
		}
	}
	arguments := append(good, wrongArguments()...)
	for _, m := range model.Models() {
		backends := append(slices.Clone(m.Backends), "") // "" is the default one, which is not named
		if m.HasCommandLine() {
			backends = append(backends, model.BackendConsole)
		}
		for _, backend := range backends {
			t.Run(m.Key+"/"+string(backend), func(t *testing.T) {
				t.Parallel()
				both := []netgearswitch.SwitchOption{netgearswitch.WithProtectedPorts(1), netgearswitch.WithHTTPSPort(1)}
				if backend != "" {
					both = append(both, netgearswitch.WithBackend(backend))
				}
				if m.HasCommandLine() {
					both = append(both, netgearswitch.WithConsole("tcp://127.0.0.1:1", 0))
				}
				c := &counter{}
				secret := func() (*string, error) {
					t.Error("a dry run asked for a secret")
					return nil, errCounted
				}
				counted, err := netgearswitch.New(m, "127.0.0.1", append(slices.Clone(both),
					netgearswitch.WithSNMPClient(countSNMP{c}), netgearswitch.WithSNMPWriteClient(countSNMP{c}),
					netgearswitch.WithNSDPClient(countNSDP{c}), netgearswitch.WithNSDPPassword("p"),
					netgearswitch.WithHTTPClient(countWeb{c}), netgearswitch.WithCLIClient(carriedCLI{countCLI{c}, backend}))...)
				if err != nil {
					t.Fatal(err)
				}
				port := nobodyConnects(t)
				plain, err := netgearswitch.New(m, "127.0.0.1", append(slices.Clone(both),
					netgearswitch.WithHTTPSPort(port), netgearswitch.WithSSHPort(port), netgearswitch.WithTelnetPort(port),
					netgearswitch.WithSNMPWriteCommunityResolver(secret), netgearswitch.WithNSDPPasswordResolver(secret),
					netgearswitch.WithHTTPPasswordResolver(secret), netgearswitch.WithCLIPasswordResolver(secret))...)
				if err != nil {
					t.Fatal(err)
				}
				refused, passed := 0, 0
				for _, a := range arguments {
					for _, force := range []bool{false, true} {
						w := netgearswitch.Write{Force: force}
						c.sent = 0
						want := a.call(t.Context(), counted, w)
						if want == nil {
							t.Fatalf("%s %s: no error from a switch that never answers", a.op, a.what)
						}
						if c.sent > 0 {
							if strings.HasPrefix(a.what, "port ") || strings.HasPrefix(a.what, "VLAN ") {
								t.Errorf("%s with %s, force %v: the switch was asked", a.op, a.what, force)
							}
							want = nil
							passed++
						} else {
							refused++
						}
						c.sent = 0
						for what, sw := range map[string]*netgearswitch.Switch{"with clients": counted, "without": plain} {
							got := sw.DryRun(t.Context(), func(ctx context.Context, sw *netgearswitch.Switch) error { return a.call(ctx, sw, w) })
							if fmt.Sprint(got) != fmt.Sprint(want) || c.sent != 0 {
								t.Errorf("%s with %s, force %v, %s: %d sent, got\n%v\nwant\n%v", a.op, a.what, force, what, c.sent, got, want)
							}
						}
					}
				}
				if refused < 100 || passed < 20 {
					t.Errorf("%d refused, %d not", refused, passed)
				}
			})
		}
	}
}

// nobodyConnects returns a TCP port, and fails the test if anybody connects to it.
func nobodyConnects(t *testing.T) int {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	connected := make(chan bool)
	go func() {
		conn, err := listener.Accept()
		if err == nil {
			_ = conn.Close()
		}
		connected <- err == nil
	}()
	t.Cleanup(func() {
		_ = listener.Close()
		if <-connected {
			t.Error("a dry run opened a connection")
		}
	})
	return listener.Addr().(*net.TCPAddr).Port
}

// carriedCLI says what it runs over, as a session of this library does.
type carriedCLI struct {
	countCLI
	over model.Backend
}

func (c carriedCLI) CarriedBy() model.Backend { return c.over }

func TestDryRunOfACancelledContext(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	m, err := model.GetModel("gsm7252ps")
	if err != nil {
		t.Fatal(err)
	}
	sw, err := netgearswitch.New(m, "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	if err := sw.DryRun(ctx, func(context.Context, *netgearswitch.Switch) error {
		t.Error("the write ran")
		return nil
	}); !errors.Is(err, context.Canceled) {
		t.Errorf("got %v", err)
	}
}

// ExampleSwitch_DryRun asks whether a VLAN could be created, without a switch.
func ExampleSwitch_DryRun() {
	m, err := netgearswitch.GetModel("gsm7252ps")
	if err != nil {
		panic(err)
	}
	sw, err := netgearswitch.New(m, "192.0.2.10")
	if err != nil {
		panic(err)
	}
	for _, vlan := range []int{300, 5000} {
		fmt.Println(sw.DryRun(context.Background(), func(ctx context.Context, sw *netgearswitch.Switch) error {
			return sw.CreateVlan(ctx, vlan, "cameras", netgearswitch.Write{})
		}))
	}
	// Output:
	// <nil>
	// VLAN id must be 1-4094, got 5000: snmp error
}
