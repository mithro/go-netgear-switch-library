package netgearswitch_test

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	netgearswitch "github.com/mithro/go-netgear-switch-library"
	"github.com/mithro/go-netgear-switch-library/capabilities"
	"github.com/mithro/go-netgear-switch-library/model"
)

// goodArguments has every write once with arguments that a switch may take. Port 1 is
// protected in the tests.
func second(_ any, err error) error { return err }

func goodArguments(certPEM, keyPEM, hostKeyPEM string) []wrongArgument {
	type (
		C = context.Context
		S = netgearswitch.Switch
		W = netgearswitch.Write
	)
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
	for _, on := range []bool{true, false} {
		add("set_ipv6_enabled", fmt.Sprintf("good %v", on), func(c C, s *S, w W) error { return second(s.SetIPv6Enabled(c, on, w)) })
	}
	add("set_ipv6_address", "good", func(c C, s *S, w W) error { return second(s.SetIPv6Address(c, "2001:db8::7", 64, w)) })
	add("delete_ipv6_address", "good", func(c C, s *S, w W) error { return second(s.DeleteIPv6Address(c, "2001:db8::7", 64, w)) })
	add("set_ipv6_gateway", "good", func(c C, s *S, w W) error { return second(s.SetIPv6Gateway(c, "fe80::1", w)) })
	add("delete_ipv6_gateway", "good", func(c C, s *S, w W) error { return second(s.DeleteIPv6Gateway(c, w)) })
	add("upload_certificate", "good", func(c C, s *S, w W) error { return s.UploadCertificate(c, certPEM, keyPEM, w.Force) })
	add("upload_certificate_scp", "good", func(c C, s *S, w W) error {
		return s.UploadCertificateSCP(c, netgearswitch.SCPCertificate{Source: "user@host", Password: "x", RemoteDir: "/x"}, w.Force)
	})
	add("upload_ssh_host_key_scp", "good", func(c C, s *S, w W) error {
		return second(s.UploadSSHHostKeySCP(c, netgearswitch.SCPHostKey{Source: "user@host", Password: "x", File: "/k", KeyPEM: hostKeyPEM}, w))
	})
	return out
}

// For every write, model and backend, with good and wrong arguments, with and without
// Force: a dry run gives the error of the change itself, if that came before the first
// request, and else none. It sends nothing and asks for no secret.
func TestDryRunAgreesWithTheChange(t *testing.T) {
	certPEM, keyPEM := newKeyPair(t)
	hostKeyPEM, _ := makeHostKey(2048) // in another form than keyPEM
	good := goodArguments(certPEM, keyPEM, hostKeyPEM)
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
		once := false
		for {
			conn, err := listener.Accept()
			if err != nil {
				connected <- once
				return
			}
			once = true
			_ = conn.Close()
		}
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

// Inside a dry run no method of a Switch reaches the network or a secret, whatever it is for.
// The methods are found by reflection, so a new one is tried too. If it takes a context it has
// to come to the point where it needs the switch, on some model, or the test shows nothing.
func TestNoMethodConnectsInADryRun(t *testing.T) {
	certPEM, keyPEM := newKeyPair(t)
	hostKeyPEM, _ := makeHostKey(2048)
	position, directory := 1, filepath.Join(t.TempDir(), "recording")
	// Arguments by type, and for a method whose words have to mean something by name.
	byType := map[reflect.Type]any{}
	for _, v := range []any{
		2, true, "x", netgearswitch.Write{Force: true}, netgearswitch.AutoPortSpeed(), netgearswitch.VlanTagged, netgearswitch.Service("ssh"), netgearswitch.SSHKeyType("rsa"),
		netgearswitch.PoEConfig{Priority: model.Ptr(netgearswitch.PoEPriorityHigh)}, netgearswitch.NewSNMPCommunityName("example"), netgearswitch.SNMPCommunityRef{Position: &position},
		netgearswitch.SNMPCommunitySettings{Access: netgearswitch.SNMPReadOnly, AllowFrom: "192.0.2.7"},
		netgearswitch.SCPCertificate{Source: "user@host", Password: "x", RemoteDir: "/x"},
		netgearswitch.SCPHostKey{Source: "user@host", Password: "x", File: "/k", KeyPEM: hostKeyPEM}, netgearswitch.RecordOptions{}, model.BackendSNMP,
	} {
		byType[reflect.TypeOf(v)] = v
	}
	byName := map[string][]any{
		"SetMgmtIP":             {"192.0.2.9", "255.255.255.0", "192.0.2.1", netgearswitch.Write{Force: true}},
		"AddSyslogCollector":    {"192.0.2.9", 514, 6, netgearswitch.Write{}},
		"SetIPv6Address":        {"2001:db8::7", 64, netgearswitch.Write{}},
		"DeleteIPv6Address":     {"2001:db8::7", 64, netgearswitch.Write{}},
		"SetIPv6Gateway":        {"fe80::1", netgearswitch.Write{}},
		"RemoveSyslogCollector": {"192.0.2.9", netgearswitch.Write{}},
		"UploadCertificate":     {certPEM, keyPEM, true},
		"Record":                {directory, netgearswitch.RecordOptions{}},
		"DryRun":                {func(ctx context.Context, sw *netgearswitch.Switch) error { _, err := sw.GetSSHHostKey(ctx); return err }},
	}
	methods, isContext := reflect.TypeFor[*netgearswitch.Switch](), reflect.TypeFor[context.Context]()
	stopped := map[string]bool{}
	for _, m := range model.Models() {
		for _, backend := range append(slices.Clone(m.Backends), "") {
			port := nobodyConnects(t)
			packets, err := net.ListenPacket("udp", fmt.Sprintf("127.0.0.1:%d", port)) // SNMP
			for range 20 {
				if err == nil {
					break
				}
				port = nobodyConnects(t) // another program has that port for UDP
				packets, err = net.ListenPacket("udp", fmt.Sprintf("127.0.0.1:%d", port))
			}
			if err != nil {
				t.Fatal(err)
			}
			secret := func() (*string, error) {
				t.Error("a dry run asked for a secret")
				return nil, errCounted
			}
			options := []netgearswitch.SwitchOption{
				netgearswitch.WithHTTPSPort(port), netgearswitch.WithSSHPort(port), netgearswitch.WithTelnetPort(port), netgearswitch.WithSNMPCommunity("public"),
				netgearswitch.WithSNMPWriteCommunityResolver(secret), netgearswitch.WithNSDPPasswordResolver(secret),
				netgearswitch.WithHTTPPasswordResolver(secret), netgearswitch.WithCLIPasswordResolver(secret),
			}
			if backend != "" {
				options = append(options, netgearswitch.WithBackend(backend))
			}
			sw, err := netgearswitch.New(m, fmt.Sprintf("127.0.0.1:%d", port), options...)
			if err != nil {
				t.Fatal(err)
			}
			for i := range methods.NumMethod() {
				method := methods.Method(i)
				takesContext := method.Type.NumIn() > 1 && method.Type.In(1) == isContext
				var failed error
				refusal := sw.DryRun(t.Context(), func(ctx context.Context, sw *netgearswitch.Switch) error {
					in := []reflect.Value{reflect.ValueOf(sw)}
					if takesContext {
						in = append(in, reflect.ValueOf(ctx))
					}
					last := method.Type.NumIn()
					if method.Type.IsVariadic() {
						last--
					}
					for j, first := len(in), len(in); j < last; j++ {
						value, ok := byType[method.Type.In(j)]
						if named := byName[method.Name]; named != nil {
							value, ok = named[j-first], true
						}
						if !ok {
							t.Fatalf("%s: say what to give it for a %v", method.Name, method.Type.In(j))
						}
						in = append(in, reflect.ValueOf(value))
					}
					for _, out := range method.Func.Call(in) {
						if err, ok := out.Interface().(error); ok {
							failed = err
						}
					}
					return failed
				})
				if failed != nil && refusal == nil {
					stopped[method.Name] = true
				}
			}
			_ = packets.SetReadDeadline(time.Now().Add(time.Millisecond))
			if n, _, err := packets.ReadFrom(make([]byte, 1500)); err == nil {
				t.Errorf("%s over %q: a dry run sent %d bytes", m.Key, backend, n)
			}
			_ = packets.Close()
		}
	}
	for i := range methods.NumMethod() {
		method := methods.Method(i)
		if method.Type.NumIn() > 1 && method.Type.In(1) == isContext && method.Name != "DryRun" && !stopped[method.Name] {
			t.Errorf("%s never came to the point where it needs the switch: give it better arguments", method.Name)
		}
	}
	if _, err := os.Lstat(directory); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("a dry run made the directory of a recording: %v", err)
	}
}
