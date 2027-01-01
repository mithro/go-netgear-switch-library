package netgearswitch_test

import (
	"errors"
	"net"
	"slices"
	"strconv"
	"strings"
	"testing"

	netgearswitch "github.com/mithro/go-netgear-switch-library"
	"github.com/mithro/go-netgear-switch-library/fastpath"
	"github.com/mithro/go-netgear-switch-library/model"
	"github.com/mithro/go-netgear-switch-library/virtual"
	"net/netip"
)

// Where the IPv6 settings cannot be read, the refusal says why, before anything asks for
// a password. TestOneStateBehindAllProtocols has the rest.
func TestFacadeIPv6Refusals(t *testing.T) {
	served := map[string]string{"gsm7252ps": "ssh telnet", "m4300-24x": "ssh telnet", "m4300-16x": "ssh telnet", "gsm7228ps": "telnet", "gs728tpp": "http"}
	for _, m := range model.Models() {
		for _, backend := range m.Backends {
			if slices.Contains(strings.Fields(served[m.Key]), string(backend)) {
				continue
			}
			sw, err := netgearswitch.New(mustModel(t, m.Key), "192.0.2.1") // without a password
			if err != nil {
				t.Fatal(err)
			}
			want := "nobody has recorded"
			switch {
			case backend == model.BackendNSDP:
				want = "no NSDP tag for IPv6"
			case !m.HasBackend(model.BackendSNMP):
				want = "knows no web page"
			}
			if _, err := sw.GetIPv6Config(t.Context(), netgearswitch.WithReadBackend(backend)); !errors.Is(err, netgearswitch.ErrUnsupportedCapability) || !strings.Contains(err.Error(), want) {
				t.Errorf("%s over %s: %v, want a refusal with %q", m.Key, backend, err, want)
			}
		}
	}
}

// So is a refused change, with what would have to be recorded. If no backend was named, the
// error of what another backend serves names that one.
func TestFacadeIPv6ChangeRefusals(t *testing.T) {
	type change struct {
		name string
		call func(*netgearswitch.Switch, netgearswitch.Write) error
	}
	changes := []change{
		{"set_ipv6_enabled", func(sw *netgearswitch.Switch, w netgearswitch.Write) error {
			return second(sw.SetIPv6Enabled(t.Context(), true, w))
		}},
		{"set_ipv6_address", func(sw *netgearswitch.Switch, w netgearswitch.Write) error {
			return second(sw.SetIPv6Address(t.Context(), "2001:db8::7", 64, w))
		}},
		{"delete_ipv6_address", func(sw *netgearswitch.Switch, w netgearswitch.Write) error {
			return second(sw.DeleteIPv6Address(t.Context(), "2001:db8::7", 64, w))
		}},
		{"set_ipv6_gateway", func(sw *netgearswitch.Switch, w netgearswitch.Write) error {
			return second(sw.SetIPv6Gateway(t.Context(), "fe80::1", w))
		}},
		{"delete_ipv6_gateway", func(sw *netgearswitch.Switch, w netgearswitch.Write) error {
			return second(sw.DeleteIPv6Gateway(t.Context(), w))
		}},
	}
	served := map[string]string{"gsm7252ps": "ssh telnet", "gs728tpp": "http"}
	for _, m := range model.Models() {
		for _, backend := range m.Backends {
			for _, c := range changes {
				if slices.Contains(strings.Fields(served[m.Key]), string(backend)) && (m.Key != "gs728tpp" || c.name != "set_ipv6_enabled") {
					continue
				}
				sw, err := netgearswitch.New(mustModel(t, m.Key), "192.0.2.1") // without a password
				if err != nil {
					t.Fatal(err)
				}
				err = c.call(sw, netgearswitch.Write{Force: true, Backend: &backend})
				want := ""
				switch {
				case strings.HasPrefix(m.Key, "m4300"):
					want = "deletes the one that was there"
				case m.Key == "gsm7228ps", m.Key == "gs728tpp" && c.name == "set_ipv6_enabled":
					want = "To add this, record"
				}
				if !errors.Is(err, netgearswitch.ErrUnsupportedCapability) || !strings.Contains(err.Error(), want) {
					t.Errorf("%s of %s over %s: %v, want %q", c.name, m.Key, backend, err, want)
				}
			}
		}
	}
	read := change{"get_ipv6_config", func(sw *netgearswitch.Switch, _ netgearswitch.Write) error {
		return second(sw.GetIPv6Config(t.Context()))
	}}
	for key, want := range map[string]string{"gsm7252ps": "(ssh, telnet)", "gs728tpp": "(http)"} {
		for _, c := range append(changes[1:], read) {
			sw, err := netgearswitch.New(mustModel(t, key), "192.0.2.1")
			if err != nil {
				t.Fatal(err)
			}
			if err := c.call(sw, netgearswitch.Write{}); !errors.Is(err, netgearswitch.ErrUnsupportedCapability) || !strings.Contains(err.Error(), want) {
				t.Errorf("%s of %s over the default: %v, want %q", c.name, key, err, want)
			}
		}
	}
}

// Over a tunnel, or to a fake switch on this computer, nobody can say what the
// connection needs, so a warning says that.
func TestFacadeIPv6ChangeWarns(t *testing.T) {
	for key, backends := range map[string][]netgearswitch.Backend{"gsm7252ps": {netgearswitch.BackendSSH, netgearswitch.BackendTelnet}, "gs728tpp": {netgearswitch.BackendHTTP}} {
		for _, backend := range backends {
			vsw := startVirtualSwitch(t, key)
			m := mustModel(t, key)
			var sw *netgearswitch.Switch
			var err error
			if backend == netgearswitch.BackendHTTP {
				sw, err = netgearswitch.New(m, net.JoinHostPort(vsw.Host, strconv.Itoa(vsw.HTTPPort)), netgearswitch.WithHTTPPassword("password"))
			} else {
				sw, err = netgearswitch.New(m, vsw.Host, netgearswitch.WithSSHPort(vsw.SSHPort), netgearswitch.WithTelnetPort(vsw.TelnetPort),
					netgearswitch.WithCLIUsername("admin"), netgearswitch.WithCLIPassword("password"))
			}
			if err != nil {
				t.Fatal(err)
			}
			w := netgearswitch.Write{Backend: &backend}
			for _, call := range []func() (netgearswitch.IPv6ChangeResult, error){
				func() (netgearswitch.IPv6ChangeResult, error) {
					return sw.SetIPv6Address(t.Context(), "2001:db8::7", 64, w)
				},
				func() (netgearswitch.IPv6ChangeResult, error) {
					return sw.DeleteIPv6Address(t.Context(), "2001:db8::7", 64, w)
				},
			} {
				r, err := call()
				text := strings.Join(r.Warnings, " ")
				if err != nil || !r.Changed || !strings.Contains(text, "this connection goes to 127.0.0.1") && len(r.After.Addresses) < len(r.Before.Addresses) || !strings.Contains(text, "restart") {
					t.Errorf("%s over %s: %+v, %v", key, backend, r, err)
				}
			}
			if err := sw.Close(); err != nil {
				t.Error(err)
			}
		}
	}
}

// overIPv6 is a session that says it goes to 2001:db8::7 from another network.
type overIPv6 struct{ fastpath.Session }

func (overIPv6) ConnectedTo() (local, remote netip.Addr) {
	return netip.MustParseAddr("2001:db8:5::1"), netip.MustParseAddr("2001:db8::7")
}

// What needs Force is the same for each call, and only what the connection itself needs.
func TestFacadeIPv6ChangeForce(t *testing.T) {
	for name, call := range map[string]func(*netgearswitch.Switch, netgearswitch.Write) (netgearswitch.IPv6ChangeResult, error){
		"off": func(sw *netgearswitch.Switch, w netgearswitch.Write) (netgearswitch.IPv6ChangeResult, error) {
			return sw.SetIPv6Enabled(t.Context(), false, w)
		},
		"address": func(sw *netgearswitch.Switch, w netgearswitch.Write) (netgearswitch.IPv6ChangeResult, error) {
			return sw.DeleteIPv6Address(t.Context(), "2001:db8::7", 64, w)
		},
		"gateway": func(sw *netgearswitch.Switch, w netgearswitch.Write) (netgearswitch.IPv6ChangeResult, error) {
			return sw.SetIPv6Gateway(t.Context(), "fe80::9", w)
		},
		"none": func(sw *netgearswitch.Switch, w netgearswitch.Write) (netgearswitch.IPv6ChangeResult, error) {
			return sw.DeleteIPv6Gateway(t.Context(), w)
		},
	} {
		vsw := startVirtualSwitch(t, "gsm7252ps")
		vsw.State.LockState()
		vsw.State.MgmtIPv6.Gateway, vsw.State.MgmtIPv6.Gateways = "fe80::1", nil
		vsw.State.MgmtIPv6.Addresses = append(vsw.State.MgmtIPv6.Addresses, virtual.IPv6AddressSim{Address: "2001:db8::7", PrefixLen: 64, Configured: true})
		vsw.State.UnlockState()
		session, err := vsw.CliSession()
		if err != nil {
			t.Fatal(err)
		}
		sw, err := netgearswitch.New(mustModel(t, "gsm7252ps"), vsw.Host, netgearswitch.WithCLIClient(overIPv6{session}), netgearswitch.WithBackend(netgearswitch.BackendSSH))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := call(sw, netgearswitch.Write{}); !errors.Is(err, netgearswitch.ErrLockOut) {
			t.Errorf("%s without Force: %v", name, err)
		}
		if r, err := call(sw, netgearswitch.Write{Force: true}); err != nil || !r.Changed {
			t.Errorf("%s with Force: %+v, %v", name, r, err)
		}
	}
}

// If no backend was named, the refusal names those that do it, and no other.
func TestFacadeIPv6RefusalNamesWhatWorks(t *testing.T) {
	for key, want := range map[string]string{"gsm7252ps": "(ssh, telnet)", "m4300-24x": "(ssh, telnet)", "m4300-16x": "(ssh, telnet)", "gsm7228ps": "(telnet)", "gs728tpp": "(http)", "gs110emx": ""} {
		sw, err := netgearswitch.New(mustModel(t, key), "192.0.2.1")
		if err != nil {
			t.Fatal(err)
		}
		_, err = sw.GetIPv6Config(t.Context())
		if !errors.Is(err, netgearswitch.ErrUnsupportedCapability) || strings.Contains(err.Error(), "request another backend") != (want != "") || !strings.HasSuffix(err.Error(), want) {
			t.Errorf("%s: %v, want %q", key, err, want)
		}
	}
}
