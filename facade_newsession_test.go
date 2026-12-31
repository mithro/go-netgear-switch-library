package netgearswitch_test

import (
	"context"
	"fmt"
	"strings"
	"testing"

	netgearswitch "github.com/mithro/go-netgear-switch-library"
	"github.com/mithro/go-netgear-switch-library/model"
	"github.com/mithro/go-netgear-switch-library/virtual"
)

// The switch carried out every command of a change, and the connection ends on the way out
// of configuration mode, or for a service, which needs no mode, right after the answer. A
// new connection reads what is set now, and nothing is sent again.
func TestChangeIsReadBackOverANewConnection(t *testing.T) {
	t.Parallel()
	ctx, w := context.Background(), netgearswitch.Write{Force: true}
	noSSH := func(sw *netgearswitch.Switch) error {
		_, err := sw.SetService(ctx, netgearswitch.ServiceSSH, false, w)
		return err
	}
	noKey := func(sw *netgearswitch.Switch) error {
		if err := noSSH(sw); err != nil {
			return err
		}
		_, err := sw.DeleteSSHHostKey(ctx, netgearswitch.SSHKeyRSA, w)
		return err
	}
	for name, tc := range map[string]struct {
		before func(*netgearswitch.Switch) error
		change func(*netgearswitch.Switch) error
		word   string // the connection ends after it
		once   string // the command of the change
	}{
		"set_poe_config": {nil, func(sw *netgearswitch.Switch) error {
			return sw.SetPoEConfig(ctx, 3, netgearswitch.PoEConfig{Priority: model.Ptr(model.PoEPriorityHigh)}, w)
		}, "exit", "poe priority "},
		"set_port_speed": {nil, func(sw *netgearswitch.Switch) error {
			return sw.SetPortSpeed(ctx, 3, netgearswitch.ForcedPortSpeed(100, true), w)
		}, "exit", "speed 100"},
		"set_port_description": {nil, func(sw *netgearswitch.Switch) error {
			return sw.SetPortDescription(ctx, 3, "new-text", w)
		}, "exit", "new-text"},
		"set_hostname": {nil, func(sw *netgearswitch.Switch) error {
			return sw.SetHostname(ctx, "new-name", w)
		}, "exit", "new-name"},
		"set_service": {nil, func(sw *netgearswitch.Switch) error {
			_, err := sw.SetService(ctx, netgearswitch.ServiceSSH, false, w)
			return err
		}, "no ip ssh server enable", "no ip ssh server enable"},
		"generate_ssh_host_key": {noKey, func(sw *netgearswitch.Switch) error {
			_, err := sw.GenerateSSHHostKey(ctx, netgearswitch.SSHKeyRSA, w)
			return err
		}, "exit", "crypto key generate rsa"},
		"delete_ssh_host_key": {noSSH, func(sw *netgearswitch.Switch) error {
			_, err := sw.DeleteSSHHostKey(ctx, netgearswitch.SSHKeyRSA, w)
			return err
		}, "exit", "no crypto key generate rsa"},
		"generate_https_certificate": {nil, func(sw *netgearswitch.Switch) error {
			_, err := sw.GenerateHTTPSCertificate(ctx, w)
			return err
		}, "exit", "crypto certificate generate"},
		"delete_https_certificate": {func(sw *netgearswitch.Switch) error {
			_, err := sw.GenerateHTTPSCertificate(ctx, w)
			return err
		}, func(sw *netgearswitch.Switch) error {
			_, err := sw.DeleteHTTPSCertificate(ctx, w)
			return err
		}, "exit", "no crypto certificate generate"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			vsw, direct := cliAccess(t, "gsm7252ps", netgearswitch.BackendTelnet)
			vsw.State.LockState()
			for _, name := range []string{"http", "https", "ssh", "telnet"} {
				vsw.State.Services[name] = virtual.ServiceSim{Enabled: true, Present: map[bool]string{true: "Both"}[name == "ssh"]}
			}
			vsw.State.UnlockState()
			if tc.before != nil {
				if err := tc.before(direct); err != nil {
					t.Fatal(err)
				}
			}
			port, typed := cutter(t, fmt.Sprintf("%s:%d", vsw.Host, vsw.TelnetPort), tc.word, true, tc.word != "exit")
			sw, err := netgearswitch.New(mustModel(t, "gsm7252ps"), "127.0.0.1", netgearswitch.WithCLIPassword(cliAccessPassword),
				netgearswitch.WithBackend(netgearswitch.BackendTelnet), netgearswitch.WithTelnetPort(port))
			if err != nil {
				t.Fatal(err)
			}
			if err := tc.change(sw); err != nil {
				t.Error(err)
			}
			_ = sw.Close()
			all := typed()
			if n := strings.Count(all, tc.once); n != 1 {
				t.Errorf("%q was sent %d times in %q", tc.once, n, all)
			}
			if !strings.Contains(all[strings.Index(all, tc.word):], "show ") {
				t.Errorf("nothing was read after the connection ended: %q", all)
			}
		})
	}
}

// But not after a change of the management address: another device could have the old one.
func TestNoNewConnectionAfterANewAddress(t *testing.T) {
	t.Parallel()
	vsw, _ := cliAccess(t, "m4300-24x", netgearswitch.BackendTelnet)
	port, typed := cutter(t, fmt.Sprintf("%s:%d", vsw.Host, vsw.TelnetPort), "exit", true, false)
	sw, err := netgearswitch.New(mustModel(t, "m4300-24x"), "127.0.0.1", netgearswitch.WithCLIPassword(cliAccessPassword),
		netgearswitch.WithBackend(netgearswitch.BackendTelnet), netgearswitch.WithTelnetPort(port))
	if err != nil {
		t.Fatal(err)
	}
	err = sw.SetMgmtIP(context.Background(), "192.0.2.9", "255.255.255.0", "192.0.2.1", netgearswitch.Write{Force: true})
	if all := typed(); err == nil || strings.Count(all, "admin") != 1 || !strings.Contains(all, "exit") {
		t.Errorf("%v, with %q", err, all)
	}
	_ = sw.Close()
}
