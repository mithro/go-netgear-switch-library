package main

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"bytes"
	"errors"
	netgearswitch "github.com/mithro/go-netgear-switch-library"
	"github.com/mithro/go-netgear-switch-library/cmd/internal/fmtx"
	"github.com/mithro/go-netgear-switch-library/cmd/internal/resolve"
	"github.com/mithro/go-netgear-switch-library/cmd/internal/safety"
	"github.com/mithro/go-netgear-switch-library/fastpath"
	"github.com/mithro/go-netgear-switch-library/virtual"
	"net/netip"

	"path/filepath"
)

func TestHostKeyCommands(t *testing.T) {
	vsw := startVirtualSwitch(t, "m4300-24x")
	set := func(ssh virtual.ServiceSim) {
		vsw.State.LockState()
		defer vsw.State.UnlockState()
		vsw.State.Services["ssh"] = ssh
	}
	keys := func() string {
		vsw.State.LockState()
		defer vsw.State.UnlockState()
		return vsw.State.Services["ssh"].Present
	}
	run := func(stdin string, args ...string) (int, string, string) {
		return runCLI(args, stdin, func(resolve.Params) (*netgearswitch.Switch, error) {
			return cliBackedSwitch(t, vsw, "m4300-24x"), nil
		})
	}

	if code, out, _ := run("", "ssh-host-key-status"); code != 0 || out != "SSH: on\nhost keys: rsa, dsa\nbeing generated: none\n" {
		t.Errorf("status: exit %d, %q", code, out)
	}
	if code, _, errOut := run("", "delete-ssh-host-key", "rsa", "--yes", "--force"); code != 1 || !strings.Contains(errOut, "SSH is on") {
		t.Errorf("SSH on: exit %d, %q", code, errOut)
	}
	set(virtual.ServiceSim{Present: "RSA"})
	// The session of run counts as SSH, which cannot do this.
	telnet := []string{"--host", vsw.Host, "--model", "m4300-24x", "--backend", "telnet"}
	if code, out, errOut := runCLI(append(telnet, "delete-ssh-host-key", "rsa", "--dry-run"), "", atSwitch(vsw)); code != 0 || !strings.HasPrefix(out, "DRY-RUN: would delete the SSH host key of type rsa on ") || keys() != "RSA" {
		t.Errorf("dry run: exit %d, %q, %q", code, out, errOut)
	}
	code, _, errOut := run("n\n", "delete-ssh-host-key", "rsa", "--force")
	if code != 1 || !strings.Contains(errOut, "cannot be brought back") || keys() != "RSA" {
		t.Errorf("declined: exit %d, %q", code, errOut)
	}
	if code, _, errOut := run("y\n", "delete-ssh-host-key", "rsa"); code != 4 || !strings.Contains(errOut, "could lock you out") || keys() != "RSA" {
		t.Errorf("without force: exit %d, %q", code, errOut)
	}
	code, out, _ := run("", "delete-ssh-host-key", "rsa", "--yes", "--force")
	if code != 0 || !strings.HasPrefix(out, "ok: the switch now has these host keys: none\nwarning: SSH is off, so keep telnet on\n") || keys() != "None" {
		t.Errorf("delete: exit %d, %q", code, out)
	}
	if code, out, _ := run("", "delete-ssh-host-key", "rsa", "--yes"); code != 0 || out != "ok: there was no such host key; nothing was sent. The switch has these: none\n" {
		t.Errorf("again: exit %d, %q", code, out)
	}
	code, _, errOut = run("n\n", "generate-ssh-host-key", "rsa")
	if code != 1 || !strings.Contains(errOut, "12.0.19.24") || keys() != "None" {
		t.Errorf("declined: exit %d, %q", code, errOut)
	}
	code, out, errOut = run("", "generate-ssh-host-key", "rsa", "--yes", "--json")
	var got netgearswitch.SSHHostKeyResult
	if err := json.Unmarshal([]byte(out), &got); err != nil || code != 0 || !got.Changed || len(got.After.Present) != 1 || len(got.Warnings) == 0 || keys() != "RSA" {
		t.Errorf("generate: exit %d, %v, %q, %q", code, err, out, errOut)
	}
	if code, _, errOut := run("", "generate-ssh-host-key", "ecdsa", "--yes"); code != 2 || !strings.Contains(errOut, "must be rsa or dsa") {
		t.Errorf("ecdsa: exit %d, %q", code, errOut)
	}
}

// Before the write, also with --yes, there is one warning about telnet: that about a pin
// or, without a pin, another.
func TestOneWarningAboutTelnet(t *testing.T) {
	vsw := startVirtualSwitch(t, "m4300-24x")
	for want, pin := range map[string][]string{"warning: telnet sends the password unencrypted\n": nil, "is pinned for this switch": {"SHA256:" + strings.Repeat("A", 43)}} {
		vsw.State.LockState()
		vsw.State.Services["ssh"] = virtual.ServiceSim{Present: "RSA"}
		vsw.State.UnlockState()
		code, out, errOut := runCLI([]string{"delete-ssh-host-key", "rsa", "--yes", "--force"}, "", func(resolve.Params) (*netgearswitch.Switch, error) {
			m, err := netgearswitch.GetModel("m4300-24x")
			if err != nil {
				return nil, err
			}
			options := []netgearswitch.SwitchOption{
				netgearswitch.WithTelnetPort(vsw.TelnetPort), netgearswitch.WithBackend(netgearswitch.BackendTelnet),
				netgearswitch.WithCLIUsername("admin"), netgearswitch.WithCLIPassword("password"),
			}
			if pin != nil {
				options = append(options, netgearswitch.WithSSHHostKey(pin...))
			}
			return netgearswitch.New(m, vsw.Host, options...)
		})
		if code != 0 || strings.Count(out+errOut, "encrypted") != 1 || !strings.Contains(errOut, want) {
			t.Errorf("exit %d, %q, %q, want once %q", code, out, errOut, want)
		}
	}
}

func TestEmptyKeysLineIsNotKnown(t *testing.T) {
	text := fmtx.HostKeyStatusText(netgearswitch.SSHHostKeyStatus{})
	if !strings.Contains(text, "host keys: not known") || !strings.Contains(text, "being generated: the switch does not say") {
		t.Errorf("%q", text)
	}
}

func TestInterruptedHostKeyCommandSaysWhetherAnythingWasSent(t *testing.T) {
	for changed, want := range map[bool]string{true: "had been made", false: "nothing was sent"} {
		if got := interruptedHostKey(netgearswitch.SSHHostKeyResult{Changed: changed}).Error(); !strings.Contains(got, want) {
			t.Errorf("changed %v: %q", changed, got)
		}
	}
}

func TestIP6(t *testing.T) {
	vsw := startVirtualSwitch(t, "m4300-24x")
	at := func(resolve.Params) (*netgearswitch.Switch, error) { return cliBackedSwitch(t, vsw, "m4300-24x"), nil }
	if code, out, errOut := runCLI([]string{"ip6"}, "", at); code != 0 || out != "ipv6:       off\ninterface:  -\ndhcpv6:     -\nautoconfig: -\naddress:    none\ngateway:    none\n" {
		t.Errorf("ip6: exit %d, %q, %q", code, out, errOut)
	}
	var got netgearswitch.IPv6Config
	code, out, _ := runCLI([]string{"ip6", "--json"}, "", at)
	if err := json.Unmarshal([]byte(out), &got); err != nil || code != 0 || got.Enabled == nil || *got.Enabled || !strings.Contains(out, `"addresses": []`) {
		t.Errorf("ip6 --json: exit %d, %q, %v", code, out, err)
	}
}

func TestIP6Changes(t *testing.T) {
	vsw := startVirtualSwitch(t, "gsm7252ps")
	at := func(resolve.Params) (*netgearswitch.Switch, error) { return cliBackedSwitch(t, vsw, "gsm7252ps"), nil }
	state := func() string {
		vsw.State.LockState()
		defer vsw.State.UnlockState()
		out := fmt.Sprintf("%t %s", vsw.State.MgmtIPv6.Enabled, vsw.State.MgmtIPv6.Gateway)
		for _, a := range vsw.State.MgmtIPv6.Addresses {
			if a.Configured {
				out += fmt.Sprintf(" %s/%d", a.Address, a.PrefixLen)
			}
		}
		return out
	}
	for _, tc := range []struct{ line, want, says string }{
		{"ip6 add 2001:DB8::2/64", "true  2001:db8::2/64", "address:    2001:db8::2/64"},
		{"ip6 add 2001:db8::2/64", "true  2001:db8::2/64", "nothing was sent"},
		{"ip6 gateway fe80::1", "true fe80::1 2001:db8::2/64", "not saved"},
		{"ip6 del-gateway", "true  2001:db8::2/64", "warning: which address of the switch"},
		{"ip6 del 2001:db8::2/64", "true ", "ok: remove the IPv6 address 2001:db8::2/64\n"},
		{"ip6 set off", "false ", "ipv6:       off"},
		{"ip6 set on", "true ", "ipv6:       on"},
	} {
		if code, out, errOut := runCLI(append(strings.Fields(tc.line), "-y"), "", at); code != 0 || !strings.Contains(out, tc.says) || state() != tc.want {
			t.Errorf("%s: exit %d, %q, %q, the switch has %q", tc.line, code, out, errOut, state())
		}
	}
	if code, out, _ := runCLI(strings.Fields("ip6 set off"), "n\n", at); code == 0 || state() != "true " {
		t.Errorf("not agreed to: exit %d, %q, %q", code, out, state())
	}
	var got netgearswitch.IPv6ChangeResult
	code, out, _ := runCLI(strings.Fields("ip6 add 2001:db8::3/64 -y --json"), "", at)
	if err := json.Unmarshal([]byte(out), &got); err != nil || code != 0 || !got.Changed || len(got.Warnings) == 0 {
		t.Errorf("--json: exit %d, %q, %v", code, out, err)
	}
	if code, _, errOut := runCLI(strings.Fields("--host 192.0.2.1 --model gs728tpp ip6 --community public"), "", nil); code == 0 || !strings.Contains(errOut, "(http)") {
		t.Errorf("without --backend: exit %d, %q", code, errOut)
	}
}

// overIPv6 is a session that says it goes to 2001:db8::7 from another network.
type overIPv6 struct{ fastpath.Session }

func (overIPv6) ConnectedTo() (local, remote netip.Addr) {
	return netip.MustParseAddr("2001:db8:5::1"), netip.MustParseAddr("2001:db8::7")
}

func TestIP6AsksForForce(t *testing.T) {
	vsw := startVirtualSwitch(t, "gsm7252ps")
	vsw.State.LockState()
	vsw.State.MgmtIPv6.Addresses = append(vsw.State.MgmtIPv6.Addresses, virtual.IPv6AddressSim{Address: "2001:db8::7", PrefixLen: 64, Configured: true})
	vsw.State.UnlockState()
	at := func(resolve.Params) (*netgearswitch.Switch, error) {
		session, err := vsw.CliSession()
		if err != nil {
			t.Fatal(err)
		}
		m, err := netgearswitch.GetModel("gsm7252ps")
		if err != nil {
			t.Fatal(err)
		}
		return netgearswitch.New(m, vsw.Host, netgearswitch.WithCLIClient(overIPv6{session}), netgearswitch.WithBackend(netgearswitch.BackendSSH))
	}
	for _, line := range []string{"ip6 set off -y", "ip6 set off -y --force"} {
		want := safety.ExitProtected
		if strings.HasSuffix(line, "force") {
			want = safety.ExitOK
		}
		if code, out, errOut := runCLI(strings.Fields(line), "", at); code != want {
			t.Errorf("%s: exit %d, %q, %q", line, code, out, errOut)
		}
	}
}

// SNMP never serves it, so nobody is asked for a community, and none is read, before that is said.
func TestIP6RefusesBeforeItAsks(t *testing.T) {
	for _, more := range [][]string{nil, {"--community-file", filepath.Join(t.TempDir(), "none")}, {"add", "2001:db8::2/64"}, {"del-gateway"}} {
		var out, errOut bytes.Buffer
		code := Run(append([]string{"--host", "192.0.2.1", "--model", "gsm7252ps", "ip6"}, more...), &App{
			Stdout: &out, Stderr: &errOut, Stdin: strings.NewReader(""), Env: func(string) (string, bool) { return "", false },
			Prompt: func(label string) (string, error) {
				t.Errorf("asked for %q", label)
				return "", errors.New("nobody answers")
			},
		})
		if code != safety.ExitError || out.Len() > 0 || !strings.Contains(errOut.String(), "request another backend (ssh, telnet)") {
			t.Errorf("exit %d, %q, %q", code, out.String(), errOut.String())
		}
	}
}
