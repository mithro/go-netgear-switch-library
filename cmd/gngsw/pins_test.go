package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	netgearswitch "github.com/mithro/go-netgear-switch-library"
	"github.com/mithro/go-netgear-switch-library/cmd/internal/resolve"
	"github.com/mithro/go-netgear-switch-library/virtual"
)

const (
	someKey         = "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
	someCertificate = "0000000000000000000000000000000000000000000000000000000000000000"
)

// atSwitch makes the Switch that the flags ask for, at the ports of vsw.
func atSwitch(vsw *virtual.VirtualSwitch) func(resolve.Params) (*netgearswitch.Switch, error) {
	return func(p resolve.Params) (*netgearswitch.Switch, error) {
		m, err := netgearswitch.GetModel(p.Model)
		if err != nil {
			return nil, err
		}
		opts := []netgearswitch.SwitchOption{
			netgearswitch.WithHTTPPassword("password"), netgearswitch.WithSSHPort(vsw.SSHPort),
			netgearswitch.WithTelnetPort(vsw.TelnetPort), netgearswitch.WithHTTPSPort(vsw.HTTPSPort),
		}
		if p.SSHHostKeySHA256 != nil {
			opts = append(opts, netgearswitch.WithSSHHostKey(p.SSHHostKeySHA256...))
		}
		if p.HTTPSCertificateSHA256 != nil {
			opts = append(opts, netgearswitch.WithHTTPSCertificate(p.HTTPSCertificateSHA256...))
		}
		if p.Backend != "" {
			opts = append(opts, netgearswitch.WithBackend(netgearswitch.Backend(p.Backend)))
		}
		return netgearswitch.New(m, p.Host, opts...)
	}
}

// fromInventory makes the Switch from the inventory, with the SSH port of vsw, which the
// inventory cannot name.
func fromInventory(vsw *virtual.VirtualSwitch) func(resolve.Params) (*netgearswitch.Switch, error) {
	return func(p resolve.Params) (*netgearswitch.Switch, error) {
		inventory, err := netgearswitch.LoadInventory(p.Config)
		if err != nil {
			return nil, err
		}
		opts := []netgearswitch.SwitchOption{netgearswitch.WithSSHPort(vsw.SSHPort)}
		if p.Backend != "" {
			opts = append(opts, netgearswitch.WithBackend(netgearswitch.Backend(p.Backend)))
		}
		return netgearswitch.FromConfig(inventory[p.Switch], opts...)
	}
}

// presentedBy returns the fingerprint that command shows.
func presentedBy(t *testing.T, vsw *virtual.VirtualSwitch, model, command string) string {
	t.Helper()
	code, out, errOut := runCLI([]string{"--host", vsw.Host, "--model", model, "--json", command}, "", atSwitch(vsw))
	var got struct{ SHA256 string }
	if err := json.Unmarshal([]byte(out), &got); code != 0 || err != nil || got.SHA256 == "" {
		t.Fatalf("%s: exit %d, %q, %q, %v", command, code, out, errOut, err)
	}
	return got.SHA256
}

func TestHostKeyFlag(t *testing.T) {
	vsw := startVirtualSwitch(t, "gsm7252ps")
	right := presentedBy(t, vsw, "gsm7252ps", "ssh-host-key")
	target := []string{"--host", vsw.Host, "--model", "gsm7252ps", "--backend", "ssh"}

	before := vsw.Received()
	code, out, errOut := runCLI(append(target, "--ssh-host-key-sha256", someKey, "ports"), "", atSwitch(vsw))
	if code == 0 || out != "" || !strings.Contains(errOut, "does not have the pinned identity") || !strings.Contains(errOut, right) {
		t.Errorf("another key: exit %d, %q, %q", code, out, errOut)
	}
	if got := vsw.Received(); got != before {
		t.Errorf("the switch got %+v, before %+v", got, before)
	}
	code, out, errOut = runCLI(append(target, "--ssh-host-key-sha256", someKey, "--ssh-host-key-sha256", right, "ports"), "", atSwitch(vsw))
	if code != 0 || out == "" || errOut != "" {
		t.Errorf("the right key as the second: exit %d, %q, %q", code, out, errOut)
	}
}

func TestCertificateFlag(t *testing.T) {
	vsw := startVirtualSwitch(t, "m4300-16x")
	right := presentedBy(t, vsw, "m4300-16x", "https-certificate")
	target := []string{"--host", fmt.Sprintf("%s:%d", vsw.Host, vsw.HTTPSPort), "--model", "m4300-16x", "--backend", "http", "--https-certificate-sha256"}

	before := vsw.Received()
	code, out, errOut := runCLI(append(target, someCertificate, "ports"), "", atSwitch(vsw))
	if code == 0 || out != "" || !strings.Contains(errOut, "does not have the pinned identity") {
		t.Errorf("another certificate: exit %d, %q, %q", code, out, errOut)
	}
	if got := vsw.Received(); got != before {
		t.Errorf("the switch got %+v, before %+v", got, before)
	}
	if code, out, errOut = runCLI(append(target, right, "ports"), "", atSwitch(vsw)); code != 0 || out == "" || errOut != "" {
		t.Errorf("the right certificate: exit %d, %q, %q", code, out, errOut)
	}
}

// The warning is about the password, so only where one is sent unprotected.
func TestPinWarnings(t *testing.T) {
	const key, certificate = "--ssh-host-key-sha256", "--https-certificate-sha256"
	for _, tt := range []struct {
		model, backend, flag, value, want string
	}{
		{"gsm7252ps", "telnet", key, someKey, "goes over telnet"},
		{"gsm7252ps", "http", key, someKey, "the web UI, which is not encrypted"},
		{"gsm7252ps", "ssh", key, someKey, ""},
		{"gsm7252ps", "snmp", key, someKey, ""},
		{"gsm7252ps", "", key, someKey, ""},
		{"m4300-16x", "http", key, someKey, "the web UI, where no certificate is pinned"},
		{"m4300-16x", "ssh", certificate, someCertificate, "SSH, where no host key is pinned"},
		{"m4300-16x", "telnet", certificate, someCertificate, "goes over telnet"},
		{"m4300-16x", "http", certificate, someCertificate, ""},
	} {
		// hostname is not contacted: a dry run stops before that.
		argv := []string{"--host", "192.0.2.1", "--model", tt.model, tt.flag, tt.value, "--http-password", "a-secret"}
		if tt.backend != "" {
			argv = append(argv, "--backend", tt.backend)
		}
		code, _, errOut := runCLI(append(argv, "hostname", "set", "x", "--dry-run"), "", nil)
		warned := strings.Contains(errOut, "warning: ") && strings.Contains(errOut, "PASSWORD")
		if code != 0 || warned != (tt.want != "") || !strings.Contains(errOut, tt.want) || strings.Contains(errOut, "a-secret") {
			t.Errorf("%s over %q with %s: exit %d, %q, want %q", tt.model, tt.backend, tt.flag, code, errOut, tt.want)
		}
	}
}

// Of a switch in the inventory the pins belong there, and a useless pin is an error.
func TestPinFlagsRefused(t *testing.T) {
	inventory := filepath.Join(t.TempDir(), "inventory.toml")
	if err := os.WriteFile(inventory, []byte("[switches.a]\nmodel = \"gsm7252ps\"\nhost = \"192.0.2.1\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, tt := range []struct {
		argv []string
		want string
	}{
		{[]string{"--config", inventory, "--switch", "a", "--ssh-host-key-sha256", someKey}, "are for --host"},
		{[]string{"--config", inventory, "--switch", "a", "--https-certificate-sha256", someCertificate}, "are for --host"},
		{[]string{"--host", "192.0.2.1", "--model", "gs728tpp", "--ssh-host-key-sha256", someKey}, "gs728tpp"},
		{[]string{"--host", "192.0.2.1", "--model", "gsm7252ps", "--https-certificate-sha256", someCertificate}, "gsm7252ps"},
		{[]string{"--host", "192.0.2.1", "--model", "gsm7252ps", "--ssh-host-key-sha256", ""}, "empty"},
	} {
		code, out, errOut := runCLI(append(tt.argv, "ports"), "", nil)
		if code == 0 || out != "" || !strings.Contains(errOut, tt.want) {
			t.Errorf("%q: exit %d, %q, %q, want %q", tt.argv, code, out, errOut, tt.want)
		}
	}
}

// What the two commands print can be put into the inventory as it is, and then fits.
func TestPrintedInventoryLines(t *testing.T) {
	for _, tt := range []struct{ model, command, backend, table string }{
		{"gsm7252ps", "ssh-host-key", "ssh", "ssh"},
		{"m4300-16x", "https-certificate", "http", "https"},
	} {
		for _, name := range []string{"rack-1", "rack 1.a"} {
			vsw := startVirtualSwitch(t, tt.model)
			host := vsw.Host // the inventory cannot name an SSH port
			if tt.backend == "http" {
				host = fmt.Sprintf("%s:%d", vsw.Host, vsw.HTTPSPort)
			}
			quoted := name
			if strings.Contains(name, " ") {
				quoted = fmt.Sprintf("%q", name)
			}
			path := filepath.Join(t.TempDir(), "inventory.toml")
			text := fmt.Sprintf("[switches.%s]\nmodel = %q\nhost = %q\nhttp.password = \"password\"\n", quoted, tt.model, host)
			write := func(text string) {
				if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			write(text)
			target := []string{"--config", path, "--switch", name}
			code, out, errOut := runCLI(append(target, tt.command), "", fromInventory(vsw))
			i := strings.Index(out, "# NOT VERIFIED")
			if code != 0 || i < 0 || strings.Contains(errOut, "NOT VERIFIED") {
				t.Fatalf("%s: exit %d, %q, %q", tt.command, code, out, errOut)
			}
			lines := out[i:]
			if !strings.Contains(lines, "[switches."+quoted+"."+tt.table+"]\n") {
				t.Errorf("%s: %q", tt.command, lines)
			}
			if _, out, _ := runCLI(append(target, "--json", tt.command), "", fromInventory(vsw)); strings.Contains(out, "switches.") || !json.Valid([]byte(out)) {
				t.Errorf("%s --json: %q", tt.command, out)
			}
			write(text + "\n" + lines)
			target = append(target, "--backend", tt.backend, "ports")
			if code, _, errOut := runCLI(target, "", fromInventory(vsw)); code != 0 {
				t.Errorf("%s: with the lines pasted: exit %d, %q", tt.command, code, errOut)
			}
			// With one digit changed the switch is another.
			i = strings.LastIndex(lines, "= \"") + len("= \"SHA256:")
			other := byte('0')
			if lines[i] == other {
				other = '1'
			}
			write(text + "\n" + lines[:i] + string(other) + lines[i+1:])
			if code, _, errOut := runCLI(target, "", fromInventory(vsw)); code == 0 || !strings.Contains(errOut, "pinned identity") {
				t.Errorf("%s: with another value: exit %d, %q", tt.command, code, errOut)
			}
		}
	}
}

// Where a certificate cannot be pinned, no lines are printed that would be refused.
func TestNoInventoryLinesWhereUseless(t *testing.T) {
	vsw := startVirtualSwitch(t, "gsm7252ps")
	target := []string{"--host", vsw.Host, "--model", "gsm7252ps"}
	code, out, errOut := runCLI(append(target, "https-certificate"), "", atSwitch(vsw))
	if code != 0 || strings.Contains(out, "NOT VERIFIED") {
		t.Errorf("exit %d, %q, %q", code, out, errOut)
	}
}

// ssh-host-key sends no password, so no warning says that one goes out unprotected.
func TestNoPinWarningWithoutALogin(t *testing.T) {
	vsw := startVirtualSwitch(t, "gsm7252ps")
	telnet := func(p resolve.Params) (*netgearswitch.Switch, error) {
		p.Backend = "telnet" // as the default, since --backend is refused
		return atSwitch(vsw)(p)
	}
	code, out, errOut := runCLI([]string{"--host", vsw.Host, "--model", "gsm7252ps", "--ssh-host-key-sha256", someKey, "ssh-host-key"}, "", telnet)
	if code != 0 || errOut != "" || !strings.Contains(out, "this is not the pinned host key") {
		t.Errorf("exit %d, %q, %q", code, out, errOut)
	}
}

// A dry run says what the upload would: that the new certificate must be a pinned one.
func TestUploadCertificateSCPDryRunChecksThePin(t *testing.T) {
	password := filepath.Join(t.TempDir(), "pw")
	if err := os.WriteFile(password, []byte("pw\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	code, _, errOut := runCLI([]string{
		"--host", "192.0.2.1", "--model", "m4300-16x", "--http-password", "a-secret", "--https-certificate-sha256", someCertificate,
		"upload-certificate-scp", "--scp-source", "user@host", "--scp-password-file", password, "--dry-run",
	}, "", nil)
	if code == 0 || !strings.Contains(errOut, "without a copy") || !strings.Contains(errOut, "SSH, where no host key is pinned") {
		t.Errorf("exit %d, %q", code, errOut)
	}
}
