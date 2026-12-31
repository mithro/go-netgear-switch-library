package main

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	netgearswitch "github.com/mithro/go-netgear-switch-library"
	"github.com/mithro/go-netgear-switch-library/capabilities"
	"github.com/mithro/go-netgear-switch-library/cmd/internal/resolve"
	"github.com/mithro/go-netgear-switch-library/cmd/internal/safety"
	"github.com/mithro/go-netgear-switch-library/virtual"
	"github.com/spf13/cobra"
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
		if p.Console != "" {
			opts = append(opts, netgearswitch.WithConsole(p.Console, 0))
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
	for name, pins := range map[string][]string{
		"the right certificate": {right}, "as the second": {someCertificate, "--https-certificate-sha256", right}, "as the first": {right, "--https-certificate-sha256", someCertificate},
	} {
		argv := append(append(slices.Clone(target), pins...), "ports")
		if code, out, errOut = runCLI(argv, "", atSwitch(vsw)); code != 0 || out == "" || errOut != "" {
			t.Errorf("%s: exit %d, %q, %q", name, code, out, errOut)
		}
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
		// The switch is not contacted: a dry run stops before that.
		argv := []string{"--host", "192.0.2.1", "--model", tt.model, tt.flag, tt.value, "--http-password", "a-secret"}
		if tt.backend != "" {
			argv = append(argv, "--backend", tt.backend)
		}
		code, _, errOut := runCLI(append(argv, "port", "2", "up", "--dry-run"), "", nil)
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
		for _, name := range []string{"rack-1", "rack 1.a", "a\"\\\v\u202e\u00e9"} {
			vsw := startVirtualSwitch(t, tt.model)
			host := vsw.Host // the inventory cannot name an SSH port
			if tt.backend == "http" {
				host = fmt.Sprintf("%s:%d", vsw.Host, vsw.HTTPSPort)
			}
			quoted := name
			if name != "rack-1" {
				quoted = tomlString(name)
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
			again := []string{"--config", path, "--switch", name, tt.command}
			if code, out, _ := runCLI(again, "", fromInventory(vsw)); code != 0 || strings.Contains(out, "[switches.") || strings.Contains(out, "NOT VERIFIED") {
				t.Errorf("%s: already pinned: exit %d, %q", tt.command, code, out)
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
			if code, out, _ := runCLI(again, "", fromInventory(vsw)); code != 0 || strings.Contains(out, "[switches.") || !strings.Contains(out, "This is NOT what is pinned") ||
				!strings.Contains(out, "replace the old value of "+tt.table+".") {
				t.Errorf("%s: another one is pinned: exit %d, %q", tt.command, code, out)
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
	if code != 0 || errOut != "" || !strings.Contains(out, "this is not the pinned host key") || !strings.Contains(out, "the fingerprint in the flag") {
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
	if code == 0 || !strings.Contains(errOut, "without a copy") || strings.Contains(errOut, "SSH, where no host key is pinned") { // nothing is sent
		t.Errorf("exit %d, %q", code, errOut)
	}

	certPEM, _ := newKeyPair(t)
	block, _ := pem.Decode([]byte(certPEM))
	file := filepath.Join(t.TempDir(), "cert.pem")
	if err := os.WriteFile(file, []byte(certPEM), 0o600); err != nil {
		t.Fatal(err)
	}
	code, _, errOut = runCLI([]string{
		"--host", "192.0.2.1", "--model", "m4300-16x", "--http-password", "a-secret", "--https-certificate-sha256", fmt.Sprintf("%x", sha256.Sum256(block.Bytes)),
		"upload-certificate-scp", "--scp-source", "user@host", "--scp-password-file", password, "--cert", file, "--dry-run",
	}, "", nil)
	if strings.Count(errOut, "SSH, where no host key is pinned") != 1 {
		t.Errorf("exit %d, %q, want one warning about the password", code, errOut)
	}
}

// Each command must be here, or the warning below may be wrong about it.
func TestOperationOfEveryCommand(t *testing.T) {
	none := []string{ // they use no backend, or several operations, or always the same backend
		"gngsw", "gngsw models", "gngsw support", "gngsw identify", "gngsw show", "gngsw capture", "gngsw record", "gngsw https-certificate", "gngsw ssh-host-key",
	}
	left := len(operations)
	var walk func(*cobra.Command)
	walk = func(cmd *cobra.Command) {
		path := cmd.CommandPath()
		op, ok := operations[path]
		if ok {
			left--
			if _, err := capabilities.OperationByName(op); err != nil {
				t.Errorf("%s: %v", path, err)
			}
		}
		if cmd.Runnable() && ok == slices.Contains(none, path) && path != "gngsw vlan" && path != "gngsw snmp-community" {
			t.Errorf("%s: operation %q", path, op)
		}
		for _, sub := range cmd.Commands() {
			walk(sub)
		}
	}
	walk(newRootCmd(&cmdContext{app: &App{}, flags: &globalFlags{}}))
	if left != 0 {
		t.Errorf("%d operations of no command", left)
	}
}

// A backend that refuses the command gets no password, so there is no warning of one.
func TestNoPinWarningIfTheBackendRefuses(t *testing.T) {
	refused := 0
	for _, model := range []string{"gsm7252ps", "m4300-16x"} {
		vsw := startVirtualSwitch(t, model)
		for _, backend := range []string{"snmp", "http", "telnet"} {
			for command, args := range map[string]string{
				"ports": "", "stats": "", "vlans": "", "pvids": "", "lldp": "", "macs": "", "sensors": "", "poe-budget": "", "users": "",
				"services": "", "events": "", "nsdp-device": "", "ip": "", "ip6": "", "hostname": "", "syslog": "", "poe": "", "set-poe-config": "2 --priority high",
				"port": "2 up", "describe": "2 x", "speed": "2 auto", "flow-control": "2 on", "set-service": "ssh on", "save-config": "",
				"cycle-poe": "2", "clear-poe-fault": "2", "pvid": "2 1", "vlan set": "1 2 tagged", "vlan create": "77 x", "vlan delete": "77 --force",
				"ip set": "192.0.2.9 255.255.255.0 192.0.2.1 --force", "hostname set": "x",
				"ip6 set": "on", "ip6 add": "2001:db8::7/64", "ip6 del": "2001:db8::7/64", "ip6 gateway": "fe80::1", "ip6 del-gateway": "",
				"syslog set": "on", "syslog add": "192.0.2.3", "syslog remove": "192.0.2.3",
				"snmp-access": "", "snmp-community change": "1 --access read-only", "snmp-community remove": "1",
			} {
				can, err := capabilities.ForKey(model, netgearswitch.Backend(backend), operations["gngsw "+command])
				if err != nil {
					t.Fatal(err)
				}
				read := can.Operation.Kind == capabilities.OperationKindRead
				if can.Supported() && read {
					continue // see TestPinWarnings
				}
				host := vsw.Host
				if backend == "http" {
					host = fmt.Sprintf("%s:%d", vsw.Host, max(vsw.HTTPPort, vsw.HTTPSPort))
				}
				argv := append([]string{"--host", host, "--model", model, "--backend", backend, "--ssh-host-key-sha256", someKey}, strings.Fields(command+" "+args)...)
				switch {
				case can.Supported():
					argv = append(argv, "--dry-run")
				case !read:
					argv = append(argv, "--yes", "--force")
				}
				before := vsw.Received()
				code, _, errOut := runCLI(argv, "", atSwitch(vsw))
				warned := strings.Contains(errOut, "PASSWORD")
				if can.Supported() && (code != 0 || warned != (backend != "snmp") || (backend == "snmp") != strings.Contains(errOut, "note: --ssh-host-key-sha256 is not checked: this command uses snmp, not SSH")) {
					t.Errorf("%s over %s on %s: exit %d, %q", command, backend, model, code, errOut)
				}
				if !can.Supported() {
					refused++
					if got := vsw.Received(); code == 0 || warned || strings.Contains(errOut, "note: ") || got != before {
						t.Errorf("%s over %s on %s, which cannot: exit %d, %q; the switch got %+v, before %+v", command, backend, model, code, errOut, got, before)
					}
				}
			}
		}
	}
	if refused < 20 {
		t.Errorf("only %d refusals", refused)
	}
}

// A pin given as a flag protects nothing over another protocol, and SNMP is the default.
func TestNoteAboutAPinThatIsNotChecked(t *testing.T) {
	const key, certificate = "--ssh-host-key-sha256 " + someKey + " ", "--https-certificate-sha256 " + someCertificate + " "
	const keyNote, certificateNote = "note: --ssh-host-key-sha256 is not checked", "note: --https-certificate-sha256 is not checked"
	password := filepath.Join(t.TempDir(), "pw")
	if err := os.WriteFile(password, []byte("pw\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for line, want := range map[string][]string{
		key + "port 2 up --dry-run":                                                                   {keyNote + ": this command uses snmp, not SSH"},
		key + certificate + "port 2 up --dry-run":                                                     {keyNote, certificateNote + ": this command uses snmp, not HTTPS"},
		key + certificate + "--backend ssh port 2 up --dry-run":                                       {certificateNote},
		key + certificate + "--backend http port 2 up --dry-run":                                      {keyNote},
		key + certificate + "--backend telnet port 2 up --dry-run":                                    {"warning: an SSH host key is pinned"},
		key + "--backend ssh identify":                                                                {keyNote + ": this command uses snmp"},
		key + "--backend telnet identify":                                                             {keyNote + ": this command uses snmp"},
		key + "https-certificate":                                                                     {keyNote + ": this command uses http"},
		certificate + "ssh-host-key":                                                                  {certificateNote + ": this command uses ssh"},
		key + "ssh-host-key":                                                                          nil,
		certificate + "https-certificate":                                                             nil,
		key + "upload-certificate --cert x --key x --dry-run":                                         nil, // refused on this model
		certificate + "upload-certificate --cert x --key x --dry-run":                                 nil,
		key + certificate + "upload-certificate-scp --scp-source a@b --scp-password-file x --dry-run": nil,
		"port 2 up --dry-run":                                                                         nil,
	} {
		_, _, errOut := runCLI(append([]string{"--host", "127.0.0.1", "--model", "m4300-16x", "--community", "public", "--http-password-file", password}, strings.Fields(line)...), "", closedPorts(t))
		errOut = strings.TrimSuffix(errOut, safety.NotAsked+"\n")
		if got := strings.Count(errOut, "note: ") + strings.Count(errOut, "warning: an"); got != len(want) {
			t.Errorf("%s: %q, want %q", line, errOut, want)
		}
		for _, w := range want {
			if !strings.Contains(errOut, w) {
				t.Errorf("%s: %q, want %q", line, errOut, w)
			}
		}
	}
}

// The inventory's pins are for all commands, so there is no note about them.
func TestNoNoteAboutAPinFromTheInventory(t *testing.T) {
	path := filepath.Join(t.TempDir(), "inventory.toml")
	if err := os.WriteFile(path, []byte("[switches.a]\nmodel = \"m4300-16x\"\nhost = \"192.0.2.1\"\nssh.host_key_sha256 = \""+someKey+"\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if code, _, errOut := runCLI([]string{"--config", path, "--switch", "a", "hostname", "set", "x", "--dry-run"}, "", nil); code != 0 || errOut != safety.NotAsked+"\n" {
		t.Errorf("exit %d, %q", code, errOut)
	}
}

// closedPorts makes the Switch that the flags ask for, at ports where nothing answers.
func closedPorts(t *testing.T) func(resolve.Params) (*netgearswitch.Switch, error) {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := listener.Addr().(*net.TCPAddr).Port
	_ = listener.Close()
	return atSwitch(&virtual.VirtualSwitch{Host: "127.0.0.1", SSHPort: port, TelnetPort: port, HTTPSPort: port})
}

// Whoever has a copy of a certificate can present it, but not prove that it has the key.
func TestNoInventoryLinesForAnUnprovenCertificate(t *testing.T) {
	own, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	other, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(1), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &own.PublicKey, own)
	if err != nil {
		t.Fatal(err)
	}
	for key, proven := range map[*rsa.PrivateKey]bool{own: true, other: false} {
		listener, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = listener.Close() })
		go func() {
			for {
				conn, err := listener.Accept()
				if err != nil {
					return
				}
				_ = conn.(*tls.Conn).Handshake()
				_ = conn.Close()
			}
		}()
		at := atSwitch(&virtual.VirtualSwitch{Host: "127.0.0.1", HTTPSPort: listener.Addr().(*net.TCPAddr).Port, SSHPort: 1, TelnetPort: 1})
		code, out, errOut := runCLI([]string{"--host", "127.0.0.1", "--model", "m4300-16x", "https-certificate"}, "", at)
		if code != 0 || strings.Contains(out, "[switches.NAME.https]") != proven || !strings.Contains(out, map[bool]string{true: "key proven:  yes", false: "key proven:  no"}[proven]) {
			t.Errorf("proven %v: exit %d, %q, %q", proven, code, out, errOut)
		}
	}
}

// remarkOnPins says nothing about upload-certificate, which goes over the web UI whatever
// --backend says: where it works, nothing can be pinned, except on an S3300 with --https,
// and there the pin is checked.
func TestNoModelWithAPinTakesACertificateOverTheWeb(t *testing.T) {
	for _, m := range netgearswitch.Models() {
		can, err := capabilities.ForKey(m.Key, netgearswitch.BackendHTTP, "upload_certificate")
		if err != nil {
			t.Fatal(err)
		}
		if can.Supported() && (canPin(mustNew(t, m), netgearswitch.WithSSHHostKey(someKey)) || canPin(mustNew(t, m), netgearswitch.WithHTTPSCertificate(someCertificate))) {
			t.Errorf("%s: upload-certificate must set cc.uses now", m.Key)
		}
	}
}

func mustNew(t *testing.T, m *netgearswitch.SwitchModel) *netgearswitch.Switch {
	t.Helper()
	sw, err := netgearswitch.New(m, "192.0.2.1")
	if err != nil {
		t.Fatal(err)
	}
	return sw
}
