package main

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mithro/go-netgear-switch-library/capabilities"
	"github.com/mithro/go-netgear-switch-library/cmd/internal/safety"
	"github.com/mithro/go-netgear-switch-library/model"
)

// A dry run says what the real run would do, and that is to refuse whatever the support
// tables call unsupported: for every write, model and backend. Nobody listens.
func TestDryRunOfWhatIsRefused(t *testing.T) {
	certPEM, keyPEM := newKeyPair(t)
	dir := t.TempDir()
	cert, key, password := filepath.Join(dir, "cert.pem"), filepath.Join(dir, "key.pem"), filepath.Join(dir, "pw")
	for path, text := range map[string]string{cert: certPEM, key: keyPEM, password: "secret\n"} {
		if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	type command struct{ op, line string }
	commands := []command{
		{"set_poe", "poe 2 on"}, {"set_poe", "poe 2 off"}, {"cycle_poe", "poe 2 cycle"}, {"clear_poe_fault", "poe 2 clear-fault"},
	}
	tested := map[string]bool{"set_poe": true}
	arguments := map[string]string{
		"set-poe-config": "2 --priority high", "port": "2 up", "describe": "2 x", "speed": "2 auto", "flow-control": "2 on",
		"set-service": "ssh on", "save-config": "", "cycle-poe": "2", "clear-poe-fault": "2", "pvid": "2 1", "vlan set": "1 2 tagged",
		"vlan create": "4007 x", "vlan delete": "77 --force", "ip set": "192.0.2.9 255.255.255.0 192.0.2.1 --force", "hostname set": "x",
		"ip6 set": "off", "ip6 add": "2001:db8::7/64", "ip6 del": "2001:db8::7/64", "ip6 gateway": "fe80::1", "ip6 del-gateway": "",
		"syslog set": "on", "syslog add": "192.0.2.3", "syslog remove": "192.0.2.3",
		"generate-ssh-host-key": "rsa", "delete-ssh-host-key": "rsa", "generate-https-certificate": "", "delete-https-certificate": "",
		"snmp-community add": "--name-file " + password + " --access read-only --allow-from any", "snmp-community change": "1 --access read-only", "snmp-community remove": "1",
		"upload-certificate":      "--force --cert " + cert + " --key " + key,
		"upload-certificate-scp":  "--force --scp-source a@b --scp-password-file " + password,
		"upload-ssh-host-key-scp": "--scp-source a@b --remote-file /k --key " + key + " --scp-password-file " + password,
	}
	for path, name := range operations {
		if op, err := capabilities.OperationByName(name); err != nil || op.Kind != capabilities.OperationKindWrite {
			continue
		}
		line := strings.TrimPrefix(path, "gngsw ")
		args, ok := arguments[line]
		if !ok {
			t.Errorf("no arguments for %q", line)
		}
		commands = append(commands, command{name, line + " " + args})
		tested[name] = true
	}
	for _, op := range capabilities.WriteOperations {
		if !tested[op.Name] {
			t.Errorf("no command for %s", op.Name)
		}
	}
	refused, would := 0, 0
	for _, m := range model.Models() {
		for _, backend := range m.Backends {
			for _, c := range commands {
				over := backend
				switch c.op {
				case "upload_certificate":
					over = model.BackendHTTP
				case "upload_certificate_scp":
					over = model.BackendSSH
				}
				can, err := capabilities.ForKey(m.Key, over, c.op)
				if err != nil {
					t.Fatal(err)
				}
				argv := []string{"--host", "127.0.0.1", "--model", m.Key, "--backend", string(backend), "--community", "public", "--http-password-file", password}
				code, out, errOut := runCLI(append(argv, strings.Fields(c.line+" --dry-run")...), "", closedPorts(t))
				if can.Supported() {
					would++
					if code != safety.ExitOK || !strings.HasPrefix(out, "DRY-RUN: would ") || !strings.HasSuffix(errOut, safety.NotAsked+"\n") {
						t.Errorf("%s over %s on %s: exit %d, %q, %q", c.line, backend, m.Key, code, out, errOut)
					}
					continue
				}
				refused++
				if code != safety.ExitError || out != "" || !strings.Contains(errOut, "error: DRY-RUN: this would be refused: ") ||
					!strings.Contains(errOut, model.ErrUnsupportedCapability.Error()) && !strings.Contains(errOut, model.ErrKnownUnimplemented.Error()) {
					t.Errorf("%s over %s on %s, which cannot: exit %d, %q, %q", c.line, backend, m.Key, code, out, errOut)
				}
			}
		}
	}
	if refused < 100 || would < 100 {
		t.Errorf("%d refused, %d not", refused, would)
	}
}

// Over the default backend of a GSM7252PS nobody has tried these, so SNMP has to be named,
// for a dry run as for the change itself.
func TestSpeedAndFlowControlNeedANamedBackend(t *testing.T) {
	for _, line := range []string{"speed 5 100", "flow-control 5 on"} {
		vsw := startVirtualSwitch(t, "gsm7252ps")
		vsw.State.Ports[5].PhysicalMode, vsw.State.Ports[5].FlowControl = "Auto", false
		changed := func() bool {
			vsw.State.LockState()
			defer vsw.State.UnlockState()
			return vsw.State.Ports[5].PhysicalMode == "100 Full" || vsw.State.Ports[5].FlowControl
		}
		argv := append(strings.Fields(line), "--host", fmt.Sprintf("%s:%d", vsw.Host, vsw.SnmpPort), "--model", "gsm7252ps",
			"--community", "public", "--write-community", "public", "--ssh-host-key-sha256", "SHA256:"+strings.Repeat("A", 43))
		for _, last := range []string{"--dry-run", "-y", "--force"} { // the last would ask
			code, out, errOut := runCLI(append(argv[:len(argv):len(argv)], last), "y\n", nil)
			if code != safety.ExitError || out != "" || !strings.Contains(errOut, "snmp, ssh, telnet)") || changed() || strings.Contains(errOut, "note: ") ||
				strings.Contains(errOut, "[y/N]") || strings.Contains(errOut, "WARNING") ||
				strings.Contains(errOut, "DRY-RUN: this would be refused") != (last == "--dry-run") {
				t.Errorf("%s %s: exit %d, %q, %q", line, last, code, out, errOut)
			}
		}
		argv = append(argv, "--backend", "snmp")
		if code, out, errOut := runCLI(append(argv[:len(argv):len(argv)], "--dry-run"), "", nil); code != safety.ExitOK || !strings.HasPrefix(out, "DRY-RUN: would ") || changed() {
			t.Errorf("%s over snmp, dry: exit %d, %q, %q", line, code, out, errOut)
		}
		if code, out, errOut := runCLI(append(argv, "-y"), "", nil); code != safety.ExitOK || !changed() {
			t.Errorf("%s over snmp: exit %d, %q, %q", line, code, out, errOut)
		}
	}
}

// Wrong arguments of every write, over every model and backend: the dry run and the change
// itself give the same exit code and the same text, once with the words for a dry run in
// front, and nobody is asked first. Nobody listens, so what the change sends fails too, but
// then the dry run says what it would do.
func TestDryRunRefusesWrongArguments(t *testing.T) {
	dir := t.TempDir()
	password, empty, bad := filepath.Join(dir, "pw"), filepath.Join(dir, "empty"), filepath.Join(dir, "two words")
	for path, text := range map[string]string{password: "secret\n", empty: "", bad: "two words\n"} {
		if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	const prefix = "DRY-RUN: this would be refused: "
	wrong := map[string][][]string{
		"set_poe":                    {{"poe", "0", "on"}, {"poe", "2", "sideways"}},
		"cycle_poe":                  {{"poe", "0", "cycle"}, {"cycle-poe", "0"}},
		"clear_poe_fault":            {{"poe", "0", "clear-fault"}, {"clear-poe-fault", "0"}},
		"set_poe_config":             {{"set-poe-config", "0", "--priority", "high"}, {"set-poe-config", "2", "--priority", "x"}, {"set-poe-config", "2", "--limit-mw", "1"}, {"set-poe-config", "2"}},
		"set_port_enabled":           {{"port", "0", "up"}, {"port", "2", "sideways"}, {"port", "x", "up"}},
		"set_port_description":       {{"describe", "0", "x"}, {"describe", "2", "a\nb"}},
		"set_port_speed":             {{"speed", "0", "auto"}, {"speed", "2", "7"}},
		"set_flow_control":           {{"flow-control", "0", "on"}, {"flow-control", "2", "x"}},
		"set_pvid":                   {{"pvid", "0", "1"}, {"pvid", "2", "0"}, {"pvid", "2", "4095"}},
		"set_vlan_membership":        {{"vlan", "set", "5000", "2", "tagged"}, {"vlan", "set", "1", "0", "tagged"}, {"vlan", "set", "1", "2", "x"}},
		"create_vlan":                {{"vlan", "create", "5000", "x"}, {"vlan", "create", "0", "x"}},
		"delete_vlan":                {{"vlan", "delete", "5000", "--force"}, {"vlan", "delete", "0"}},
		"set_mgmt_ip":                {{"ip", "set", "10.1.5", "255.255.255.0", "10.1.5.1", "--force"}, {"ip", "set", "10.1.5.9", "255.255.255.0", "10.1.5.1"}},
		"set_ipv6_enabled":           {{"ip6", "set", "x"}},
		"set_ipv6_address":           {{"ip6", "add", "2001:db8::7"}, {"ip6", "add", "192.0.2.7/24"}, {"ip6", "add", "2001:db8::7/129"}},
		"delete_ipv6_address":        {{"ip6", "del", "2001:db8::7"}, {"ip6", "del", "ff02::1/128"}},
		"set_ipv6_gateway":           {{"ip6", "gateway", "192.0.2.1"}, {"ip6", "gateway", "::"}},
		"delete_ipv6_gateway":        nil, // it has none
		"set_hostname":               {{"hostname", "set", "a\nb"}},
		"set_syslog_enabled":         {{"syslog", "set", "x"}},
		"add_syslog_collector":       {{"syslog", "add", "192.0.2.3", "--port", "0"}, {"syslog", "add", "192.0.2.3", "--severity", "9"}, {"syslog", "add", "nowhere at all"}},
		"remove_syslog_collector":    nil, // looks in the switch's list
		"set_service":                {{"set-service", "snmp", "off"}, {"set-service", "nsdp", "off"}, {"set-service", "x", "off"}, {"set-service", "ssh", "x"}},
		"save_config":                nil, // it has none
		"generate_https_certificate": nil,
		"delete_https_certificate":   nil,
		"upload_ssh_host_key_scp": {
			{"upload-ssh-host-key-scp", "--force", "--scp-source", "a@b", "--remote-file", "/k", "--key", password, "--scp-password-file", password},
			{"upload-ssh-host-key-scp", "--force", "--scp-source", "a@b", "--remote-file", "/k", "--key", filepath.Join(dir, "none"), "--scp-password-file", password},
		},
		"generate_ssh_host_key": {{"generate-ssh-host-key", "x"}},
		"delete_ssh_host_key":   {{"delete-ssh-host-key", "x"}},
		"add_snmp_community": {
			{"snmp-community", "add", "--name-file", bad, "--access", "read-only", "--allow-from", "any"},
			{"snmp-community", "add", "--name-file", empty, "--access", "read-only", "--allow-from", "any"},
			{"snmp-community", "add", "--name-file", password, "--access", "x", "--allow-from", "any"},
		},
		"change_snmp_community":  {{"snmp-community", "change", "1", "--access", "x"}},
		"remove_snmp_community":  {{"snmp-community", "remove", "x"}},
		"upload_certificate":     {{"upload-certificate", "--force", "--cert", password, "--key", password}, {"upload-certificate", "--cert", filepath.Join(dir, "none"), "--key", password}},
		"upload_certificate_scp": {{"upload-certificate-scp", "--force", "--scp-source", "nobody", "--scp-password-file", password}, {"upload-certificate-scp", "--scp-source", "a@b", "--scp-password-file", empty}},
	}
	for _, op := range capabilities.WriteOperations {
		if _, ok := wrong[op.Name]; !ok {
			t.Errorf("no wrong arguments for %s", op.Name)
		}
	}
	refused := map[string]int{}
	for _, m := range model.Models() {
		t.Run(m.Key, func(t *testing.T) {
			for _, backend := range m.Backends {
				for op, lines := range wrong {
					for _, line := range lines {
						argv := append([]string{"--host", "127.0.0.1", "--model", m.Key, "--backend", string(backend), "--community", "public", "--http-password-file", password}, line...)
						dryCode, dryOut, dryErr := runCLI(append(argv[:len(argv):len(argv)], "--dry-run"), "", closedPorts(t))
						code, out, errOut := runCLI(argv, "n\n", closedPorts(t))
						if strings.Contains(out+errOut, "[y/N]") {
							if dryCode != safety.ExitOK || !strings.HasPrefix(dryOut, "DRY-RUN: would ") {
								t.Errorf("%s %q asks, but the dry run: exit %d, %q, %q", backend, line, dryCode, dryOut, dryErr)
							}
							continue
						}
						refused[op]++
						if code == safety.ExitOK || dryCode != code || dryOut != "" || strings.Count(dryErr, prefix) != 1 || strings.Replace(dryErr, prefix, "", 1) != errOut {
							t.Errorf("%s %q: exit %d, %q\ndry run: exit %d, %q, %q", backend, line, code, errOut, dryCode, dryOut, dryErr)
						}
					}
				}
			}
		})
	}
	for op, lines := range wrong {
		if len(lines) > 0 && refused[op] == 0 {
			t.Errorf("%s: nothing was refused", op)
		}
	}
}

// A dry run needs none of the switch's secrets, so it neither asks for one nor reads the
// files and variables that have them.
func TestDryRunNeedsNoSecret(t *testing.T) {
	none := filepath.Join(t.TempDir(), "none")
	inventory := filepath.Join(t.TempDir(), "inventory.toml")
	if err := os.WriteFile(inventory, []byte("[switches.a]\nmodel = \"gsm7252ps\"\nhost = \"192.0.2.1\"\nsnmp.write_community = \"env:NGSW_TEST_SECRET\"\nhttp.password = \"env:NGSW_TEST_SECRET\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, from := range [][]string{
		{"--host", "192.0.2.1", "--model", "gsm7252ps"},
		{"--host", "192.0.2.1", "--model", "gsm7252ps", "--community-file", none, "--write-community-file", none, "--http-password-file", none},
		{"--config", inventory, "--switch", "a"},
	} {
		for _, backend := range []string{"", "snmp", "http", "ssh"} {
			for line, want := range map[string]int{"port 2 up": safety.ExitOK, "port 0 up": safety.ExitError} {
				argv := append(append([]string{}, from...), strings.Fields(line+" --dry-run")...)
				if backend != "" {
					argv = append(argv, "--backend", backend)
				}
				var out, errOut bytes.Buffer
				code := Run(argv, &App{
					Stdout: &out, Stderr: &errOut, Stdin: strings.NewReader(""),
					Env: func(name string) (string, bool) {
						if name == "NGSW_TEST_SECRET" {
							t.Errorf("%q: the secret was looked up", argv)
						}
						return "", false
					},
					Prompt: func(label string) (string, error) {
						t.Errorf("%q: asked for %q", argv, label)
						return "", errors.New("nobody answers")
					},
				})
				if code != want {
					t.Errorf("%q: exit %d, %s%s", argv, code, out.String(), errOut.String())
				}
			}
		}
	}
}

// What the model or backend cannot do is refused before a file or secret is read, for a dry
// run as for the change itself.
func TestRefusedBeforeAFileIsRead(t *testing.T) {
	none := filepath.Join(t.TempDir(), "none")
	password := filepath.Join(t.TempDir(), "pw")
	if err := os.WriteFile(password, []byte("secret\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	kinds := map[error]int{model.ErrUnsupportedCapability: 0, model.ErrKnownUnimplemented: 0}
	for _, m := range model.Models() {
		for _, backend := range m.Backends {
			for _, c := range []struct {
				op   string
				over model.Backend
				line string
			}{
				{"add_snmp_community", backend, "snmp-community add --access read-only --allow-from any --name-file " + none},
				{"change_snmp_community", backend, "snmp-community change --access read-only --name-file " + none},
				{"remove_snmp_community", backend, "snmp-community remove --name-file " + none},
				{"upload_certificate", model.BackendHTTP, "upload-certificate --force --cert " + none + " --key " + none},
				{"upload_certificate_scp", model.BackendSSH, "upload-certificate-scp --force --scp-source a@b --scp-password-file " + none},
				{"upload_ssh_host_key_scp", backend, "upload-ssh-host-key-scp --scp-source a@b --remote-file /k --key " + none + " --scp-password-file " + none},
			} {
				can, err := capabilities.ForKey(m.Key, c.over, c.op)
				if err != nil {
					t.Fatal(err)
				}
				for _, last := range []string{"--dry-run", "--yes"} {
					argv := append([]string{"--host", "127.0.0.1", "--model", m.Key, "--backend", string(backend), "--community", "public", "--http-password-file", password},
						strings.Fields(c.line+" "+last)...)
					code, out, errOut := runCLI(argv, "", closedPorts(t))
					read := strings.Contains(errOut, "no such file")
					if code != safety.ExitError || out != "" || read != can.Supported() {
						t.Errorf("%s %s over %s on %s: exit %d, %q, %q", c.op, last, backend, m.Key, code, out, errOut)
					}
					for kind := range kinds {
						if !read && strings.Contains(errOut, kind.Error()) {
							kinds[kind]++
						}
					}
				}
			}
		}
	}
	for kind, n := range kinds {
		if n == 0 {
			t.Errorf("nothing was refused as %v", kind)
		}
	}
}

// Every error of a dry run says that it is one, also that of a wrong number of arguments.
// "record --dry-run" is no such dry run: it shows a plan.
func TestWhichErrorsAreThoseOfADryRun(t *testing.T) {
	const prefix = "error: DRY-RUN: this would be refused: "
	for line, dry := range map[string]bool{
		"port 2 --dry-run":                     true,
		"port 2":                               false,
		"port 2 --dry-run=false":               false,
		"set-poe-config 2 --limit-mw x":        false,
		"upload-certificate --dry-run --force": true, // --cert is missing
		"upload-certificate --force":           false,
		"--host 192.0.2.1 record x --dry-run":  false, // --model is missing
		"record x --dry-run --json":            false,
		"record --dry-run":                     false,
		"--host 192.0.2.1 port 2 up --dry-run": true,
		"--host 192.0.2.1 port 2 up --yes":     false,
	} {
		code, out, errOut := runCLI(strings.Fields(line), "", nil)
		if code == safety.ExitOK || out != "" || !strings.HasPrefix(errOut, "error: ") || strings.HasPrefix(errOut, prefix) != dry || strings.Contains(errOut, "DRY-RUN") != dry {
			t.Errorf("%s: exit %d, %q, %q", line, code, out, errOut)
		}
	}
}
