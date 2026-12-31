package main

import (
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
		"vlan create": "4007 x", "vlan delete": "77", "ip set": "192.0.2.9 255.255.255.0 192.0.2.1", "hostname set": "x",
		"syslog set": "on", "syslog add": "192.0.2.3", "syslog remove": "192.0.2.3",
		"generate-ssh-host-key": "rsa", "delete-ssh-host-key": "rsa", "generate-https-certificate": "", "delete-https-certificate": "",
		"snmp-community add": "--name-file " + password + " --access read-only --allow-from any", "snmp-community change": "1 --access read-only", "snmp-community remove": "1",
		"upload-certificate":      "--cert " + cert + " --key " + key,
		"upload-ssh-host-key-scp": "--scp-source a@b --remote-file /k --key " + key + " --scp-password-file " + password,
		"upload-certificate-scp":  "--scp-source a@b --scp-password-file " + password,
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
					if code != safety.ExitOK || !strings.HasPrefix(out, "DRY-RUN: would ") {
						t.Errorf("%s over %s on %s: exit %d, %q, %q", c.line, backend, m.Key, code, out, errOut)
					}
					continue
				}
				refused++
				if code != safety.ExitError || out != "" || !strings.Contains(errOut, "error: DRY-RUN: this would be refused: ") || !strings.Contains(errOut, can.Reason) {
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
