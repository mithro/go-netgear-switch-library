package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mithro/go-netgear-switch-library/capabilities"
	"github.com/mithro/go-netgear-switch-library/model"
	"github.com/mithro/go-netgear-switch-library/virtual"
	"github.com/mithro/go-netgear-switch-library/webui"
)

const loginWarning = "warning: every login to this switch's web UI, "

// beforeRequests keeps what was written before the switch got its first web request.
type beforeRequests struct {
	bytes.Buffer
	vsw *virtual.VirtualSwitch
}

func (b *beforeRequests) Write(p []byte) (int, error) {
	if b.vsw.Received().WebRequests > 0 {
		return len(p), nil
	}
	return b.Buffer.Write(p)
}

// Reads are warned about too, before the login and without a change of the output.
func TestLoginWarningComesFirst(t *testing.T) {
	for _, command := range []string{"ports", "show", "capture --snapshot-only " + filepath.Join(t.TempDir(), "x.json")} {
		vsw := startVirtualSwitch(t, "gsm7228ps")
		early := &beforeRequests{vsw: vsw}
		var out bytes.Buffer
		app := &App{Stdout: &out, Stderr: early, Stdin: strings.NewReader("")}
		argv := []string{"--host", fmt.Sprintf("%s:%d", vsw.Host, vsw.HTTPPort), "--model", "gsm7228ps", "--backend", "http", "--http-password", "password", "--json"}
		code := Run(append(argv, strings.Fields(command)...), app)
		if code != 0 || strings.Count(early.String(), loginWarning) != 1 || vsw.Received().WebRequests == 0 {
			t.Errorf("%s: exit %d, stderr before the first request %q", command, code, early.String())
		}
		if !strings.HasPrefix(command, "capture") && !json.Valid(out.Bytes()) {
			t.Errorf("%s: stdout is not JSON: %q", command, out.String())
		}
	}
}

// Every command warns if it is about to log in to such a web UI, and no other does.
func TestLoginWarningOfEveryCommand(t *testing.T) {
	certPEM, keyPEM := newKeyPair(t)
	cert, key := filepath.Join(t.TempDir(), "cert.pem"), filepath.Join(t.TempDir(), "key.pem")
	for path, text := range map[string]string{cert: certPEM, key: keyPEM} {
		if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	arguments := map[string]string{
		"set-poe-config": "2 --priority high", "port": "2 up", "describe": "2 x", "speed": "2 auto", "flow-control": "2 on",
		"set-service": "ssh on", "cycle-poe": "2", "clear-poe-fault": "2", "pvid": "2 1", "vlan set": "1 2 tagged", "vlan create": "77 x",
		"vlan delete": "77", "ip set": "192.0.2.9 255.255.255.0 192.0.2.1", "hostname set": "x", "syslog set": "on",
		"syslog add": "192.0.2.3", "syslog remove": "192.0.2.3", "generate-ssh-host-key": "rsa", "delete-ssh-host-key": "rsa",
		"upload-ssh-host-key-scp": "--scp-source a@b --remote-file /k --key " + key + " --scp-password-file " + secretFile(t, "x"),
		"upload-certificate":      "--cert " + cert + " --key " + key,
	}
	warned := 0
	for _, m := range model.Models() {
		if m.Key != "gsm7228ps" && m.Key != "gsm7252ps" && m.Key != "gs728tpp" {
			continue
		}
		vsw := startVirtualSwitch(t, m.Key)
		spec, err := webui.HTTPSpec(m)
		if err != nil {
			t.Fatal(err)
		}
		for path, name := range operations {
			command := strings.TrimPrefix(path, "gngsw ")
			if name == "upload_certificate_scp" || name == "nsdp_device" {
				continue
			}
			for _, backend := range []string{"", "snmp", "http", "telnet"} {
				over := model.Backend(backend)
				if name == "upload_certificate" {
					over = model.BackendHTTP // whatever the backend is
				}
				uses := false
				host := fmt.Sprintf("%s:%d", vsw.Host, vsw.SnmpPort)
				if over == model.BackendHTTP {
					can, err := capabilities.ForKey(m.Key, over, name)
					if err != nil {
						t.Fatal(err)
					}
					uses = can.Supported()
					host = fmt.Sprintf("%s:%d", vsw.Host, vsw.HTTPPort)
				}
				argv := []string{"--host", host, "--model", m.Key, "--community", "public", "--http-password", "password"}
				if backend != "" {
					argv = append(argv, "--backend", backend)
				}
				op, _ := capabilities.ForKey(m.Key, model.BackendHTTP, name)
				if op.Operation.Kind == capabilities.OperationKindWrite {
					argv = append(argv, strings.Fields(command+" "+arguments[command]+" --dry-run")...)
				} else if backend == "telnet" {
					continue // it would dial the real port
				} else {
					argv = append(argv, command)
				}
				before := vsw.Received().WebRequests
				_, out, errOut := runCLI(argv, "", nil)
				if got, want := strings.Contains(errOut, loginWarning), uses && spec.LoginSavesConfig; got != want || strings.Contains(out, loginWarning) {
					t.Errorf("%s on %s over %q: warned %v, want %v: %q", command, m.Key, backend, got, want, errOut)
				} else if got {
					warned++
				}
				if over != model.BackendHTTP && vsw.Received().WebRequests != before {
					t.Errorf("%s on %s over %q used the web UI", command, m.Key, backend)
				}
			}
		}
	}
	if warned < 15 {
		t.Errorf("only %d warnings", warned)
	}
}

// https-certificate connects to the web server, but does not log in.
func TestNoLoginWarningWithoutALogin(t *testing.T) {
	_, _, errOut := runCLI([]string{"--host", "127.0.0.1:1", "--model", "gsm7228ps", "https-certificate"}, "", nil)
	if strings.Contains(errOut, loginWarning) {
		t.Errorf("%q", errOut)
	}
}
