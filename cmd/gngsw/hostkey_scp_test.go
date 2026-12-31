package main

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	netgearswitch "github.com/mithro/go-netgear-switch-library"
	"github.com/mithro/go-netgear-switch-library/cmd/internal/safety"
	"github.com/mithro/go-netgear-switch-library/fastpath"
	"github.com/mithro/go-netgear-switch-library/model"
	"github.com/mithro/go-netgear-switch-library/virtual"
)

func TestUploadHostKeyCommand(t *testing.T) {
	_, keyPEM := newKeyPair(t)
	fingerprint, err := netgearswitch.CheckSSHHostKey(netgearswitch.SCPHostKey{KeyPEM: keyPEM})
	if err != nil {
		t.Fatal(err)
	}
	vsw := startVirtualSwitch(t, "m4300-24x")
	vsw.State.LockState()
	vsw.State.Services["telnet"] = virtual.ServiceSim{Enabled: true}
	vsw.State.Services["ssh"] = virtual.ServiceSim{Enabled: true, Present: "RSA"}
	vsw.State.ScpFiles = map[string]string{"scp://keys@192.0.2.5/k.key": keyPEM}
	vsw.State.UnlockState()
	run := func(stdin, key string, more ...string) (int, string, string) {
		argv := append([]string{
			"--host", vsw.Host, "--model", "m4300-24x", "--backend", "telnet", "upload-ssh-host-key-scp", "--scp-source", "keys@192.0.2.5",
			"--scp-password-file", secretFile(t, "hunter2\n"), "--remote-file", "/k.key", "--key", secretFile(t, key),
		}, more...)
		code, out, errOut := runCLI(argv, stdin, atSwitch(vsw))
		if all := out + errOut; strings.Contains(all, "hunter2") || strings.Contains(all, "BEGIN RSA PRIVATE KEY-") {
			t.Errorf("%q shows a secret: %q", more, all)
		}
		return code, out, errOut
	}
	const telnet = "warning: telnet sends the switch's password and the SCP password unencrypted\n"
	warned := func(errOut string) bool { // both, once
		rest, ok := strings.CutPrefix(errOut, telnet+"WARNING: this replaces the switch's RSA host key")
		return ok && strings.HasSuffix(rest, "keep telnet on.\n") && strings.Count(rest, "\n") == 1
	}

	code, out, errOut := run("", keyPEM, "--dry-run")
	if code != 0 || out != "DRY-RUN: would copy the SSH host key "+fingerprint+" to it from scp://keys@192.0.2.5/k.key on "+vsw.Host+" (nothing sent)\n" || !warned(strings.TrimSuffix(errOut, safety.NotAsked+"\n")) {
		t.Errorf("dry run: exit %d, %q, %q", code, out, errOut)
	}
	if code, _, errOut := run("", strings.ReplaceAll(keyPEM, "RSA PRIVATE", "PRIVATE"), "--dry-run"); code != 1 || !strings.Contains(errOut, "PKCS#8") {
		t.Errorf("dry run with another form: exit %d, %q", code, errOut)
	}
	if code, _, errOut := run("n\n", keyPEM, "--force"); code != 1 || !strings.Contains(errOut, "keep telnet on") {
		t.Errorf("declined: exit %d, %q", code, errOut)
	}
	if code, _, errOut := run("y\n", keyPEM); code != 4 || !strings.Contains(errOut, "SSH is on") {
		t.Errorf("without force: exit %d, %q", code, errOut)
	}
	code, out, errOut = run("", keyPEM, "--force", "--yes", "--json")
	var got netgearswitch.SSHHostKeyResult
	if err := json.Unmarshal([]byte(out), &got); err != nil || code != 0 || got.SHA256 != fingerprint || !got.After.SSHEnabled || !warned(errOut) {
		t.Errorf("exit %d, %v, %q, %q", code, err, out, errOut)
	}
	if code, out, _ := run("", keyPEM, "--force", "--yes"); code != 0 || !strings.Contains(out, "\nthe RSA key that was copied: "+fingerprint+"\nwarning: ") {
		t.Errorf("exit %d, %q", code, out)
	}
	// A pin is compared, so there is no note that it is not.
	if _, _, errOut := run("", keyPEM, "--dry-run", "--ssh-host-key-sha256", fingerprint); strings.Contains(errOut, "is not checked") {
		t.Errorf("with a pin: %q", errOut)
	}
}

// The command in the help makes a key that is accepted, and that in the error for
// OpenSSH's own format converts one.
func TestSSHKeygenMakesWhatTheHelpSays(t *testing.T) {
	keygen, err := exec.LookPath("ssh-keygen")
	if err != nil {
		t.Skip("no ssh-keygen here")
	}
	check := func(path string) error {
		text, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		_, err = netgearswitch.CheckSSHHostKey(netgearswitch.SCPHostKey{KeyPEM: string(text)})
		return err
	}
	run := func(args ...string) {
		if out, err := exec.CommandContext(t.Context(), keygen, args...).CombinedOutput(); err != nil {
			t.Fatalf("%q: %v, %s", args, err, out)
		}
	}
	asInHelp, own := filepath.Join(t.TempDir(), "a"), filepath.Join(t.TempDir(), "b")
	if !strings.Contains(uploadHostKeyHelp, "ssh-keygen -t rsa -b 2048 -m PEM -N '' -f ") {
		t.Error("the help has another command")
	}
	run("-q", "-t", "rsa", "-b", "2048", "-m", "PEM", "-N", "", "-f", asInHelp)
	if err := check(asInHelp); err != nil {
		t.Error(err)
	}
	run("-q", "-t", "rsa", "-b", "2048", "-N", "", "-f", own)
	if err := check(own); err == nil || !strings.Contains(err.Error(), "ssh-keygen -p -m PEM -N '' -f FILE") {
		t.Errorf("OpenSSH's own format: %v", err)
	}
	run("-p", "-m", "PEM", "-N", "", "-f", own)
	if err := check(own); err != nil {
		t.Error(err)
	}
}

// interruptedCopy is a switch with SSH on. This process gets an interrupt during the copy.
type interruptedCopy struct {
	fastpath.Session // nil, for the methods that are not called
	t                *testing.T
	off              bool
}

func (s *interruptedCopy) CarriedBy() model.Backend { return model.BackendTelnet }

func (s *interruptedCopy) Run(_ context.Context, command string) (string, error) {
	switch command {
	case "no ip ssh server enable", "ip ssh server enable":
		s.off = command != "ip ssh server enable"
	case "show ip ssh":
		return "Administrative Mode: ... " + map[bool]string{true: "Disabled", false: "Enabled"}[s.off] + "\nKeys Present: ... RSA\nKey Generation In Progress: ... None", nil
	case "show ip http":
		return "HTTP Mode (Unsecure): ... Enabled\nHTTP Mode (Secure): ... Disabled", nil
	case "show telnetcon":
		return "Telnet Server Admin Mode.... Enable\nAllow New Telnet Sessions.... Yes", nil
	}
	return "", nil
}

func (s *interruptedCopy) RunSCPCopy(context.Context, string, string) (string, error) {
	self, err := os.FindProcess(os.Getpid())
	if err == nil {
		err = self.Signal(os.Interrupt)
	}
	if err != nil {
		s.t.Error(err)
	}
	time.Sleep(200 * time.Millisecond) // for the message
	return "", fmt.Errorf("%w: Transfer failed", fastpath.ErrCliCommandRejected)
}

func (s *interruptedCopy) Close() error { return nil }

func TestInterruptedCopySaysWhatASecondInterruptCosts(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("a process cannot interrupt itself there")
	}
	m, err := netgearswitch.GetModel("m4300-24x")
	if err != nil {
		t.Fatal(err)
	}
	session := &interruptedCopy{t: t}
	sw, err := netgearswitch.New(m, "192.0.2.1", netgearswitch.WithCLIClient(session), netgearswitch.WithBackend(netgearswitch.BackendTelnet))
	if err != nil {
		t.Fatal(err)
	}
	_, keyPEM := newKeyPair(t)
	code, _, errOut := runCLI([]string{
		"upload-ssh-host-key-scp", "--scp-source", "a@b", "--scp-password-file", secretFile(t, "hunter2\n"), "--remote-file", "/k", "--key", secretFile(t, keyPEM), "--force", "--yes",
	}, "", snmpSwitchFactory(sw))
	if code != 1 || !strings.Contains(errOut, "interrupt again to stop at once, which can leave SSH off") || !strings.Contains(errOut, "SSH is on, as it was before") || session.off {
		t.Errorf("exit %d, SSH off %v, %q", code, session.off, errOut)
	}
}
