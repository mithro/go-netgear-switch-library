package main

import (
	"context"
	"encoding/json"
	"os"
	"runtime"
	"strings"
	"testing"
	"time"

	netgearswitch "github.com/mithro/go-netgear-switch-library"
	"github.com/mithro/go-netgear-switch-library/cmd/internal/fmtx"
	"github.com/mithro/go-netgear-switch-library/fastpath"
	"github.com/mithro/go-netgear-switch-library/virtual"
)

func TestCertificateCommands(t *testing.T) {
	vsw := startVirtualSwitch(t, "m4300-24x")
	set := func(https virtual.ServiceSim) {
		vsw.State.LockState()
		defer vsw.State.UnlockState()
		vsw.State.Services["https"] = https
	}
	present := func() string {
		vsw.State.LockState()
		defer vsw.State.UnlockState()
		return vsw.State.Services["https"].Present
	}
	at := []string{"--host", vsw.Host, "--model", "m4300-24x", "--backend", "ssh"}
	run := func(stdin string, args ...string) (int, string, string) {
		return runCLI(append(at[:len(at):len(at)], args...), stdin, atSwitch(vsw))
	}

	set(virtual.ServiceSim{Enabled: true, Present: "Yes"})
	if code, out, _ := run("", "https-certificate-status"); code != 0 || out != "HTTPS: on\ncertificate: yes\nbeing generated: no\n" {
		t.Errorf("status: exit %d, %q", code, out)
	}
	if code, _, errOut := run("y\n", "delete-https-certificate"); code != 4 || !strings.Contains(errOut, "HTTPS is on") || present() != "Yes" {
		t.Errorf("HTTPS on: exit %d, %q", code, errOut)
	}
	set(virtual.ServiceSim{Present: "Yes"})
	if code, out, errOut := run("", "delete-https-certificate", "--dry-run"); code != 0 || !strings.HasPrefix(out, "DRY-RUN: would delete the HTTPS certificate on ") || present() != "Yes" {
		t.Errorf("dry run: exit %d, %q, %q", code, out, errOut)
	}
	if code, _, errOut := run("n\n", "delete-https-certificate"); code != 1 || !strings.Contains(errOut, "cannot be brought back") || present() != "Yes" {
		t.Errorf("declined: exit %d, %q", code, errOut)
	}
	if code, _, errOut := run("", "generate-https-certificate", "--yes"); code != 4 || !strings.Contains(errOut, "REPLACED") {
		t.Errorf("one is there: exit %d, %q", code, errOut)
	}
	if code, _, errOut := run("", "delete-https-certificate", "--yes"); code != 4 || !strings.Contains(errOut, "cannot be brought back") || present() != "Yes" {
		t.Errorf("without --force: exit %d, %q", code, errOut)
	}
	if code, out, _ := run("", "delete-https-certificate", "--yes", "--force"); code != 0 || !strings.HasPrefix(out, "ok: the switch now has a certificate: no\nwarning: HTTPS is off, and") || present() != "No" {
		t.Errorf("delete: exit %d, %q", code, out)
	}
	if code, out, _ := run("", "delete-https-certificate", "--yes"); code != 0 || out != "ok: the switch has no certificate; nothing was sent\n" {
		t.Errorf("again: exit %d, %q", code, out)
	}
	if code, _, errOut := run("n\n", "generate-https-certificate"); code != 1 || !strings.Contains(errOut, "upload-certificate-scp") || !strings.Contains(errOut, "12.0.19.24") || present() != "No" {
		t.Errorf("declined: exit %d, %q", code, errOut)
	}
	code, out, errOut := run("", "generate-https-certificate", "--yes", "--json")
	var got netgearswitch.HTTPSCertificateResult
	if err := json.Unmarshal([]byte(out), &got); err != nil || code != 0 || !got.Changed || !*got.After.Present || len(got.Warnings) == 0 || present() != "Yes" {
		t.Errorf("generate: exit %d, %v, %q, %q", code, err, out, errOut)
	}
}

func TestCertificateStatusNotKnown(t *testing.T) {
	text := fmtx.CertificateStatusText(netgearswitch.HTTPSCertificateStatus{Warnings: []string{"why"}})
	if text != "HTTPS: off\ncertificate: not known\nbeing generated: not known\nwarning: why" {
		t.Errorf("%q", text)
	}
}

func TestInterruptedCertificateCommandSaysWhetherAnythingWasSent(t *testing.T) {
	for changed, want := range map[bool]string{true: "had been made", false: "nothing was sent"} {
		if got := interruptedCertificate(netgearswitch.HTTPSCertificateResult{Changed: changed}).Error(); !strings.Contains(got, want) {
			t.Errorf("changed %v: %q", changed, got)
		}
	}
}

// interruptedDeletion is a switch whose certificate can be deleted. It sends this process an
// interrupt when the state is read back.
type interruptedDeletion struct {
	fastpath.Session // nil, for the methods that are not called
	t                *testing.T
	deleted          bool
}

func (s *interruptedDeletion) Run(_ context.Context, command string) (string, error) {
	switch command {
	case "no crypto certificate generate":
		s.deleted = true
	case "show ip http":
		present := "Yes"
		if s.deleted {
			present = "No"
			self, err := os.FindProcess(os.Getpid())
			if err == nil {
				err = self.Signal(os.Interrupt)
			}
			if err != nil {
				s.t.Error(err)
			}
			time.Sleep(200 * time.Millisecond) // for the message
		}
		return "HTTP Mode (Secure)... Disabled\nCertificate Present... " + present + "\nCertificate Generation in Progress... No", nil
	}
	return "", nil
}

func (s *interruptedDeletion) Close() error { return nil }

func TestInterruptedAfterTheDeletion(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("a process cannot interrupt itself there")
	}
	m, err := netgearswitch.GetModel("m4300-24x")
	if err != nil {
		t.Fatal(err)
	}
	sw, err := netgearswitch.New(m, "192.0.2.1", netgearswitch.WithCLIClient(&interruptedDeletion{t: t}), netgearswitch.WithBackend(netgearswitch.BackendSSH))
	if err != nil {
		t.Fatal(err)
	}
	code, out, errOut := runCLI([]string{"delete-https-certificate", "--yes", "--force"}, "", snmpSwitchFactory(sw))
	if code != 1 || !strings.HasPrefix(out, "ok: the switch now has a certificate: no") || !strings.Contains(errOut, "interrupted, but the change had been made and read back already") {
		t.Errorf("exit %d, %q, %q", code, out, errOut)
	}
}

func TestCertificateStatusNamesTheBackends(t *testing.T) {
	vsw := startVirtualSwitch(t, "m4300-24x")
	code, _, errOut := runCLI([]string{"--host", vsw.Host, "--model", "m4300-24x", "https-certificate-status"}, "", atSwitch(vsw))
	if code == 0 || !strings.Contains(errOut, "ssh, telnet or console") {
		t.Errorf("exit %d, %q", code, errOut)
	}
}
