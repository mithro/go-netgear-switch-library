package main

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	netgearswitch "github.com/mithro/go-netgear-switch-library"
	"github.com/mithro/go-netgear-switch-library/cmd/internal/resolve"
	"github.com/mithro/go-netgear-switch-library/cmd/internal/safety"
)

// write_more_test.go covers the remaining write subcommands
// write_test.go doesn't already exercise (flow-control, cycle-poe,
// clear-poe-fault, ip set, syslog set/add/remove, poe's on/cycle/
// clear-fault branches, speed's forced-rate "G" suffix branch), plus a
// couple of small pure-function edge cases (universalNewlines,
// scp-password-file-is-empty).

func TestWrite_FlowControl(t *testing.T) {
	vsw := startVirtualSwitch(t, "gsm7252ps")
	// SNMP/NSDP/HTTP all refuse SetFlowControl by name (CLI-only op -- see
	// switch_write.go's own doc comment), so this pins dispatch to an
	// in-process CLI session, same as the speed test.
	factory := snmpSwitchFactory(cliBackedSwitch(t, vsw, "gsm7252ps"))

	code, out, errOut := runCLI([]string{"flow-control", "3", "on", "-y"}, "", factory)
	if code != safety.ExitOK {
		t.Fatalf("exit code = %d, want 0 (stderr=%q)", code, errOut)
	}
	if !strings.Contains(out, "ok: turn flow control on for port 3") {
		t.Errorf("stdout = %q", out)
	}
}

func TestWrite_CyclePoE(t *testing.T) {
	vsw := startVirtualSwitch(t, "gsm7252ps")
	sw := snmpSwitch(t, vsw, "gsm7252ps")

	code, out, errOut := runCLI([]string{"cycle-poe", "1", "-y"}, "", snmpSwitchFactory(sw))
	if code != safety.ExitOK {
		t.Fatalf("exit code = %d, want 0 (stderr=%q)", code, errOut)
	}
	if !strings.Contains(out, "ok: power-cycle PoE port 1") {
		t.Errorf("stdout = %q", out)
	}
}

func TestWrite_ClearPoEFault(t *testing.T) {
	vsw := startVirtualSwitch(t, "gsm7252ps")
	sw := snmpSwitch(t, vsw, "gsm7252ps")

	code, out, errOut := runCLI([]string{"clear-poe-fault", "1", "-y"}, "", snmpSwitchFactory(sw))
	if code != safety.ExitOK {
		t.Fatalf("exit code = %d, want 0 (stderr=%q)", code, errOut)
	}
	if !strings.Contains(out, "ok: clear PoE fault on port 1") {
		t.Errorf("stdout = %q", out)
	}
}

func TestWrite_Poe_OnCycleClearFault_Branches(t *testing.T) {
	vsw := startVirtualSwitch(t, "gsm7252ps")
	sw := snmpSwitch(t, vsw, "gsm7252ps")
	factory := snmpSwitchFactory(sw)

	for _, tc := range []struct {
		action string
		want   string
	}{
		{"on", "ok: set PoE port 2 -> on"},
		{"cycle", "ok: set PoE port 2 -> cycle"},
		{"clear-fault", "ok: set PoE port 2 -> clear-fault"},
	} {
		code, out, errOut := runCLI([]string{"poe", "2", tc.action, "-y"}, "", factory)
		if code != safety.ExitOK {
			t.Fatalf("action=%s: exit code = %d, want 0 (stderr=%q)", tc.action, code, errOut)
		}
		if !strings.Contains(out, tc.want) {
			t.Errorf("action=%s: stdout = %q, want it to contain %q", tc.action, out, tc.want)
		}
	}
}

func TestWrite_Poe_InvalidAction_ExitsUsage(t *testing.T) {
	vsw := startVirtualSwitch(t, "gsm7252ps")
	sw := snmpSwitch(t, vsw, "gsm7252ps")

	code, _, errOut := runCLI([]string{"poe", "2", "bogus"}, "", snmpSwitchFactory(sw))
	if code != safety.ExitUsage {
		t.Fatalf("exit code = %d, want %d (stderr=%q)", code, safety.ExitUsage, errOut)
	}
}

func TestWrite_Speed_ForcedRateWithGSuffix(t *testing.T) {
	vsw := startVirtualSwitch(t, "gsm7252ps")
	factory := snmpSwitchFactory(cliBackedSwitch(t, vsw, "gsm7252ps"))

	code, out, errOut := runCLI([]string{"speed", "3", "10G", "--duplex", "half", "-y"}, "", factory)
	if code != safety.ExitOK {
		t.Fatalf("exit code = %d, want 0 (stderr=%q)", code, errOut)
	}
	if !strings.Contains(out, "ok: force port 3 to 10000 Mbit/s half-duplex") {
		t.Errorf("stdout = %q", out)
	}
}

func TestWrite_Speed_BadDuplex_ExitsUsage(t *testing.T) {
	vsw := startVirtualSwitch(t, "gsm7252ps")
	sw := snmpSwitch(t, vsw, "gsm7252ps")

	code, _, errOut := runCLI([]string{"speed", "3", "100", "--duplex", "sideways", "-y"}, "", snmpSwitchFactory(sw))
	if code != safety.ExitUsage {
		t.Fatalf("exit code = %d, want %d (stderr=%q)", code, safety.ExitUsage, errOut)
	}
}

func TestWrite_IPSet_RequiresForce(t *testing.T) {
	vsw := startVirtualSwitch(t, "m4300-24x")
	sw := snmpSwitch(t, vsw, "m4300-24x")
	factory := snmpSwitchFactory(sw)

	// SetMgmtIP's unconditional force-gate refuses without --force,
	// regardless of protected_ports -- see switch_write.go's own doc
	// comment. Proves the CLI thread's --force flag through, and that the
	// warning text is printed as part of the confirmation flow.
	code, _, errOut := runCLI([]string{"ip", "set", "10.1.5.99", "255.255.255.0", "10.1.5.1", "-y"}, "", factory)
	if code == safety.ExitOK {
		t.Fatalf("exit code = %d, want a non-zero refusal (no --force given)", code)
	}
	if !strings.Contains(errOut, "error:") {
		t.Errorf("stderr = %q, want an \"error: ...\" line", errOut)
	}

	code, out, errOut := runCLI([]string{"ip", "set", "10.1.5.99", "255.255.255.0", "10.1.5.1", "-y", "--force"}, "", factory)
	if code != safety.ExitOK {
		t.Fatalf("--force: exit code = %d, want 0 (stderr=%q)", code, errOut)
	}
	if !strings.Contains(out, "ok: set mgmt IP 10.1.5.99 netmask 255.255.255.0 gw 10.1.5.1") {
		t.Errorf("--force: stdout = %q", out)
	}
}

func TestWrite_SyslogSet(t *testing.T) {
	vsw := startVirtualSwitch(t, "gsm7252ps")
	sw := snmpSwitch(t, vsw, "gsm7252ps")

	code, out, errOut := runCLI([]string{"syslog", "set", "on", "-y"}, "", snmpSwitchFactory(sw))
	if code != safety.ExitOK {
		t.Fatalf("exit code = %d, want 0 (stderr=%q)", code, errOut)
	}
	if !strings.Contains(out, "ok: turn remote logging on") {
		t.Errorf("stdout = %q", out)
	}
}

func TestWrite_SyslogSet_BadState_ExitsUsage(t *testing.T) {
	vsw := startVirtualSwitch(t, "gsm7252ps")
	sw := snmpSwitch(t, vsw, "gsm7252ps")

	code, _, errOut := runCLI([]string{"syslog", "set", "sideways", "-y"}, "", snmpSwitchFactory(sw))
	if code != safety.ExitUsage {
		t.Fatalf("exit code = %d, want %d (stderr=%q)", code, safety.ExitUsage, errOut)
	}
}

func TestWrite_SyslogAddRemove(t *testing.T) {
	vsw := startVirtualSwitch(t, "gsm7252ps")
	// AddSyslogCollector/RemoveSyslogCollector are CLI-only ops.
	factory := snmpSwitchFactory(cliBackedSwitch(t, vsw, "gsm7252ps"))

	code, out, errOut := runCLI([]string{"syslog", "add", "10.9.9.9", "--port", "5140", "--severity", "3", "-y"}, "", factory)
	if code != safety.ExitOK {
		t.Fatalf("add: exit code = %d, want 0 (stderr=%q)", code, errOut)
	}
	if !strings.Contains(out, "ok: add syslog collector 10.9.9.9 (port 5140, severity 3)") {
		t.Errorf("add: stdout = %q", out)
	}

	code, out, errOut = runCLI([]string{"syslog", "remove", "10.9.9.9", "-y"}, "", factory)
	if code != safety.ExitOK {
		t.Fatalf("remove: exit code = %d, want 0 (stderr=%q)", code, errOut)
	}
	if !strings.Contains(out, "ok: remove syslog collector 10.9.9.9") {
		t.Errorf("remove: stdout = %q", out)
	}
}

func TestWrite_SyslogAdd_BadSeverity_ExitsUsage(t *testing.T) {
	vsw := startVirtualSwitch(t, "gsm7252ps")
	factory := snmpSwitchFactory(cliBackedSwitch(t, vsw, "gsm7252ps"))

	code, _, errOut := runCLI([]string{"syslog", "add", "10.9.9.9", "--severity", "9", "-y"}, "", factory)
	if code != safety.ExitUsage {
		t.Fatalf("exit code = %d, want %d (stderr=%q)", code, safety.ExitUsage, errOut)
	}
}

// --- upload-certificate / upload-certificate-scp: real success + dry-run,
// each proving the description/warning wiring reaches the exact literal
// "ok: ..."/"DRY-RUN: ..." STDOUT line every other write command already
// gets pinned against, against a REAL virtual.VirtualSwitch (never a
// SwitchFactory-injected fake protocol client for the success path).

// TestWrite_UploadCertificate_Success drives upload-certificate against
// gsm7228ps's live HTTP face and looks at what its HTTPS face then presents.
func TestWrite_UploadCertificate_Success(t *testing.T) {
	vsw := startVirtualSwitch(t, "gsm7228ps")
	host := vsw.Host + ":" + strconv.Itoa(vsw.HTTPPort)
	dir := t.TempDir()
	certPEM, keyPEM := newKeyPair(t)
	certPath := filepath.Join(dir, "cert.pem")
	keyPath := filepath.Join(dir, "key.pem")
	if err := os.WriteFile(certPath, []byte(certPEM), 0o600); err != nil {
		t.Fatalf("WriteFile(cert) error = %v", err)
	}
	if err := os.WriteFile(keyPath, []byte(keyPEM), 0o600); err != nil {
		t.Fatalf("WriteFile(key) error = %v", err)
	}

	argv := []string{
		"--host", host, "--model", "gsm7228ps", "--backend", "http", "--http-password", "password",
		"upload-certificate", "--cert", certPath, "--key", keyPath, "--force", "-y",
	}
	code, out, errOut := runCLI(argv, "", func(p resolve.Params) (*netgearswitch.Switch, error) {
		m, err := netgearswitch.GetModel(p.Model)
		if err != nil {
			return nil, err
		}
		return netgearswitch.New(m, p.Host, netgearswitch.WithHTTPPassword("password"), netgearswitch.WithHTTPSPort(vsw.HTTPSPort))
	})
	if code != safety.ExitOK || !strings.Contains(errOut, `warning: the certificate does not name "127.0.0.1"`) {
		t.Fatalf("exit code = %d, want 0 and a warning (stderr=%q)", code, errOut)
	}
	want := fmt.Sprintf("ok: upload SSL certificate (%s) + key (%s)", certPath, keyPath)
	if !strings.Contains(out, want) {
		t.Errorf("stdout = %q, want it to contain %q", out, want)
	}
}

func TestWrite_UploadCertificate_DryRun(t *testing.T) {
	vsw := startVirtualSwitch(t, "gsm7228ps")
	host := vsw.Host + ":" + strconv.Itoa(vsw.HTTPPort)
	dir := t.TempDir()
	certPEM, keyPEM := newKeyPair(t)
	certPath := filepath.Join(dir, "cert.pem")
	keyPath := filepath.Join(dir, "key.pem")
	if err := os.WriteFile(certPath, []byte(certPEM), 0o600); err != nil {
		t.Fatalf("WriteFile(cert) error = %v", err)
	}
	if err := os.WriteFile(keyPath, []byte(keyPEM), 0o600); err != nil {
		t.Fatalf("WriteFile(key) error = %v", err)
	}

	argv := []string{
		"--host", host, "--model", "gsm7228ps", "--backend", "http", "--http-password", "password",
		"upload-certificate", "--cert", certPath, "--key", keyPath, "--force", "--dry-run",
	}
	code, out, errOut := runCLI(argv, "", nil)
	if code != safety.ExitOK {
		t.Fatalf("exit code = %d, want 0 (stderr=%q)", code, errOut)
	}
	want := fmt.Sprintf("DRY-RUN: would upload SSL certificate (%s) + key (%s) on %s (nothing sent)", certPath, keyPath, host)
	if !strings.Contains(out, want) {
		t.Errorf("stdout = %q, want it to contain %q", out, want)
	}
}

// TestWrite_UploadCertificateSCP_Success drives upload-certificate-scp
// against gsm7252ps's in-process CLI session (the same cliBackedSwitch
// seam TestWrite_FlowControl/TestWrite_Speed_AutoAndForced use): CliFace.
// RunSCPCopy/RunWriteMemory (virtual/cliface.go) are a full in-process
// stand-in for the interactive copy-scp/(y/n) handshake and always
// report success, so this reaches DeployCertificateSCP's entire 5-step
// command sequence for real.
func TestWrite_UploadCertificateSCP_Success(t *testing.T) {
	vsw := startVirtualSwitch(t, "gsm7252ps")
	factory := snmpSwitchFactory(cliBackedSwitch(t, vsw, "gsm7252ps"))
	dir := t.TempDir()
	pwFile := filepath.Join(dir, "pw.txt")
	if err := os.WriteFile(pwFile, []byte("scppass123\n"), 0o600); err != nil {
		t.Fatalf("WriteFile() error = %v", err)
	}

	argv := []string{"upload-certificate-scp", "--scp-source", "user@stagehost", "--scp-password-file", pwFile, "--force", "-y"}
	code, out, errOut := runCLI(argv, "", factory)
	if code != safety.ExitOK {
		t.Fatalf("exit code = %d, want 0 (stderr=%q)", code, errOut)
	}
	// remote-dir defaults to "/var/lib/switchcert/staging"; the description
	// concatenates scp_source and remote_dir with NO separating slash
	// (fastpath.ScpSourceURL's own documented hazard -- remote_dir already
	// starts with "/"), reproduced here VERBATIM, not "fixed".
	want := "ok: deploy SSL certificate over SCP from user@stagehost/var/lib/switchcert/staging"
	if !strings.Contains(out, want) {
		t.Errorf("stdout = %q, want it to contain %q", out, want)
	}
}

func TestWrite_UploadCertificateSCP_DryRun(t *testing.T) {
	vsw := startVirtualSwitch(t, "gsm7252ps")
	factory := snmpSwitchFactory(cliBackedSwitch(t, vsw, "gsm7252ps"))
	dir := t.TempDir()
	pwFile := filepath.Join(dir, "pw.txt")
	if err := os.WriteFile(pwFile, []byte("scppass123\n"), 0o600); err != nil {
		t.Fatalf("WriteFile() error = %v", err)
	}

	argv := []string{"upload-certificate-scp", "--scp-source", "user@stagehost", "--scp-password-file", pwFile, "--force", "--dry-run"}
	code, out, errOut := runCLI(argv, "", factory)
	if code != safety.ExitOK {
		t.Fatalf("exit code = %d, want 0 (stderr=%q)", code, errOut)
	}
	want := "DRY-RUN: would deploy SSL certificate over SCP from user@stagehost/var/lib/switchcert/staging on"
	if !strings.Contains(out, want) {
		t.Errorf("stdout = %q, want it to contain %q", out, want)
	}
}

// --- upload-certificate-scp: the "file empty after strip" branch ---------

func TestWrite_UploadCertificateSCP_EmptyPasswordFile_ExitsError(t *testing.T) {
	dir := t.TempDir()
	pwFile := filepath.Join(dir, "pw.txt")
	if err := os.WriteFile(pwFile, []byte("   \n"), 0o600); err != nil {
		t.Fatalf("WriteFile() error = %v", err)
	}

	// A working switch factory -- the switch is resolved BEFORE the
	// password file is read, mirroring main.py (see write.go's reorder
	// comment on newUploadCertificateSCPCmd) -- so this test genuinely
	// reaches the empty-password-file check.
	factory := dummySwitchFactory(t, "gsm7252ps")
	code, _, errOut := runCLI([]string{
		"upload-certificate-scp", "--scp-source", "user@host", "--scp-password-file", pwFile,
	}, "", factory)
	if code != safety.ExitError {
		t.Fatalf("exit code = %d, want %d", code, safety.ExitError)
	}
	if !strings.Contains(errOut, "--scp-password-file is empty") {
		t.Errorf("stderr = %q, want the empty-file message", errOut)
	}
}

func TestWrite_UploadCertificateSCP_MissingRequiredFlags_ExitsUsage(t *testing.T) {
	code, _, errOut := runCLI([]string{"upload-certificate-scp"}, "", nil)
	if code != safety.ExitUsage {
		t.Fatalf("exit code = %d, want %d (stderr=%q)", code, safety.ExitUsage, errOut)
	}
}

// --- universalNewlines: direct unit test of the pure helper --------------

func TestUniversalNewlines(t *testing.T) {
	cases := []struct{ in, want string }{
		{"a\r\nb\r\nc", "a\nb\nc"},
		{"a\rb\rc", "a\nb\nc"},
		{"a\nb\nc", "a\nb\nc"},
		{"", ""},
	}
	for _, tc := range cases {
		if got := universalNewlines(tc.in); got != tc.want {
			t.Errorf("universalNewlines(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

// Both uploads check the files before the question, and a dry run does too.
func TestWrite_UploadCertificate_BadFiles(t *testing.T) {
	vsw := startVirtualSwitch(t, "gsm7252ps")
	factory := snmpSwitchFactory(cliBackedSwitch(t, vsw, "gsm7252ps"))
	certPEM, _ := newKeyPair(t)
	_, otherKey := newKeyPair(t)
	dir := t.TempDir()
	file := func(name, text string) string {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	cert, key, password := file("cert.pem", certPEM), file("key.pem", otherKey), file("pw", "scp-password")
	for want, argv := range map[string][]string{
		"private key cannot be used": {"--host", "127.0.0.1", "--model", "gsm7228ps", "upload-certificate", "--cert", cert, "--key", key, "--force"},
		"no PEM certificate":         {"upload-certificate-scp", "--scp-source", "u@h", "--scp-password-file", password, "--cert", password, "--force"},
		"pass force=true":            {"upload-certificate-scp", "--scp-source", "u@h", "--scp-password-file", password, "--cert", cert, "-y"},
	} {
		factory := factory
		if argv[0] == "--host" { // the GSM7252PS takes no upload over the web
			factory = nil
		}
		code, out, errOut := runCLI(argv, "y\n", factory)
		if code == safety.ExitOK || !strings.Contains(errOut, want) || strings.Contains(out, "ok:") {
			t.Errorf("%v: exit %d, %q, stderr %q; want %q", argv, code, out, errOut, want)
		}
	}
	vsw.State.LockState()
	defer vsw.State.UnlockState()
	if vsw.State.ScpCertDeploy != nil {
		t.Error("the switch was changed")
	}
}

// A key that cannot work is refused in a dry run too, and nothing is said to be ready.
func TestWrite_UploadCertificate_EmptyKey(t *testing.T) {
	certPEM, keyPEM := newKeyPair(t)
	dir := t.TempDir()
	both, empty := filepath.Join(dir, "both.pem"), filepath.Join(dir, "empty.pem")
	for path, text := range map[string]string{both: certPEM + keyPEM, empty: ""} {
		if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for _, modelKey := range []string{"gsm7228ps", "gs728tpp"} {
		vsw := startVirtualSwitch(t, modelKey)
		for _, last := range []string{"--dry-run", "-y"} {
			argv := []string{
				"--host", vsw.Host + ":" + strconv.Itoa(vsw.HTTPPort), "--model", modelKey, "--http-password", "password",
				"upload-certificate", "--force", last, "--cert", both, "--key",
			}
			code, out, errOut := runCLI(append(argv, empty), "", nil)
			vsw.State.LockState()
			sent := vsw.State.UploadedCert != nil
			vsw.State.UnlockState()
			if code != safety.ExitError || out != "" || !strings.Contains(errOut, "the private key is empty") || sent {
				t.Errorf("%s %s with an empty key: exit %d, sent %v, %q, %q", modelKey, last, code, sent, out, errOut)
			}
			if last == "--dry-run" {
				if code, out, errOut := runCLI(append(argv, both), "", nil); code != safety.ExitOK || !strings.Contains(out, "would upload") {
					t.Errorf("%s with one file for both: exit %d, %q, %q", modelKey, code, out, errOut)
				}
			}
		}
	}
}

// The web UI's form has DHCP in it, so the user is told before agreeing. What can never be
// an address is refused in a dry run too, whatever the backend.
func TestWrite_IPSet_SaysWhatItDoes(t *testing.T) {
	vsw := startVirtualSwitch(t, "gs110emx")
	good := []string{"ip", "set", "10.1.5.99", "255.255.255.0", "10.1.5.1"}
	const unknown = "What the switch does with DHCP then is not known."
	managed := startVirtualSwitch(t, "m4300-24x")
	if _, out, errOut := runCLI(append(slices.Clone(good), "--force"), "n\n", snmpSwitchFactory(snmpSwitch(t, managed, "m4300-24x"))); !strings.Contains(out+errOut, unknown) {
		t.Errorf("snmp, asked: %q, %q", out, errOut)
	}
	for _, backend := range []string{"http", "nsdp"} {
		run := func(argv ...string) (int, string, string) {
			return runCLI(append([]string{"--host", fmt.Sprintf("%s:%d", vsw.Host, vsw.HTTPPort), "--model", "gs110emx", "--backend", backend, "--http-password", "password"}, argv...), "n\n", nil)
		}
		web := backend == "http"
		code, out, errOut := run(append(slices.Clone(good), "--force", "--dry-run")...)
		if code != safety.ExitOK || strings.Contains(out, "gw 10.1.5.1 and turn DHCP off") != web {
			t.Errorf("%s, dry run: %d, %q, %q", backend, code, out, errOut)
		}
		_, out, errOut = run(append(slices.Clone(good), "--force")...)
		if all := out + errOut; !strings.Contains(all, "can strand the switch") || strings.Contains(all, "Over the web UI it also turns DHCP off.") != web || strings.Contains(all, unknown) {
			t.Errorf("%s, asked: %q", backend, all)
		}
		for _, last := range []string{"--dry-run", "--force"} {
			code, out, errOut = run("ip", "set", "10.1.5", "1.2.3.4", "10.1.5.1", "--force", last)
			if code == safety.ExitOK || !strings.Contains(errOut, `"10.1.5" is not an IPv4 address`) || strings.Contains(out+errOut, "About to") {
				t.Errorf("%s %s, bad address: %d, %q, %q", backend, last, code, out, errOut)
			}
		}
		if code, _, errOut = run("ip", "set", "10.1.5", "1.2.3.4", "10.1.5.1", "-y"); code != safety.ExitProtected {
			t.Errorf("%s, without force: %d, %q", backend, code, errOut)
		}
	}
}
