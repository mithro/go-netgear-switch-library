package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// What a command warns of is on standard error once, whether it asks or not: with --yes
// nobody reads the question, and what gets lost could be a secret or the way in.
func TestWarningsAreThereOnceWithAndWithoutAQuestion(t *testing.T) {
	dir := t.TempDir()
	certPEM, keyPEM := newKeyPair(t)
	cert, key, secret := filepath.Join(dir, "cert.pem"), filepath.Join(dir, "key.pem"), filepath.Join(dir, "secret")
	for path, text := range map[string]string{cert: certPEM, key: keyPEM, secret: "secret\n"} {
		if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	upload := "upload-certificate --cert " + cert + " --key " + key
	for _, tc := range []struct{ line, want string }{ // on a GSM7252PS, or what --model says
		{"--model gsm7228ps " + upload, "The private key crosses the network unencrypted."},
		{"--model gsm7228ps --https " + upload, "whatever answers at the switch's address gets the private key"},
		{"upload-certificate-scp --scp-source a@b --scp-password-file " + secret, "disables + re-enables the secure web server"},
		{"--backend telnet set-service ssh off", "this can cut off access to the switch"},
		{"--backend telnet delete-ssh-host-key rsa", "without any key nobody can log in over SSH"},
		{"--backend telnet generate-ssh-host-key rsa", "this can make the switch unreachable"},
		{"--backend telnet upload-ssh-host-key-scp --scp-source a@b --remote-file /k --scp-password-file " + secret + " --key " + key, "nobody gets in over SSH"},
		{"--backend telnet upload-ssh-host-key-scp --scp-source a@b --remote-file /k --scp-password-file " + secret + " --key " + key, "the SCP password unencrypted"},
		{"--backend snmp snmp-community add --access rw --allow-from any --name-file " + secret, "it will be read-write and open to every address"},
		{"--backend snmp snmp-community change 1 --access rw", "it will be read-write"},
		{"--backend snmp snmp-community remove 1", "loses access to the switch over SNMP"},
		{"--backend ssh ip set 192.0.2.9 255.255.255.0 192.0.2.1", "can strand the switch"},
		{"--backend snmp save-config", "including unsaved changes made by others"},
	} {
		for _, flags := range []string{"", " --dry-run", " --yes", " --yes --dry-run"} { // nothing listens there
			if flags == "" && (strings.Contains(tc.line, "snmp-community change") || strings.Contains(tc.line, "snmp-community remove")) {
				continue // it may read the list from the switch before it asks
			}
			argv := []string{"--host", "127.0.0.1:1", "--model", "gsm7252ps", "--community", "public", "--write-community", "public", "--http-password-file", secret}
			open := closedPorts(t)
			if strings.Contains(tc.line, "--https") {
				open = nil // that one knows no HTTPS
			}
			_, out, errOut := runCLI(append(argv, strings.Fields(tc.line+flags+" --force")...), "n\n", open)
			if strings.Contains(tc.line, "save-config") && strings.Contains(flags, "--yes") {
				if strings.Contains(errOut, "WARNING") {
					t.Errorf("%s%s: %q, but it is always true and nobody is asked", tc.line, flags, errOut)
				}
				continue
			}
			if strings.Count(errOut, tc.want) != 1 || !strings.Contains(errOut, "WARNING: ") || strings.Contains(out, "WARNING") {
				t.Errorf("%s%s: stdout %q, stderr %q; want %q there once", tc.line, flags, out, errOut, tc.want)
			}
			if asked := strings.Contains(errOut, "[y/N]"); asked != (flags == "") {
				t.Errorf("%s%s: asked: %v", tc.line, flags, asked)
			}
		}
	}
}
