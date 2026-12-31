package main

import (
	"crypto/sha256"
	"encoding/pem"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestHTTPSFlag(t *testing.T) {
	vsw := startVirtualSwitch(t, "gsm7252ps")
	password := filepath.Join(t.TempDir(), "pw")
	if err := os.WriteFile(password, []byte("password\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	at := func(port int, more ...string) []string {
		return append([]string{"--host", fmt.Sprintf("%s:%d", vsw.Host, port), "--model", "gsm7252ps", "--http-password-file", password, "--community", "public"}, more...)
	}
	for _, tt := range []struct {
		name string
		argv []string
		ok   bool
		says string
	}{
		{"HTTPS", at(vsw.HTTPSPort, "--https", "--backend", "http", "ports"), true, ""},
		{"HTTP by name", at(vsw.HTTPPort, "--https=false", "--backend", "http", "ports"), true, ""},
		{"HTTPS where HTTP is", at(vsw.HTTPPort, "--https", "--backend", "http", "ports"), false, "plain HTTP is not tried"},
		{"another certificate", at(vsw.HTTPSPort, "--https", "--https-certificate-sha256", someCertificate, "--backend", "http", "ports"), false, "does not have the pinned identity"},
		{"a pin without HTTPS", at(vsw.HTTPSPort, "--https-certificate-sha256", someCertificate, "--backend", "http", "ports"), false, "--https"},
		{"over SNMP", at(1, "--https", "port", "2", "up", "--dry-run"), true, "note: --https changes nothing here: this command uses snmp"},
		{"no such value", at(1, "--https=perhaps", "ports"), false, "--https"},
	} {
		code, _, errOut := runCLI(tt.argv, "", nil)
		if (code == 0) != tt.ok || !strings.Contains(errOut, tt.says) || tt.says == "" && errOut != "" {
			t.Errorf("%s: exit %d, %q, want %q", tt.name, code, errOut, tt.says)
		}
	}
}

// The printed lines ask for HTTPS too where the model does not use it by itself.
func TestPrintedLinesAskForHTTPS(t *testing.T) {
	vsw := startVirtualSwitch(t, "gsm7252ps")
	host := fmt.Sprintf("%s:%d", vsw.Host, vsw.HTTPSPort)
	code, out, errOut := runCLI([]string{"--host", host, "--model", "gsm7252ps", "--https", "https-certificate"}, "", nil)
	i := strings.Index(out, "# NOT VERIFIED")
	if code != 0 || i < 0 || !strings.Contains(out, "\nuse = true\ncertificate_sha256 = ") {
		t.Fatalf("exit %d, %q, %q", code, out, errOut)
	}
	path := filepath.Join(t.TempDir(), "inventory.toml")
	text := fmt.Sprintf("[switches.NAME]\nmodel = \"gsm7252ps\"\nhost = %q\nhttp.password = \"password\"\n\n", host) + out[i:]
	if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	if code, _, errOut := runCLI([]string{"--config", path, "--switch", "NAME", "--backend", "http", "ports"}, "", nil); code != 0 {
		t.Errorf("with the lines pasted: exit %d, %q", code, errOut)
	}
}

// upload-certificate says who can get the private key: whoever listens over plain HTTP, and
// over HTTPS without a pin whoever answers.
func TestUploadCertificateSaysWhoGetsTheKey(t *testing.T) {
	const listens, answers = "crosses the network unencrypted", "whatever answers at the switch's address gets the private key"
	dir := t.TempDir()
	certPEM, keyPEM := newKeyPair(t)
	cert, key := filepath.Join(dir, "cert.pem"), filepath.Join(dir, "key.pem")
	for path, text := range map[string]string{cert: certPEM, key: keyPEM} {
		if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	block, _ := pem.Decode([]byte(certPEM))
	newCert := fmt.Sprintf("%x", sha256.Sum256(block.Bytes)) // else the upload is refused
	for _, tt := range []struct {
		flags     []string
		want, not string
	}{
		{nil, listens, answers},
		{[]string{"--https"}, answers, listens},
		{[]string{"--https", "--https-certificate-sha256", newCert}, "restarts its web server.", "gets the private key"},
	} {
		argv := append([]string{"--host", "192.0.2.1", "--model", "gsm7228ps"}, tt.flags...)
		argv = append(argv, "upload-certificate", "--cert", cert, "--key", key, "--force")
		code, out, errOut := runCLI(argv, "n\n", nil)
		_, _, dry := runCLI(append(argv, "--dry-run"), "", nil)
		for _, said := range []string{out + errOut, dry} {
			if code == 0 || !strings.Contains(said, tt.want) || strings.Contains(said, tt.not) {
				t.Errorf("%v: exit %d, %q", tt.flags, code, said)
			}
		}
	}
}
