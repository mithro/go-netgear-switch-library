package main

import (
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/mithro/go-netgear-switch-library/internal/startfake"
)

func TestPortsOfSSHAndTelnet(t *testing.T) {
	vsw := startfake.Start(t, "gsm7252ps")
	secret := filepath.Join(t.TempDir(), "secret")
	if err := os.WriteFile(secret, []byte("password\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	run := func(line string) (int, string, string) {
		return runCLI(append([]string{"--host", net.JoinHostPort("127.0.0.1", "1"), "--model", "gsm7252ps", "--community", "public", "--http-password-file", secret},
			strings.Fields(line)...), "", nil)
	}
	for flag, port := range map[string]int{"ssh": vsw.SSHPort, "telnet": vsw.TelnetPort} {
		given := " --" + flag + "-port " + strconv.Itoa(port)
		if code, _, errOut := run("--backend " + flag + given + " hostname"); code != 0 || errOut != "" {
			t.Errorf("%s: exit %d, %q", given, code, errOut)
		}
		for _, command := range []string{"hostname", "pvid 3 1 --yes", "pvid 3 1 --dry-run"} {
			if code, out, errOut := run("--backend " + flag + " " + command); code == 0 || out != "" || !strings.Contains(errOut, "--"+flag+"-port") {
				t.Errorf("%s %s: exit %d, %q, %q", flag, command, code, out, errOut)
			}
		}
		for _, command := range []string{"pvid 3 1", "vlan create 9 x", "port 3 down", "save-config", "hostname set x", "snmp-community remove 1", "delete-ssh-host-key rsa"} {
			for _, last := range []string{" --dry-run", " --yes"} {
				if code, out, errOut := run("--backend " + flag + " " + command + last); code != 1 || out != "" || !strings.Contains(errOut, "the port 1 in the host") ||
					strings.HasPrefix(errOut, "error: DRY-RUN: this would be refused: ") != (last == " --dry-run") || strings.Count(errOut, "DRY-RUN") > 1 {
					t.Errorf("%s %s%s: exit %d, %q, %q", flag, command, last, code, out, errOut)
				}
			}
		}
		if _, _, errOut := run("--backend http" + given + " hostname"); !strings.Contains(errOut, "note: --"+flag+"-port changes nothing here") {
			t.Errorf("%s over http: %q", given, errOut)
		}
		for _, bad := range []string{"0", "65536", "x"} {
			if code, _, errOut := run("--" + flag + "-port " + bad + " models"); code != 2 || !strings.Contains(errOut, "not a port from 1 to 65535") {
				t.Errorf("%s %s: exit %d, %q", flag, bad, code, errOut)
			}
		}
	}
	scp := "upload-certificate-scp --force --scp-source a@b --scp-password-file " + secret
	for _, line := range []string{"ssh-host-key", scp + " --yes", scp + " --dry-run"} {
		if code, _, errOut := run(line); code == 0 || !strings.Contains(errOut, "--ssh-port") {
			t.Errorf("%s: exit %d, %q", line, code, errOut)
		}
	}

	// Nobody is asked for a secret that is then of no use.
	for _, line := range []string{
		"--backend ssh upload-certificate-scp --force --scp-source a@b --scp-password-file -",
		"upload-certificate-scp --force --scp-source a@b --scp-password-file -", // SSH, though the default is another
		"--backend telnet snmp-community add --access read-only --allow-from any --name-file -",
	} {
		for _, last := range []string{" --yes", " --dry-run"} {
			stdin := strings.NewReader("hunter2\n")
			var out, errOut strings.Builder
			code := Run(strings.Fields("--host 127.0.0.1:1 --model gsm7252ps --http-password-file "+secret+" "+line+last), &App{Stdin: stdin, Stdout: &out, Stderr: &errOut})
			if code != 1 || out.Len() != 0 || !strings.Contains(errOut.String(), "the port 1 in the host") || stdin.Len() != len("hunter2\n") {
				t.Errorf("%s%s: exit %d, %q, %q, %d bytes left", line, last, code, out.String(), errOut.String(), stdin.Len())
			}
		}
	}

	// This one goes over telnet or the console. A password from standard input is not asked for.
	keyPEM := secretFile(t, func() string { _, key := newKeyPair(t); return key }())
	upload := " upload-ssh-host-key-scp --force --scp-source a@b --remote-file /k --key " + keyPEM + " --scp-password-file "
	for last, starts := range map[string]string{" --yes": "error: the port 1 in the host", " --dry-run": "error: DRY-RUN: this would be refused: the port 1 in the host"} {
		stdin := strings.NewReader("hunter2\n")
		var out, errOut strings.Builder
		code := Run(strings.Fields("--host 127.0.0.1:1 --model gsm7252ps --http-password-file "+secret+" --backend telnet"+upload+"-"+last), &App{Stdin: stdin, Stdout: &out, Stderr: &errOut})
		if code != 1 || out.Len() != 0 || !strings.HasPrefix(errOut.String(), starts) || !strings.Contains(errOut.String(), "--telnet-port") || stdin.Len() != len("hunter2\n") {
			t.Errorf("%s: exit %d, %q, %q, %d bytes left", last, code, out.String(), errOut.String(), stdin.Len())
		}
	}
	for _, way := range []string{"--backend telnet --telnet-port " + strconv.Itoa(vsw.TelnetPort), "--backend console --console tcp://127.0.0.1:1"} {
		code, out, errOut := run(way + upload + secret + " --dry-run")
		if code != 0 || !strings.HasPrefix(out, "DRY-RUN: would copy the SSH host key") ||
			strings.Count(errOut, "WARNING: if SSH is on, the key that the switch presents after the copy will not be compared") != 1 {
			t.Errorf("%s: exit %d, %q, %q", way, code, out, errOut)
		}
	}

	// Nor for a path or source that is refused.
	for line, says := range map[string]string{
		"upload-ssh-host-key-scp --remote-file k --scp-source a@b --key " + keyPEM:        "must be the absolute path",
		"upload-ssh-host-key-scp --remote-file /k --scp-source a:sesam@b --key " + keyPEM: "must not contain a password",
		"upload-ssh-host-key-scp --remote-file /k --scp-source scp://a@b --key " + keyPEM: "without scp://",
		"upload-certificate-scp --scp-source scp://a@b --remote-dir /d":                   "without scp://",
		"upload-certificate-scp --scp-source scp://b --remote-dir /d":                     "without scp://",
		"upload-certificate-scp --scp-source D/a:sesam@b --remote-dir /d":                 `no "/" before the "@"`,
		"upload-certificate-scp --scp-source a@b --remote-dir staging":                    "must be an absolute path",
	} {
		for _, last := range []string{" --yes", " --yes --force", " --dry-run"} {
			stdin := strings.NewReader("hunter2\n")
			var out, errOut strings.Builder
			code := Run(strings.Fields("--host 127.0.0.1 --model gsm7252ps --http-password-file "+secret+" --backend telnet "+line+" --scp-password-file -"+last), &App{Stdin: stdin, Stdout: &out, Stderr: &errOut})
			if code != 1 || out.Len() != 0 || !strings.Contains(errOut.String(), says) || strings.Contains(errOut.String(), "sesam") || stdin.Len() != len("hunter2\n") {
				t.Errorf("%s%s: exit %d, %q, %q, %d bytes left", line, last, code, out.String(), errOut.String(), stdin.Len())
			}
		}
	}

	// The flag wins over the inventory.
	inventory := filepath.Join(t.TempDir(), "switches.toml")
	for _, tc := range []struct {
		backend string
		port    int
		flags   []string
	}{
		{"ssh", vsw.SSHPort, nil},
		{"ssh", 1, []string{"--ssh-port", strconv.Itoa(vsw.SSHPort)}},
		{"telnet", vsw.TelnetPort, nil},
		{"telnet", 1, []string{"--telnet-port", strconv.Itoa(vsw.TelnetPort)}},
	} {
		text := "[switches.a]\nmodel = \"gsm7252ps\"\nhost = \"127.0.0.1:1\"\n" + tc.backend + ".port = " + strconv.Itoa(tc.port) + "\n"
		if err := os.WriteFile(inventory, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
		argv := append([]string{"--config", inventory, "--switch", "a", "--backend", tc.backend, "--http-password-file", secret, "hostname"}, tc.flags...)
		if code, _, errOut := runCLI(argv, "", nil); code != 0 || errOut != "" {
			t.Errorf("%s.port = %d, %q: exit %d, %q", tc.backend, tc.port, tc.flags, code, errOut)
		}
	}
}
