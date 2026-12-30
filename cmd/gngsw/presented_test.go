package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	netgearswitch "github.com/mithro/go-netgear-switch-library"
	"github.com/mithro/go-netgear-switch-library/cmd/internal/resolve"
)

func TestPresentedCommands(t *testing.T) {
	vsw := startVirtualSwitch(t, "gsm7252ps")
	factory := func(p resolve.Params) (*netgearswitch.Switch, error) {
		if !p.NoCredentials {
			t.Error("the command did not say that it needs no credentials")
		}
		m, err := netgearswitch.GetModel("gsm7252ps")
		if err != nil {
			return nil, err
		}
		return netgearswitch.New(m, vsw.Host, netgearswitch.WithHTTPSPort(vsw.HTTPSPort), netgearswitch.WithSSHPort(vsw.SSHPort))
	}
	target := []string{"--host", vsw.Host, "--model", "gsm7252ps"}
	for command, want := range map[string][]string{
		"https-certificate": {"(TLS 1.0)", "(self-signed)", "names:       -", "RSA, 1024 bits", "key proven:  yes", "warning: "},
		"ssh-host-key":      {"ssh-rsa, ", "SHA256:", "public:   ssh-rsa "},
	} {
		code, out, errOut := runCLI(append(target, command), "", factory)
		for _, w := range want {
			if code != 0 || !strings.Contains(out, w) {
				t.Errorf("%s: exit %d, %q, stderr %q; want %q", command, code, out, errOut, w)
			}
		}
		code, out, errOut = runCLI(append(target, "--json", command), "", factory)
		var got map[string]any
		if err := json.Unmarshal([]byte(out), &got); code != 0 || err != nil || got["sha256"] == "" || got["address"] == "" {
			t.Errorf("%s --json: exit %d, %q, stderr %q, %v", command, code, out, errOut, err)
		}
		code, out, errOut = runCLI(append(target, "--backend", "http", command), "", factory)
		if code != 2 || out != "" || !strings.Contains(errOut, "--backend has no meaning") {
			t.Errorf("%s --backend: exit %d, %q, stderr %q", command, code, out, errOut)
		}
	}
}

// Neither command asks for a password, even where the inventory says to prompt.
func TestPresentedCommandsDoNotPrompt(t *testing.T) {
	inventory := filepath.Join(t.TempDir(), "inventory.toml")
	if err := os.WriteFile(inventory, []byte("[switches.a]\nmodel = \"gs305ep\"\nhost = \"192.0.2.1\"\nhttp_password = \"prompt\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, command := range []string{"https-certificate", "ssh-host-key"} {
		code, out, errOut := runCLI([]string{"--config", inventory, "--switch", "a", command}, "secret\n", nil)
		if code == 0 || out != "" || strings.Contains(strings.ToLower(errOut), "password") || !strings.Contains(errOut, "gs305ep") {
			t.Errorf("%s: exit %d, %q, stderr %q", command, code, out, errOut)
		}
	}
}
