package main

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	netgearswitch "github.com/mithro/go-netgear-switch-library"
	"github.com/mithro/go-netgear-switch-library/cmd/internal/resolve"
	"github.com/mithro/go-netgear-switch-library/virtual"
)

func TestUploadHostKeyTool(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	public, err := ssh.NewPublicKey(&key.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	keyPEM := string(pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)}))
	vsw := startVirtualSwitch(t, "m4300-24x")
	vsw.State.LockState()
	vsw.State.Services["telnet"] = virtual.ServiceSim{Enabled: true}
	vsw.State.Services["ssh"] = virtual.ServiceSim{Enabled: true, Present: "RSA"}
	vsw.State.ScpFiles = map[string]string{"scp://keys@192.0.2.5/k.key": keyPEM}
	vsw.State.UnlockState()
	before := newSwitch
	t.Cleanup(func() { newSwitch = before })
	newSwitch = func(resolve.Params, ...resolve.Option) (*netgearswitch.Switch, error) {
		m, err := netgearswitch.GetModel("m4300-24x")
		if err != nil {
			return nil, err
		}
		return netgearswitch.New(m, vsw.Host, netgearswitch.WithCLIPassword("password"), netgearswitch.WithTelnetPort(vsw.TelnetPort), netgearswitch.WithSSHPort(vsw.SSHPort))
	}
	call := func(more map[string]any) map[string]any {
		args := map[string]any{
			"host": "192.0.2.1", "model": "m4300-24x", "backend": "telnet", "scp_source": "keys@192.0.2.5", "scp_password": "hunter2",
			"remote_file": "/k.key", "public_key": string(ssh.MarshalAuthorizedKey(public)),
		}
		for name, value := range more {
			args[name] = value
		}
		return jsonObjectOf(t, callTool(t, newTestSession(t, BuildServer(writeEnabledEnv(nil))), "upload_ssh_host_key_scp", args))
	}
	if text, _ := call(nil)["error"].(string); !strings.Contains(text, "SSH is on") {
		t.Errorf("without force: %q", text)
	}
	if text, _ := call(map[string]any{"public_key": keyPEM, "force": true})["error"].(string); !strings.Contains(text, "is a private one") || strings.Contains(text, "BEGIN") {
		t.Errorf("a private key: %q", text)
	}
	if got := call(map[string]any{"backend": "ssh", "force": true}); got["unsupported"] == nil {
		t.Errorf("over SSH: %v", got)
	}
	got := call(map[string]any{"force": true})
	if got["ok"] != true || got["op"] != "upload_ssh_host_key_scp" || got["sha256"] != ssh.FingerprintSHA256(public) || len(got["warnings"].([]any)) == 0 {
		t.Errorf("%v", got)
	}
}
