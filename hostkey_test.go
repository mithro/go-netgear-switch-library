package netgearswitch_test

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"testing"

	"golang.org/x/crypto/ssh"

	netgearswitch "github.com/mithro/go-netgear-switch-library"
	"github.com/mithro/go-netgear-switch-library/fastpath"
	"github.com/mithro/go-netgear-switch-library/model"
	"github.com/mithro/go-netgear-switch-library/virtual"
)

// makeHostKey returns a new RSA key as PEM and its public key.
func makeHostKey(bits int) (keyPEM string, public ssh.PublicKey) {
	key, err := rsa.GenerateKey(rand.Reader, bits)
	if err != nil {
		panic(err)
	}
	if public, err = ssh.NewPublicKey(&key.PublicKey); err != nil {
		panic(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)})), public
}

func newHostKey(t *testing.T) (keyPEM, fingerprint string) {
	t.Helper()
	text, public := makeHostKey(2048)
	return text, ssh.FingerprintSHA256(public)
}

var publicKey = sync.OnceValue(func() string {
	_, public := makeHostKey(2048)
	return string(ssh.MarshalAuthorizedKey(public))
})

const hostKeyURL = "scp://keys@192.0.2.5/staging/switch.key"

// keyedSwitch is a fake with these services and that file on the SCP server.
func keyedSwitch(t *testing.T, model string, ssh virtual.ServiceSim, file string) *virtual.VirtualSwitch {
	t.Helper()
	vsw := startVirtualSwitch(t, model)
	vsw.State.LockState()
	defer vsw.State.UnlockState()
	vsw.State.Services["telnet"], vsw.State.Services["ssh"] = virtual.ServiceSim{Enabled: true}, ssh
	vsw.State.Services["https"] = virtual.ServiceSim{Enabled: true} // which only a certificate needs off
	vsw.State.ScpFiles = map[string]string{hostKeyURL: file}
	return vsw
}

func sshOf(vsw *virtual.VirtualSwitch) virtual.ServiceSim {
	vsw.State.LockState()
	defer vsw.State.UnlockState()
	return vsw.State.Services["ssh"]
}

// One's own key in place of the switch's, with SSH on and with SSH off.
func TestUploadSSHHostKeySCP(t *testing.T) {
	for _, modelKey := range sshModels {
		for _, on := range []bool{true, false} {
			t.Run(fmt.Sprintf("%s/%v", modelKey, on), func(t *testing.T) {
				keyPEM, fingerprint := newHostKey(t)
				vsw := keyedSwitch(t, modelKey, virtual.ServiceSim{Enabled: on, Present: "Both"}, keyPEM)
				sw, ctx := telnetSwitch(t, modelKey, vsw), t.Context()
				key := netgearswitch.SCPHostKey{Source: "keys@192.0.2.5", Password: "hunter2", File: "/staging/switch.key", KeyPEM: keyPEM}

				_, err := sw.UploadSSHHostKeySCP(ctx, key, netgearswitch.Write{})
				if !errors.Is(err, netgearswitch.ErrLockOut) || !strings.Contains(err.Error(), "REPLACED") || strings.Contains(err.Error(), "SSH is on") != on || sshOf(vsw).Enabled != on {
					t.Errorf("without force: %v", err)
				}
				got, err := sw.UploadSSHHostKeySCP(ctx, key, netgearswitch.Write{Force: true})
				if err != nil || !got.Changed || got.SHA256 != fingerprint || got.After.SSHEnabled != on || len(got.After.Present) != 2 {
					t.Fatalf("%+v, %v", got, err)
				}
				if warned := strings.Contains(strings.Join(got.Warnings, "\n"), "SSH is off, so nothing shows yet"); warned == on {
					t.Errorf("warnings %q", got.Warnings)
				}
				if !on {
					if _, err := sw.SetService(ctx, netgearswitch.ServiceSSH, true, netgearswitch.Write{}); err != nil {
						t.Fatal(err)
					}
				}
				// Now SSH works with a pin of the new fingerprint.
				pinned := pinnedSwitch(t, modelKey, vsw.Host, vsw.SSHPort, vsw.HTTPSPort, netgearswitch.WithSSHHostKey(got.SHA256), netgearswitch.WithBackend(model.BackendSSH))
				if _, err := pinned.GetHostname(ctx); err != nil {
					t.Error(err)
				}
			})
		}
	}
}

// Without anything at risk no force is needed. The public key is enough, and says so.
func TestUploadSSHHostKeySCPWithThePublicKey(t *testing.T) {
	keyPEM, public := makeHostKey(4096)
	vsw := keyedSwitch(t, "m4300-24x", virtual.ServiceSim{Present: "None"}, keyPEM)
	key := netgearswitch.SCPHostKey{Source: "keys@192.0.2.5", File: "/staging/switch.key", PublicKey: string(ssh.MarshalAuthorizedKey(public))}
	got, err := telnetSwitch(t, "m4300-24x", vsw).UploadSSHHostKeySCP(t.Context(), key, netgearswitch.Write{})
	if err != nil || got.SHA256 != ssh.FingerprintSHA256(public) || !slices.Equal(got.After.Present, []netgearswitch.SSHKeyType{netgearswitch.SSHKeyRSA}) ||
		!strings.Contains(strings.Join(got.Warnings, "\n"), "only the public key was checked") {
		t.Errorf("%+v, %v", got, err)
	}
}

func TestUploadSSHHostKeySCPOverTheConsole(t *testing.T) {
	keyPEM, _ := newHostKey(t)
	vsw := startWithConsole(t, "gsm7252ps")
	vsw.State.LockState()
	vsw.State.Services["ssh"] = virtual.ServiceSim{Present: "None"}
	vsw.State.ScpFiles = map[string]string{hostKeyURL: keyPEM}
	vsw.State.UnlockState()
	sw := consoleSwitch(t, "gsm7252ps", consolesOf(vsw)[0])
	key := netgearswitch.SCPHostKey{Source: "keys@192.0.2.5", Password: "hunter2", File: "/staging/switch.key", KeyPEM: keyPEM}
	if got, err := sw.UploadSSHHostKeySCP(t.Context(), key, netgearswitch.Write{}); err != nil || len(got.After.Present) != 1 {
		t.Errorf("%+v, %v", got, err)
	}

	if warning := sw.HostKeyUploadWarning(); warning != "" {
		t.Errorf("with an address: %s", warning)
	}
	_ = sw.Close() // it has one user at a time

	// With only the console given, nothing is looked for under its name.
	for _, device := range consolesOf(vsw) {
		vsw.State.LockState()
		vsw.State.Services["ssh"] = virtual.ServiceSim{Enabled: true, Present: "RSA"}
		vsw.State.UnlockState()
		sw := newSwitchAt(t, "gsm7252ps", device, netgearswitch.WithCLIPassword(recordPassword), netgearswitch.WithConsole(device, 0), netgearswitch.WithBackend(netgearswitch.BackendConsole))
		got, err := sw.UploadSSHHostKeySCP(t.Context(), key, netgearswitch.Write{Force: true})
		if err != nil || !got.After.SSHEnabled || !strings.Contains(strings.Join(got.Warnings, "\n"), "NOT KNOWN: only the switch's console is known") || !strings.Contains(sw.HostKeyUploadWarning(), "only the switch's console") {
			t.Errorf("%s: %+v, %v", device, got, err)
		}
		_ = sw.Close()
	}
}

// A pin needs force only if the new key is not among the pinned ones.
func TestUploadSSHHostKeySCPAndPins(t *testing.T) {
	keyPEM, fingerprint := newHostKey(t)
	key := netgearswitch.SCPHostKey{Source: "keys@192.0.2.5", File: "/staging/switch.key", KeyPEM: keyPEM}
	for pin, fits := range map[string]bool{fingerprint: true, otherKey: false} {
		vsw := keyedSwitch(t, "m4300-16x", virtual.ServiceSim{Present: "None"}, keyPEM)
		sw := pinnedSwitch(t, "m4300-16x", vsw.Host, vsw.SSHPort, vsw.HTTPSPort,
			netgearswitch.WithTelnetPort(vsw.TelnetPort), netgearswitch.WithBackend(model.BackendTelnet), netgearswitch.WithSSHHostKey(pin))
		_, err := sw.UploadSSHHostKeySCP(t.Context(), key, netgearswitch.Write{})
		if fits != (err == nil) || !fits && (!errors.Is(err, netgearswitch.ErrLockOut) || !strings.Contains(err.Error(), "not among the pinned ones")) || sshOf(vsw).Present != map[bool]string{true: "RSA", false: "None"}[fits] {
			t.Errorf("fits %v: %v", fits, err)
		}
	}
}

// Telnet and the console work with a host that has a port. Whether SSH is there to compare
// the key is another question, and without its port nothing is dialled for it.
func TestUploadSSHHostKeySCPToAHostWithAPort(t *testing.T) {
	keyPEM, fingerprint := newHostKey(t)
	key := netgearswitch.SCPHostKey{Source: "keys@192.0.2.5", File: "/staging/switch.key", KeyPEM: keyPEM}
	for _, known := range []bool{true, false} {
		vsw := keyedSwitch(t, "m4300-24x", virtual.ServiceSim{Enabled: true, Present: "RSA"}, keyPEM)
		options := []netgearswitch.SwitchOption{netgearswitch.WithHTTPPassword("password"), netgearswitch.WithTelnetPort(vsw.TelnetPort), netgearswitch.WithBackend(model.BackendTelnet)}
		if known {
			options = append(options, netgearswitch.WithSSHPort(vsw.SSHPort))
		}
		got, err := newSwitchAt(t, "m4300-24x", "127.0.0.1:"+unusedPort, options...).UploadSSHHostKeySCP(t.Context(), key, netgearswitch.Write{Force: true})
		warned := strings.Contains(strings.Join(got.Warnings, "\n"), "whether the switch uses the new key is NOT KNOWN")
		if err != nil || got.SHA256 != fingerprint || !got.After.SSHEnabled || warned == known {
			t.Errorf("port of SSH known %v: %+v, %v", known, got, err)
		}
	}
}

// What goes wrong is said, SSH is on again, and no secret is in the error.
func TestUploadSSHHostKeySCPFails(t *testing.T) {
	keyPEM, fingerprint := newHostKey(t)
	otherPEM, _ := newHostKey(t)
	for name, tc := range map[string]struct {
		file, says string
		is         error
	}{
		"no such file":  {"", "Key file not valid!", fastpath.ErrCliCommandRejected},
		"another key":   {otherPEM, "presents another host key", nil},
		"not that form": {strings.ReplaceAll(keyPEM, "RSA PRIVATE", "PRIVATE"), "Key file not valid!", fastpath.ErrCliCommandRejected},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			vsw := keyedSwitch(t, "m4300-24x", virtual.ServiceSim{Enabled: true, Present: "RSA"}, tc.file)
			key := netgearswitch.SCPHostKey{Source: "keys@192.0.2.5", Password: "hunter2", File: "/staging/switch.key", KeyPEM: keyPEM}
			_, err := telnetSwitch(t, "m4300-24x", vsw).UploadSSHHostKeySCP(t.Context(), key, netgearswitch.Write{Force: true})
			var wrong *netgearswitch.WriteVerificationError
			if err == nil || !strings.Contains(err.Error(), tc.says) || tc.is != nil && !errors.Is(err, tc.is) || tc.is == nil && !errors.As(err, &wrong) {
				t.Errorf("%v", err)
			}
			if tc.is == nil && (!strings.Contains(err.Error(), fingerprint) || !strings.Contains(err.Error(), "in known_hosts")) {
				t.Errorf("the new fingerprint or the warnings are not in %v", err)
			}
			if err != nil && (strings.Contains(err.Error(), "hunter2") || strings.Contains(err.Error(), "BEGIN")) {
				t.Errorf("a secret in %v", err)
			}
			if !sshOf(vsw).Enabled {
				t.Error("SSH stayed off")
			}
		})
	}
}

func TestSCPHostKeyHidesItsSecrets(t *testing.T) {
	keyPEM, _ := newHostKey(t)
	key := netgearswitch.SCPHostKey{Source: "keys:hunter2@192.0.2.5", Password: "hunter2", File: "/k", KeyPEM: keyPEM, PublicKey: keyPEM}
	for _, format := range []string{"%v", "%+v", "%#v", "%s"} {
		for _, value := range []any{key, &key} {
			if got := fmt.Sprintf(format, value); strings.Contains(got, "hunter2") || strings.Contains(got, "BEGIN") || !strings.Contains(got, "192.0.2.5") {
				t.Errorf("%s: %s", format, got)
			}
		}
	}
}
