package netgearswitch_test

import (
	"context"
	"crypto"
	"crypto/dsa" //nolint:staticcheck // old switches have DSA host keys
	"crypto/rand"
	"crypto/rsa"
	"errors"
	"io"
	"slices"
	"strings"
	"testing"

	netgearswitch "github.com/mithro/go-netgear-switch-library"
	"github.com/mithro/go-netgear-switch-library/fastpath"
	"github.com/mithro/go-netgear-switch-library/model"
	"github.com/mithro/go-netgear-switch-library/virtual"
)

func telnetSwitch(t *testing.T, key string, vsw *virtual.VirtualSwitch) *netgearswitch.Switch {
	t.Helper()
	return pinnedSwitch(t, key, vsw.Host, vsw.SSHPort, vsw.HTTPSPort, netgearswitch.WithTelnetPort(vsw.TelnetPort), netgearswitch.WithBackend(model.BackendTelnet))
}

// Replacing a host key, from beginning to end, as a user would.
func TestReplaceTheHostKey(t *testing.T) {
	for _, key := range sshModels {
		vsw := startVirtualSwitch(t, key)
		vsw.State.LockState()
		for _, name := range []string{"http", "https", "ssh", "telnet"} {
			vsw.State.Services[name] = virtual.ServiceSim{Enabled: true, Present: map[bool]string{true: "Both"}[name == "ssh"]}
		}
		vsw.State.UnlockState()
		sw, ctx := telnetSwitch(t, key, vsw), t.Context()

		if _, err := sw.DeleteSSHHostKey(ctx, netgearswitch.SSHKeyRSA, netgearswitch.Write{Force: true}); !errors.Is(err, fastpath.ErrNothingChanged) || !strings.Contains(err.Error(), "SSH is on") {
			t.Errorf("%s with SSH on: %v", key, err)
		}
		if _, err := sw.SetService(ctx, netgearswitch.ServiceSSH, false, netgearswitch.Write{}); err != nil {
			t.Fatal(err)
		}
		if _, err := sw.GenerateSSHHostKey(ctx, netgearswitch.SSHKeyRSA, netgearswitch.Write{Force: true}); !errors.Is(err, fastpath.ErrNothingChanged) || !strings.Contains(err.Error(), "delete it first") {
			t.Errorf("%s with a key: %v", key, err)
		}
		if _, err := sw.DeleteSSHHostKey(ctx, netgearswitch.SSHKeyRSA, netgearswitch.Write{}); !errors.Is(err, netgearswitch.ErrLockOut) {
			t.Errorf("%s without force: %v", key, err)
		}
		got, err := sw.DeleteSSHHostKey(ctx, netgearswitch.SSHKeyRSA, netgearswitch.Write{Force: true})
		if err != nil || !slices.Equal(got.After.Present, []netgearswitch.SSHKeyType{netgearswitch.SSHKeyDSA}) {
			t.Errorf("%s delete: %+v, %v", key, got, err)
		}
		got, err = sw.GenerateSSHHostKey(ctx, netgearswitch.SSHKeyRSA, netgearswitch.Write{})
		if err != nil || !got.Changed || len(got.After.Present) != 2 {
			t.Errorf("%s generate: %+v, %v", key, got, err)
		}
		if s, err := sw.GetSSHHostKeyStatus(ctx); err != nil || s.SSHEnabled || len(s.Present) != 2 {
			t.Errorf("%s: %+v, %v", key, s, err)
		}
	}
}

// Every other backend refuses, and says which one works if one does.
func TestHostKeysUnsupported(t *testing.T) {
	calls := map[string]func(context.Context, *netgearswitch.Switch, *model.Backend) error{
		"generate": func(ctx context.Context, sw *netgearswitch.Switch, b *model.Backend) error {
			_, err := sw.GenerateSSHHostKey(ctx, netgearswitch.SSHKeyRSA, netgearswitch.Write{Force: true, Backend: b})
			return err
		},
		"delete": func(ctx context.Context, sw *netgearswitch.Switch, b *model.Backend) error {
			_, err := sw.DeleteSSHHostKey(ctx, netgearswitch.SSHKeyRSA, netgearswitch.Write{Force: true, Backend: b})
			return err
		},
	}
	calls["upload"] = func(ctx context.Context, sw *netgearswitch.Switch, b *model.Backend) error {
		_, err := sw.UploadSSHHostKeySCP(ctx, netgearswitch.SCPHostKey{Source: "a@192.0.2.5", File: "/k", PublicKey: publicKey()}, netgearswitch.Write{Force: true, Backend: b})
		return err
	}
	for _, m := range model.Models() {
		vsw := startVirtualSwitch(t, m.Key)
		sw, err := netgearswitch.New(m, vsw.Host, netgearswitch.WithHTTPPassword("password"), netgearswitch.WithHTTPSPort(vsw.HTTPSPort),
			netgearswitch.WithSNMPWriteCommunityResolver(func() (*string, error) { return model.Ptr("private"), nil }),
			netgearswitch.WithSSHPort(vsw.SSHPort), netgearswitch.WithTelnetPort(vsw.TelnetPort))
		if err != nil {
			t.Fatal(err)
		}
		works := slices.Contains(sshModels, m.Key)
		for name, call := range calls {
			err := call(t.Context(), sw, nil)
			if !errors.Is(err, netgearswitch.ErrUnsupportedCapability) || strings.Contains(err.Error(), "request backend telnet") != works {
				t.Errorf("%s %s: %v", m.Key, name, err)
			}
			for _, b := range m.Backends {
				if works && b == model.BackendTelnet {
					continue
				}
				if err := call(t.Context(), sw, &b); !errors.Is(err, netgearswitch.ErrUnsupportedCapability) {
					t.Errorf("%s %s over %s: %v", m.Key, name, b, err)
				}
			}
		}
		_ = sw.Close()
	}
	sw := telnetSwitch(t, "m4300-24x", startVirtualSwitch(t, "m4300-24x"))
	if _, err := sw.GenerateSSHHostKey(t.Context(), "ecdsa", netgearswitch.Write{}); !errors.Is(err, netgearswitch.ErrConfig) {
		t.Errorf("ecdsa: %v", err)
	}
}

// dsaSigner makes a server offer a DSA key. No client gets as far as a signature.
type dsaSigner struct{ key *dsa.PrivateKey }

func (s dsaSigner) Public() crypto.PublicKey { return &s.key.PublicKey }

func (dsaSigner) Sign(io.Reader, []byte, crypto.SignerOpts) ([]byte, error) {
	return nil, errors.New("not needed")
}

// What the warnings say of 1024 bits and DSA holds for this library's own client.
func TestLoginWithTheHostKeysOfASwitch(t *testing.T) {
	small, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Fatal(err)
	}
	vsw := startWith(t, "gsm7252ps", virtual.WithSSHHostKey(small))
	if ports, err := pinnedSwitch(t, "gsm7252ps", vsw.Host, vsw.SSHPort, vsw.HTTPSPort).GetPorts(t.Context(), overSSH()); err != nil || len(ports) == 0 {
		t.Errorf("RSA with 1024 bits: %d ports, %v", len(ports), err)
	}

	var old dsa.PrivateKey
	if err := dsa.GenerateParameters(&old.Parameters, rand.Reader, dsa.L1024N160); err != nil {
		t.Fatal(err)
	}
	if err := dsa.GenerateKey(&old, rand.Reader); err != nil {
		t.Fatal(err)
	}
	vsw = startWith(t, "gsm7252ps", virtual.WithSSHHostKey(dsaSigner{&old}))
	if _, err := pinnedSwitch(t, "gsm7252ps", vsw.Host, vsw.SSHPort, vsw.HTTPSPort).GetPorts(t.Context(), overSSH()); err == nil || !strings.Contains(err.Error(), "host key") {
		t.Errorf("DSA only: %v, want no common host key algorithm", err)
	}
}
