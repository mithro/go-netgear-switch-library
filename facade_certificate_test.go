package netgearswitch_test

import (
	"errors"
	"slices"
	"strings"
	"testing"

	netgearswitch "github.com/mithro/go-netgear-switch-library"
	"github.com/mithro/go-netgear-switch-library/model"
	"github.com/mithro/go-netgear-switch-library/virtual"
)

func setHTTPS(vsw *virtual.VirtualSwitch, https virtual.ServiceSim) {
	vsw.State.LockState()
	defer vsw.State.UnlockState()
	vsw.State.Services["https"] = https
}

// Replacing the certificate, from beginning to end, as a user would. The HTTPS server
// shows that it is another one.
func TestReplaceTheCertificateOnTheSwitch(t *testing.T) {
	for _, key := range sshModels {
		vsw := startVirtualSwitch(t, key)
		vsw.State.LockState()
		for _, name := range []string{"http", "https", "ssh", "telnet"} {
			vsw.State.Services[name] = virtual.ServiceSim{Enabled: true}
		}
		vsw.State.UnlockState()
		setHTTPS(vsw, virtual.ServiceSim{Enabled: true, Present: "Yes"})
		for _, backend := range []netgearswitch.Backend{netgearswitch.BackendSSH, netgearswitch.BackendTelnet} {
			sw, ctx := pinnedSwitch(t, key, vsw.Host, vsw.SSHPort, vsw.HTTPSPort, netgearswitch.WithTelnetPort(vsw.TelnetPort), netgearswitch.WithBackend(backend)), t.Context()
			old := certificateOf(t, sw)
			if _, err := sw.DeleteHTTPSCertificate(ctx, netgearswitch.Write{}); !errors.Is(err, netgearswitch.ErrLockOut) || !strings.Contains(err.Error(), "HTTPS is on") {
				t.Errorf("%s with HTTPS on: %v", key, err)
			}
			if _, err := sw.SetService(ctx, netgearswitch.ServiceHTTPS, false, netgearswitch.Write{}); err != nil {
				t.Fatal(err)
			}
			if _, err := sw.GenerateHTTPSCertificate(ctx, netgearswitch.Write{}); !errors.Is(err, netgearswitch.ErrLockOut) || !strings.Contains(err.Error(), "REPLACED") {
				t.Errorf("%s with a certificate: %v", key, err)
			}
			if got, err := sw.DeleteHTTPSCertificate(ctx, netgearswitch.Write{Force: true}); err != nil || !got.Changed || *got.After.Present {
				t.Errorf("%s delete: %+v, %v", key, got, err)
			}
			if got, err := sw.GenerateHTTPSCertificate(ctx, netgearswitch.Write{}); err != nil || !got.Changed || !*got.After.Present {
				t.Errorf("%s generate: %+v, %v", key, got, err)
			}
			if _, err := sw.SetService(ctx, netgearswitch.ServiceHTTPS, true, netgearswitch.Write{}); err != nil {
				t.Fatal(err)
			}
			if s, err := sw.GetHTTPSCertificateStatus(ctx); err != nil || !s.HTTPSEnabled || !*s.Present || *s.Generating {
				t.Errorf("%s: %+v, %v", key, s, err)
			}
			if certificateOf(t, sw) == old {
				t.Errorf("%s: the switch still presents the old certificate", key)
			}
		}
	}
}

// A pin will not fit the new certificate, so that needs force, and says how to get the new.
func TestGenerateWithAPinnedCertificate(t *testing.T) {
	vsw := startVirtualSwitch(t, "m4300-16x")
	setHTTPS(vsw, virtual.ServiceSim{Present: "No"})
	sw := pinnedSwitch(t, "m4300-16x", vsw.Host, vsw.SSHPort, vsw.HTTPSPort, netgearswitch.WithBackend(netgearswitch.BackendSSH), netgearswitch.WithHTTPSCertificate(strings.Repeat("ab", 32)))
	_, err := sw.GenerateHTTPSCertificate(t.Context(), netgearswitch.Write{})
	if !errors.Is(err, netgearswitch.ErrLockOut) || !strings.Contains(err.Error(), "https.certificate_sha256") || !strings.Contains(err.Error(), "https-certificate") {
		t.Errorf("without force: %v", err)
	}
	if got, err := sw.GenerateHTTPSCertificate(t.Context(), netgearswitch.Write{Force: true}); err != nil || !got.Changed {
		t.Errorf("with force: %+v, %v", got, err)
	}
	got, err := sw.DeleteHTTPSCertificate(t.Context(), netgearswitch.Write{Force: true})
	if err != nil || !strings.Contains(strings.Join(got.Warnings, "\n"), "is pinned") {
		t.Errorf("delete: %+v, %v", got, err)
	}
}

// Every other backend refuses, and says which one works if one does.
func TestCertificateOnTheSwitchUnsupported(t *testing.T) {
	for _, m := range model.Models() {
		vsw := startVirtualSwitch(t, m.Key)
		sw, err := netgearswitch.New(m, vsw.Host, netgearswitch.WithHTTPPassword("password"), netgearswitch.WithHTTPSPort(vsw.HTTPSPort),
			netgearswitch.WithSNMPCommunity("public"), netgearswitch.WithSNMPWriteCommunityResolver(func() (*string, error) { return model.Ptr("private"), nil }),
			netgearswitch.WithSSHPort(vsw.SSHPort), netgearswitch.WithTelnetPort(vsw.TelnetPort))
		if err != nil {
			t.Fatal(err)
		}
		works := slices.Contains(sshModels, m.Key)
		for name, call := range map[string]func(*model.Backend) error{
			"generate": func(b *model.Backend) error {
				_, err := sw.GenerateHTTPSCertificate(t.Context(), netgearswitch.Write{Force: true, Backend: b})
				return err
			},
			"delete": func(b *model.Backend) error {
				_, err := sw.DeleteHTTPSCertificate(t.Context(), netgearswitch.Write{Force: true, Backend: b})
				return err
			},
			"status": func(b *model.Backend) error {
				if b == nil {
					_, err := sw.GetHTTPSCertificateStatus(t.Context())
					return err
				}
				_, err := sw.GetHTTPSCertificateStatus(t.Context(), netgearswitch.WithReadBackend(*b))
				return err
			},
		} {
			err := call(nil)
			if !errors.Is(err, netgearswitch.ErrUnsupportedCapability) || strings.Contains(err.Error(), "request backend ssh") != works {
				t.Errorf("%s %s: %v", m.Key, name, err)
			}
			for _, b := range m.Backends {
				if works && (b == model.BackendTelnet || b == model.BackendSSH || b == model.BackendConsole) {
					continue
				}
				if err := call(&b); !errors.Is(err, netgearswitch.ErrUnsupportedCapability) {
					t.Errorf("%s %s over %s: %v", m.Key, name, b, err)
				}
			}
		}
		_ = sw.Close()
	}
}
