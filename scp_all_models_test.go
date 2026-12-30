package netgearswitch

// scp_all_models_test.go: a whole certificate copy over real connections to the
// virtual switch, on every model that has one.

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/mithro/go-netgear-switch-library/fastpath"
	"github.com/mithro/go-netgear-switch-library/model"
	"github.com/mithro/go-netgear-switch-library/virtual"
)

func TestCertificateCopyOnEveryModel(t *testing.T) {
	ctx := context.Background()
	var tried []string
	for key := range fastpath.ScpCertProfiles {
		tried = append(tried, key)
		for _, kind := range []cliTransportKind{cliTransportSSH, cliTransportTelnet} {
			for _, wasOn := range []bool{true, false} {
				t.Run(key+"/"+kind.String()+map[bool]string{true: "/HTTPS on", false: "/HTTPS off"}[wasOn], func(t *testing.T) {
					m, err := model.GetModel(key)
					if err != nil {
						t.Fatal(err)
					}
					if !m.HasBackend(kind.backend()) {
						t.Skipf("%s has no %s", key, kind)
					}
					vsw, err := virtual.NewVirtualSwitch(key, virtual.WithCLIPassword("password"))
					if err != nil {
						t.Fatal(err)
					}
					if err := vsw.Start(); err != nil {
						t.Fatal(err)
					}
					t.Cleanup(func() { _ = vsw.Stop() })
					sw, err := New(m, "127.0.0.1", WithSSHPort(vsw.SSHPort), WithTelnetPort(vsw.TelnetPort), WithHTTPSPort(vsw.HTTPSPort),
						WithCLIPassword("password"), WithBackend(kind.backend()))
					if err != nil {
						t.Fatal(err)
					}
					t.Cleanup(func() { _ = sw.Close() })
					session, err := sw.cliSession(kind)
					if err != nil {
						t.Fatal(err)
					}
					first := "no ip http secure-server"
					if wasOn {
						first = "ip http secure-server"
					}
					if _, err := session.Run(ctx, first); err != nil {
						t.Fatal(err)
					}
					if got := httpsIsOn(t, sw); got != wasOn {
						t.Fatalf("after %q the fake reports HTTPS on: %v", first, got)
					}
					if wasOn { // the switch takes no certificate while HTTPS is on
						_, err := session.RunSCPCopy(ctx, "copy scp://user@host/x nvram:sslpem-server", "pw")
						if !errors.Is(err, fastpath.ErrCliCommandRejected) || !strings.Contains(err.Error(), "must be disabled prior to upgrade") {
							t.Fatalf("a copy with HTTPS on = %v, want the switch's refusal", err)
						}
					}
					if kind == defaultCLITransportKind(m) {
						certPEM, keyPEM := uploadPair(t)
						vsw.State.LockState()
						vsw.State.ScpFiles = map[string]string{"scp://user@host/staging/127-0-0-1-server.pem": certPEM + keyPEM}
						vsw.State.UnlockState()
						from := stagedCertificate(true)
						from.CertPEM = certPEM
						err = sw.UploadCertificateSCP(ctx, from, true)
					} else { // the Switch always uses SSH where there is one
						err = fastpath.DeployCertificateSCP(ctx, session, m, "user@host", "pw", "/staging", "cert", true)
					}
					if err != nil {
						t.Fatal(err)
					}
					// A new certificate leaves HTTPS on, whatever it was before.
					if !httpsIsOn(t, sw) {
						t.Error("HTTPS is off after the copy")
					}
					vsw.State.LockState()
					defer vsw.State.UnlockState()
					if d := vsw.State.ScpCertDeploy; d == nil || len(d.Copies) != 2 || !d.Saved {
						t.Errorf("the switch got %+v, want two files and a save", d)
					}
				})
			}
		}
	}
	slices.Sort(tried)
	if want := []string{"gsm7252ps", "m4300-16x", "m4300-24x"}; !slices.Equal(tried, want) {
		t.Errorf("models tried = %v, want %v", tried, want)
	}
}

func httpsIsOn(t *testing.T, sw *Switch) bool {
	t.Helper()
	services, err := sw.GetServices(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range services {
		if s.Name == "https" {
			return s.Enabled
		}
	}
	t.Fatal("no https service")
	return false
}

// The fake must not take a copy on a model that has none.
func TestCertificateCopyIsRefusedByOtherModels(t *testing.T) {
	vsw, err := virtual.NewVirtualSwitch("gsm7228ps", virtual.WithCLIPassword("password"))
	if err != nil {
		t.Fatal(err)
	}
	if err := vsw.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = vsw.Stop() })
	sw := newCLISwitch(t, "gsm7228ps", WithTelnetPort(vsw.TelnetPort), WithCLIPassword("password"))
	sw.host = "127.0.0.1"
	t.Cleanup(func() { _ = sw.Close() })
	session, err := sw.cliSession(cliTransportTelnet)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := session.RunSCPCopy(context.Background(), "copy scp://u@h/x nvram:sslpem-server", "pw"); err == nil {
		t.Error("the copy succeeded")
	}
}
