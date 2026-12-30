package netgearswitch

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"strings"
	"testing"
	"time"

	"github.com/mithro/go-netgear-switch-library/internal/presented"
	"github.com/mithro/go-netgear-switch-library/model"
	"github.com/mithro/go-netgear-switch-library/virtual"
)

// newPair makes a certificate and key for the test; none belongs in the repository.
func newPair(t *testing.T, bits int, change func(*x509.Certificate)) (certPEM, keyPEM string) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, bits)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: "switch.example"}, DNSNames: []string{"switch.example"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
	}
	if change != nil {
		change(template)
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})),
		string(pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)}))
}

func uploadPair(t *testing.T) (certPEM, keyPEM string) { return newPair(t, 2048, nil) }

func shortWait(t *testing.T) {
	t.Helper()
	wait, poll := certificateWait, certificatePoll
	certificateWait, certificatePoll = 100*time.Millisecond, 10*time.Millisecond
	t.Cleanup(func() { certificateWait, certificatePoll = wait, poll })
}

func TestCheckCertificate(t *testing.T) {
	cert, key := uploadPair(t)
	_, otherKey := uploadPair(t)
	small, smallKey := newPair(t, 1024, nil)
	old, oldKey := newPair(t, 2048, func(c *x509.Certificate) { c.NotAfter = time.Now().Add(-time.Minute) })
	early, earlyKey := newPair(t, 2048, func(c *x509.Certificate) { c.NotBefore = time.Now().Add(time.Minute) })
	for _, tt := range []struct{ name, cert, key, host, says, warns string }{
		{"good", cert, key, "switch.example", "", ""},
		{"good, with a port", cert, key, "switch.example:8080", "", ""},
		{"key first in one file", key + cert, key, "switch.example", "", ""},
		{"no key to look at", cert, "", "switch.example", "", ""},
		{"another name", cert, key, "192.0.2.1", "", `does not name "192.0.2.1"`},
		{"another key", cert, otherKey, "switch.example", "private key cannot be used", ""},
		{"no key in the file", cert, "nothing", "switch.example", "private key cannot be used", ""},
		{"1024 bits", small, smallKey, "switch.example", "1024 bits", ""},
		{"ended", old, oldKey, "switch.example", "no longer valid", ""},
		{"not begun", early, earlyKey, "switch.example", "not valid yet", ""},
		{"no certificate", "nothing", key, "switch.example", "no PEM certificate", ""},
		{"a broken one", "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n", key, "switch.example", "cannot be read", ""},
	} {
		warnings, err := CheckCertificate(tt.cert, tt.key, tt.host)
		if tt.says == "" && err != nil || tt.says != "" && (!errors.Is(err, ErrConfig) || !strings.Contains(err.Error(), tt.says)) {
			t.Errorf("%s: %v, want %q", tt.name, err, tt.says)
		}
		if got := strings.Join(warnings, "\n"); (got == "") != (tt.warns == "") || !strings.Contains(got, tt.warns) {
			t.Errorf("%s: warnings %q, want %q", tt.name, got, tt.warns)
		}
	}
	ec, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalECPrivateKey(ec)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := CheckCertificate(cert, string(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der})), "switch.example"); !errors.Is(err, ErrConfig) {
		t.Errorf("a key of another type: %v", err)
	}
}

func startFake(t *testing.T, modelKey string) (*virtual.VirtualSwitch, *Switch) {
	t.Helper()
	vsw, err := virtual.NewVirtualSwitch(modelKey)
	if err != nil {
		t.Fatal(err)
	}
	if err := vsw.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = vsw.Stop() })
	m, err := model.GetModel(modelKey)
	if err != nil {
		t.Fatal(err)
	}
	host := vsw.Host
	if m.HasBackend(model.BackendSSH) {
		host = vsw.Host
	} else {
		host = fmt.Sprintf("%s:%d", host, vsw.HTTPPort)
	}
	sw, err := New(m, host, WithHTTPPassword("password"), WithHTTPSPort(vsw.HTTPSPort), WithSSHPort(max(vsw.SSHPort, 1)))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = sw.Close() })
	return vsw, sw
}

func setHTTPS(vsw *virtual.VirtualSwitch, on bool) {
	vsw.State.LockState()
	defer vsw.State.UnlockState()
	https := vsw.State.Services["https"]
	https.Enabled = on
	vsw.State.Services["https"] = https
}

func TestUploadCertificateLooksAtWhatTheSwitchPresents(t *testing.T) {
	shortWait(t)
	ctx := t.Context()
	for _, key := range []string{"gsm7228ps", "gs728tpp"} {
		vsw, sw := startFake(t, key)
		certPEM, keyPEM := uploadPair(t)
		uploaded := func() bool {
			vsw.State.LockState()
			defer vsw.State.UnlockState()
			return vsw.State.UploadedCert != nil
		}

		if err := sw.UploadCertificate(ctx, certPEM, keyPEM, false); !errors.Is(err, ErrProtectedPort) || !strings.Contains(err.Error(), "unencrypted") || uploaded() {
			t.Errorf("%s without force: %v", key, err)
		}
		_, otherKey := uploadPair(t)
		if err := sw.UploadCertificate(ctx, certPEM, otherKey, true); !errors.Is(err, ErrConfig) || uploaded() {
			t.Errorf("%s with another key: %v", key, err)
		}
		if err := sw.UploadCertificate(ctx, certPEM, keyPEM, true); err != nil {
			t.Errorf("%s: %v", key, err)
		}
		cert, err := firstCertificate(certPEM)
		if err != nil {
			t.Fatal(err)
		}
		if got, err := sw.GetHTTPSCertificate(ctx); err != nil || got.SHA256 != presented.Fingerprint(cert.Raw) {
			t.Errorf("%s presents %+v, %v", key, got, err)
		}

		setHTTPS(vsw, false)
		err = sw.UploadCertificate(ctx, certPEM, keyPEM, true)
		if !errors.Is(err, ErrCouldNotRead) || errors.Is(err, ErrCertificateNotInUse) || !strings.Contains(err.Error(), "accepted the certificate, but whether the switch uses it is NOT KNOWN") {
			t.Errorf("%s with HTTPS off: %v", key, err)
		}
		setHTTPS(vsw, true)
	}
}

func TestUploadCertificateSCPLooksAtWhatTheSwitchPresents(t *testing.T) {
	shortWait(t)
	ctx := t.Context()
	for _, key := range []string{"gsm7252ps", "m4300-24x", "m4300-16x"} {
		vsw, sw := startFake(t, key)
		certPEM, keyPEM := uploadPair(t)
		_, otherKey := uploadPair(t)
		old, _ := newPair(t, 2048, func(c *x509.Certificate) { c.NotAfter = time.Now().Add(-time.Minute) })
		from := stagedCertificate(false)
		put := func(file string) {
			vsw.State.LockState()
			defer vsw.State.UnlockState()
			vsw.State.ScpFiles = map[string]string{"scp://user@host/staging/" + strings.ReplaceAll(vsw.Host, ".", "-") + "-server.pem": file}
		}
		touched := func() bool {
			vsw.State.LockState()
			defer vsw.State.UnlockState()
			return vsw.State.ScpCertDeploy != nil
		}
		put(certPEM + keyPEM)

		from.CertPEM = certPEM
		if err := sw.UploadCertificateSCP(ctx, from, false); !errors.Is(err, ErrProtectedPort) || !strings.Contains(err.Error(), "saves the whole") || touched() {
			t.Errorf("%s without force: %v", key, err)
		}
		from.CertPEM = old
		if err := sw.UploadCertificateSCP(ctx, from, true); !errors.Is(err, ErrConfig) || touched() {
			t.Errorf("%s with an old certificate: %v", key, err)
		}

		// A file whose key does not fit is copied, and not used.
		from.CertPEM = certPEM
		put(certPEM + otherKey)
		if err := sw.UploadCertificateSCP(ctx, from, true); !errors.Is(err, ErrCertificateNotInUse) || !strings.Contains(err.Error(), "copied and the configuration saved") {
			t.Errorf("%s with a bad file: %v, want ErrCertificateNotInUse", key, err)
		}
		from.CertPEM = ""
		if err := sw.UploadCertificateSCP(ctx, from, true); !errors.Is(err, ErrCertificateNotInUse) || !strings.Contains(err.Error(), "had before") {
			t.Errorf("%s with a bad file and no copy: %v, want ErrCertificateNotInUse", key, err)
		}

		put(certPEM + keyPEM)
		if err := sw.UploadCertificateSCP(ctx, from, true); err != nil {
			t.Errorf("%s without a copy: %v", key, err)
		}
		from.CertPEM = certPEM
		if err := sw.UploadCertificateSCP(ctx, from, true); err != nil {
			t.Errorf("%s again, with a copy: %v", key, err)
		}

		// Without a copy, and with nothing to compare with, nobody knows.
		setHTTPS(vsw, false)
		from.CertPEM = ""
		if err := sw.UploadCertificateSCP(ctx, from, true); !errors.Is(err, ErrCouldNotRead) || !strings.Contains(err.Error(), "NOT KNOWN") {
			t.Errorf("%s, HTTPS off before: %v, want ErrCouldNotRead", key, err)
		}
	}
}

// A web server that restarts is given time, and the wait ends with ctx.
func TestConfirmCertificateWaits(t *testing.T) {
	shortWait(t)
	certificateWait = 5 * time.Second
	certPEM, _ := uploadPair(t)
	want, err := firstCertificate(certPEM)
	if err != nil {
		t.Fatal(err)
	}
	sw := newCLISwitch(t, "gsm7252ps")
	looks := 0
	sw.readCertificate = func(context.Context) (model.PresentedCertificate, error) {
		looks++
		switch looks {
		case 1:
			return model.PresentedCertificate{SHA256: "old", KeyProven: true}, nil
		case 2:
			return model.PresentedCertificate{}, model.ErrCouldNotRead
		}
		return model.PresentedCertificate{SHA256: presented.Fingerprint(want.Raw), KeyProven: true}, nil
	}
	if err := sw.confirmCertificate(t.Context(), "sent", want, nil); err != nil || looks != 3 {
		t.Errorf("%v after %d looks, want success at the third", err, looks)
	}

	ctx, cancel := context.WithCancel(t.Context())
	sw.readCertificate = func(context.Context) (model.PresentedCertificate, error) {
		time.AfterFunc(5*time.Millisecond, cancel)
		return model.PresentedCertificate{SHA256: "old", KeyProven: true}, nil
	}
	if err := sw.confirmCertificate(ctx, "sent", want, nil); !errors.Is(err, context.Canceled) || !errors.Is(err, ErrCertificateNotInUse) {
		t.Errorf("cancelled: %v", err)
	}

	shortWait(t)
	sw.readCertificate = func(context.Context) (model.PresentedCertificate, error) {
		return model.PresentedCertificate{SHA256: presented.Fingerprint(want.Raw), Warnings: []string{"the connection ended", "old"}}, nil
	}
	if err := sw.confirmCertificate(t.Context(), "sent", want, nil); !errors.Is(err, ErrCouldNotRead) || errors.Is(err, ErrCertificateNotInUse) || !strings.Contains(err.Error(), "NOT KNOWN: the connection ended:") {
		t.Errorf("key not proven: %v", err)
	}
}
