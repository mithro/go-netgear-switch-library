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
	"io"
	"math/big"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/mithro/go-netgear-switch-library/fastpath"
	"github.com/mithro/go-netgear-switch-library/internal/presented"
	"github.com/mithro/go-netgear-switch-library/internal/startfake"
	"github.com/mithro/go-netgear-switch-library/model"
	"github.com/mithro/go-netgear-switch-library/virtual"
	"github.com/mithro/go-netgear-switch-library/webui"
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
	wait, poll, first := certificateWait, certificatePoll, certificateFirstLook
	certificateWait, certificatePoll = time.Second, 10*time.Millisecond
	t.Cleanup(func() { certificateWait, certificatePoll, certificateFirstLook = wait, poll, first })
}

func TestCheckCertificate(t *testing.T) {
	switchAt := func(host string) *Switch {
		sw, err := New(modelOf(t, "gsm7228ps"), host)
		if err != nil {
			t.Fatal(err)
		}
		return sw
	}
	cert, key := uploadPair(t)
	_, otherKey := uploadPair(t)
	small, smallKey := newPair(t, 1024, nil)
	old, oldKey := newPair(t, 2048, func(c *x509.Certificate) { c.NotAfter = time.Now().Add(-time.Minute) })
	early, earlyKey := newPair(t, 2048, func(c *x509.Certificate) { c.NotBefore = time.Now().Add(time.Minute) })
	for _, tt := range []struct{ name, cert, key, host, says, warns string }{
		{"good", cert, key, "switch.example", "", ""},
		{"good, with a port", cert, key, "switch.example:8080", "", ""},
		{"key first in one file", key + cert, key, "switch.example", "", ""},
		{"key and certificate in one file, given twice", cert + key, cert + key, "switch.example", "", ""},
		{"an empty key", cert, "", "switch.example", "the private key is empty", ""},
		{"a blank key", cert, " \n", "switch.example", "give that file as the key too", ""},
		{"an empty key beside a file with both", cert + key, "", "switch.example", "the private key is empty", ""},
		{"a chain only in the key's file", cert, key + old, "switch.example", "", "1 certificate(s) that are not in the certificate's file"},
		{"a chain in both", cert + old, key + old, "switch.example", "", ""},
		{"another name", cert, key, "192.0.2.1", "", `does not name "192.0.2.1"`},
		{"another key", cert, otherKey, "switch.example", "private key cannot be used", ""},
		{"no key in the file", cert, "nothing", "switch.example", "private key cannot be used", ""},
		{"1024 bits", small, smallKey, "switch.example", "this library sends none below 2048", ""},
		{"ended", old, oldKey, "switch.example", "no longer valid", ""},
		{"not begun", early, earlyKey, "switch.example", "not valid yet", ""},
		{"no certificate", "nothing", key, "switch.example", "no PEM certificate", ""},
		{"a broken one", "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n", key, "switch.example", "cannot be read", ""},
	} {
		warnings, err := switchAt(tt.host).CheckCertificateAndKey(tt.cert, tt.key)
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
	if _, err := switchAt("switch.example").CheckCertificateAndKey(cert, string(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der}))); !errors.Is(err, ErrConfig) {
		t.Errorf("a key of another type: %v", err)
	}
	if warnings, err := CheckCertificate(cert, "other.example"); err != nil || len(warnings) != 1 {
		t.Errorf("without a key to look at: %q, %v", warnings, err)
	}
	now := time.Now()
	for _, file := range []string{old, early} {
		if _, err := checkCertificate(file, now); err == nil || !strings.Contains(err.Error(), "this computer's clock says "+clock(now)) || strings.Count(err.Error(), " UTC") != 2 {
			t.Errorf("%v, want both times in UTC", err)
		}
	}
}

func modelOf(t *testing.T, key string) *model.SwitchModel {
	t.Helper()
	m, err := model.GetModel(key)
	if err != nil {
		t.Fatal(err)
	}
	return m
}

func ecPair(t *testing.T) (certPEM, keyPEM string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	cert, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert})), string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))
}

// What cannot work is refused with ErrConfig, and the switch gets nothing.
func TestUploadCertificateSendsNoBadFiles(t *testing.T) {
	shortWait(t)
	for _, key := range []string{"gsm7228ps", "gs728tpp"} {
		vsw, sw := startFake(t, key)
		uploaded := func() string {
			vsw.State.LockState()
			defer vsw.State.UnlockState()
			if vsw.State.UploadedCert == nil {
				return ""
			}
			return *vsw.State.UploadedCert
		}
		certPEM, keyPEM := uploadPair(t)
		ecCert, ecKey := ecPair(t)
		for name, pair := range map[string][2]string{"empty key": {certPEM, ""}, "empty key, both in one file": {certPEM + keyPEM, ""}, "EC": {ecCert, ecKey}} {
			if name == "EC" && key != "gs728tpp" {
				continue
			}
			if err := sw.UploadCertificate(t.Context(), pair[0], pair[1], true); !errors.Is(err, ErrConfig) || uploaded() != "" {
				t.Errorf("%s, %s: %v, sent %q", key, name, err, uploaded())
			}
		}
		if _, err := sw.CheckCertificateAndKey(ecCert, ecKey); (err != nil) != (key == "gs728tpp") {
			t.Errorf("%s: check of an EC key: %v", key, err)
		}

		// Of a damaged key beside the certificate nothing is sent. It cannot be found, so
		// it would go into the field of the certificate.
		body := strings.SplitAfter(keyPEM, "\n")
		for name, damaged := range map[string]string{
			"cut off":        strings.Join(body[:len(body)-3], ""),
			"indented":       "  " + strings.Join(body[:len(body)-1], "  "),
			"typing error":   strings.Replace(keyPEM, "-----BEGIN", "-----BEGN", 1),
			"no first line":  strings.Join(body[1:], ""),
			"four dashes":    strings.Replace(keyPEM, "-----BEGIN", "----BEGIN", 1),
			"windows breaks": strings.ReplaceAll(strings.Join(body[:3], ""), "\n", "\r\n"),
		} {
			for _, cert := range []string{certPEM + damaged, damaged + certPEM} {
				err := sw.UploadCertificate(t.Context(), cert, keyPEM, true)
				if !errors.Is(err, ErrConfig) || !strings.Contains(err.Error(), "PRIVATE KEY") || uploaded() != "" {
					t.Errorf("%s, key %s: %v, sent %q", key, name, err, uploaded())
				}
				if _, checked := sw.CheckCertificateAndKey(cert, keyPEM); checked == nil {
					t.Errorf("%s, key %s: the check says nothing", key, name)
				}
			}
		}

		// One file with both, in either order, is taken apart.
		for _, both := range []string{certPEM + keyPEM, keyPEM + certPEM} {
			if err := sw.UploadCertificate(t.Context(), both, both, true); err != nil {
				t.Errorf("%s with one file for both: %v", key, err)
			}
			keys := map[string]int{"gsm7228ps": 1, "gs728tpp": 0}[key] // the GS728TPP takes it in a field of its own
			if got := uploaded(); strings.Count(got, "BEGIN CERTIFICATE") != 1 || strings.Count(got, "PRIVATE KEY") != 2*keys {
				t.Errorf("%s was sent %q", key, got)
			}
		}
	}
}

// tampered changes what happens to an upload on its way.
type tampered func(*http.Request) (*http.Response, error)

func (f tampered) RoundTrip(r *http.Request) (*http.Response, error) {
	if r.Method != http.MethodPost || r.ContentLength < 1000 { // the login is shorter
		return http.DefaultTransport.RoundTrip(r)
	}
	return f(r)
}

// If the outcome is not known, what the switch presents is in the error.
func TestUploadCertificateOutcomeNotKnown(t *testing.T) {
	shortWait(t)
	reply := func(r *http.Request, body string) *http.Response {
		return &http.Response{StatusCode: 200, Header: http.Header{}, Body: io.NopCloser(strings.NewReader(body)), Request: r}
	}
	pass := func(r *http.Request) error {
		resp, err := http.DefaultTransport.RoundTrip(r)
		if err == nil {
			_ = resp.Body.Close()
		}
		return err
	}
	for _, key := range []string{"gsm7228ps", "gs728tpp"} {
		t.Run(key, func(t *testing.T) {
			t.Parallel()
			for _, tt := range []struct {
				name, says string
				https      bool
				on         tampered
			}{
				{"taken, reply lost", "it IS IN USE", true, func(r *http.Request) (*http.Response, error) {
					return nil, errors.Join(pass(r), io.ErrUnexpectedEOF)
				}},
				{"taken, unknown page", "it IS IN USE", true, func(r *http.Request) (*http.Response, error) {
					return reply(r, "<html>Welcome</html>"), pass(r)
				}},
				{"not taken, reply lost", "The new certificate is not in use", true, func(*http.Request) (*http.Response, error) { return nil, io.ErrUnexpectedEOF }},
				{"HTTPS off", "Nor does looking help", false, func(r *http.Request) (*http.Response, error) { return reply(r, "<html>Welcome</html>"), pass(r) }},
			} {
				vsw, sw := startFake(t, key)
				setHTTPS(vsw, tt.https)
				spec, err := webui.HTTPSpec(sw.model)
				if err != nil {
					t.Fatal(err)
				}
				sw.httpClient = webui.NewHTTPClient(sw.host, "password", spec, webui.WithTransport(tt.on))
				certPEM, keyPEM := uploadPair(t)
				err = sw.UploadCertificate(t.Context(), certPEM, keyPEM, true)
				if !errors.Is(err, webui.ErrUploadNotKnown) || !errors.Is(err, ErrHTTP) || !strings.Contains(err.Error(), tt.says) || errors.Is(err, ErrCertificateNotInUse) {
					t.Errorf("%s, %s: %v", key, tt.name, err)
				}
			}

			// A refusal, and a login that failed, are no reason to look.
			_, sw := startFake(t, key)
			sw.readCertificate = func(context.Context) (model.PresentedCertificate, error) {
				t.Errorf("%s: looked", key)
				return model.PresentedCertificate{}, model.ErrCouldNotRead
			}
			spec, err := webui.HTTPSpec(sw.model)
			if err != nil {
				t.Fatal(err)
			}
			certPEM, keyPEM := uploadPair(t)
			sw.httpClient = webui.NewHTTPClient(sw.host, "wrong", spec)
			if err := sw.UploadCertificate(t.Context(), certPEM, keyPEM, true); !errors.Is(err, ErrHTTP) || errors.Is(err, webui.ErrUploadNotKnown) {
				t.Errorf("%s with a wrong password: %v", key, err)
			}
			sw.httpClient = webui.NewHTTPClient(sw.host, "password", spec, webui.WithTransport(tampered(func(r *http.Request) (*http.Response, error) {
				return reply(r, `<?xml version="1.0" ?><ResponseData><statusCode>7</statusCode><statusString>Error: bad file</statusString></ResponseData>`), nil
			})))
			if err := sw.UploadCertificate(t.Context(), certPEM, keyPEM, true); !errors.Is(err, ErrHTTP) || errors.Is(err, webui.ErrUploadNotKnown) {
				t.Errorf("%s refused: %v", key, err)
			}
		})
	}
}

// Without a session nothing is sent, so the outcome is known and nobody looks.
func TestUploadCertificateWithoutASession(t *testing.T) {
	broken := errors.New("the password program failed")
	certPEM, keyPEM := uploadPair(t)
	for _, key := range []string{"gsm7228ps", "gs728tpp"} {
		for name, tt := range map[string]struct {
			opts  []SwitchOption
			close bool
			want  error
		}{
			"no password":    {nil, false, ErrCredential},
			"resolver fails": {[]SwitchOption{WithHTTPPasswordResolver(func() (*string, error) { return nil, broken })}, false, broken},
			"already closed": {[]SwitchOption{WithHTTPPassword("password")}, true, errRetiredSession},
		} {
			sw, err := New(modelOf(t, key), "192.0.2.1", tt.opts...)
			if err != nil {
				t.Fatal(err)
			}
			sw.readCertificate = func(context.Context) (model.PresentedCertificate, error) {
				t.Errorf("%s, %s: looked", key, name)
				return model.PresentedCertificate{}, model.ErrCouldNotRead
			}
			if tt.close {
				// As Close does to a call that it overlaps.
				sw.httpSession(webui.HTTPSpecs[key]).(*lazyHTTPSession).retire()
			}
			err = sw.UploadCertificate(t.Context(), certPEM, keyPEM, true)
			if !errors.Is(err, tt.want) || errors.Is(err, webui.ErrUploadNotKnown) || strings.Contains(err.Error(), "may or may not") {
				t.Errorf("%s, %s: %v, want %v", key, name, err, tt.want)
			}
		}
	}
}

// Every request that changes something says that it was not sent.
func TestLazyHTTPSessionMarksWhatWasNotSent(t *testing.T) {
	broken := errors.New("no password")
	l := newLazyHTTPSession(func() (webui.Session, error) { return nil, broken })
	_, form := l.PostForm(t.Context(), "/x", nil)
	_, multipart := l.PostMultipart(t.Context(), "/x", nil, webui.MultipartFile{})
	_, xml := l.PostXML(t.Context(), "/x", "")
	for name, err := range map[string]error{"form": form, "multipart": multipart, "XML": xml} {
		if !errors.Is(err, broken) || fmt.Sprintf("%T", err) != fmt.Sprintf("%T", webui.NotSent(broken)) {
			t.Errorf("%s: %T %v", name, err, err)
		}
	}
}

// brokenSave is a session that breaks off once the configuration was saved.
type brokenSave struct{ fastpath.Session }

func (s brokenSave) RunWriteMemory(ctx context.Context, command string, prestuff bool) (string, error) {
	_, err := s.Session.RunWriteMemory(ctx, command, prestuff)
	return "", errors.Join(err, fastpath.ErrCliTransport)
}

// brokenCopy is a session that breaks off once the file was copied.
type brokenCopy struct{ fastpath.Session }

func (s brokenCopy) RunSCPCopy(ctx context.Context, command, password string) (string, error) {
	_, err := s.Session.RunSCPCopy(ctx, command, password)
	return "", errors.Join(err, fastpath.ErrCliTransport)
}

func TestUploadCertificateSCPLooksWhenTheConnectionBreaks(t *testing.T) {
	shortWait(t)
	vsw, sw := startFake(t, "gsm7252ps")
	certPEM, keyPEM := uploadPair(t)
	vsw.State.LockState()
	vsw.State.ScpFiles = map[string]string{"scp://user@host/staging/" + strings.ReplaceAll(vsw.Host, ".", "-") + "-server.pem": certPEM + keyPEM}
	vsw.State.UnlockState()
	sw.openCLISession = func(context.Context, *Switch, cliTransportKind) (fastpath.Session, error) {
		session, err := vsw.CliSession()
		return brokenSave{session}, err
	}
	from := stagedCertificate(false)
	from.CertPEM = certPEM
	if err := sw.UploadCertificateSCP(t.Context(), from, true); !errors.Is(err, fastpath.ErrCliTransport) || !strings.Contains(err.Error(), "it IS IN USE. Do not upload the same file again") {
		t.Errorf("%v, want what the switch presents in it", err)
	}
	sw.openCLISession = func(context.Context, *Switch, cliTransportKind) (fastpath.Session, error) {
		session, err := vsw.CliSession()
		return brokenCopy{session}, err
	}
	if err := sw.UploadCertificateSCP(t.Context(), from, true); !errors.Is(err, fastpath.ErrCliTransport) || !strings.Contains(err.Error(), "it IS IN USE; if it was already before") {
		t.Errorf("during the copy: %v, want what the switch presents in it", err)
	}

	sw.openCLISession = func(context.Context, *Switch, cliTransportKind) (fastpath.Session, error) {
		return nil, fastpath.ErrCliTransport
	}
	_ = sw.Close()
	sw.readCertificate = func(context.Context) (model.PresentedCertificate, error) {
		t.Error("looked, though nothing was sent")
		return model.PresentedCertificate{}, model.ErrCouldNotRead
	}
	if err := sw.UploadCertificateSCP(t.Context(), from, true); !errors.Is(err, fastpath.ErrCliTransport) {
		t.Errorf("no connection: %v", err)
	}
}

func TestSCPCertificateHidesThePassword(t *testing.T) {
	c := SCPCertificate{Source: "user:in-source@host", Password: "in-field", RemoteDir: "/staging"}
	for _, format := range []string{"%v", "%+v", "%#v", "%s"} {
		for _, value := range []any{c, &c, []SCPCertificate{c}} {
			got := fmt.Sprintf(format, value)
			if strings.Contains(got, "in-") || format != "%#v" && !strings.Contains(got, "/staging") {
				t.Errorf("%s: %s", format, got)
			}
		}
	}
}

func startFake(t *testing.T, modelKey string) (*virtual.VirtualSwitch, *Switch) {
	t.Helper()
	vsw := startfake.Start(t, modelKey)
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
	for _, key := range []string{"gsm7252ps", "m4300-24x", "m4300-16x"} {
		t.Run(key, func(t *testing.T) {
			t.Parallel()
			ctx := t.Context()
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
		})
	}
}

// If only the save is open, the error says whether the new certificate is in use, and that
// the file need not be sent again.
func TestUploadCertificateSCPLooksWhenOnlyTheSaveIsOpen(t *testing.T) {
	shortWait(t)
	const inUse, notUsed, notKnown = "it IS IN USE", "The new certificate is not in use", "Whether the new certificate is in use is NOT KNOWN"
	for _, key := range []string{"gsm7252ps", "m4300-24x", "m4300-16x"} {
		for _, tt := range []struct {
			name      string
			answer    func(*virtual.SaveConfigSim)
			copy, bad bool // with CertPEM, and with a file that the switch does not use
			off       bool // HTTPS is off before
			save      string
			look      string
		}{
			{"an unknown answer", func(c *virtual.SaveConfigSim) { c.Answer = "Something else" }, true, false, false, "NOT KNOWN", inUse},
			{"an unknown answer, no copy", func(c *virtual.SaveConfigSim) { c.Answer = "Something else" }, false, false, false, "NOT KNOWN", inUse},
			{"an unknown question", func(c *virtual.SaveConfigSim) { c.Question = "Erase the backup? (y/n) " }, false, false, false, "NOT KNOWN", inUse},
			{"refused", func(c *virtual.SaveConfigSim) { c.Refuse = true }, true, false, false, "was not saved", inUse},
			{"not used", func(c *virtual.SaveConfigSim) { c.Answer = "Something else" }, true, true, false, "NOT KNOWN", notUsed},
			{"not used, no copy", func(c *virtual.SaveConfigSim) { c.Answer = "Something else" }, false, true, false, "NOT KNOWN", notUsed},
			{"nothing to compare with", func(c *virtual.SaveConfigSim) { c.Answer = "Something else" }, false, false, true, "NOT KNOWN", notKnown},
		} {
			vsw, sw := startFake(t, key)
			certPEM, keyPEM := uploadPair(t)
			if tt.bad {
				_, keyPEM = uploadPair(t)
			}
			setHTTPS(vsw, !tt.off)
			vsw.State.LockState()
			vsw.State.ScpFiles = map[string]string{"scp://user@host/staging/" + strings.ReplaceAll(vsw.Host, ".", "-") + "-server.pem": certPEM + keyPEM}
			tt.answer(&vsw.State.SaveConfig)
			vsw.State.UnlockState()
			from := stagedCertificate(false)
			if tt.copy {
				from.CertPEM = certPEM
			}
			err := sw.UploadCertificateSCP(t.Context(), from, true)
			var onlySave *fastpath.OnlySaveFailedError
			if !errors.As(err, &onlySave) {
				t.Errorf("%s, %s: %v, want an OnlySaveFailedError", key, tt.name, err)
				continue
			}
			for _, want := range []string{tt.save, tt.look, "Do not upload the same file again"} {
				if !strings.Contains(err.Error(), want) {
					t.Errorf("%s, %s: %v lacks %q", key, tt.name, err, want)
				}
			}
			if strings.Contains(err.Error(), "only the save is open") == (tt.look == notUsed) {
				t.Errorf("%s, %s: %v, but only the save is open unless the certificate is not used", key, tt.name, err)
			}
			if errors.Is(err, ErrCertificateNotInUse) {
				t.Errorf("%s, %s: wraps ErrCertificateNotInUse, which means that all else worked", key, tt.name)
			}
		}
	}
	// Once ctx has ended nothing is looked at, but the advice stands.
	sw := newCLISwitch(t, "m4300-24x")
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := sw.lookAfterCopy(ctx, fastpath.ErrCliTransport, nil, nil); !errors.Is(err, fastpath.ErrCliTransport) || !strings.Contains(err.Error(), "not looked at. Do not upload") {
		t.Errorf("cancelled: %v", err)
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

	// A look that takes too long is cut off, and what the one before saw is kept.
	certificateWait, certificateFirstLook = 100*time.Millisecond, 100*time.Millisecond
	hang := func(ctx context.Context) (model.PresentedCertificate, error) {
		select {
		case <-ctx.Done():
		case <-time.After(10 * time.Second):
			t.Error("the look was not cut off")
		}
		return model.PresentedCertificate{}, fmt.Errorf("%w: %w", model.ErrCouldNotRead, ctx.Err())
	}
	sw.readCertificate = hang
	if err := sw.confirmCertificate(t.Context(), "sent", want, nil); !errors.Is(err, ErrCouldNotRead) {
		t.Errorf("a silent server: %v", err)
	}
	first := true
	sw.readCertificate = func(ctx context.Context) (model.PresentedCertificate, error) {
		if first {
			first = false
			return model.PresentedCertificate{Address: "192.0.2.1:443", SHA256: "old", KeyProven: true}, nil
		}
		return hang(ctx)
	}
	if err := sw.confirmCertificate(t.Context(), "sent", want, nil); !errors.Is(err, ErrCertificateNotInUse) || !strings.Contains(err.Error(), "192.0.2.1:443 presents another one") {
		t.Errorf("silent at the second look: %v", err)
	}
	// The connection's time limit is the same, but may be noticed before ctx ends.
	first = true
	sw.readCertificate = func(ctx context.Context) (model.PresentedCertificate, error) {
		if first {
			first = false
			return model.PresentedCertificate{SHA256: "old", KeyProven: true}, nil
		}
		until, _ := ctx.Deadline()
		for time.Now().Before(until) { // without waiting for ctx
		}
		return model.PresentedCertificate{}, fmt.Errorf("%w: i/o timeout", model.ErrCouldNotRead)
	}
	if err := sw.confirmCertificate(t.Context(), "sent", want, nil); !errors.Is(err, ErrCertificateNotInUse) {
		t.Errorf("timeout at the second look: %v", err)
	}
	// Except for the first look in the other tests, which a slow machine may need.
	certificateWait, certificateFirstLook = time.Millisecond, 15*time.Second
	sw.readCertificate = func(ctx context.Context) (model.PresentedCertificate, error) {
		select {
		case <-ctx.Done():
			return model.PresentedCertificate{}, model.ErrCouldNotRead
		case <-time.After(50 * time.Millisecond):
		}
		return model.PresentedCertificate{SHA256: "old", KeyProven: true}, nil
	}
	if err := sw.confirmCertificate(t.Context(), "sent", want, nil); !errors.Is(err, ErrCertificateNotInUse) {
		t.Errorf("a slow first look: %v", err)
	}
	certificateWait, certificateFirstLook = 100*time.Millisecond, 100*time.Millisecond
	sw.readCertificate = func(context.Context) (model.PresentedCertificate, error) {
		return model.PresentedCertificate{SHA256: "ca", ChainSHA256: []string{presented.Fingerprint(want.Raw)}, KeyProven: true}, nil
	}
	if err := sw.confirmCertificate(t.Context(), "sent", want, nil); !errors.Is(err, ErrCertificateNotInUse) || !strings.Contains(err.Error(), "must come first in the file") {
		t.Errorf("a CA certificate first: %v", err)
	}

	sw.readCertificate = func(context.Context) (model.PresentedCertificate, error) {
		return model.PresentedCertificate{SHA256: presented.Fingerprint(want.Raw), Warnings: []string{"the connection ended", "old"}}, nil
	}
	if err := sw.confirmCertificate(t.Context(), "sent", want, nil); !errors.Is(err, ErrCouldNotRead) || errors.Is(err, ErrCertificateNotInUse) || !strings.Contains(err.Error(), "NOT KNOWN: the connection ended:") {
		t.Errorf("key not proven: %v", err)
	}
}
