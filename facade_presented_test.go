package netgearswitch_test

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	netgearswitch "github.com/mithro/go-netgear-switch-library"
	"github.com/mithro/go-netgear-switch-library/internal/startfake"
	"github.com/mithro/go-netgear-switch-library/virtual"
)

// newSwitchAt has no password and fails the test when one is asked for.
func newSwitchAt(t *testing.T, modelKey, host string, opts ...netgearswitch.SwitchOption) *netgearswitch.Switch {
	t.Helper()
	m, err := netgearswitch.GetModel(modelKey)
	if err != nil {
		t.Fatal(err)
	}
	asked := func() (*string, error) {
		t.Errorf("%s: a password was asked for", modelKey)
		return nil, errors.New("no password")
	}
	sw, err := netgearswitch.New(m, host, append([]netgearswitch.SwitchOption{netgearswitch.WithHTTPPasswordResolver(asked)}, opts...)...)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = sw.Close() })
	return sw
}

func startWith(t *testing.T, modelKey string, opts ...virtual.Option) *virtual.VirtualSwitch {
	t.Helper()
	return startfake.Start(t, modelKey, opts...)
}

// Every registered model either shows what it presents or says why not.
func TestPresentedOnEveryModel(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	https := map[string]string{ // the version agreed on
		"gsm7252ps": "TLS 1.0", "gsm7228ps": "TLS 1.0", "m4300-24x": "TLS 1.2", "m4300-16x": "TLS 1.2", "gs728tpp": "TLS 1.2",
	}
	why := map[string]error{
		"gs110emx": netgearswitch.ErrUnsupportedCapability, "gs305ep": netgearswitch.ErrUnsupportedCapability, "gs105pe": netgearswitch.ErrUnsupportedCapability,
		"m7300": netgearswitch.ErrKnownUnimplemented, "xs748t": netgearswitch.ErrKnownUnimplemented,
	}
	ssh := []string{"gsm7252ps", "m4300-24x", "m4300-16x"}
	for _, m := range netgearswitch.Models() {
		key := m.Key
		if https[key] == "" {
			sw := newSwitchAt(t, key, "192.0.2.1")
			if _, err := sw.GetHTTPSCertificate(ctx); why[key] == nil || !errors.Is(err, why[key]) || errors.Is(err, netgearswitch.ErrCouldNotRead) {
				t.Errorf("%s: certificate: %v, want %v", key, err, why[key])
			}
			if _, err := sw.GetSSHHostKey(ctx); !errors.Is(err, netgearswitch.ErrUnsupportedCapability) {
				t.Errorf("%s: host key: %v", key, err)
			}
			continue
		}
		vsw := startVirtualSwitch(t, key)
		sw := newSwitchAt(t, key, vsw.Host, netgearswitch.WithHTTPSPort(vsw.HTTPSPort), netgearswitch.WithSSHPort(max(vsw.SSHPort, 1)))
		cert, err := sw.GetHTTPSCertificate(ctx)
		if err != nil || cert.TLSVersion != https[key] || !cert.KeyProven || !cert.SelfSigned || cert.KeyBits != 1024 || cert.SHA256 == "" ||
			cert.Address != fmt.Sprintf("%s:%d", vsw.Host, vsw.HTTPSPort) || !strings.Contains(strings.Join(cert.Warnings, "\n"), "only 1024 bits") {
			t.Errorf("%s: %+v, %v", key, cert, err)
		}
		hostKey, err := sw.GetSSHHostKey(ctx)
		if slices.Contains(ssh, key) {
			if err != nil || !strings.HasPrefix(hostKey.SHA256, "SHA256:") || hostKey.Type != "ssh-rsa" {
				t.Errorf("%s: %+v, %v", key, hostKey, err)
			}
		} else if !errors.Is(err, netgearswitch.ErrUnsupportedCapability) {
			t.Errorf("%s: host key: %v, want ErrUnsupportedCapability", key, err)
		}
	}
}

// The addresses, read off the error, since nothing answers there.
func TestPresentedAddresses(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	for _, tt := range []struct {
		model, host string
		opts        []netgearswitch.SwitchOption
		https, ssh  string
	}{
		{"gsm7252ps", "192.0.2.1", nil, "192.0.2.1:443", "192.0.2.1:22"},
		{"gsm7252ps", "192.0.2.1:16161", nil, "192.0.2.1:443", ""}, // SSH there needs a port of its own
		{"m4300-24x", "[2001:db8::1]", nil, "[2001:db8::1]:443", "[2001:db8::1]:22"},
		{"m4300-24x", "[2001:db8::1]:161", nil, "[2001:db8::1]:443", ""},
		{"m4300-16x", "switch.example", nil, "switch.example:49152", "switch.example:22"},
		{"m4300-16x", "192.0.2.1:4443", nil, "192.0.2.1:4443", ""},
		{"m4300-16x", "192.0.2.1:4443", []netgearswitch.SwitchOption{netgearswitch.WithHTTPSPort(9443), netgearswitch.WithSSHPort(2222)}, "192.0.2.1:9443", "192.0.2.1:2222"},
	} {
		sw := newSwitchAt(t, tt.model, tt.host, tt.opts...)
		_, https := sw.GetHTTPSCertificate(ctx)
		_, ssh := sw.GetSSHHostKey(ctx)
		if tt.ssh == "" {
			if !errors.Is(ssh, netgearswitch.ErrConfig) {
				t.Errorf("%s at %s: %v, want no guess at the port", tt.model, tt.host, ssh)
			}
			ssh, tt.ssh = https, tt.https
		}
		for want, err := range map[string]error{" " + tt.https: https, " " + tt.ssh: ssh} {
			if !errors.Is(err, netgearswitch.ErrCouldNotRead) || !errors.Is(err, context.Canceled) || !regexp.MustCompile(regexp.QuoteMeta(want)+`\b`).MatchString(err.Error()) {
				t.Errorf("%s at %s: %v, want %q in it", tt.model, tt.host, err, want)
			}
		}
	}
}

// With HTTPS off nothing can be read, and the error does not guess why.
func TestHTTPSCertificateWhileHTTPSIsOff(t *testing.T) {
	vsw := startVirtualSwitch(t, "gsm7252ps")
	vsw.State.LockState()
	https := vsw.State.Services["https"]
	https.Enabled = false
	vsw.State.Services["https"] = https
	vsw.State.UnlockState()
	_, err := newSwitchAt(t, "gsm7252ps", vsw.Host, netgearswitch.WithHTTPSPort(vsw.HTTPSPort)).GetHTTPSCertificate(t.Context())
	if !errors.Is(err, netgearswitch.ErrCouldNotRead) || strings.Contains(err.Error(), "HTTPS is off") {
		t.Errorf("%v, want ErrCouldNotRead", err)
	}
}

// Showing a certificate over TLS 1.0 must not teach the web client that version.
func TestOldTLSIsOnlyForShowingTheCertificate(t *testing.T) {
	vsw := startWith(t, "m4300-16x", virtual.WithTLSVersions(tls.VersionTLS10, tls.VersionTLS10))
	m, err := netgearswitch.GetModel("m4300-16x")
	if err != nil {
		t.Fatal(err)
	}
	sw, err := netgearswitch.New(m, fmt.Sprintf("%s:%d", vsw.Host, vsw.HTTPSPort), netgearswitch.WithHTTPPassword("password"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = sw.Close() }()
	for range 2 {
		if cert, err := sw.GetHTTPSCertificate(t.Context()); err != nil || cert.TLSVersion != "TLS 1.0" {
			t.Fatalf("GetHTTPSCertificate = %+v, %v", cert, err)
		}
		if _, err := sw.GetPorts(t.Context(), overHTTP()); err == nil || !strings.Contains(err.Error(), "protocol version") {
			t.Errorf("the web client over TLS 1.0: %v, want a refusal", err)
		}
	}
	modern := startWith(t, "m4300-16x", virtual.WithTLSVersions(tls.VersionTLS12, tls.VersionTLS12))
	if ports, err := httpFacadeAt(t, m, modern).GetPorts(t.Context(), overHTTP()); err != nil || len(ports) == 0 {
		t.Errorf("the web client over TLS 1.2 = %d ports, %v", len(ports), err)
	}
}

func httpFacadeAt(t *testing.T, m *netgearswitch.SwitchModel, vsw *virtual.VirtualSwitch) *netgearswitch.Switch {
	t.Helper()
	sw, err := netgearswitch.New(m, net.JoinHostPort(vsw.Host, fmt.Sprint(vsw.HTTPSPort)), netgearswitch.WithHTTPPassword("password"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = sw.Close() })
	return sw
}

// Weak TLS and SSH settings are made in one package, and in the fakes. The login to a web UI
// that has nothing newer takes them from there.
func TestWeakSettingsAreInOnePlace(t *testing.T) {
	weak := regexp.MustCompile(`VersionTLS1[01]\b|VersionSSL30|InsecureAlgorithms\(|Insecure(KeyExchange|Cipher|HMAC|KeyAlgo)|` +
		`InsecureSkipVerify\s*[:=]+\s*true|M(in|ax)Version\s*[:=]+\s*[0-9]`)
	for _, line := range []string{
		"tls.VersionTLS10", "tls.InsecureCipherSuites()", "ssh.InsecureAlgorithms()", "ssh.InsecureKeyExchangeDH1SHA1", "ssh.InsecureCipherRC4",
		"ssh.InsecureHMACSHA196", "ssh.InsecureKeyAlgoDSA", "InsecureSkipVerify: true", "c.InsecureSkipVerify = true", "MinVersion: 0x0301", "c.MinVersion = 769",
	} {
		if !weak.MatchString(line) {
			t.Errorf("the scan misses %q", line)
		}
	}
	found := false
	err := filepath.WalkDir(".", func(path string, d fs.DirEntry, err error) error {
		switch {
		case err != nil:
			return err
		case d.IsDir():
			if name := d.Name(); name != "." && strings.HasPrefix(name, ".") || path == "virtual" || path == "test" {
				return fs.SkipDir
			}
			return nil
		case !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go"):
			return nil
		}
		text, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		if hit := weak.Find(text); hit != nil {
			if filepath.ToSlash(path) == "internal/presented/presented.go" {
				found = true
			} else {
				t.Errorf("%s has %q, which belongs in internal/presented only", path, hit)
			}
		}
		return nil
	})
	if err != nil || !found {
		t.Errorf("scan: %v, found in internal/presented: %v", err, found)
	}
}
