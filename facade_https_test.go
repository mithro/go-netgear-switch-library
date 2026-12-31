package netgearswitch_test

import (
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	netgearswitch "github.com/mithro/go-netgear-switch-library"
	"github.com/mithro/go-netgear-switch-library/model"
	"github.com/mithro/go-netgear-switch-library/virtual"
	"github.com/mithro/go-netgear-switch-library/webui"
)

// onRequest are the models whose web UI can be used over HTTPS or HTTP.
var onRequest = []string{"gsm7252ps", "gsm7228ps", "m4300-24x"}

func turn(vsw *virtual.VirtualSwitch, service string, on bool) {
	vsw.State.LockState()
	defer vsw.State.UnlockState()
	status := vsw.State.Services[service]
	status.Enabled = on
	vsw.State.Services[service] = status
}

// askedForHTTPS is a Switch for vsw that uses the web UI over HTTPS.
func askedForHTTPS(t *testing.T, key string, vsw *virtual.VirtualSwitch, opts ...netgearswitch.SwitchOption) *netgearswitch.Switch {
	t.Helper()
	return pinnedSwitch(t, key, vsw.Host, max(vsw.SSHPort, 1), vsw.HTTPSPort, append(opts, netgearswitch.WithHTTPS(true))...)
}

// With plain HTTP off, reads and writes go over HTTPS, and only to the pinned certificate.
func TestWebOverHTTPSOnRequest(t *testing.T) {
	overWeb := netgearswitch.Write{Backend: model.Ptr(model.BackendHTTP), Force: true}
	for _, key := range onRequest {
		vsw := startVirtualSwitch(t, key)
		turn(vsw, "http", false)
		sw := askedForHTTPS(t, key, vsw)
		if !sw.WebOverHTTPS() {
			t.Errorf("%s: WebOverHTTPS is false", key)
		}
		if ports, err := sw.GetPorts(t.Context(), overHTTP()); err != nil || len(ports) == 0 {
			t.Errorf("%s: %d ports, %v", key, len(ports), err)
		}
		if err := sw.SetPortEnabled(t.Context(), 3, false, overWeb); err != nil {
			t.Errorf("%s: write: %v", key, err)
		}
		if vsw.State.Ports[3].Admin {
			t.Errorf("%s: the port is still on", key)
		}
		if got := vsw.Received(); got.WithoutLogin != 0 {
			t.Errorf("%s: %+v, want every page asked for with the login", key, got)
		}

		pinned := askedForHTTPS(t, key, vsw, netgearswitch.WithHTTPSCertificate(certificateOf(t, sw)))
		if _, err := pinned.GetPorts(t.Context(), overHTTP()); err != nil || pinned.PinWarning(model.BackendHTTP) != "" {
			t.Errorf("%s: the right pin: %v, %q", key, err, pinned.PinWarning(model.BackendHTTP))
		}
		before := vsw.Received()
		_, err := askedForHTTPS(t, key, vsw, netgearswitch.WithHTTPSCertificate(otherCertificate)).GetPorts(t.Context(), overHTTP())
		wantMismatch(t, key, err, before, vsw.Received())
	}
}

// A write goes over HTTPS too if nothing else has opened the web UI before it.
func TestFirstWriteGoesOverHTTPS(t *testing.T) {
	overWeb := netgearswitch.Write{Backend: model.Ptr(model.BackendHTTP), Force: true}
	for _, key := range onRequest {
		vsw := startVirtualSwitch(t, key) // with plain HTTP on
		sw := askedForHTTPS(t, key, vsw, netgearswitch.WithHTTPSCertificate(otherCertificate))
		before := vsw.Received()
		wantMismatch(t, key, sw.SetPortEnabled(t.Context(), 3, false, overWeb), before, vsw.Received())
		turn(vsw, "http", false)
		if err := askedForHTTPS(t, key, vsw).SetPortEnabled(t.Context(), 3, false, overWeb); err != nil || vsw.State.Ports[3].Admin {
			t.Errorf("%s: %v, port on: %v", key, err, vsw.State.Ports[3].Admin)
		}
	}
}

// What was asked for is all that is tried.
func TestNoFallbackBetweenHTTPAndHTTPS(t *testing.T) {
	for _, key := range onRequest {
		vsw := startVirtualSwitch(t, key)
		turn(vsw, "https", false)
		_, err := askedForHTTPS(t, key, vsw).GetPorts(t.Context(), overHTTP())
		if !errors.Is(err, netgearswitch.ErrHTTP) || !strings.Contains(err.Error(), "plain HTTP is not tried") {
			t.Errorf("%s: HTTPS is off: %v", key, err)
		}
		if got := vsw.Received(); got != (virtual.Received{}) {
			t.Errorf("%s: the switch got %+v", key, got)
		}
		m, err := netgearswitch.GetModel(key)
		if err != nil {
			t.Fatal(err)
		}
		for name, opts := range map[string][]netgearswitch.SwitchOption{"by default": nil, "asked for": {netgearswitch.WithHTTPS(false)}} {
			sw, err := netgearswitch.New(m, vsw.Host, opts...)
			if err != nil || sw.WebOverHTTPS() {
				t.Errorf("%s: plain HTTP %s: %v", key, name, err)
			}
		}
	}
}

// The old versions of TLS are for the models that have nothing newer.
func TestOldTLSOnlyWhereNeeded(t *testing.T) {
	for _, key := range onRequest {
		vsw := startWith(t, key, virtual.WithTLSVersions(tls.VersionTLS10, tls.VersionTLS10))
		_, err := askedForHTTPS(t, key, vsw).GetPorts(t.Context(), overHTTP())
		if key != "m4300-24x" && err != nil || key == "m4300-24x" && (err == nil || !strings.Contains(err.Error(), "protocol version") || !strings.Contains(err.Error(), "https-certificate")) {
			t.Errorf("%s over TLS 1.0: %v", key, err)
		}
		modern := startWith(t, key, virtual.WithTLSVersions(tls.VersionTLS12, tls.VersionTLS12))
		if _, err := askedForHTTPS(t, key, modern).GetPorts(t.Context(), overHTTP()); err != nil {
			t.Errorf("%s over TLS 1.2: %v", key, err)
		}
	}
}

func TestWithHTTPSRefused(t *testing.T) {
	refused := func(what string, m *netgearswitch.SwitchModel, opts ...netgearswitch.SwitchOption) {
		t.Helper()
		_, err := netgearswitch.New(m, "192.0.2.1", opts...)
		if !errors.Is(err, netgearswitch.ErrConfig) || errors.Is(err, netgearswitch.ErrUnsupportedCapability) || !strings.Contains(err.Error(), m.Key) {
			t.Errorf("%s: %s: %v, want ErrConfig", m.Key, what, err)
		}
	}
	for _, m := range netgearswitch.Models() {
		switch {
		case m.Key == "m4300-16x":
			refused("plain HTTP", m, netgearswitch.WithHTTPS(false))
			if sw, err := netgearswitch.New(m, "192.0.2.1", netgearswitch.WithHTTPS(true)); err != nil || !sw.WebOverHTTPS() {
				t.Errorf("%s: %v", m.Key, err)
			}
		case slices.Contains(onRequest, m.Key):
			refused("a pin without HTTPS", m, netgearswitch.WithHTTPSCertificate(otherCertificate))
			refused("a pin with plain HTTP", m, netgearswitch.WithHTTPS(false), netgearswitch.WithHTTPSCertificate(otherCertificate))
		default:
			refused("HTTPS", m, netgearswitch.WithHTTPS(true))
		}
	}
	m, err := netgearswitch.GetModel("gsm7252ps")
	if err != nil {
		t.Fatal(err)
	}
	client := webui.NewHTTPClient("h", "p", webui.HTTPSpecs[m.Key])
	if _, err := netgearswitch.New(m, "192.0.2.1", netgearswitch.WithHTTPS(true), netgearswitch.WithHTTPClient(client)); !errors.Is(err, netgearswitch.ErrConfig) {
		t.Errorf("with a client of the caller: %v", err)
	}
}

// The port is that of the host or of WithHTTPSPort, for the web UI and the certificate alike.
func TestHTTPSAddressOnRequest(t *testing.T) {
	for _, tt := range []struct {
		host string
		opts []netgearswitch.SwitchOption
		want string
	}{
		{"127.0.0.1:1", nil, "127.0.0.1:1"},
		{"127.0.0.1:2", []netgearswitch.SwitchOption{netgearswitch.WithHTTPSPort(1)}, "127.0.0.1:1"},
		{"[::1]:2", []netgearswitch.SwitchOption{netgearswitch.WithHTTPSPort(1)}, "[::1]:1"},
	} {
		sw := newSwitchAt(t, "gsm7252ps", tt.host, append(tt.opts, netgearswitch.WithHTTPS(true), netgearswitch.WithHTTPPassword("password"))...)
		_, web := sw.GetPorts(t.Context(), overHTTP())
		_, certificate := sw.GetHTTPSCertificate(t.Context())
		for what, err := range map[string]error{"web UI": web, "certificate": certificate} {
			if err == nil || !strings.Contains(err.Error(), tt.want+":") && !strings.Contains(err.Error(), tt.want+" ") {
				t.Errorf("%s, %s: %v, want %s in it", tt.host, what, err, tt.want)
			}
		}
	}
}

// SetService does not cut off the web UI that the Switch itself was told to use.
func TestSetServiceKeepsTheWebUIInUse(t *testing.T) {
	ssh := model.Ptr(model.BackendSSH)
	for _, key := range []string{"gsm7252ps", "m4300-24x"} {
		vsw := startVirtualSwitch(t, key)
		sw := askedForHTTPS(t, key, vsw)
		_, err := sw.SetService(t.Context(), netgearswitch.ServiceHTTPS, false, netgearswitch.Write{Backend: ssh})
		if !errors.Is(err, netgearswitch.ErrLockOut) || !strings.Contains(err.Error(), "the web UI is used over https here") {
			t.Errorf("%s: HTTPS off: %v", key, err)
		}
		if _, err := sw.SetService(t.Context(), netgearswitch.ServiceHTTP, false, netgearswitch.Write{Backend: ssh}); err != nil {
			t.Errorf("%s: HTTP off: %v", key, err)
		}
		if _, err := sw.GetPorts(t.Context(), overHTTP()); err != nil {
			t.Errorf("%s: the web UI after HTTP was turned off: %v", key, err)
		}
		result, err := sw.SetService(t.Context(), netgearswitch.ServiceHTTPS, false, netgearswitch.Write{Backend: ssh, Force: true})
		if err != nil || !strings.Contains(strings.Join(result.Warnings, "\n"), "the web UI is used over https here") {
			t.Errorf("%s: HTTPS off by force: %+v, %v", key, result, err)
		}

		// Over plain HTTP it is the other one, and only if that was asked for.
		vsw = startVirtualSwitch(t, key)
		plain := pinnedSwitch(t, key, vsw.Host, vsw.SSHPort, vsw.HTTPSPort, netgearswitch.WithHTTPS(false))
		if _, err := plain.SetService(t.Context(), netgearswitch.ServiceHTTP, false, netgearswitch.Write{Backend: ssh}); !errors.Is(err, netgearswitch.ErrLockOut) {
			t.Errorf("%s: HTTP off while it is used: %v", key, err)
		}
		unasked := pinnedSwitch(t, key, vsw.Host, vsw.SSHPort, vsw.HTTPSPort, netgearswitch.WithBackend(model.BackendHTTP))
		if _, err := unasked.GetPorts(t.Context()); err == nil { // the fake's web UI is on another port than 80
			t.Errorf("%s: the web UI answered", key)
		}
		result, err = unasked.SetService(t.Context(), netgearswitch.ServiceHTTP, false, netgearswitch.Write{Backend: ssh})
		if err != nil || strings.Contains(strings.Join(result.Warnings, "\n"), "the web UI is used") {
			t.Errorf("%s: HTTP off without the option: %+v, %v", key, result, err)
		}
	}
}

// The S3300 saves at every login over HTTPS too, as far as anybody knows, and takes no
// certificate that this Switch would refuse afterwards.
func TestS3300OverHTTPS(t *testing.T) {
	vsw := startVirtualSwitch(t, "gsm7228ps")
	sw := askedForHTTPS(t, "gsm7228ps", vsw)
	if sw.LoginWarning(model.BackendHTTP) == "" {
		t.Error("no warning that a login saves")
	}
	certPEM, keyPEM := newKeyPair(t)
	if err := sw.UploadCertificate(t.Context(), certPEM, keyPEM, false); !errors.Is(err, netgearswitch.ErrProtectedPort) || strings.Contains(err.Error(), "unencrypted") {
		t.Errorf("without force: %v", err)
	} else if !strings.Contains(err.Error(), "no certificate is pinned, so whatever answers") {
		t.Errorf("without a pin: %v", err)
	}
	pinned := askedForHTTPS(t, "gsm7228ps", vsw, netgearswitch.WithHTTPSCertificate(certificateOf(t, sw)))
	alsoNew := askedForHTTPS(t, "gsm7228ps", vsw, netgearswitch.WithHTTPSCertificate(certificateOf(t, sw), fingerprintOf(t, certPEM)))
	if err := alsoNew.UploadCertificate(t.Context(), certPEM, keyPEM, false); !errors.Is(err, netgearswitch.ErrProtectedPort) || strings.Contains(err.Error(), "whatever answers") {
		t.Errorf("without force, with a pin: %v", err)
	}
	before := vsw.Received()
	if err := pinned.UploadCertificate(t.Context(), certPEM, keyPEM, true); !errors.Is(err, netgearswitch.ErrConfig) || vsw.Received() != before {
		t.Errorf("a certificate that is not pinned: %v", err)
	}
	if err := sw.UploadCertificate(t.Context(), certPEM, keyPEM, true); err != nil {
		t.Errorf("with force: %v", err)
	}
}

func TestInventoryHTTPS(t *testing.T) {
	load := func(key, lines string) (netgearswitch.SwitchConfig, error) {
		inventory, err := netgearswitch.LoadInventory(writeInventory(t, "[switches.x]\nmodel = \""+key+"\"\nhost = \"192.0.2.1\"\n"+lines, 0o600))
		return inventory["x"], err
	}
	pin := "https.certificate_sha256 = \"" + otherCertificate + "\"\n"
	for _, key := range onRequest {
		config, err := load(key, "https.use = true\n"+pin)
		if err != nil {
			t.Errorf("%s: %v", key, err)
			continue
		}
		if sw, err := netgearswitch.FromConfig(config); err != nil || !sw.WebOverHTTPS() || sw.PinnedIdentities(model.BackendHTTP) == nil {
			t.Errorf("%s: FromConfig: %v", key, err)
		}
		if _, err := netgearswitch.FromConfig(config, netgearswitch.WithHTTPS(false)); !errors.Is(err, netgearswitch.ErrConfig) {
			t.Errorf("%s: plain HTTP in spite of the pin: %v", key, err)
		}
	}
	for _, tt := range []struct{ key, lines, want string }{
		{"gsm7252ps", pin, "https.use = true"},
		{"gsm7252ps", "https.use = false\n" + pin, "https.use = true"},
		{"gsm7252ps", "https.use = \"true\"\n", "must be true or false"},
		{"gsm7252ps", "https.used = true\n", "it can have use and certificate_sha256"},
		{"m4300-16x", "https.use = false\n", "over HTTPS only"},
		{"gs110emx", "https.use = true\n", "mentions no HTTPS"},
		{"gs728tpp", "https.use = true\n", "nobody has looked"},
		{"m7300", "https.use = true\n", "m7300"},
	} {
		if _, err := load(tt.key, tt.lines); !errors.Is(err, netgearswitch.ErrConfig) || !strings.Contains(err.Error(), tt.want) {
			t.Errorf("%s: %s: %v, want %q", tt.key, tt.lines, err, tt.want)
		}
	}
}

// A recording goes over HTTPS too, and leaves the session out, whatever its cookie is called.
func TestRecordOverHTTPS(t *testing.T) {
	t.Parallel()
	for _, key := range onRequest {
		vsw := startVirtualSwitch(t, key)
		turn(vsw, "http", false)
		sw := askedForHTTPS(t, key, vsw, netgearswitch.WithBackend(model.BackendHTTP))
		plan, err := sw.PlanRecording(quickRecording)
		if err != nil || strings.Contains(fmt.Sprint(plan), "without HTTPS") {
			t.Errorf("%s: %v, %v", key, plan, err)
		}
		summary, err := sw.Record(t.Context(), filepath.Join(t.TempDir(), "recording"), quickRecording)
		if got := vsw.Received(); err != nil || got.WebRequests == 0 || got.WithoutLogin != 0 || !strings.Contains(summary, "web session: ") {
			t.Errorf("%s: %v, %+v\n%s", key, err, vsw.Received(), summary)
		}
	}
}

func fingerprintOf(t *testing.T, certPEM string) string {
	t.Helper()
	block, _ := pem.Decode([]byte(certPEM))
	if block == nil {
		t.Fatal("no certificate")
	}
	sum := sha256.Sum256(block.Bytes)
	return hex.EncodeToString(sum[:])
}
