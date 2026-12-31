package netgearswitch_test

import (
	"context"
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	netgearswitch "github.com/mithro/go-netgear-switch-library"
	"github.com/mithro/go-netgear-switch-library/fastpath"
	"github.com/mithro/go-netgear-switch-library/model"
	"github.com/mithro/go-netgear-switch-library/virtual"
	"github.com/mithro/go-netgear-switch-library/webui"
)

const otherKey, otherCertificate = "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", "0000000000000000000000000000000000000000000000000000000000000000"

var sshModels = []string{"gsm7252ps", "m4300-24x", "m4300-16x"}

func overSSH() netgearswitch.ReadOption { return netgearswitch.WithReadBackend(model.BackendSSH) }

// pinnedSwitch is a Switch for vsw, over SSH at sshPort and over HTTPS at httpsPort.
func pinnedSwitch(t *testing.T, modelKey, host string, sshPort, httpsPort int, opts ...netgearswitch.SwitchOption) *netgearswitch.Switch {
	t.Helper()
	m, err := netgearswitch.GetModel(modelKey)
	if err != nil {
		t.Fatal(err)
	}
	sw, err := netgearswitch.New(m, host, append([]netgearswitch.SwitchOption{
		netgearswitch.WithHTTPPassword("password"), netgearswitch.WithSSHPort(sshPort), netgearswitch.WithHTTPSPort(httpsPort),
	}, opts...)...)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = sw.Close() })
	return sw
}

func hostKeyOf(t *testing.T, sw *netgearswitch.Switch) string {
	t.Helper()
	key, err := sw.GetSSHHostKey(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	return key.SHA256
}

func certificateOf(t *testing.T, sw *netgearswitch.Switch) string {
	t.Helper()
	cert, err := sw.GetHTTPSCertificate(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	return cert.SHA256
}

// wantMismatch checks that err is an ErrIdentityMismatch and reads like nothing else, and
// that the switch got nothing at all.
func wantMismatch(t *testing.T, what string, err error, before, after virtual.Received) {
	t.Helper()
	if !errors.Is(err, netgearswitch.ErrIdentityMismatch) {
		t.Errorf("%s: %v, want ErrIdentityMismatch", what, err)
		return
	}
	for _, other := range []error{fastpath.ErrCliTransport, netgearswitch.ErrHTTP, netgearswitch.ErrCredential, netgearswitch.ErrConfig, netgearswitch.ErrCouldNotRead} {
		if errors.Is(err, other) {
			t.Errorf("%s: %v is also %v", what, err, other)
		}
	}
	if before != after {
		t.Errorf("%s: the switch got %+v, had %+v before", what, after, before)
	}
}

// Every way to log in over SSH stops at another host key, before the user name.
func TestPinnedHostKey(t *testing.T) {
	write := netgearswitch.Write{Force: true, Backend: model.Ptr(model.BackendSSH)}
	ways := map[string]func(context.Context, *netgearswitch.Switch) error{
		"read": func(ctx context.Context, sw *netgearswitch.Switch) error {
			_, err := sw.GetPorts(ctx, overSSH())
			return err
		},
		"write": func(ctx context.Context, sw *netgearswitch.Switch) error {
			return sw.SetPortEnabled(ctx, 2, true, write)
		},
		"SetService": func(ctx context.Context, sw *netgearswitch.Switch) error {
			_, err := sw.SetService(ctx, netgearswitch.ServiceTelnet, true, write)
			return err
		},
		"SCP upload": func(ctx context.Context, sw *netgearswitch.Switch) error {
			return sw.UploadCertificateSCP(ctx, netgearswitch.SCPCertificate{Source: "user@192.0.2.9", Password: "pw", RemoteDir: "/staging"}, true)
		},
	}
	for _, key := range sshModels {
		vsw := startVirtualSwitch(t, key)
		right := hostKeyOf(t, pinnedSwitch(t, key, vsw.Host, vsw.SSHPort, vsw.HTTPSPort))
		wrong := pinnedSwitch(t, key, vsw.Host, vsw.SSHPort, vsw.HTTPSPort, netgearswitch.WithSSHHostKey(otherKey))
		for name, way := range ways {
			before := vsw.Received()
			err := way(t.Context(), wrong)
			wantMismatch(t, key+" "+name, err, before, vsw.Received())
			if err != nil && (!strings.Contains(err.Error(), right) || !strings.Contains(err.Error(), otherKey) || !strings.Contains(err.Error(), "(ssh-rsa)")) {
				t.Errorf("%s %s: %v, want both keys and the type", key, name, err)
			}
		}
		if got := vsw.Received(); got != (virtual.Received{}) {
			t.Errorf("%s got %+v, want nothing", key, got)
		}
		for name, pins := range map[string][]string{"one": {right}, "two": {otherKey, right}} {
			sw := pinnedSwitch(t, key, vsw.Host, vsw.SSHPort, vsw.HTTPSPort, netgearswitch.WithSSHHostKey(pins...))
			if ports, err := sw.GetPorts(t.Context(), overSSH()); err != nil || len(ports) == 0 {
				t.Errorf("%s with %s: %d ports, %v", key, name, len(ports), err)
			}
		}
		if got := vsw.Received(); got.UserNames == 0 || got.Passwords != 2 {
			t.Errorf("%s got %+v after two logins; the fake does not count", key, got)
		}
	}
}

// The type of the key is named, and no other type is asked for.
func TestPinnedHostKeyOfAnotherType(t *testing.T) {
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	vsw := startWith(t, "gsm7252ps", virtual.WithSSHHostKey(key))
	_, err = pinnedSwitch(t, "gsm7252ps", vsw.Host, vsw.SSHPort, vsw.HTTPSPort, netgearswitch.WithSSHHostKey(otherKey)).GetPorts(t.Context(), overSSH())
	wantMismatch(t, "ed25519", err, virtual.Received{}, vsw.Received())
	if err != nil && (!strings.Contains(err.Error(), "(ssh-ed25519)") || !strings.Contains(err.Error(), "the pin must be of the one shown here")) {
		t.Errorf("%v, want the type", err)
	}
}

// A pin does not change which key the switch is asked for.
func TestPinKeepsTheOrderOfAlgorithms(t *testing.T) {
	offered := func(keys []string) string {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = ln.Close() }()
		first := make(chan string, 1)
		go func() {
			conn, err := ln.Accept()
			if err != nil {
				first <- ""
				return
			}
			defer func() { _ = conn.Close() }()
			_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
			_, _ = conn.Write([]byte("SSH-2.0-test\r\n"))
			var got []byte
			buf := make([]byte, 4096)
			for !strings.Contains(string(got), "none") { // the compression methods end the message
				n, err := conn.Read(buf)
				got = append(got, buf[:n]...)
				if err != nil {
					break
				}
			}
			text := string(got)
			if i := strings.Index(text, "ssh-rsa"); i >= 0 {
				text = text[i:min(len(text), i+60)]
			}
			first <- text
		}()
		_, _ = fastpath.NewSSHTransport(fastpath.SSHConfig{Host: "127.0.0.1", Port: ln.Addr().(*net.TCPAddr).Port, HostKeySHA256: keys, Timeout: 10 * time.Second})
		return <-first
	}
	if with, without := offered([]string{otherKey}), offered(nil); with != without || !strings.HasPrefix(with, "ssh-rsa,") {
		t.Errorf("asked for %q with a pin and %q without", with, without)
	}
}

// relay passes connections on to a port that can be changed.
type relay struct {
	mu    sync.Mutex
	to    string
	conns []net.Conn
	port  int
	count int // connections since switchTo
}

func startRelay(t *testing.T, to string) *relay {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	r := &relay{to: to, port: ln.Addr().(*net.TCPAddr).Port}
	t.Cleanup(func() { _ = ln.Close(); r.switchTo("") })
	go func() {
		for {
			in, err := ln.Accept()
			if err != nil {
				return
			}
			r.mu.Lock()
			r.count++
			out, err := net.Dial("tcp", r.to)
			if err != nil {
				_ = in.Close()
			} else {
				r.conns = append(r.conns, in, out)
				go func() { _, _ = io.Copy(out, in); _ = out.Close() }()
				go func() { _, _ = io.Copy(in, out); _ = in.Close() }()
			}
			r.mu.Unlock()
		}
	}()
	return r
}

// switchTo ends every connection and sends the next ones elsewhere.
func (r *relay) switchTo(to string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, conn := range r.conns {
		_ = conn.Close()
	}
	r.to, r.conns, r.count = to, nil, 0
}

func (r *relay) counted() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.count
}

// Something else answers once the session is lost: it gets nothing on the reconnect.
func TestPinsAreCheckedOnReconnect(t *testing.T) {
	const key = "m4300-16x"
	otherKey := newTLSPair(t, 2048).PrivateKey.(crypto.Signer)
	genuine, impostor := startVirtualSwitch(t, key), startWith(t, key, virtual.WithSSHHostKey(otherKey))
	at := func(vsw *virtual.VirtualSwitch, port int) string { return fmt.Sprintf("%s:%d", vsw.Host, port) }
	for _, tt := range []struct {
		name        string
		port        func(*virtual.VirtualSwitch) int
		backend     model.Backend
		write, sole bool
	}{
		{"SSH read", func(v *virtual.VirtualSwitch) int { return v.SSHPort }, model.BackendSSH, false, false},
		{"SSH write", func(v *virtual.VirtualSwitch) int { return v.SSHPort }, model.BackendSSH, true, false},
		{"HTTPS read", func(v *virtual.VirtualSwitch) int { return v.HTTPSPort }, model.BackendHTTP, false, true},
		{"HTTPS write", func(v *virtual.VirtualSwitch) int { return v.HTTPSPort }, model.BackendHTTP, true, true},
	} {
		direct := pinnedSwitch(t, key, genuine.Host, genuine.SSHPort, genuine.HTTPSPort)
		r := startRelay(t, at(genuine, tt.port(genuine)))
		sw := pinnedSwitch(t, key, fmt.Sprintf("127.0.0.1:%d", r.port), r.port, r.port,
			netgearswitch.WithSSHHostKey(hostKeyOf(t, direct)), netgearswitch.WithHTTPSCertificate(certificateOf(t, direct)))
		if tt.backend == model.BackendSSH {
			sw = pinnedSwitch(t, key, "127.0.0.1", r.port, r.port, netgearswitch.WithSSHHostKey(hostKeyOf(t, direct)))
		}
		op := func() error {
			if tt.write {
				return sw.SetPortEnabled(t.Context(), 2, true, netgearswitch.Write{Backend: &tt.backend})
			}
			_, err := sw.GetPorts(t.Context(), netgearswitch.WithReadBackend(tt.backend))
			return err
		}
		if err := op(); err != nil {
			t.Fatalf("%s with the switch itself: %v", tt.name, err)
		}
		r.switchTo(at(impostor, tt.port(impostor)))
		for i := range 2 {
			wantMismatch(t, tt.name, op(), virtual.Received{}, impostor.Received())
			if got := r.counted(); got != i+1 {
				t.Errorf("%s: %d connections after %d calls, want one for each", tt.name, got, i+1)
			}
		}
		r.switchTo(at(genuine, tt.port(genuine)))
		if err := op(); err != nil {
			t.Errorf("%s with the switch again: %v", tt.name, err)
		}
	}
}

func newTLSPair(t *testing.T, bits int) tls.Certificate {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, bits)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: "switch.example"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: crypto.PrivateKey(key)}
}

func TestPinnedCertificate(t *testing.T) {
	const key = "m4300-16x"
	mine, other := newTLSPair(t, 2048), newTLSPair(t, 2048)
	at := func(vsw *virtual.VirtualSwitch, opts ...netgearswitch.SwitchOption) *netgearswitch.Switch {
		return pinnedSwitch(t, key, fmt.Sprintf("%s:%d", vsw.Host, vsw.HTTPSPort), vsw.SSHPort, vsw.HTTPSPort, opts...)
	}
	vsw := startWith(t, key, virtual.WithHTTPSCertificate(mine))
	pin := certificateOf(t, at(vsw))

	for name, way := range map[string]func(*netgearswitch.Switch) error{
		"read": func(sw *netgearswitch.Switch) error { _, err := sw.GetPorts(t.Context(), overHTTP()); return err },
		"write": func(sw *netgearswitch.Switch) error {
			return sw.SetPortEnabled(t.Context(), 2, true, netgearswitch.Write{Backend: model.Ptr(model.BackendHTTP)})
		},
	} {
		err := way(at(vsw, netgearswitch.WithHTTPSCertificate(otherCertificate)))
		wantMismatch(t, name, err, virtual.Received{}, vsw.Received())
		if err != nil && (!strings.Contains(err.Error(), pin) || !strings.Contains(err.Error(), "00:00:00")) {
			t.Errorf("%s: %v, want both fingerprints", name, err)
		}
	}
	for _, pins := range [][]string{{pin}, {otherCertificate, strings.ToLower(strings.ReplaceAll(pin, ":", ""))}} {
		if ports, err := at(vsw, netgearswitch.WithHTTPSCertificate(pins...)).GetPorts(t.Context(), overHTTP()); err != nil || len(ports) == 0 {
			t.Errorf("%v: %d ports, %v", pins, len(ports), err)
		}
	}
	if vsw.Received().WebRequests == 0 {
		t.Error("the fake does not count")
	}

	// The pinned certificate counts only as the server's own, and only with its key.
	behind := startWith(t, key, virtual.WithHTTPSCertificate(tls.Certificate{Certificate: [][]byte{other.Certificate[0], mine.Certificate[0]}, PrivateKey: other.PrivateKey}))
	_, err := at(behind, netgearswitch.WithHTTPSCertificate(pin)).GetPorts(t.Context(), overHTTP())
	wantMismatch(t, "sent behind another one", err, virtual.Received{}, behind.Received())
	for _, version := range []uint16{tls.VersionTLS12, tls.VersionTLS13} {
		copied := startWith(t, key, virtual.WithTLSVersions(version, version), virtual.WithHTTPSCertificate(tls.Certificate{Certificate: mine.Certificate, PrivateKey: other.PrivateKey}))
		if _, err := at(copied, netgearswitch.WithHTTPSCertificate(pin)).GetPorts(t.Context(), overHTTP()); err == nil || copied.Received() != (virtual.Received{}) {
			t.Errorf("a copy of the certificate without its key, %s: %v, got %+v", tls.VersionName(version), err, copied.Received())
		}
	}
}

// Showing what is there goes on working, with a warning.
func TestPresentedWarnsIfNotPinned(t *testing.T) {
	const key = "m4300-16x"
	vsw := startVirtualSwitch(t, key)
	plain := pinnedSwitch(t, key, vsw.Host, vsw.SSHPort, vsw.HTTPSPort)
	for _, tt := range []struct {
		hostKey, certificate string
		warns                bool
	}{{otherKey, otherCertificate, true}, {hostKeyOf(t, plain), certificateOf(t, plain), false}} {
		sw := pinnedSwitch(t, key, vsw.Host, vsw.SSHPort, vsw.HTTPSPort, netgearswitch.WithSSHHostKey(tt.hostKey), netgearswitch.WithHTTPSCertificate(tt.certificate))
		hostKey, err1 := sw.GetSSHHostKey(t.Context())
		cert, err2 := sw.GetHTTPSCertificate(t.Context())
		if err := errors.Join(err1, err2); err != nil {
			t.Fatal(err)
		}
		if got := strings.Contains(strings.Join(hostKey.Warnings, "\n"), "not the pinned host key"); got != tt.warns {
			t.Errorf("host key warnings %q", hostKey.Warnings)
		}
		if got := strings.Contains(strings.Join(cert.Warnings, "\n"), "not the pinned certificate"); got != tt.warns {
			t.Errorf("certificate warnings %q", cert.Warnings)
		}
	}
}

// A certificate that would lock the library out is not installed.
func TestUploadCertificateSCPNeedsAPinnedOne(t *testing.T) {
	const key = "m4300-16x"
	vsw := startVirtualSwitch(t, key)
	next := newTLSPair(t, 2048)
	certPEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: next.Certificate[0]}))
	keyPEM := string(pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(next.PrivateKey.(*rsa.PrivateKey))}))
	vsw.State.LockState()
	vsw.State.ScpFiles = map[string]string{"scp://user@host/staging/" + strings.ReplaceAll(vsw.Host, ".", "-") + "-server.pem": certPEM + keyPEM}
	vsw.State.UnlockState()
	old := certificateOf(t, pinnedSwitch(t, key, vsw.Host, vsw.SSHPort, vsw.HTTPSPort))
	parsed := certificateOf(t, func() *netgearswitch.Switch {
		staged := startWith(t, key, virtual.WithHTTPSCertificate(next))
		return pinnedSwitch(t, key, staged.Host, staged.SSHPort, staged.HTTPSPort)
	}())

	from := netgearswitch.SCPCertificate{Source: "user@host", Password: "pw", RemoteDir: "/staging", CertPEM: certPEM}
	upload := func(from netgearswitch.SCPCertificate, pins ...string) error {
		return pinnedSwitch(t, key, vsw.Host, vsw.SSHPort, vsw.HTTPSPort, netgearswitch.WithHTTPSCertificate(pins...)).UploadCertificateSCP(t.Context(), from, true)
	}
	if err := upload(from, old); !errors.Is(err, netgearswitch.ErrConfig) || !strings.Contains(err.Error(), parsed) {
		t.Errorf("not pinned: %v, want ErrConfig and its fingerprint", err)
	}
	noCopy := from
	noCopy.CertPEM = ""
	if err := upload(noCopy, old, parsed); !errors.Is(err, netgearswitch.ErrConfig) || !strings.Contains(err.Error(), "without a copy") {
		t.Errorf("no copy: %v, want ErrConfig", err)
	}
	if got := vsw.Received(); got != (virtual.Received{}) {
		t.Errorf("the switch got %+v, want nothing", got)
	}
	if err := upload(from, old, parsed); err != nil {
		t.Errorf("both pinned: %v", err)
	}
}

// A pin that could never be checked is refused, whatever the model, by New and by the
// inventory.
func TestPinsThatCannotBeCheckedAreRefused(t *testing.T) {
	for _, m := range netgearswitch.Models() {
		for _, tt := range []struct {
			name, toml, value string
			option            func(...string) netgearswitch.SwitchOption
			works             bool
		}{
			{"host key", "ssh.host_key_sha256", otherKey, netgearswitch.WithSSHHostKey, m.HasBackend(model.BackendSSH)},
			{"certificate", "https.certificate_sha256", otherCertificate, netgearswitch.WithHTTPSCertificate, m.Key == "m4300-16x"},
		} {
			_, err := netgearswitch.New(m, "192.0.2.1", tt.option(tt.value))
			if tt.works != (err == nil) || err != nil && (!errors.Is(err, netgearswitch.ErrConfig) || !strings.Contains(err.Error(), "could never be checked")) {
				t.Errorf("%s with a %s: %v", m.Key, tt.name, err)
			}
			inventory, err := netgearswitch.LoadInventory(writeInventory(t, fmt.Sprintf("[switches.x]\nmodel = %q\nhost = \"192.0.2.1\"\n%s = %q\n", m.Key, tt.toml, tt.value), 0o644))
			if tt.works != (err == nil) || err != nil && (!errors.Is(err, netgearswitch.ErrConfig) || !strings.Contains(err.Error(), "could never be checked") || !strings.Contains(err.Error(), `"x"`)) {
				t.Errorf("inventory, %s with a %s: %v", m.Key, tt.name, err)
			}
			if tt.works && err == nil {
				if got := append(inventory["x"].SSHHostKeySHA256, inventory["x"].HTTPSCertificateSHA256...); len(got) != 1 || got[0] != tt.value {
					t.Errorf("inventory, %s: %q", m.Key, got)
				}
			}
		}
	}
	m, err := netgearswitch.GetModel("m4300-16x")
	if err != nil {
		t.Fatal(err)
	}
	for name, opts := range map[string][]netgearswitch.SwitchOption{
		"no host key":              {netgearswitch.WithSSHHostKey()},
		"an empty host key":        {netgearswitch.WithSSHHostKey("")},
		"no certificate":           {netgearswitch.WithHTTPSCertificate()},
		"an MD5 fingerprint":       {netgearswitch.WithHTTPSCertificate(strings.Repeat("0", 32))},
		"a session of the caller":  {netgearswitch.WithSSHHostKey(otherKey), netgearswitch.WithCLIClient(fastpath.NewShellDriver(nil, fastpath.ShellDriverConfig{}))},
		"a web client of the same": {netgearswitch.WithHTTPSCertificate(otherCertificate), netgearswitch.WithHTTPClient(webui.NewHTTPClient("h", "p", webui.HTTPSpecs[m.Key]))},
	} {
		if _, err := netgearswitch.New(m, "192.0.2.1", opts...); !errors.Is(err, netgearswitch.ErrConfig) {
			t.Errorf("%s: %v, want ErrConfig", name, err)
		}
	}
}

func TestInventoryPins(t *testing.T) {
	load := func(lines string) (netgearswitch.SwitchConfig, error) {
		inventory, err := netgearswitch.LoadInventory(writeInventory(t, "[switches.x]\nmodel = \"m4300-16x\"\nhost = \"192.0.2.1\"\n"+lines, 0o600))
		return inventory["x"], err
	}
	good, err := load(fmt.Sprintf("[switches.x.ssh]\nhost_key_sha256 = [%q, %q]\n[switches.x.https]\ncertificate_sha256 = %q\n", otherKey, otherKey, otherCertificate))
	if err != nil || len(good.SSHHostKeySHA256) != 2 || len(good.HTTPSCertificateSHA256) != 1 {
		t.Errorf("%+v, %v", good, err)
	}
	if none, err := load(""); err != nil || none.SSHHostKeySHA256 != nil || none.HTTPSCertificateSHA256 != nil {
		t.Errorf("without pins: %+v, %v", none, err)
	}
	for lines, want := range map[string]string{
		"ssh.host_key_sha256 = []":                                  "is empty",
		"ssh.host_key_sha256 = \"\"":                                "is empty",
		"https.certificate_sha256 = [\"\"]":                         "is empty",
		"ssh.host_key_sha256 = 7":                                   "a string or a list of strings",
		"https.certificate_sha256 = [7]":                            "a string or a list of strings",
		"ssh = \"" + otherKey + "\"":                                "must be tables",
		"ssh.host_key = \"" + otherKey + "\"":                       `unknown key "host_key" in the table ssh; its only key is host_key_sha256`,
		"ssh.certificate_sha256 = \"" + otherCertificate + "\"":     `unknown key "certificate_sha256"`,
		"https.verify = true":                                       `unknown key "verify" in the table https`,
		"http.certificate_sha256 = \"" + otherCertificate + "\"":    "switches.x.http.certificate_sha256 would be ignored",
		"host_key_sha256 = \"" + otherKey + "\"":                    "switches.x.host_key_sha256 would be ignored",
		"ssh.host_key_sha256 = \"" + strings.Repeat("0", 32) + "\"": "MD5",
	} {
		if _, err := load(lines); !errors.Is(err, netgearswitch.ErrConfig) || !strings.Contains(err.Error(), want) || !strings.Contains(err.Error(), `switch "x"`) {
			t.Errorf("%s: %v, want %q", lines, err, want)
		}
	}
	// Anywhere else in the file it would be ignored, and nobody would notice.
	key, certificate := fmt.Sprintf("%q", otherKey), fmt.Sprintf("%q", otherCertificate)
	for lines, want := range map[string]string{
		"[switches.x.http]\npassword = \"!true\"\nhttps.certificate_sha256 = " + certificate: "directly under [switches.x], above [switches.x.http]",
		"[switches.x.http]\nssh.host_key_sha256 = " + key:                                    "directly under [switches.x], above [switches.x.http]",
		"[ssh]\nhost_key_sha256 = " + key:                                                    "ssh would be ignored",
		"[https]\ncertificate_sha256 = " + certificate:                                       "https would be ignored",
		"[switch.x.ssh]\nhost_key_sha256 = " + key:                                           "switch.x.ssh would be ignored",
		"[x.ssh]\nhost_key_sha256 = " + key:                                                  "x.ssh would be ignored",
		"[Switches.x.https]\ncertificate_sha256 = " + certificate:                            "Switches.x.https would be ignored",
		"\"ssh.host_key_sha256\" = " + key:                                                   `switches.x."ssh.host_key_sha256" would be ignored`,
		"ssh_host_key_sha256 = " + key:                                                       "would be ignored",
		"https_certificate_sha256 = " + certificate:                                          "would be ignored",
		"SSH.host_key_sha256 = " + key:                                                       "switches.x.SSH would be ignored",
		"ssh.Host_Key_SHA256 = " + key:                                                       `unknown key "Host_Key_SHA256"`,
		"Https.Certificate-Sha256 = " + certificate:                                          "would be ignored",
		"[[switches.x.sshh]]\nhost_key_sha256 = " + key:                                      "switches.x.sshh.host_key_sha256 would be ignored",
		"[[switches.x.ssh]]\nhost_key_sha256 = " + key:                                       "must be tables",
		"sshd.host_key_sha265 = " + key:                                                      "switches.x.sshd.host_key_sha265 would be ignored",
		"sshd.key_sha265 = " + key:                                                           "switches.x.sshd.key_sha265 holds a fingerprint, which would be ignored",
		"cert_sha1 = \"" + strings.Repeat("a", 40) + "\"":                                    "switches.x.cert_sha1 would be ignored",
		"tls = [{ certificate = " + certificate + " }]":                                      "switches.x.tls.certificate would be ignored",
		"[switches.x.ssh]":                                                                   "the table ssh is empty",
		"https = {}":                                                                         "the table https is empty",
	} {
		if _, err := load(lines); !errors.Is(err, netgearswitch.ErrConfig) || !strings.Contains(err.Error(), want) || strings.Contains(err.Error(), "AAAA") || strings.Contains(err.Error(), "0000") {
			t.Errorf("%s: %v, want %q", lines, err, want)
		}
	}
	// So it is under a name that nobody foresaw: the value gives it away.
	for _, value := range []string{
		otherKey, otherKey + "=", " " + otherKey + " ", otherCertificate, strings.Repeat("ab", 32), "SHA256:" + otherCertificate,
		strings.TrimSuffix(strings.Repeat("Ab:", 32), ":"), strings.TrimSuffix(strings.Repeat("00:", 16), ":"),
		"MD5:" + strings.TrimSuffix(strings.Repeat("00:", 16), ":"), strings.TrimSuffix(strings.Repeat("00:", 20), ":"),
		"sha256//" + strings.TrimPrefix(otherKey, "SHA256:") + "=", strings.TrimSuffix(strings.Repeat("ab ", 32), " "), strings.TrimSuffix(strings.Repeat("AB-", 32), "-"),
		"256 " + otherKey + " root@switch (ED25519)", "sha256 Fingerprint=" + strings.TrimSuffix(strings.Repeat("00:", 32), ":"),
	} {
		for _, key := range []string{"cert", "tls.pin", "ssh_key", "known_hosts", "http.cert", "htps.certifcate"} {
			for _, line := range []string{fmt.Sprintf("%s = %q", key, value), fmt.Sprintf("%s = [\"\", %q]", key, value), fmt.Sprintf("[other]\n%s = %q", key, value)} {
				if _, err := load(line); !errors.Is(err, netgearswitch.ErrConfig) || !strings.Contains(err.Error(), "holds a fingerprint, which would be ignored") || strings.Contains(err.Error(), strings.TrimSpace(value)) {
					t.Errorf("%s: %v", line, err)
				}
			}
		}
	}
	// A secret can only be 64 digits alone. Under its name the other forms are fingerprints too.
	for _, key := range []string{"ssh_auth_key", "auth.key", "credentials.ssh_key", "http.password_cert"} {
		for _, value := range []string{otherKey, strings.TrimSuffix(strings.Repeat("Ab:", 32), ":"), "SHA256:" + otherCertificate, "sha256 Fingerprint=" + strings.TrimSuffix(strings.Repeat("00:", 32), ":")} {
			if _, err := load(fmt.Sprintf("%s = %q", key, value)); !errors.Is(err, netgearswitch.ErrConfig) || !strings.Contains(err.Error(), "would be ignored") {
				t.Errorf("%s = %q: %v", key, value, err)
			}
		}
	}
	// None of these is a pin.
	for _, line := range []string{
		"http.password = \"" + otherCertificate + "\"", "snmp.community = \"" + otherCertificate + "\"",
		"snmp.write_community = \"" + otherCertificate + "\"", "api_token = \"" + otherCertificate + "\"",
		"psk = \"" + otherCertificate + "\"", "passphrase = \"" + otherCertificate + "\"", "http.pwd = \"" + otherCertificate + "\"",
		"api_key = \"" + otherCertificate + "\"", "secrets.web = \"" + otherCertificate + "\"",
		"mac = \"00:11:22:33:44:55\"", "commit = \"" + strings.Repeat("a", 40) + "\"", "id = \"" + strings.Repeat("0", 32) + "\"",
		"note = \"the old key was " + otherKey + "\"", "address = \"2001:0db8:0000:0000:0000:0000:0000:0001\"",
		"vlans = \"10 11 12 13 14 15 16 17 18 19 20 21 22 23 24 25\"", "vlans = \"10-11-12-13-14-15-16-17-18-19-20-21-22-23-24-25-26-27-28-29\"",
		"[racks.access_ha1]\nshelf = 7", "[groups]\naccess_ha1 = [\"x\"]",
	} {
		if _, err := load(line); err != nil {
			t.Errorf("%s: %v", line, err)
		}
	}
	// Not a table at all: an error and no panic.
	for _, whole := range []string{"switches = " + certificate, "switches = [" + certificate + "]", "switches = [[" + key + "]]"} {
		if _, err := netgearswitch.LoadInventory(writeInventory(t, whole+"\n", 0o600)); !errors.Is(err, netgearswitch.ErrConfig) {
			t.Errorf("%s: %v", whole, err)
		}
	}
	// The name of a switch can be anything, and so can what is no pin.
	for _, name := range []string{"ssh", "https", "certificate-server", "host_key_sha256", "SSH"} {
		path := writeInventory(t, "[switches."+name+"]\nmodel = \"m4300-16x\"\nhost = \"192.0.2.1\"\nnote = \"ssh\"\nssh.host_key_sha256 = "+key+"\n[places]\nshelf = 7\n", 0o644)
		if inventory, err := netgearswitch.LoadInventory(path); err != nil || len(inventory[name].SSHHostKeySHA256) != 1 {
			t.Errorf("a switch called %s: %+v, %v", name, inventory[name], err)
		}
	}
	// FromConfig passes them on, also when they were set by hand.
	good.SSHHostKeySHA256 = []string{}
	if _, err := netgearswitch.FromConfig(good); !errors.Is(err, netgearswitch.ErrConfig) {
		t.Errorf("an empty list by hand: %v", err)
	}
	vsw := startVirtualSwitch(t, "m4300-16x")
	good.SSHHostKeySHA256, good.Host = []string{otherKey}, vsw.Host
	sw, err := netgearswitch.FromConfig(good, netgearswitch.WithSSHPort(vsw.SSHPort), netgearswitch.WithHTTPPassword("password"))
	if err != nil {
		t.Fatal(err)
	}
	_, err = sw.GetPorts(t.Context(), overSSH())
	wantMismatch(t, "FromConfig", err, virtual.Received{}, vsw.Received())
}

// A dotted key after a table header belongs to that table. Such a pin was ignored, and the
// password went to whatever answered.
func TestAPinUnderTheWrongHeaderSendsNothing(t *testing.T) {
	vsw := startVirtualSwitch(t, "m4300-16x")
	path := writeInventory(t, fmt.Sprintf("[switches.x]\nmodel = \"m4300-16x\"\nhost = \"%s:%d\"\n[switches.x.http]\npassword = \"password\"\nhttps.certificate_sha256 = %q\n",
		vsw.Host, vsw.HTTPSPort, otherCertificate), 0o600)
	inventory, err := netgearswitch.LoadInventory(path)
	if err == nil {
		sw, err := netgearswitch.FromConfig(inventory["x"])
		if err != nil {
			t.Fatal(err)
		}
		_, _ = sw.GetPorts(t.Context(), overHTTP())
	}
	if got := vsw.Received(); !errors.Is(err, netgearswitch.ErrConfig) || got != (virtual.Received{}) {
		t.Errorf("%v, and the switch got %+v, want ErrConfig and nothing", err, got)
	}
}

// New has read the pins, so what the caller does with the list afterwards changes nothing.
func TestPinsDoNotFollowTheCallersList(t *testing.T) {
	const key = "m4300-16x"
	vsw := startVirtualSwitch(t, key)
	plain := pinnedSwitch(t, key, vsw.Host, vsw.SSHPort, vsw.HTTPSPort)
	keys, certificates := []string{otherKey}, []string{otherCertificate}
	sw := pinnedSwitch(t, key, fmt.Sprintf("%s:%d", vsw.Host, vsw.HTTPSPort), vsw.SSHPort, vsw.HTTPSPort, netgearswitch.WithHTTPSCertificate(certificates...))
	shell := pinnedSwitch(t, key, vsw.Host, vsw.SSHPort, vsw.HTTPSPort, netgearswitch.WithSSHHostKey(keys...))
	keys[0], certificates[0] = hostKeyOf(t, plain), certificateOf(t, plain)
	_, err := sw.GetPorts(t.Context(), overHTTP())
	wantMismatch(t, "certificate", err, virtual.Received{}, vsw.Received())
	_, err = shell.GetPorts(t.Context(), overSSH())
	wantMismatch(t, "host key", err, virtual.Received{}, vsw.Received())
}
