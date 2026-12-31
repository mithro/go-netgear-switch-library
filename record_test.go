package netgearswitch_test

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"maps"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	netgearswitch "github.com/mithro/go-netgear-switch-library"
	"github.com/mithro/go-netgear-switch-library/internal/startfake"
	"github.com/mithro/go-netgear-switch-library/snmp"
	"github.com/mithro/go-netgear-switch-library/virtual"
	"github.com/mithro/go-netgear-switch-library/webui"
	"golang.org/x/crypto/ssh"
)

const (
	recordCommunity = "qQcommunityQq"
	recordPassword  = "zZ+pass&wordZz"
)

// startForRecording has SNMP and the web UI on the same port number, as a real switch
// has them on one address.
func startForRecording(t *testing.T, key string) *virtual.VirtualSwitch {
	t.Helper()
	var err error
	for range 20 {
		var probe net.Listener
		if probe, err = net.Listen("tcp", "127.0.0.1:0"); err != nil {
			t.Fatal(err)
		}
		_, text, _ := net.SplitHostPort(probe.Addr().String())
		port, _ := strconv.Atoi(text)
		webPort := port
		if key == "m4300-16x" {
			webPort = 0 // probe becomes the web UI, see withHTTPS
		} else {
			_ = probe.Close()
		}
		vsw := startfake.New(t, key, virtual.WithPort(port), virtual.WithHTTPPort(webPort), virtual.WithCommunity(recordCommunity),
			virtual.WithHTTPPassword(recordPassword), virtual.WithCLIPassword(recordPassword))
		if err = vsw.Start(); err == nil {
			t.Cleanup(func() { _ = vsw.Stop() })
			if key == "m4300-16x" {
				withHTTPS(t, vsw, probe)
			}
			return vsw
		}
		_ = probe.Close()
	}
	t.Fatal(err)
	return nil
}

// withHTTPS serves the web UI of vsw over HTTPS too, on listener. The fake has it over
// HTTP only, but the client of this model uses nothing but HTTPS.
func withHTTPS(t *testing.T, vsw *virtual.VirtualSwitch, listener net.Listener) {
	t.Helper()
	server := httptest.NewUnstartedServer(httputil.NewSingleHostReverseProxy(&url.URL{Scheme: "http", Host: net.JoinHostPort(vsw.Host, strconv.Itoa(vsw.HTTPPort))}))
	_ = server.Listener.Close()
	server.Listener = listener
	server.StartTLS()
	t.Cleanup(server.Close)
}

func recordingSwitch(t *testing.T, vsw *virtual.VirtualSwitch, key string, options ...netgearswitch.SwitchOption) *netgearswitch.Switch {
	t.Helper()
	m, err := netgearswitch.GetModel(key)
	if err != nil {
		t.Fatal(err)
	}
	options = append([]netgearswitch.SwitchOption{
		netgearswitch.WithSNMPCommunity(recordCommunity), netgearswitch.WithHTTPPassword(recordPassword), netgearswitch.WithCLIPassword(recordPassword),
		netgearswitch.WithSSHPort(vsw.SSHPort), netgearswitch.WithTelnetPort(vsw.TelnetPort), netgearswitch.WithHTTPSPort(vsw.HTTPSPort),
	}, options...)
	port := vsw.SnmpPort
	if port == 0 {
		port = vsw.HTTPPort
	}
	sw, err := netgearswitch.New(m, vsw.Host+":"+strconv.Itoa(port), options...)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = sw.Close() })
	return sw
}

var quickRecording = netgearswitch.RecordOptions{Pause: time.Millisecond, Ports: []int{1, 2}}

func recordedFiles(t *testing.T, directory string) map[string]string {
	t.Helper()
	info, err := os.Stat(directory)
	if err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" && info.Mode().Perm() != 0o700 {
		t.Errorf("the directory has mode %v", info.Mode())
	}
	files := map[string]string{}
	entries, err := os.ReadDir(directory)
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		data, err := os.ReadFile(filepath.Join(directory, entry.Name())) //nolint:gosec // our own
		if err != nil {
			t.Fatal(err)
		}
		files[entry.Name()] = string(data)
	}
	return files
}

// One recording of each model, over all interfaces that a fake can offer together.
func TestRecordEveryModel(t *testing.T) {
	for _, m := range netgearswitch.Models() {
		backends := []netgearswitch.Backend{""}
		switch {
		case m.HasBackend(netgearswitch.BackendTelnet):
			backends = append(backends, netgearswitch.BackendTelnet, netgearswitch.BackendHTTP)
		case m.HasBackend(netgearswitch.BackendHTTP):
			backends = append(backends, netgearswitch.BackendHTTP)
		}
		for _, backend := range backends {
			t.Run(m.Key+" "+string(backend), func(t *testing.T) {
				t.Parallel()
				vsw := startForRecording(t, m.Key)
				vsw.State.LockState()
				unknown := len(vsw.State.Ports) == 0
				if unknown { // without a port, these fakes refuse everything
					vsw.State.Ports[1] = &virtual.PortSim{Name: "1/0/1"}
				}
				vsw.State.UnlockState()
				var options []netgearswitch.SwitchOption
				if backend != "" {
					options = append(options, netgearswitch.WithBackend(backend))
				}
				sw := recordingSwitch(t, vsw, m.Key, options...)
				if m.HasBackend(netgearswitch.BackendNSDP) && backend == "" {
					var err error
					if sw, err = netgearswitch.New(m, vsw.Host); err != nil { // NSDP takes no port in the host
						t.Fatal(err)
					}
					sw.SetNSDPPorts(0, vsw.NsdpPort)
				}
				plan, err := sw.PlanRecording(quickRecording)
				if err != nil {
					t.Fatal(err)
				}
				if got := vsw.Received(); got != (virtual.Received{}) {
					t.Errorf("a plan contacted the switch: %+v", got)
				}
				directory := filepath.Join(t.TempDir(), "recording")
				summary, err := sw.Record(t.Context(), directory, quickRecording)
				if err != nil {
					t.Fatalf("%v\n%s", err, summary)
				}
				files := recordedFiles(t, directory)
				for name, text := range files {
					if strings.Contains(name+text, recordPassword) || strings.Contains(name+text, recordCommunity) {
						t.Errorf("%s has a secret", name)
					}
				}
				if files["SUMMARY.txt"] != summary || strings.Contains(summary, "NOT COMPLETE") {
					t.Errorf("summary:\n%s", summary)
				}
				_, web := files["web.jsonl"]
				if said := strings.Contains(summary, "- http: every login to this switch's web UI"); said != (web && m.Key == "gsm7228ps") {
					t.Errorf("the summary says that the login saved: %v", said)
				}
				if said := strings.Contains(summary, "- http: it is not known whether a web login"); said != (web && m.Key != "gsm7228ps") {
					t.Errorf("the summary says that nobody knows whether the login saved: %v", said)
				}
				got := vsw.Received()
				if got.Passwords > 1 || got.UserNames > 1+1 { // reading the host key names a user, without a password
					t.Errorf("more than one login: %+v", got)
				}
				if got.WithoutLogin != 0 {
					t.Errorf("%d requests for pages behind the login came without one", got.WithoutLogin)
				}
				vsw.State.LockState()
				if unknown {
					delete(vsw.State.Ports, 1)
				}
				changed := vsw.State.Unsaved()
				vsw.State.UnlockState()
				if changed {
					t.Error("the switch was changed")
				}
				for _, use := range plan.Interfaces {
					checkSent(t, files, use)
				}
			})
		}
	}
}

func asJSON(t *testing.T, value any) []byte {
	t.Helper()
	data, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

// checkSent compares what was sent, as recorded, with the lines of a dry run.
func checkSent(t *testing.T, files map[string]string, use netgearswitch.RecordingInterface) {
	t.Helper()
	decode := func(name string, each func(map[string]any)) {
		for line := range strings.Lines(files[name]) {
			var object map[string]any
			if err := json.Unmarshal([]byte(line), &object); err != nil {
				t.Fatalf("%s: %v", name, err)
			}
			each(object)
		}
	}
	var sent, want []string
	switch use.Backend {
	case netgearswitch.BackendNSDP:
		if n := strings.Count(files["nsdp.json"], "\n"); n < 10 {
			t.Errorf("%d entries over NSDP:\n%s", n, files["nsdp.json"])
		}
		return
	case netgearswitch.BackendSNMP:
		decode("snmp.jsonl", func(line map[string]any) {
			if table, ok := line["table"].(string); ok {
				sent = append(sent, table)
			}
		})
		for _, line := range use.Lines {
			want = append(want, line[strings.LastIndexByte(line, ' ')+1:])
		}
	case netgearswitch.BackendHTTP:
		decode("web.jsonl", func(line map[string]any) { sent = append(sent, line["request"].(string)) })
		for _, line := range use.Lines {
			if page, ok := strings.CutPrefix(line, "GET "); ok {
				page, _, _ = strings.Cut(page, "   (")
				want = append(want, "GET "+page)
			}
		}
		// The login comes first, and the logout last.
		at := slices.Index(sent, want[0])
		if at < 0 || at > 3 || len(sent)-at-len(want) > 1 {
			t.Errorf("over http: sent %q", sent)
			return
		}
		if at+len(want) < len(sent) && !strings.Contains(use.Lines[len(use.Lines)-1], strings.TrimPrefix(sent[at+len(want)], "GET ")) {
			t.Errorf("sent %q at the end, which the dry run does not say", sent[at+len(want)])
		}
		sent = sent[at : at+len(want)]
	default:
		decode("session-"+string(use.Backend)+".jsonl", func(line map[string]any) {
			if text, ok := strings.CutSuffix(line["data"].(string), "\r\n"); ok && line["from"] == "program" && text != "[REMOVED]" {
				sent = append(sent, text)
			}
		})
		for _, line := range use.Lines {
			if !strings.HasPrefix(line, "read the") && !strings.HasPrefix(line, "log in") && !strings.HasPrefix(line, "hang up") {
				want = append(want, line)
			}
		}
		sent = slices.DeleteFunc(sent, func(s string) bool { return s == "admin" }) // the telnet login
		if n := len(want); len(sent) == n-1 {                                       // the switch hung up at the first exit
			want = want[:n-1]
		}
	}
	if !slices.Equal(sent, want) {
		t.Errorf("over %s: sent\n%s\nthe dry run says\n%s", use.Backend, strings.Join(sent, "\n"), strings.Join(want, "\n"))
	}
}

// After a refused login the other interfaces are used, and nothing is tried twice.
func TestRecordWithAWrongPassword(t *testing.T) {
	t.Parallel()
	vsw := startForRecording(t, "gsm7252ps")
	sw := recordingSwitch(t, vsw, "gsm7252ps", netgearswitch.WithCLIPassword("wrong-one"))
	directory := filepath.Join(t.TempDir(), "recording")
	summary, err := sw.Record(t.Context(), directory, quickRecording)
	if err == nil || !strings.Contains(summary, "ssh: NOT COMPLETE") || !strings.Contains(summary, "snmp: complete") {
		t.Errorf("%v\n%s", err, summary)
	}
	if got := vsw.Received(); got.Passwords != 1 {
		t.Errorf("%d passwords were sent", got.Passwords)
	}
	if _, err := os.Stat(filepath.Join(directory, "snmp.jsonl")); err != nil {
		t.Error(err)
	}
}

func TestRecordWithAWrongWebPassword(t *testing.T) {
	vsw := startForRecording(t, "m4300-16x")
	sw := recordingSwitch(t, vsw, "m4300-16x", netgearswitch.WithBackend(netgearswitch.BackendHTTP), netgearswitch.WithHTTPPassword("wrong-one"))
	summary, err := sw.Record(t.Context(), filepath.Join(t.TempDir(), "recording"), quickRecording)
	if err == nil || !strings.Contains(summary, "http: NOT COMPLETE") || vsw.Received().Passwords > 1 {
		t.Errorf("%v\n%s", err, summary)
	}
}

// A switch that does not answer is left alone.
func TestRecordStopsAfterATimeout(t *testing.T) {
	t.Parallel()
	vsw := startForRecording(t, "m4300-16x")
	sw := recordingSwitch(t, vsw, "m4300-16x", netgearswitch.WithSNMPCommunity("not-this-one")) // gets no answer
	summary, err := sw.Record(t.Context(), filepath.Join(t.TempDir(), "recording"), quickRecording)
	if err == nil || !strings.Contains(summary, "ssh: not tried") {
		t.Errorf("%v\n%s", err, summary)
	}
	if got := vsw.Received(); got.Passwords != 0 {
		t.Errorf("the switch got %+v after the time-out", got)
	}
}

// Somebody may have used the community or the password for a name too.
func TestRecordFindsTheCredentialsInAName(t *testing.T) {
	vsw := startForRecording(t, "gsm7252ps")
	vsw.State.LockState()
	vsw.State.Hostname = "a " + recordCommunity + " " + recordPassword
	vsw.State.UnlockState()
	directory := filepath.Join(t.TempDir(), "recording")
	summary, err := recordingSwitch(t, vsw, "gsm7252ps", netgearswitch.WithBackend(netgearswitch.BackendSNMP)).Record(t.Context(), directory, quickRecording)
	if err != nil {
		t.Fatal(err)
	}
	text := recordedFiles(t, directory)["snmp.jsonl"]
	if !strings.Contains(text, "a [REMOVED] [REMOVED]") || strings.Contains(text+summary, recordCommunity) || strings.Contains(text+summary, recordPassword) {
		t.Errorf("a credential was written, or no name at all:\n%s", summary)
	}
}

func TestRecordRefusesBeforeSending(t *testing.T) {
	vsw := startForRecording(t, "gsm7252ps")
	existing := t.TempDir()
	missing := func() (*string, error) { return nil, errors.New("the command echo-the-password failed") }
	for name, tt := range map[string]struct {
		sw        *netgearswitch.Switch
		directory string
		options   netgearswitch.RecordOptions
	}{
		"existing directory": {recordingSwitch(t, vsw, "gsm7252ps"), existing, quickRecording},
		"no password":        {recordingSwitch(t, vsw, "gsm7252ps", netgearswitch.WithCLIPasswordResolver(missing)), filepath.Join(existing, "a"), quickRecording},
		"no such port":       {recordingSwitch(t, vsw, "gsm7252ps"), filepath.Join(existing, "b"), netgearswitch.RecordOptions{Ports: []int{99}}},
		"injected client":    {recordingSwitch(t, vsw, "gsm7252ps", netgearswitch.WithSNMPClient(snmp.NewGoSNMPClient("192.0.2.1", "x"))), filepath.Join(existing, "c"), quickRecording},
		"console":            {recordingSwitch(t, vsw, "gsm7252ps", netgearswitch.WithBackend(netgearswitch.BackendConsole)), filepath.Join(existing, "d"), quickRecording},
	} {
		if summary, err := tt.sw.Record(t.Context(), tt.directory, tt.options); err == nil || summary != "" {
			t.Errorf("%s: %v, %q", name, err, summary)
		}
	}
	if entries, err := os.ReadDir(existing); err != nil || len(entries) != 0 {
		t.Errorf("%d entries were made, %v", len(entries), err)
	}
	if got := vsw.Received(); got != (virtual.Received{}) {
		t.Errorf("the switch got %+v", got)
	}
}

// Telnet has to be asked for, everywhere.
func TestRecordLeavesTelnetOut(t *testing.T) {
	for _, m := range netgearswitch.Models() {
		sw := newSwitchAt(t, m.Key, "192.0.2.1")
		plan, err := sw.PlanRecording(netgearswitch.RecordOptions{})
		if err != nil {
			t.Fatal(err)
		}
		for _, use := range plan.Interfaces {
			if use.Backend == netgearswitch.BackendTelnet || use.Backend == netgearswitch.BackendConsole {
				t.Errorf("%s: %s is used", m.Key, use.Backend)
			}
		}
		if said := strings.Contains(strings.Join(plan.LeftOut, "\n"), "telnet: "); said != m.HasBackend(netgearswitch.BackendTelnet) {
			t.Errorf("%s: left out %q", m.Key, plan.LeftOut)
		}
	}
}

// A web login may save the configuration, and sends the password unencrypted on every model
// but one, so it has to be asked for.
func TestRecordAndTheWeb(t *testing.T) {
	for _, m := range netgearswitch.Models() {
		if !m.HasBackend(netgearswitch.BackendHTTP) {
			continue
		}
		plus := m.HasBackend(netgearswitch.BackendNSDP)
		for _, asked := range []bool{false, true} {
			var options []netgearswitch.SwitchOption
			if asked {
				options = append(options, netgearswitch.WithBackend(netgearswitch.BackendHTTP))
			}
			plan, err := newSwitchAt(t, m.Key, "192.0.2.1", options...).PlanRecording(netgearswitch.RecordOptions{})
			if err != nil {
				t.Fatal(err)
			}
			used := slices.ContainsFunc(plan.Interfaces, func(use netgearswitch.RecordingInterface) bool { return use.Backend == netgearswitch.BackendHTTP })
			leftOut, warnings := strings.Join(plan.LeftOut, "\n"), strings.Join(plan.Warnings, "\n")
			encrypted := m.Key == "m4300-16x"
			if strings.Contains(warnings, "makes the switch save its running configuration, so changes") != (used && m.Key == "gsm7228ps") ||
				strings.Contains(warnings, "not known whether a web login makes this switch save") != (used && m.Key != "gsm7228ps") {
				t.Errorf("%s, asked %v: warnings\n%s", m.Key, asked, warnings)
			}
			if used != asked || strings.Contains(leftOut, "http: a web login") == used {
				t.Errorf("%s, asked %v: used %v, left out %s", m.Key, asked, used, leftOut)
			}
			effect := "none of them sets anything"
			switch {
			case used && m.Key == "gsm7228ps":
				effect = "the web login makes the switch SAVE its running configuration"
			case used:
				effect = "the web login may make the switch SAVE its running configuration"
			}
			if plan.Effect != effect {
				t.Errorf("%s, asked %v: %s", m.Key, asked, plan.Effect)
			}
			if strings.Contains(warnings, "without HTTPS") != (used && !encrypted) || strings.Contains(warnings, "a hash of the password") != (used && plus) ||
				strings.Contains(warnings, "no logout page") != (used && !plus) {
				t.Errorf("%s, asked %v: warnings\n%s", m.Key, asked, warnings)
			}
		}
	}
}

// With a wrong pin, for whichever interface, nothing secret leaves the program.
func TestRecordComparesPinsFirst(t *testing.T) {
	t.Parallel()
	vsw := startForRecording(t, "m4300-16x")
	webPort := netgearswitch.WithHTTPSPort(vsw.SnmpPort) // where withHTTPS has it
	unpinned := recordingSwitch(t, vsw, "m4300-16x", webPort)
	key, err := unpinned.GetSSHHostKey(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	certificate, err := unpinned.GetHTTPSCertificate(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	const nobody = 1 // no other test can be given this port
	otherKey, otherCertificate := "SHA256:"+strings.Repeat("A", 43), strings.Repeat("ab", 32)
	logins := vsw.Received().Passwords
	for name, tt := range map[string]struct {
		key, certificate string
		options          []netgearswitch.SwitchOption
		err              error
		snmp             bool // SNMP is used
	}{
		"other key":                    {otherKey, certificate.SHA256, nil, netgearswitch.ErrIdentityMismatch, false},
		"other certificate":            {key.SHA256, otherCertificate, nil, netgearswitch.ErrIdentityMismatch, false},
		"other key, SNMP only":         {otherKey, certificate.SHA256, []netgearswitch.SwitchOption{netgearswitch.WithBackend(netgearswitch.BackendSNMP)}, netgearswitch.ErrIdentityMismatch, false},
		"other certificate, SNMP only": {key.SHA256, otherCertificate, []netgearswitch.SwitchOption{netgearswitch.WithBackend(netgearswitch.BackendSNMP)}, netgearswitch.ErrIdentityMismatch, false},
		"no SSH server":                {key.SHA256, certificate.SHA256, []netgearswitch.SwitchOption{netgearswitch.WithSSHPort(nobody)}, netgearswitch.ErrCouldNotRead, false},
		"no SSH server, SNMP only":     {key.SHA256, certificate.SHA256, []netgearswitch.SwitchOption{netgearswitch.WithSSHPort(nobody), netgearswitch.WithBackend(netgearswitch.BackendSNMP)}, netgearswitch.ErrCouldNotRead, false},
		"both right, SNMP only":        {key.SHA256, certificate.SHA256, []netgearswitch.SwitchOption{netgearswitch.WithBackend(netgearswitch.BackendSNMP)}, nil, true},
	} {
		address, kinds := snmpRelay(t, vsw.SnmpPort)
		m, err := netgearswitch.GetModel("m4300-16x")
		if err != nil {
			t.Fatal(err)
		}
		sw, err := netgearswitch.New(m, address, append([]netgearswitch.SwitchOption{
			netgearswitch.WithSNMPCommunity(recordCommunity), netgearswitch.WithHTTPPassword(recordPassword), netgearswitch.WithCLIPassword(recordPassword),
			netgearswitch.WithSSHPort(vsw.SSHPort), webPort,
			netgearswitch.WithSSHHostKey(tt.key), netgearswitch.WithHTTPSCertificate(tt.certificate),
		}, tt.options...)...)
		if err != nil {
			t.Fatal(err)
		}
		summary, err := sw.Record(t.Context(), filepath.Join(t.TempDir(), "recording"), quickRecording)
		if !errors.Is(err, tt.err) || tt.err != nil && !strings.Contains(summary, "stopped before any password or community was sent") {
			t.Errorf("%s: %v\n%s", name, err, summary)
		}
		if got := len(kinds()) > 0; got != tt.snmp {
			t.Errorf("%s: SNMP used: %v", name, got)
		}
		if got := vsw.Received().Passwords; got != logins {
			t.Errorf("%s: a password was sent", name)
		}
		_ = sw.Close()
	}

	sw := recordingSwitch(t, vsw, "m4300-16x", webPort, netgearswitch.WithSSHHostKey(key.SHA256), netgearswitch.WithHTTPSCertificate(certificate.SHA256))
	if summary, err := sw.Record(t.Context(), filepath.Join(t.TempDir(), "recording"), quickRecording); err != nil || strings.Contains(summary, "NOT COMPLETE") {
		t.Errorf("both right: %v\n%s", err, summary)
	}
}

// Anybody can send a copy of a certificate. Without the proof of its key it is not the pinned one.
func TestRecordNeedsTheKeyOfAPinnedCertificate(t *testing.T) {
	vsw := startForRecording(t, "m4300-16x")
	server := httptest.NewUnstartedServer(http.NotFoundHandler())
	server.TLS = &tls.Config{MinVersion: tls.VersionTLS12, MaxVersion: tls.VersionTLS12, ClientAuth: tls.RequireAnyClientCert} // ends before the proof
	server.StartTLS()
	defer server.Close()
	sum := sha256.Sum256(server.Certificate().Raw)
	address, kinds := snmpRelay(t, vsw.SnmpPort)
	m, err := netgearswitch.GetModel("m4300-16x")
	if err != nil {
		t.Fatal(err)
	}
	sw, err := netgearswitch.New(m, address, netgearswitch.WithSNMPCommunity(recordCommunity), netgearswitch.WithHTTPPassword(recordPassword), netgearswitch.WithCLIPassword(recordPassword),
		netgearswitch.WithSSHPort(vsw.SSHPort), netgearswitch.WithHTTPSPort(server.Listener.Addr().(*net.TCPAddr).Port), netgearswitch.WithHTTPSCertificate(hex.EncodeToString(sum[:])))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = sw.Close() }()
	summary, err := sw.Record(t.Context(), filepath.Join(t.TempDir(), "recording"), quickRecording)
	if err == nil || !strings.Contains(err.Error(), "nothing shows that its sender has the key") || len(kinds()) != 0 || vsw.Received().Passwords != 0 {
		t.Errorf("%v\n%s", err, summary)
	}
}

// Port 443 says nothing on many networks. Without a pin and without a web login nothing depends
// on it.
func TestRecordWithoutTheCertificate(t *testing.T) {
	t.Parallel()
	silent, err := net.Listen("tcp", "127.0.0.1:0") // takes the connection and never speaks
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = silent.Close() }()
	vsw := startForRecording(t, "gsm7252ps")
	port := netgearswitch.WithHTTPSPort(silent.Addr().(*net.TCPAddr).Port)
	summary, err := recordingSwitch(t, vsw, "gsm7252ps", port).Record(t.Context(), filepath.Join(t.TempDir(), "recording"), quickRecording)
	if err != nil || !strings.Contains(summary, "snmp: complete") || !strings.Contains(summary, "ssh: complete") {
		t.Errorf("%v\n%s", err, summary)
	}
}

// An interface that is to be used, and that does not even show its key in time, is a switch
// in trouble: it gets no password and no community, also over the other interfaces.
func TestRecordStopsIfTheKeyIsNotShownInTime(t *testing.T) {
	t.Parallel()
	silent, err := net.Listen("tcp", "127.0.0.1:0") // takes the connection and never speaks
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = silent.Close() }()
	vsw := startForRecording(t, "gsm7252ps")
	address, kinds := snmpRelay(t, vsw.SnmpPort)
	m, err := netgearswitch.GetModel("gsm7252ps")
	if err != nil {
		t.Fatal(err)
	}
	sw, err := netgearswitch.New(m, address, netgearswitch.WithSNMPCommunity(recordCommunity), netgearswitch.WithCLIPassword(recordPassword),
		netgearswitch.WithSSHPort(silent.Addr().(*net.TCPAddr).Port), netgearswitch.WithHTTPSPort(vsw.HTTPSPort))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = sw.Close() }()
	summary, err := sw.Record(t.Context(), filepath.Join(t.TempDir(), "recording"), quickRecording)
	if err == nil || !strings.Contains(err.Error(), "the time ran out") || !strings.Contains(summary, "stopped before any password or community was sent") {
		t.Errorf("%v\n%s", err, summary)
	}
	if got := vsw.Received(); len(kinds()) != 0 || got != (virtual.Received{}) {
		t.Errorf("the switch got %v over SNMP and %+v", kinds(), got)
	}
}

// The server shows the pinned certificate first and another one afterwards. The connection
// with the password must notice.
func TestRecordChecksTheCertificateAgain(t *testing.T) {
	certificates := []tls.Certificate{newCertificate(t), newCertificate(t)}
	var connections, requests atomic.Int32
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { requests.Add(1) }))
	server.TLS = &tls.Config{MinVersion: tls.VersionTLS12, GetConfigForClient: func(*tls.ClientHelloInfo) (*tls.Config, error) {
		return &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{certificates[min(int(connections.Add(1))-1, 1)]}}, nil
	}}
	server.StartTLS()
	defer server.Close()
	m, err := netgearswitch.GetModel("m4300-16x")
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(certificates[0].Certificate[0])
	sw, err := netgearswitch.New(m, server.Listener.Addr().String(), netgearswitch.WithHTTPPassword(recordPassword),
		netgearswitch.WithHTTPSCertificate(hex.EncodeToString(sum[:])), netgearswitch.WithBackend(netgearswitch.BackendHTTP))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = sw.Close() }()
	summary, err := sw.Record(t.Context(), filepath.Join(t.TempDir(), "recording"), quickRecording)
	if !errors.Is(err, netgearswitch.ErrIdentityMismatch) || connections.Load() < 2 || requests.Load() != 0 {
		t.Errorf("%d connections, %d requests, %v\n%s", connections.Load(), requests.Load(), err, summary)
	}
}

func newCertificate(t *testing.T) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(1), NotAfter: time.Now().Add(time.Hour)}
	raw, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{raw}, PrivateKey: key}
}

// The same for the host key.
func TestRecordChecksTheHostKeyAgain(t *testing.T) {
	var signers []ssh.Signer
	for range 2 {
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		signer, err := ssh.NewSignerFromKey(key)
		if err != nil {
			t.Fatal(err)
		}
		signers = append(signers, signer)
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = listener.Close() }()
	var connections, passwords atomic.Int32
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			config := &ssh.ServerConfig{PasswordCallback: func(ssh.ConnMetadata, []byte) (*ssh.Permissions, error) {
				passwords.Add(1)
				return nil, errors.New("no")
			}}
			config.AddHostKey(signers[min(int(connections.Add(1))-1, 1)])
			_, _, _, _ = ssh.NewServerConn(conn, config)
			_ = conn.Close()
		}
	}()
	m, err := netgearswitch.GetModel("gsm7252ps")
	if err != nil {
		t.Fatal(err)
	}
	sw, err := netgearswitch.New(m, "127.0.0.1", netgearswitch.WithCLIPassword(recordPassword), netgearswitch.WithSSHPort(listener.Addr().(*net.TCPAddr).Port),
		netgearswitch.WithSSHHostKey(ssh.FingerprintSHA256(signers[0].PublicKey())), netgearswitch.WithBackend(netgearswitch.BackendSSH))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = sw.Close() }()
	summary, err := sw.Record(t.Context(), filepath.Join(t.TempDir(), "recording"), quickRecording)
	if !errors.Is(err, netgearswitch.ErrIdentityMismatch) || connections.Load() != 2 || passwords.Load() != 0 {
		t.Errorf("%d connections, %d passwords, %v\n%s", connections.Load(), passwords.Load(), err, summary)
	}
}

// What an error quotes from the switch can hold our password. The web client hides it in the
// address of a redirect, and the recorder in every error.
func TestRecordErrorsHideThePassword(t *testing.T) {
	m, err := netgearswitch.GetModel("gsm7252ps")
	if err != nil {
		t.Fatal(err)
	}
	for want, answer := range map[string]http.HandlerFunc{
		"[hidden]/x.html": func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, "http://192.0.2.9/"+recordPassword+"/x.html", http.StatusFound)
		},
		"[REMOVED]/x.html": func(w http.ResponseWriter, _ *http.Request) { // no HTTP, which net/http quotes
			conn, _, err := http.NewResponseController(w).Hijack()
			if err != nil {
				t.Error(err)
				return
			}
			_, _ = conn.Write([]byte(recordPassword + "/x.html\r\n\r\n"))
			_ = conn.Close()
		},
	} {
		server := httptest.NewServer(answer)
		defer server.Close()
		port := server.Listener.Addr().(*net.TCPAddr).Port
		sw, err := netgearswitch.New(m, server.Listener.Addr().String(), netgearswitch.WithHTTPPassword(recordPassword), netgearswitch.WithHTTPSPort(port), netgearswitch.WithBackend(netgearswitch.BackendHTTP))
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = sw.Close() }()
		summary, err := sw.Record(t.Context(), filepath.Join(t.TempDir(), "recording"), quickRecording)
		if err == nil || !strings.Contains(err.Error(), want) || strings.Contains(err.Error()+summary, recordPassword) || !errors.Is(err, netgearswitch.ErrHTTP) {
			t.Errorf("%v\n%s", err, summary)
		}
		if !strings.Contains(summary, want) {
			t.Errorf("the summary does not say why:\n%s", summary)
		}
	}
}

// The redirect that may follow a login is recorded, but not followed.
func TestRecordAfterARedirectedLogin(t *testing.T) {
	m, err := netgearswitch.GetModel("gsm7252ps")
	if err != nil {
		t.Fatal(err)
	}
	spec, err := webui.HTTPSpec(m)
	if err != nil {
		t.Fatal(err)
	}
	var followed atomic.Bool
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost:
			http.SetCookie(w, &http.Cookie{Name: spec.CookieName, Value: "Zq7session", Path: "/"})
			http.Redirect(w, r, "/base/main_login.html", http.StatusFound)
		case r.URL.Path == "/base/main_login.html":
			followed.Store(true)
		default:
			_, _ = w.Write([]byte("<html>"))
		}
	}))
	defer server.Close()
	port := server.Listener.Addr().(*net.TCPAddr).Port
	sw, err := netgearswitch.New(m, server.Listener.Addr().String(), netgearswitch.WithHTTPPassword(recordPassword), netgearswitch.WithHTTPSPort(port), netgearswitch.WithBackend(netgearswitch.BackendHTTP))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = sw.Close() }()
	directory := filepath.Join(t.TempDir(), "recording")
	summary, err := sw.Record(t.Context(), directory, quickRecording)
	if err != nil || followed.Load() || !strings.Contains(summary, "http: complete") {
		t.Errorf("followed: %v, %v\n%s", followed.Load(), err, summary)
	}
	if web := recordedFiles(t, directory)["web.jsonl"]; !strings.Contains(web, "Location: /base/main_login.html") || strings.Contains(web, "Zq7session") {
		t.Errorf("the answer to the login:\n%s", web)
	}
}

// snmpRelay passes SNMP requests on and notes their kind.
func snmpRelay(t *testing.T, port int) (address string, kinds func() map[byte]int) {
	t.Helper()
	front, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	back, err := net.DialUDP("udp", nil, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: port})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = front.Close(), back.Close() })
	var mu sync.Mutex
	seen := map[byte]int{}
	go func() {
		buf := make([]byte, 65535)
		for {
			n, from, err := front.ReadFromUDP(buf)
			if err != nil {
				return
			}
			// version, then the community, then the PDU with its kind
			_, rest, _ := bytes.Cut(buf[:n], append([]byte{4, byte(len(recordCommunity))}, recordCommunity...))
			mu.Lock()
			if len(rest) > 0 {
				seen[rest[0]]++
			} else {
				seen[0]++
			}
			mu.Unlock()
			if _, err := back.Write(buf[:n]); err != nil {
				return
			}
			if n, err = back.Read(buf); err != nil {
				return
			}
			if _, err := front.WriteToUDP(buf[:n], from); err != nil {
				return
			}
		}
	}()
	return front.LocalAddr().String(), func() map[byte]int {
		mu.Lock()
		defer mu.Unlock()
		return maps.Clone(seen)
	}
}

// On the wire there are only GET and GETNEXT, no GETBULK and no SET, and the rows are
// those of the usual walk.
func TestWalkNextOnTheWire(t *testing.T) {
	vsw := startForRecording(t, "gsm7252ps")
	address, kinds := snmpRelay(t, vsw.SnmpPort)
	client := snmp.NewGoSNMPClient(address, recordCommunity)
	for _, base := range []string{"1.3.6.1.2.1.2.2.1", "1.0.8802.1.1.2.1.4", "1.3.6.1.2.1.26"} {
		var rows []snmp.Row
		if err := client.WalkNext(t.Context(), base, func(row snmp.Row) error { rows = append(rows, row); return nil }); err != nil {
			t.Fatal(err)
		}
		want, err := snmp.NewGoSNMPClient("127.0.0.1:"+strconv.Itoa(vsw.SnmpPort), recordCommunity).Walk(t.Context(), base)
		if err != nil || !bytes.Equal(asJSON(t, rows), asJSON(t, want)) {
			t.Errorf("%s: %d rows, the usual walk has %d, %v", base, len(rows), len(want), err)
		}
	}
	enough := errors.New("enough")
	if err := client.WalkNext(t.Context(), "1.3.6.1.2.1.2.2.1", func(snmp.Row) error { return enough }); !errors.Is(err, enough) {
		t.Errorf("the error of the caller: %v", err)
	}
	if err := client.WalkNext(t.Context(), "1.x", nil); err == nil {
		t.Error("a malformed OID was sent")
	}
	if _, err := client.Get(t.Context(), []string{"1.3.6.1.2.1.1.5.0"}); err != nil {
		t.Error(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := client.WalkNext(ctx, "1.3.6.1.2.1.2.2.1", nil); err == nil {
		t.Error("walked after the end")
	}
	seen := kinds()
	const get, next = 0xa0, 0xa1
	if seen[get] != 1 || seen[next] < 100 || len(seen) != 2 {
		t.Errorf("kinds of requests: %v", seen)
	}
}
