package netgearswitch_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net"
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
	"testing"
	"time"

	netgearswitch "github.com/mithro/go-netgear-switch-library"
	"github.com/mithro/go-netgear-switch-library/snmp"
	"github.com/mithro/go-netgear-switch-library/virtual"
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
		_ = probe.Close()
		port, _ := strconv.Atoi(text)
		var vsw *virtual.VirtualSwitch
		webPort := port
		if key == "m4300-16x" {
			webPort = 0 // see withHTTPS
		}
		if vsw, err = virtual.NewVirtualSwitch(key, virtual.WithPort(port), virtual.WithHTTPPort(webPort), virtual.WithCommunity(recordCommunity),
			virtual.WithHTTPPassword(recordPassword), virtual.WithCLIPassword(recordPassword)); err != nil {
			t.Fatal(err)
		}
		if err = vsw.Start(); err == nil {
			t.Cleanup(func() { _ = vsw.Stop() })
			if key == "m4300-16x" {
				withHTTPS(t, vsw)
			}
			return vsw
		}
	}
	t.Fatal(err)
	return nil
}

// withHTTPS serves the web UI of vsw over HTTPS too, on the number of its SNMP port. The
// fake has it over HTTP only, but the client of this model uses nothing but HTTPS.
func withHTTPS(t *testing.T, vsw *virtual.VirtualSwitch) {
	t.Helper()
	listener, err := net.Listen("tcp", net.JoinHostPort(vsw.Host, strconv.Itoa(vsw.SnmpPort)))
	if err != nil {
		t.Fatal(err)
	}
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
		case m.HasBackend(netgearswitch.BackendNSDP): // its client has a fixed port
			backends = []netgearswitch.Backend{netgearswitch.BackendHTTP}
		case m.HasBackend(netgearswitch.BackendTelnet):
			backends = append(backends, netgearswitch.BackendTelnet)
		}
		for _, backend := range backends {
			t.Run(m.Key+" "+string(backend), func(t *testing.T) {
				t.Parallel()
				vsw := startForRecording(t, m.Key)
				var options []netgearswitch.SwitchOption
				if backend != "" {
					options = append(options, netgearswitch.WithBackend(backend))
				}
				sw := recordingSwitch(t, vsw, m.Key, options...)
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
				got := vsw.Received()
				if got.Passwords > 1 || got.UserNames > 1+1 { // reading the host key names a user, without a password
					t.Errorf("more than one login: %+v", got)
				}
				vsw.State.LockState()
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
			if !strings.HasPrefix(line, "read the") && !strings.HasPrefix(line, "log in") && line != "hang up" {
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
	vsw := startForRecording(t, "gsm7252ps")
	sw := recordingSwitch(t, vsw, "gsm7252ps", netgearswitch.WithCLIPassword("wrong-one"))
	directory := filepath.Join(t.TempDir(), "recording")
	summary, err := sw.Record(t.Context(), directory, quickRecording)
	if err == nil || !strings.Contains(summary, "ssh: NOT COMPLETE") || !strings.Contains(summary, "http: complete") {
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
	vsw := startForRecording(t, "gsm7252ps")
	sw := recordingSwitch(t, vsw, "gsm7252ps", netgearswitch.WithHTTPPassword("wrong-one"))
	summary, err := sw.Record(t.Context(), filepath.Join(t.TempDir(), "recording"), quickRecording)
	if err == nil || !strings.Contains(summary, "http: NOT COMPLETE") || !strings.Contains(summary, "ssh: complete") {
		t.Errorf("%v\n%s", err, summary)
	}
}

// A switch that does not answer is left alone.
func TestRecordStopsAfterATimeout(t *testing.T) {
	vsw := startForRecording(t, "gsm7252ps")
	sw := recordingSwitch(t, vsw, "gsm7252ps", netgearswitch.WithSNMPCommunity("not-this-one")) // gets no answer
	summary, err := sw.Record(t.Context(), filepath.Join(t.TempDir(), "recording"), quickRecording)
	if err == nil || !strings.Contains(summary, "http: not tried") || !strings.Contains(summary, "ssh: not tried") {
		t.Errorf("%v\n%s", err, summary)
	}
	if got := vsw.Received(); got != (virtual.Received{}) {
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
		return seen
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
