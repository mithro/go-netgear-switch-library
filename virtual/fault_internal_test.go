package virtual

import (
	"bufio"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/gosnmp/gosnmp"

	"github.com/mithro/go-netgear-switch-library/nsdp"
	"github.com/mithro/go-netgear-switch-library/webui"
)

func startWithFault(t *testing.T, key string, fault func(Request) Fault, opts ...Option) *VirtualSwitch {
	t.Helper()
	vsw, err := NewVirtualSwitch(key, opts...)
	if err != nil {
		t.Fatal(err)
	}
	vsw.State.Fault = fault
	if err := vsw.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = vsw.Stop() })
	return vsw
}

// packetRequests are a read over SNMP and one over NSDP, a model that has that, and its port.
func packetRequests(t *testing.T) map[string]packetRequest {
	t.Helper()
	get := &gosnmp.SnmpPacket{Version: gosnmp.Version2c, Community: "public", PDUType: gosnmp.GetRequest, RequestID: 7,
		Variables: []gosnmp.SnmpPDU{{Name: ".1.3.6.1.2.1.1.5.0", Type: gosnmp.Null}}}
	overSNMP, err := get.MarshalMsg()
	if err != nil {
		t.Fatal(err)
	}
	mac := make([]byte, 6)
	overNSDP, err := nsdp.Packet{Op: nsdp.OpReadRequest, ClientMAC: mac, ServerMAC: mac, Sequence: 7, TLVs: []nsdp.TLVEntry{{Tag: nsdp.TagModel}}}.Encode()
	if err != nil {
		t.Fatal(err)
	}
	return map[string]packetRequest{
		"gsm7252ps": {overSNMP, func(v *VirtualSwitch) int { return v.SnmpPort }},
		"gs110emx":  {overNSDP, func(v *VirtualSwitch) int { return v.NsdpPort }},
	}
}

type packetRequest struct {
	request []byte
	port    func(*VirtualSwitch) int
}

// exchange sends request, does then, and returns the answer, or nil if none comes in wait.
func exchange(t *testing.T, vsw *VirtualSwitch, port int, request []byte, then func(), wait time.Duration) []byte {
	t.Helper()
	conn, err := net.Dial("udp", net.JoinHostPort(vsw.Host, fmt.Sprint(port))) //nolint:noctx // a test
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	if _, err := conn.Write(request); err != nil {
		t.Fatal(err)
	}
	then()
	_ = conn.SetReadDeadline(time.Now().Add(wait))
	buf := make([]byte, 65535)
	n, err := conn.Read(buf)
	if errors.Is(err, os.ErrDeadlineExceeded) {
		return nil
	}
	if err != nil {
		t.Fatal(err)
	}
	return buf[:n]
}

func TestFaultCutPacket(t *testing.T) {
	for name, r := range packetRequests(t) {
		var fault Fault
		vsw := startWithFault(t, name, func(Request) Fault { return fault })
		var answers [2][]byte
		for i, kind := range []FaultKind{NoFault, CutAnswer} {
			vsw.State.LockState()
			fault = Fault{Kind: kind}
			vsw.State.UnlockState()
			answers[i] = exchange(t, vsw, r.port(vsw), r.request, func() {}, 10*time.Second)
		}
		whole, half := answers[0], answers[1]
		if len(whole) < 2 || len(half) != len(whole)/2 || !strings.HasPrefix(string(whole), string(half)) {
			t.Errorf("%s: %d bytes of %d", name, len(half), len(whole))
		}
	}
}

// What was still to be sent when the switch restarted is lost.
func TestRestartLosesADelayedPacket(t *testing.T) {
	const delay = 400 * time.Millisecond
	for name, r := range packetRequests(t) {
		asked := make(chan bool, 10)
		vsw := startWithFault(t, name, func(Request) Fault { asked <- true; return Fault{Delay: delay} }, WithRestart(0))
		if got := exchange(t, vsw, r.port(vsw), r.request, func() { <-asked }, 10*time.Second); got == nil {
			t.Errorf("%s: no answer without a restart", name)
		}
		got := exchange(t, vsw, r.port(vsw), r.request, func() {
			<-asked
			vsw.State.LockState()
			hangUp := vsw.State.reboot()
			vsw.State.UnlockState()
			hangUp()
		}, 4*delay)
		if got != nil {
			t.Errorf("%s: an answer from before the restart came after it", name)
		}
	}
}

// ask sends a request over a new connection to the web server and leaves that open.
func ask(t *testing.T, vsw *VirtualSwitch, request string) net.Conn {
	t.Helper()
	conn, err := net.Dial("tcp", net.JoinHostPort(vsw.Host, fmt.Sprint(vsw.HTTPPort))) //nolint:noctx // a test
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	if _, err := io.WriteString(conn, request); err != nil {
		t.Fatal(err)
	}
	return conn
}

// readsWithin is what comes first over conn: some text, the end, or os.ErrDeadlineExceeded.
func readsWithin(conn net.Conn, wait time.Duration) (string, error) {
	_ = conn.SetReadDeadline(time.Now().Add(wait))
	buf := make([]byte, 100)
	n, err := conn.Read(buf)
	return string(buf[:n]), err
}

const loginPage = "GET /login.cgi HTTP/1.1\r\nHost: x\r\n\r\n"

func TestLostWebAnswerKeepsTheConnection(t *testing.T) {
	vsw := startWithFault(t, "gs305ep", func(Request) Fault { return Fault{Kind: LoseAnswer} })
	if text, err := readsWithin(ask(t, vsw, loginPage), 500*time.Millisecond); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Errorf("the client got %q, %v, and should still wait", text, err)
	}
}

// Half of an answer without a body would be all of it, so nothing is sent.
func TestCutWebAnswerWithoutABody(t *testing.T) {
	kind := NoFault
	vsw := startWithFault(t, "gs305ep", func(Request) Fault { return Fault{Kind: kind} })
	const put = "PUT / HTTP/1.1\r\nHost: x\r\nContent-Length: 0\r\n\r\n" // to which the fake gives no body
	conn := ask(t, vsw, put)
	resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil || resp.ContentLength != 0 {
		t.Fatalf("without a fault: %+v, %v", resp, err)
	}
	_ = resp.Body.Close()
	vsw.State.LockState()
	kind = CutAnswer
	vsw.State.UnlockState()
	if text, err := readsWithin(ask(t, vsw, put), 10*time.Second); !errors.Is(err, io.EOF) || text != "" {
		t.Errorf("the client got %q, %v, want the end of the connection", text, err)
	}
}

// A reboot over the web page ends all connections at once, though its own answer is lost or
// late.
func TestRebootWhoseWebAnswerIsHeldBack(t *testing.T) {
	for _, fault := range []Fault{{Kind: LoseAnswer}, {Delay: time.Hour}, {}} {
		vsw := startWithFault(t, "gs305ep", func(r Request) Fault {
			if r.Write {
				return fault
			}
			return Fault{}
		}, WithRestart(0))
		other := ask(t, vsw, "") // sends nothing, and waits
		// So that the server has it before the reboot.
		if _, err := http.ReadResponse(bufio.NewReader(ask(t, vsw, loginPage)), nil); err != nil { //nolint:bodyclose // the connection is closed
			t.Fatal(err)
		}
		vsw.State.LockState()
		cookie := vsw.httpFace.newCookie() // a login
		vsw.State.UnlockState()
		form := "hash=" + virtualHTTPCSRFHash
		client := ask(t, vsw, fmt.Sprintf("POST "+webui.HTTPSpecs["gs305ep"].RebootPath+" HTTP/1.1\r\nHost: x\r\nCookie: SID="+cookie+"\r\nContent-Length: %d\r\n\r\n%s", len(form), form))
		if fault == (Fault{}) { // not held back: the client gets it, and then its end too
			answer, err := http.ReadResponse(bufio.NewReader(client), nil)
			if err != nil {
				t.Fatalf("no answer to a reboot that nothing goes wrong with: %v", err)
			}
			if _, err := io.Copy(io.Discard, answer.Body); err != nil || answer.StatusCode != http.StatusOK {
				t.Errorf("%s, %v", answer.Status, err)
			}
			_ = answer.Body.Close()
		}
		for name, conn := range map[string]net.Conn{"the other": other, "the client's": client} {
			if text, err := readsWithin(conn, 10*time.Second); errors.Is(err, os.ErrDeadlineExceeded) || text != "" {
				t.Errorf("%+v: %s connection got %q, %v, want its end", fault, name, text, err)
			}
		}
		vsw.State.LockState()
		if vsw.State.Reboots != 1 {
			t.Errorf("%d reboots", vsw.State.Reboots)
		}
		vsw.State.UnlockState()
	}
}

// writeSpy notes whether its boot had ended when the first byte of the answer came.
type writeSpy struct {
	*httptest.ResponseRecorder
	boot  *boot
	early bool
}

func (w *writeSpy) Write(b []byte) (int, error) {
	w.early = w.early || w.boot.ended.Err() != nil
	return w.ResponseRecorder.Write(b)
}

// Over a real connection the client gets the answer now and then even if the connections
// are closed first, so this looks at the order itself.
func TestRebootAnswersBeforeItHangsUp(t *testing.T) {
	st := NewState("gs305ep")
	st.Restart.Restarts = true
	st.Fault = func(Request) Fault { return Fault{} }
	face := NewHTTPFace(st, webui.HTTPSpecs["gs305ep"], "password", "127.0.0.1")
	st.LockState()
	cookie, now := face.newCookie(), st.currentBoot()
	st.UnlockState()
	r := httptest.NewRequestWithContext(t.Context(), http.MethodPost, webui.HTTPSpecs["gs305ep"].RebootPath, strings.NewReader("hash="+virtualHTTPCSRFHash))
	r.Header.Set("Cookie", "SID="+cookie)
	w := &writeSpy{ResponseRecorder: httptest.NewRecorder(), boot: now}
	face.serveHTTP(w, r)
	if w.early || w.Body.Len() == 0 || now.ended.Err() == nil {
		t.Errorf("closed before the answer: %v, %d bytes of it, closed after it: %v", w.early, w.Body.Len(), now.ended.Err() != nil)
	}
}

func TestHTTPSStopEndsItsRequests(t *testing.T) {
	asked := make(chan bool, 1)
	vsw, err := NewVirtualSwitch("gs728tpp")
	if err != nil {
		t.Fatal(err)
	}
	vsw.State.Fault = func(Request) Fault { asked <- true; return Fault{Delay: time.Hour} }
	face, err := NewHTTPSFace(NewHTTPFace(vsw.State, webui.HTTPSpecs["gs728tpp"], "password", "127.0.0.1"), "gs728tpp")
	if err != nil {
		t.Fatal(err)
	}
	port, err := face.Start()
	if err != nil {
		t.Fatal(err)
	}
	conn, err := tls.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", port), &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS10}) //nolint:gosec,noctx // a test
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	if _, err := io.WriteString(conn, "GET / HTTP/1.1\r\nHost: x\r\n\r\n"); err != nil {
		t.Fatal(err)
	}
	<-asked
	if err := face.Stop(); err != nil {
		t.Errorf("Stop = %v, want it to end the request", err)
	}
}

func TestWhichCommandsAreChanges(t *testing.T) {
	var last Request
	st := NewState("gsm7252ps")
	st.Fault = func(r Request) Fault { last = r; return Fault{} }
	face := &CliFace{state: st, over: "telnet"}
	for command, change := range map[string]bool{
		"show vlan": false, "enable": false, "terminal length 0": false, "configure": false, "configure terminal": false, "vlan database": false,
		"interface 1/0/1": false, "exit": false, "end": false, "logout": false,
		"vlan 5": true, "no shutdown": true, "write memory": true, "reload": true, "shutdown": true, "vlan database x": true,
	} {
		if face.fault(command); last.Text != command || last.Write != change {
			t.Errorf("%q: %+v, want Write %v", command, last, change)
		}
	}
}

// A session that begins when Stop is already waiting for the sessions to end is not served,
// nor counted among them.
func TestSSHSessionAfterStop(t *testing.T) {
	vsw := startWithFault(t, "gsm7252ps", nil)
	face := vsw.sshFace
	if err := vsw.Stop(); err != nil {
		t.Fatal(err)
	}
	face.handleSession(nil) // a session that is looked at panics
}
