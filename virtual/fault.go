package virtual

// fault.go makes a fake answer badly when a test asks for it. There is one hook for every
// interface: State.Fault gets each request and says what goes wrong with it. An interface
// puts that into practice in the one place where it answers a request: SnmpFace.serve,
// NsdpFace.serve, HTTPFace.serveFaulty and cliServe.

import (
	"bytes"
	"cmp"
	"context"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strings"
	"time"

	"github.com/gosnmp/gosnmp"

	"github.com/mithro/go-netgear-switch-library/model"
	"github.com/mithro/go-netgear-switch-library/nsdp"
)

// Request is a request that a client has sent, as State.Fault sees it.
type Request struct {
	// Over is the interface: "snmp", "nsdp", "http" (for HTTPS too), "ssh", "telnet" or
	// "console".
	Over model.Backend
	// Write is whether it asks for a change: an SNMP SET, an NSDP write, an HTTP POST
	// other than a login, or a command other than "show" and those that only log in or out
	// or change the mode, such as "configure" and "interface 1/0/1".
	Write bool
	// Text is the request:
	//
	//   - SNMP: "GET", "GETNEXT", "GETBULK" or "SET" and the OIDs, as in
	//     "SET 1.3.6.1.2.1.2.2.1.7.3".
	//   - NSDP: "READ" or "WRITE" and the tags in hexadecimal, as in "WRITE 000a 2c00".
	//   - HTTP: the method, the path with its query, and after a line feed the body.
	//   - Command line: the line. Answers to questions, such as "y", are part of the
	//     command that asked.
	Text string
}

// FaultKind is what goes wrong with a request.
type FaultKind int

const (
	// NoFault answers as usual.
	NoFault FaultKind = iota
	// DropBefore closes the connection without having acted on the request. Over SNMP and
	// NSDP, which have no connection, the request is lost.
	DropBefore
	// DropAfter acts on the request, then closes the connection without an answer. Over SNMP
	// and NSDP it is the same as LoseAnswer.
	DropAfter
	// LoseAnswer acts on the request and sends no answer. A connection stays open, so the
	// client waits. On a command line the next line is served as usual.
	LoseAnswer
	// CutAnswer acts on the request, sends the first half of the answer, and closes the
	// connection. Over SNMP and NSDP it sends half a packet. The answer of a command line is
	// the output with the next prompt, without the echo.
	CutAnswer
	// Refuse does not act on the request, and answers with a refusal in the form of the
	// interface. See Fault.Code and Fault.Text.
	Refuse
)

// Fault is what goes wrong with one request. The zero value is nothing.
type Fault struct {
	// Kind is what goes wrong.
	Kind FaultKind
	// Delay is how long the answer, or closing the connection, comes later. The switch has
	// acted by then, and its other interfaces go on. The next request on the same
	// connection, or over SNMP or NSDP any next request, is read after that. A restart in the
	// meantime loses the answer.
	Delay time.Duration
	// Code is the refusal in a number: the SNMP error status (0 means 5, genErr), the HTTP
	// status (0 means 500), or the result in an NSDP packet (0 means 0x0300, error 3, naming
	// the first tag). The command line has none.
	Code int
	// Text is the refusal of the command line, and the page with an HTTP status. "" means
	// "% Invalid input detected at '^' marker." and a page with the status.
	Text string
}

// faultFor asks the hook, if there is one, about the request that describe makes. Hold the
// lock.
func (s *State) faultFor(describe func() Request) Fault {
	if s.Fault == nil {
		return Fault{}
	}
	return s.Fault(describe())
}

// acts reports whether the switch acts on the request.
func (f Fault) acts() bool { return f.Kind != DropBefore && f.Kind != Refuse }

// wait lets the delay pass. It reports false if ctx ended before.
func (f Fault) wait(ctx context.Context) bool {
	if f.Delay <= 0 {
		return true
	}
	timer := time.NewTimer(f.Delay)
	defer timer.Stop()
	select {
	case <-timer.C:
		return true
	case <-ctx.Done():
		return false
	}
}

// packet is what is sent of packet over UDP, or nil.
func (f Fault) packet(packet []byte) []byte {
	switch f.Kind {
	case DropBefore, DropAfter, LoseAnswer:
		return nil
	case CutAnswer:
		return packet[:len(packet)/2]
	default:
		return packet
	}
}

// --- SNMP and NSDP ---------------------------------------------------------

func snmpRequest(req *gosnmp.SnmpPacket) Request {
	name := map[gosnmp.PDUType]string{
		gosnmp.GetRequest: "GET", gosnmp.GetNextRequest: "GETNEXT", gosnmp.GetBulkRequest: "GETBULK", gosnmp.SetRequest: "SET",
	}[req.PDUType]
	var text strings.Builder
	text.WriteString(name)
	for _, v := range req.Variables {
		text.WriteString(" " + strings.TrimPrefix(v.Name, "."))
	}
	return Request{Over: model.BackendSNMP, Write: req.PDUType == gosnmp.SetRequest, Text: text.String()}
}

func nsdpRequest(req nsdp.Packet) Request {
	write := req.Op == nsdp.OpWriteRequest
	var text strings.Builder
	text.WriteString(map[bool]string{false: "READ", true: "WRITE"}[write])
	for _, t := range req.TLVs {
		fmt.Fprintf(&text, " %04x", uint16(t.Tag))
	}
	return Request{Over: model.BackendNSDP, Write: write, Text: text.String()}
}

// refuseNSDP turns the frame of an answer to req into a refusal.
func (f Fault) refuseNSDP(req nsdp.Packet, resp *nsdp.Packet) {
	resp.Result = uint16(cmp.Or(f.Code, nsdp.ResultReadOnly)) //nolint:gosec // a test's own number
	if len(req.TLVs) > 0 {
		resp.ErrorAttr = uint16(req.TLVs[0].Tag)
	}
}

// --- HTTP ------------------------------------------------------------------

// serveFaulty answers r while State.Fault is set. Hold the lock, which it releases before it
// sends anything.
func (f *HTTPFace) serveFaulty(w http.ResponseWriter, r *http.Request) {
	page, fault, hangUp := func() (*heldPage, Fault, func()) {
		defer f.state.UnlockState() // also if the face itself hangs up, with a panic
		body, _ := io.ReadAll(r.Body)
		fault := f.state.faultFor(func() Request { return f.request(r, body) })
		page := &heldPage{header: http.Header{}}
		switch {
		case fault.Kind == Refuse:
			status := cmp.Or(fault.Code, http.StatusInternalServerError)
			f.send(page, cmp.Or(fault.Text, fmt.Sprintf("<html><body>%d %s</body></html>", status, http.StatusText(status))), status)
		case fault.acts():
			r.Body = io.NopCloser(bytes.NewReader(body))
			f.answer(page, r)
		}
		hangUp := f.hangUp
		f.hangUp = nil
		return page, fault, hangUp
	}()
	if hangUp != nil { // it was a reboot
		if fault.Delay > 0 || fault.Kind == LoseAnswer {
			hangUp() // nothing outlasts it, nor this connection
		} else {
			defer hangUp()
		}
	}
	page.send(w, r, fault)
	if hangUp != nil {
		_ = http.NewResponseController(w).Flush() // before that, and not else: it changes the header
	}
}

func (f *HTTPFace) request(r *http.Request, body []byte) Request {
	out := Request{Over: model.BackendHTTP, Text: r.Method + " " + r.URL.RequestURI()}
	if r.Method == http.MethodPost {
		out.Write = r.URL.Path != cmp.Or(f.spec.LoginPostPath, f.spec.LoginPath)
		out.Text += "\n" + string(body)
	}
	return out
}

// heldPage is an answer that has not been sent yet.
type heldPage struct {
	header http.Header
	status int
	body   bytes.Buffer
}

func (p *heldPage) Header() http.Header { return p.header }
func (p *heldPage) WriteHeader(status int) {
	if p.status == 0 {
		p.status = status
	}
}

func (p *heldPage) Write(b []byte) (int, error) {
	p.WriteHeader(http.StatusOK)
	return p.body.Write(b)
}

// send sends the answer as fault says. It panics with http.ErrAbortHandler to close the
// connection.
func (p *heldPage) send(w http.ResponseWriter, r *http.Request, fault Fault) {
	if !fault.wait(r.Context()) { // which ends with the client, and when the server stops
		panic(http.ErrAbortHandler)
	}
	whole := p.body.Bytes()
	switch fault.Kind {
	case LoseAnswer:
		<-r.Context().Done()
		panic(http.ErrAbortHandler)
	case DropBefore, DropAfter:
		panic(http.ErrAbortHandler)
	case CutAnswer:
		if len(whole) == 0 { // without a body half of it would be all
			panic(http.ErrAbortHandler)
		}
	}
	for name, values := range p.header {
		w.Header()[name] = values
	}
	w.WriteHeader(p.status)
	if fault.Kind == CutAnswer {
		_, _ = w.Write(whole[:len(whole)/2])
		_ = http.NewResponseController(w).Flush()
		panic(http.ErrAbortHandler)
	}
	_, _ = w.Write(whole)
}

// --- command line ----------------------------------------------------------

// cliNoChange matches the commands that change nothing but the mode of the session.
var cliNoChange = regexp.MustCompile(`^(show .*|enable|disable|terminal .*|config(ure)?( terminal)?|vlan database|interface .*|exit|end|quit|logout)$`)

// fault is what goes wrong with command. A face that no server has made serves no interface,
// and nothing goes wrong there.
func (f *CliFace) fault(command string) Fault {
	if f.over == "" || command == "" || f.lock() != nil {
		return Fault{}
	}
	defer f.state.UnlockState()
	return f.state.faultFor(func() Request {
		return Request{Over: f.over, Write: !cliNoChange.MatchString(command), Text: command}
	})
}

// drop closes the connection, and reports whether the session ends with it. On a serial
// console it does not.
func (f *CliFace) drop() (ended bool) {
	if f.hangUp != nil {
		f.hangUp()
	}
	return f.over != model.BackendConsole
}

// reply sends output and the prompt as fault says, and reports whether the session goes on.
func (f *CliFace) reply(ctx context.Context, write func(string) bool, fault Fault, output, prompt string) bool {
	if !fault.wait(ctx) {
		return false
	}
	switch fault.Kind {
	case DropBefore, DropAfter:
		return !f.drop()
	case LoseAnswer:
		return true
	case CutAnswer:
		all := output + prompt
		return write(all[:len(all)/2]) && !f.drop()
	default:
		return (output == "" || write(output)) && write(prompt)
	}
}
