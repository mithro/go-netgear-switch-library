package nsdp

// Ported in spirit from tests/transport/test_nsdp_udp_sync.py at pin b26eb1f in
// python-netgear-switch-library, against a fake switch on a loopback socket.
// Internal (package nsdp, not nsdp_test) for the unexported members.

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/mithro/go-netgear-switch-library/model"
)

var clientTestMAC = []byte{0x00, 0x00, 0x00, 0x00, 0x00, 0x01}

// responsePacket builds a canned response datagram, mirroring the Python
// test helper _response_packet.
func responsePacket(t *testing.T, op Op, result uint16) []byte {
	t.Helper()
	pkt := Packet{Op: op, ClientMAC: clientTestMAC, ServerMAC: bytesRepeat(0xaa, 6), Result: result}
	pkt.AddTLV(TagModel, []byte("GS110EMX"))
	data, err := pkt.Encode()
	if err != nil {
		t.Fatalf("Encode: %v", err)
	}
	return data
}

func bytesRepeat(b byte, n int) []byte {
	out := make([]byte, n)
	for i := range out {
		out[i] = b
	}
	return out
}

// fakeSwitch answers each request with the datagrams that answers returns, in
// that order, and keeps the requests.
type fakeSwitch struct {
	conn *net.UDPConn

	mu       sync.Mutex
	requests []Packet
	senders  []netip.AddrPort
}

func startFakeSwitch(t *testing.T, answers func(req Packet) [][]byte) *fakeSwitch {
	t.Helper()
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	f := &fakeSwitch{conn: conn}
	done := make(chan struct{})
	t.Cleanup(func() { _ = conn.Close(); <-done })
	go func() {
		defer close(done)
		buf := make([]byte, recvBufferSize)
		for {
			n, client, err := conn.ReadFromUDPAddrPort(buf)
			if err != nil {
				return
			}
			req, err := DecodePacket(buf[:n])
			if err != nil {
				t.Errorf("malformed request: %v", err)
				continue
			}
			f.mu.Lock()
			f.requests = append(f.requests, req)
			f.senders = append(f.senders, client)
			f.mu.Unlock()
			for _, answer := range answers(req) {
				_, _ = conn.WriteToUDPAddrPort(answer, client)
			}
		}
	}()
	return f
}

func (f *fakeSwitch) port() int { return f.conn.LocalAddr().(*net.UDPAddr).Port }

func (f *fakeSwitch) sent() []Packet {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.requests)
}

// client returns a client for f on a port the system chooses.
func (f *fakeSwitch) client(t *testing.T, opts ...Option) *UDPClient {
	t.Helper()
	all := append([]Option{WithClientMAC(clientTestMAC), WithClientPort(0), WithServerPort(f.port())}, opts...)
	c, err := NewUDPClient("127.0.0.1", all...)
	if err != nil {
		t.Fatalf("NewUDPClient: %v", err)
	}
	return c
}

// always answers every request with response, under the request's number.
func always(response []byte) func(Packet) [][]byte {
	return func(req Packet) [][]byte {
		out := bytes.Clone(response)
		binary.BigEndian.PutUint32(out[0x14:0x18], req.Sequence)
		return [][]byte{out}
	}
}

func TestUDPClient_ReadSendsReadRequestAndDecodesResponse(t *testing.T) {
	fx := startFakeSwitch(t, always(responsePacket(t, OpReadResponse, ResultSuccess)))
	c := fx.client(t)

	pkt, err := c.Read(context.Background(), []Tag{TagModel, TagPortStatus})
	if err != nil {
		t.Fatalf("Read: %v", err)
	}
	if pkt.Op != OpReadResponse {
		t.Errorf("Op = %v, want OpReadResponse", pkt.Op)
	}
	if string(pkt.TLVs[0].Value) != "GS110EMX" {
		t.Errorf("TLVs[0].Value = %q, want %q", pkt.TLVs[0].Value, "GS110EMX")
	}

	sent := fx.sent()
	if len(sent) != 1 {
		t.Fatalf("sent %d requests, want 1", len(sent))
	}
	req := sent[0]
	if req.Op != OpReadRequest {
		t.Errorf("sent Op = %v, want OpReadRequest", req.Op)
	}
	if len(req.TLVs) != 2 || req.TLVs[0].Tag != TagModel || req.TLVs[1].Tag != TagPortStatus {
		t.Errorf("sent TLVs = %+v, want [TagModel, TagPortStatus]", req.TLVs)
	}
}

func TestUDPClient_ReadPropagatesTransportErrorsUnwrapped(t *testing.T) {
	c, err := NewUDPClient("127.0.0.1", WithClientPort(70000))
	if err != nil {
		t.Fatal(err)
	}
	_, err = c.Read(context.Background(), []Tag{TagModel})
	var opErr *net.OpError
	if !errors.As(err, &opErr) || errors.Is(err, model.ErrNSDP) {
		t.Errorf("err = %v, want the bind's own error", err)
	}
	c, err = NewUDPClient("127.0.0.1", WithServerPort(70000))
	if err != nil {
		t.Fatal(err)
	}
	_, err = c.Read(context.Background(), []Tag{TagModel})
	wantSubstr(t, err, "server port 70000")
}

func TestUDPClient_WriteSendsWriteRequestWithPasswordAndChecksResult(t *testing.T) {
	fx := startFakeSwitch(t, always(responsePacket(t, OpWriteResponse, ResultSuccess)))
	c := fx.client(t, WithAuthScheme("v1"))

	pvid, err := PvidTLV(1, 90)
	if err != nil {
		t.Fatalf("PvidTLV: %v", err)
	}
	pkt, err := c.Write(context.Background(), []TLVEntry{pvid}, "admin")
	if err != nil {
		t.Fatalf("Write: %v", err)
	}
	if pkt.Op != OpWriteResponse {
		t.Errorf("Op = %v, want OpWriteResponse", pkt.Op)
	}

	req := fx.sent()[0]
	if req.Op != OpWriteRequest {
		t.Errorf("sent Op = %v, want OpWriteRequest", req.Op)
	}
	if len(req.TLVs) == 0 || req.TLVs[0].Tag != TagPassword {
		t.Errorf("sent TLVs[0].Tag = %+v, want TagPassword first", req.TLVs)
	}
}

func TestUDPClient_WriteBadPasswordRaisesNsdpError(t *testing.T) {
	// A v1 denial (error 7, no blamed attribute) is a genuine bad password.
	fx := startFakeSwitch(t, always(responsePacket(t, OpWriteResponse, ResultBadPassword)))
	c := fx.client(t, WithAuthScheme("v1"))

	pvid, _ := PvidTLV(1, 90)
	_, err := c.Write(context.Background(), []TLVEntry{pvid}, "wrong")
	wantSubstr(t, err, "bad password")
	wantSubstr(t, err, "error 0x07")
}

func TestUDPClient_WriteV2RequiredRaisesWiringHint(t *testing.T) {
	// Error 13 blamed on TagPassword = a v1 XOR password sent to v2-only
	// firmware: CheckResult must surface the v2-required WIRING hint
	// (AuthV2Unsupported), not a plain bad-password message.
	resp := Packet{Op: OpWriteResponse, Result: ResultBadPasswordV2, ErrorAttr: uint16(TagPassword)}
	wire, err := resp.Encode()
	if err != nil {
		t.Fatal(err)
	}
	c := startFakeSwitch(t, always(wire)).client(t, WithAuthScheme("v1"))
	pvid, _ := PvidTLV(1, 90)
	_, werr := c.Write(context.Background(), []TLVEntry{pvid}, "somepw")
	wantSubstr(t, werr, AuthV2Unsupported)
	wantSubstr(t, werr, "0x000a") // blamed attribute named
}

func TestCheckResult(t *testing.T) {
	tests := []struct {
		name       string
		result     uint16
		wantErr    bool
		wantSubstr string
	}{
		{name: "success is silent", result: ResultSuccess, wantErr: false},
		{name: "bad password", result: ResultBadPassword, wantErr: true, wantSubstr: "bad password"},
		{name: "generic failure formats hex", result: 0x1234, wantErr: true, wantSubstr: "0x1234"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := CheckResult(Packet{Op: OpWriteResponse, Result: tt.result})
			if tt.wantErr {
				wantSubstr(t, err, tt.wantSubstr)
				if !errors.Is(err, model.ErrNSDP) {
					t.Errorf("errors.Is(err, model.ErrNSDP) = false, want true")
				}
			} else if err != nil {
				t.Errorf("CheckResult = %v, want nil", err)
			}
		})
	}
}

func TestNewUDPClient_DefaultsAndDummyMAC(t *testing.T) {
	c, err := NewUDPClient("10.1.5.25")
	if err != nil {
		t.Fatalf("NewUDPClient: %v", err)
	}
	if c.ClientPort != DefaultClientPort {
		t.Errorf("ClientPort = %d, want %d", c.ClientPort, DefaultClientPort)
	}
	if c.ServerPort != DefaultServerPort {
		t.Errorf("ServerPort = %d, want %d", c.ServerPort, DefaultServerPort)
	}
	if c.Timeout != DefaultTimeout {
		t.Errorf("Timeout = %v, want %v", c.Timeout, DefaultTimeout)
	}
	if string(c.ClientMAC) != string(dummyClientMAC) {
		t.Errorf("ClientMAC = %x, want dummy %x", c.ClientMAC, dummyClientMAC)
	}
}

func TestNewUDPClient_ExplicitClientMACWinsOverInterface(t *testing.T) {
	explicit := []byte{0x11, 0x22, 0x33, 0x44, 0x55, 0x66}
	// "lo" exists on essentially every Linux host; if the explicit MAC did
	// NOT win, NewUDPClient would instead try to read lo's real MAC
	// (00:00:00:00:00:00) and this assertion would fail.
	c, err := NewUDPClient("127.0.0.1", WithClientMAC(explicit), WithInterface("lo"))
	if err != nil {
		t.Fatalf("NewUDPClient: %v", err)
	}
	if string(c.ClientMAC) != string(explicit) {
		t.Errorf("ClientMAC = %x, want explicit %x (must win over interface)", c.ClientMAC, explicit)
	}
}

func TestNewUDPClient_InterfaceReadFailurePropagates(t *testing.T) {
	_, err := NewUDPClient("127.0.0.1", WithInterface("nsdp-test-nonexistent-iface"))
	if err == nil {
		t.Fatal("NewUDPClient with a nonexistent interface: want error, got nil")
	}
	// Not silently falling back to the dummy MAC (dossier §5.7): the error
	// from the failed sysfs read must actually surface.
}

func TestReadInterfaceMAC_Loopback(t *testing.T) {
	mac, err := ReadInterfaceMAC("lo")
	if err != nil {
		t.Skipf("ReadInterfaceMAC(lo): %v (no /sys/class/net/lo on this host)", err)
	}
	if len(mac) != 6 {
		t.Errorf("len(mac) = %d, want 6", len(mac))
	}
}

func TestReadInterfaceMAC_MissingInterfacePropagatesRaw(t *testing.T) {
	_, err := ReadInterfaceMAC("nsdp-test-nonexistent-iface")
	if err == nil {
		t.Fatal("want error for a nonexistent interface")
	}
	if errors.Is(err, model.ErrNSDP) {
		t.Errorf("err = %v, want it NOT to wrap model.ErrNSDP (mirrors Python's Path.read_text() propagating its own raw exception type unwrapped)", err)
	}
}

// TestErrNSDPCause_PreservesCauseAndSentinel directly proves errNSDPCause's
// Go 1.20+ multi-%w mechanism actually does what its doc comment claims:
// both the library-wide model.ErrNSDP sentinel AND the original cause must
// be independently reachable via errors.Is. This is the deterministic,
// identity-based proof that a review nit flagged as missing when the wrap
// path only had indirect (message-substring) coverage.
func TestErrNSDPCause_PreservesCauseAndSentinel(t *testing.T) {
	cause := errors.New("boom")
	err := errNSDPCause(cause, "context %s", "info")

	if !errors.Is(err, model.ErrNSDP) {
		t.Errorf("errors.Is(err, model.ErrNSDP) = false, want true")
	}
	if !errors.Is(err, cause) {
		t.Errorf("errors.Is(err, cause) = false, want true -- the cause must survive in the error chain")
	}
	wantSubstr(t, err, "context info")
}

// TestUDPClient_ExchangeUsesMinOfClientTimeoutAndCtxDeadline proves the
// min-deadline resolution documented on UDPClient.ask: a caller ctx
// with a deadline far longer than the client's own Timeout must NOT let a
// single exchange block anywhere near that long. Against a real (never
// replying) UDP black-hole server, Read must still time out within roughly
// c.Timeout, not the 10s ctx deadline -- exactly the divergence-from-Python
// this fixes (Python's socket settimeout(2s) always bounds every recv
// unconditionally, regardless of any caller-side deadline concept).
func TestUDPClient_ExchangeUsesMinOfClientTimeoutAndCtxDeadline(t *testing.T) {
	serverConn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	if err != nil {
		t.Fatalf("ListenUDP: %v", err)
	}
	defer func() { _ = serverConn.Close() }()
	serverPort := serverConn.LocalAddr().(*net.UDPAddr).Port

	drained := make(chan struct{})
	go func() {
		defer close(drained)
		buf := make([]byte, recvBufferSize)
		_, _, _ = serverConn.ReadFromUDP(buf) // read the request, but never reply.
	}()

	client, err := NewUDPClient("127.0.0.1",
		WithClientPort(0),
		WithServerPort(serverPort),
		WithClientMAC(clientTestMAC),
		WithTimeout(300*time.Millisecond),
	)
	if err != nil {
		t.Fatalf("NewUDPClient: %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	start := time.Now()
	_, err = client.Read(ctx, []Tag{TagModel})
	elapsed := time.Since(start)

	if err == nil {
		t.Fatal("Read: want a timeout error, got nil")
	}
	if !errors.Is(err, model.ErrNSDP) {
		t.Errorf("errors.Is(err, model.ErrNSDP) = false, want true: %v", err)
	}
	wantSubstr(t, err, "timed out")
	var netErr net.Error
	if !errors.As(err, &netErr) || !netErr.Timeout() {
		t.Errorf("err = %v, want the socket's own error to be reachable", err)
	}
	if elapsed > 2*time.Second {
		t.Errorf("Read took %v, want it bounded by the client's own 300ms Timeout, not the 10s ctx deadline", elapsed)
	}

	<-drained
}

// TestUDPClient_CancelInterruptsPendingRequest: cancelling ctx ends a request
// the switch has not answered, instead of leaving it to run out its Timeout.
func TestUDPClient_CancelInterruptsPendingRequest(t *testing.T) {
	serverConn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	if err != nil {
		t.Fatalf("ListenUDP: %v", err)
	}
	defer func() { _ = serverConn.Close() }()

	client, err := NewUDPClient("127.0.0.1",
		WithClientPort(0),
		WithServerPort(serverConn.LocalAddr().(*net.UDPAddr).Port),
		WithClientMAC(clientTestMAC),
		WithTimeout(10*time.Second),
	)
	if err != nil {
		t.Fatalf("NewUDPClient: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() {
		// Cancel once the request has arrived, so the client is waiting.
		_, _, _ = serverConn.ReadFromUDP(make([]byte, recvBufferSize))
		cancel()
	}()

	start := time.Now()
	_, err = client.Read(ctx, []Tag{TagModel})
	if elapsed := time.Since(start); elapsed > 5*time.Second {
		t.Errorf("Read returned after %v, want it to stop when ctx was cancelled", elapsed)
	}
	if !errors.Is(err, context.Canceled) || !errors.Is(err, model.ErrNSDP) {
		t.Errorf("Read error = %v, want context.Canceled and model.ErrNSDP", err)
	}
	wantSubstr(t, err, "cancelled")
}

// wantSubstr fails t if err is nil or its message doesn't contain substr.
func wantSubstr(t *testing.T, err error, substr string) {
	t.Helper()
	if err == nil {
		t.Fatalf("err = nil, want an error containing %q", substr)
	}
	if !contains(err.Error(), substr) {
		t.Errorf("err = %q, want it to contain %q", err.Error(), substr)
	}
}

func contains(s, substr string) bool {
	return len(substr) == 0 || (len(s) >= len(substr) && indexOf(s, substr) >= 0)
}

func indexOf(s, substr string) int {
	for i := 0; i+len(substr) <= len(s); i++ {
		if s[i:i+len(substr)] == substr {
			return i
		}
	}
	return -1
}

// --- Real loopback round-trip: no fake, a genuine UDP socket on each side. ---

func TestUDPClient_RealLoopbackRoundTrip(t *testing.T) {
	serverConn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	if err != nil {
		t.Fatalf("ListenUDP: %v", err)
	}
	defer func() { _ = serverConn.Close() }()
	serverPort := serverConn.LocalAddr().(*net.UDPAddr).Port

	serverDone := make(chan error, 1)
	go func() {
		buf := make([]byte, recvBufferSize)
		_ = serverConn.SetDeadline(time.Now().Add(5 * time.Second))
		n, addr, err := serverConn.ReadFromUDP(buf)
		if err != nil {
			serverDone <- err
			return
		}
		req, err := DecodePacket(buf[:n])
		if err != nil {
			serverDone <- err
			return
		}
		if req.Op != OpReadRequest {
			serverDone <- errUnexpectedOp(req.Op)
			return
		}
		resp := Packet{
			Op:        OpReadResponse,
			ClientMAC: req.ClientMAC,
			ServerMAC: make([]byte, 6),
			Sequence:  req.Sequence,
		}
		resp.AddTLV(TagModel, []byte("GS110EMX"))
		data, err := resp.Encode()
		if err != nil {
			serverDone <- err
			return
		}
		if _, err := serverConn.WriteToUDP(data, addr); err != nil {
			serverDone <- err
			return
		}
		serverDone <- nil
	}()

	// interface="lo" exercises the real best-effort SO_BINDTODEVICE path
	// (dossier §5.3) end-to-end: whether or not this sandbox has
	// CAP_NET_RAW, the read below must still succeed either way.
	client, err := NewUDPClient("127.0.0.1",
		WithClientPort(0),
		WithServerPort(serverPort),
		WithClientMAC(clientTestMAC),
		WithInterface("lo"),
		WithTimeout(3*time.Second),
	)
	if err != nil {
		t.Fatalf("NewUDPClient: %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	pkt, err := client.Read(ctx, []Tag{TagModel})
	if err != nil {
		t.Fatalf("Read: %v", err)
	}
	if pkt.Op != OpReadResponse {
		t.Errorf("Op = %v, want OpReadResponse", pkt.Op)
	}
	if len(pkt.TLVs) != 1 || string(pkt.TLVs[0].Value) != "GS110EMX" {
		t.Errorf("TLVs = %+v, want [MODEL=GS110EMX]", pkt.TLVs)
	}

	if err := <-serverDone; err != nil {
		t.Fatalf("server side: %v", err)
	}
}

type errUnexpectedOp Op

func (e errUnexpectedOp) Error() string { return "unexpected op: " + Op(e).String() }

func TestUDPClient_V2NegotiationDrivesTokenFirstWrite(t *testing.T) {
	serverMAC := []byte{0x12, 0x34, 0x56, 0x78, 0x9a, 0xbc}
	salt := []byte{0x12, 0x34, 0x56, 0x78}
	mustEnc := func(req, p Packet) [][]byte {
		p.Sequence = req.Sequence
		b, err := p.Encode()
		if err != nil {
			t.Errorf("Encode: %v", err)
		}
		return [][]byte{b}
	}
	fx := startFakeSwitch(t, func(req Packet) [][]byte {
		switch {
		case req.Op == OpReadRequest && len(req.TLVs) > 0 && req.TLVs[0].Tag == TagAuthV2Encpass:
			r := Packet{Op: OpReadResponse, ServerMAC: serverMAC}
			r.AddTLV(TagAuthV2Encpass, []byte{0x00, 0x00, 0x00, 0x10}) // v2
			return mustEnc(req, r)
		case req.Op == OpReadRequest && len(req.TLVs) > 0 && req.TLVs[0].Tag == TagAuthV2Salt:
			r := Packet{Op: OpReadResponse, ServerMAC: serverMAC}
			r.AddTLV(TagAuthV2Salt, salt)
			return mustEnc(req, r)
		case req.Op == OpWriteRequest:
			return mustEnc(req, Packet{Op: OpWriteResponse, Result: ResultSuccess})
		}
		t.Errorf("unexpected request op=%v tlvs=%+v", req.Op, req.TLVs)
		return nil
	})
	c := fx.client(t)
	pvid, _ := PvidTLV(1, 90)
	if _, err := c.Write(context.Background(), []TLVEntry{pvid}, "password"); err != nil {
		t.Fatalf("v2 Write: %v", err)
	}
	sent := fx.sent()
	sawWrite := sent[len(sent)-1]
	if sawWrite.Op != OpWriteRequest {
		t.Fatal("no WRITE_REQUEST was sent last")
	}
	// The write MUST lead with the AUTH_V2_PASSWORD token (load-bearing order),
	// and the token MUST fold this switch's MAC + the fresh salt.
	if sawWrite.TLVs[0].Tag != TagAuthV2Password {
		t.Fatalf("v2 write not token-first: TLVs=%+v", sawWrite.TLVs)
	}
	wantToken, _ := AuthV2Password("password", serverMAC, salt)
	if !bytes.Equal(sawWrite.TLVs[0].Value, wantToken) {
		t.Fatalf("token = % x, want % x", sawWrite.TLVs[0].Value, wantToken)
	}
	if len(sawWrite.TLVs) < 2 || sawWrite.TLVs[1].Tag != TagPortPVID {
		t.Fatalf("config TLV (PVID) must follow the token: %+v", sawWrite.TLVs)
	}
}

// TestUDPClient_V2WriteAbsentSaltTLVNamesHostInError is the regression test
// for A3: writeV2 must treat an ABSENT AUTH_V2_SALT TLV (no TLV with
// that tag at all in the read response) as the "switch lied about
// supporting v2" error, and name the host in the message -- mirroring the
// pin's `if salt is None` check and its f"{self.host} advertised v2 auth..."
// message exactly (transport/sync/nsdp_udp.py:135-141, pin b26eb1f). The Go
// code used to test `len(salt) == 0`, which also fired on a PRESENT TLV
// with a zero-length value -- a different case the pin does NOT special-
// case here (see the sibling present-but-empty test below).
func TestUDPClient_V2WriteAbsentSaltTLVNamesHostInError(t *testing.T) {
	serverMAC := []byte{0x12, 0x34, 0x56, 0x78, 0x9a, 0xbc}
	mustEnc := func(req, p Packet) [][]byte {
		p.Sequence = req.Sequence
		b, err := p.Encode()
		if err != nil {
			t.Errorf("Encode: %v", err)
		}
		return [][]byte{b}
	}
	fx := startFakeSwitch(t, func(req Packet) [][]byte {
		switch {
		case req.Op == OpReadRequest && len(req.TLVs) > 0 && req.TLVs[0].Tag == TagAuthV2Encpass:
			r := Packet{Op: OpReadResponse, ServerMAC: serverMAC}
			r.AddTLV(TagAuthV2Encpass, []byte{0x00, 0x00, 0x00, 0x10}) // v2
			return mustEnc(req, r)
		case req.Op == OpReadRequest && len(req.TLVs) > 0 && req.TLVs[0].Tag == TagAuthV2Salt:
			// No AUTH_V2_SALT TLV in the response at all (unlike the
			// present-but-empty case below).
			return mustEnc(req, Packet{Op: OpReadResponse, ServerMAC: serverMAC})
		}
		t.Errorf("unexpected request op=%v tlvs=%+v", req.Op, req.TLVs)
		return nil
	})
	c := fx.client(t)
	pvid, _ := PvidTLV(1, 90)
	_, err := c.Write(context.Background(), []TLVEntry{pvid}, "password")
	if err == nil {
		t.Fatal("Write() error = nil, want the absent-salt error")
	}
	if !errors.Is(err, model.ErrNSDP) {
		t.Fatalf("Write() error = %v, want wrapping model.ErrNSDP", err)
	}
	wantSubstr(t, err, "127.0.0.1 advertised v2 auth but returned no AUTH_V2_SALT (0x0017)")
}

// TestUDPClient_V2WriteEmptySaltValueIsNotTreatedAsAbsent is the sibling of
// the test above: a PRESENT AUTH_V2_SALT TLV with a zero-length value is
// NOT "None" in the pin (`first_tlv_value` returns b"", not None, for a
// present-but-empty TLV -- see protocols/nsdp/client.py's first_tlv_value),
// so writeV2 must not raise the absent-TLV error here. It still ends
// up failing (AuthV2Password/auth_v2_password both require exactly 4 salt
// bytes), but via that function's OWN "must be 4 bytes" error, never the
// host-named absent-TLV message.
func TestUDPClient_V2WriteEmptySaltValueIsNotTreatedAsAbsent(t *testing.T) {
	serverMAC := []byte{0x12, 0x34, 0x56, 0x78, 0x9a, 0xbc}
	mustEnc := func(req, p Packet) [][]byte {
		p.Sequence = req.Sequence
		b, err := p.Encode()
		if err != nil {
			t.Errorf("Encode: %v", err)
		}
		return [][]byte{b}
	}
	fx := startFakeSwitch(t, func(req Packet) [][]byte {
		switch {
		case req.Op == OpReadRequest && len(req.TLVs) > 0 && req.TLVs[0].Tag == TagAuthV2Encpass:
			r := Packet{Op: OpReadResponse, ServerMAC: serverMAC}
			r.AddTLV(TagAuthV2Encpass, []byte{0x00, 0x00, 0x00, 0x10}) // v2
			return mustEnc(req, r)
		case req.Op == OpReadRequest && len(req.TLVs) > 0 && req.TLVs[0].Tag == TagAuthV2Salt:
			r := Packet{Op: OpReadResponse, ServerMAC: serverMAC}
			r.AddTLV(TagAuthV2Salt, []byte{}) // present, zero-length -- NOT absent
			return mustEnc(req, r)
		}
		t.Errorf("unexpected request op=%v tlvs=%+v", req.Op, req.TLVs)
		return nil
	})
	c := fx.client(t)
	pvid, _ := PvidTLV(1, 90)
	_, err := c.Write(context.Background(), []TLVEntry{pvid}, "password")
	if err == nil {
		t.Fatal("Write() error = nil, want AuthV2Password's salt-length error")
	}
	if strings.Contains(err.Error(), "advertised v2 auth but returned no AUTH_V2_SALT") {
		t.Fatalf("Write() error = %q, must NOT be the absent-TLV message for a present-but-empty salt", err.Error())
	}
	wantSubstr(t, err, "NSDP v2 salt must be 4 bytes, got 0")
}

func TestCheckResult_AllBranches(t *testing.T) {
	if err := CheckResult(Packet{Result: ResultSuccess}); err != nil {
		t.Errorf("success: want nil, got %v", err)
	}
	wantSubstr(t, CheckResult(Packet{Result: ResultLockedV2, ErrorAttr: uint16(TagPortPVID)}), "locked out")
	wantSubstr(t, CheckResult(Packet{Result: ResultReadOnly, ErrorAttr: uint16(TagAuthV2Password)}), "not readable")
	wantSubstr(t, CheckResult(Packet{Result: ResultWriteOnly}), "not writable")
	// error 13 on a non-PASSWORD attribute is a genuine bad password (not the
	// v1-to-v2 wiring hint).
	wantSubstr(t, CheckResult(Packet{Result: ResultBadPasswordV2, ErrorAttr: uint16(TagAuthV2Password)}), "bad password")
}

func TestWithAuthScheme_NormalizesInvalid(t *testing.T) {
	c, err := NewUDPClient("127.0.0.1", WithAuthScheme("bogus"))
	if err != nil {
		t.Fatal(err)
	}
	if c.authScheme != "auto" {
		t.Errorf("WithAuthScheme(\"bogus\") -> %q, want \"auto\"", c.authScheme)
	}
	c2, _ := NewUDPClient("127.0.0.1", WithAuthScheme("v2"))
	if c2.authScheme != "v2" {
		t.Errorf("WithAuthScheme(\"v2\") -> %q, want \"v2\"", c2.authScheme)
	}
}
