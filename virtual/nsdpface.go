package virtual

// nsdpface.go ports src/netgear_switch/virtual/faces/nsdp.py's
// VirtualNsdpFace (the normative source; that repo is read-only from here --
// pin b26eb1f). Any discrepancy between this file and the Python source is
// a bug here. See D-NSDP §7.2/§10.3 for the full porting dossier this
// mirrors, and virtual/snmpface.go for the exact goroutine-loop shape this
// file is a direct sibling of.
//
// NsdpFace is a real UDP NSDP command-responder agent serving a State,
// bound to an ephemeral UDP port on 127.0.0.1 -- no root, no privileged
// 63321/63322 bind, no SO_BINDTODEVICE (unlike the real client transport in
// package nsdp). It answers READ_REQUEST from State.NsdpTlvs and applies
// WRITE_REQUEST after validating the v1 PASSWORD TLV (a mismatch responds
// with Result ResultBadPassword, exactly as real hardware does -- package
// nsdp's own client surfaces that as an error). Stop closes the socket
// deterministically so no bound port or serve goroutine survives past it.

import (
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"net"
	"strconv"
	"sync"
	"time"

	"github.com/mithro/go-netgear-switch-library/nsdp"
)

// v2 lockout shape (approximate -- the real GS110EMX thresholds are firmware
// rate-based, not a clean counter; see docs/hardware-findings.md). Consecutive
// wrong v2 write tokens return error 13 (ResultBadPasswordV2) up to
// v2EscalateAt, then error 14 (ResultLockedV2), then no reply at all once past
// v2SilenceAt. A successful write resets the counter. Mirrors faces/nsdp.py's
// _V2_ESCALATE_AT / _V2_SILENCE_AT verbatim.
const (
	v2EscalateAt = 3
	v2SilenceAt  = 5
)

// NsdpFace is a UDP NSDP responder serving a State. It listens on an ordinary
// port, so it needs no privileges and no broadcast.
//
// A read is answered with only the tags asked for that the switch has. If the
// one tag asked for is not available the answer is error 3 naming it, as
// measured on a GS110EMX (10.1.5.25, firmware 1.0.2.8, 2026-07-30). A write is
// applied only with the right password, by the scheme State.NsdpAuthV2 selects.
// Malformed packets get no answer.
//
// With NsdpAuthV2, repeated wrong passwords lock the face: three answers of
// error 13, three of error 14, then silence to every write until the face is
// replaced. The counts approximate the hardware's. A successful write before
// then resets them.
type NsdpFace struct {
	state *State
	host  string
	port  int // 0 (the default) asks the OS for an ephemeral port; see SetPort.

	mu      sync.Mutex
	conn    *net.UDPConn
	stop    context.CancelFunc
	replies func(request, reply nsdp.Packet) []NsdpReply
	wg      sync.WaitGroup

	// saltMu guards the v2 auth challenge: saltCounter drives a deterministic
	// rotation (reproducible, no wall-clock/RNG, yet "rotates on every read"
	// like real hardware) and salt holds the last one issued on an
	// AUTH_V2_SALT read, against which the next v2 write token is validated.
	saltMu      sync.Mutex
	salt        [4]byte
	saltCounter uint32

	// authFailures counts consecutive failed v2 write auths, driving the
	// deterministic lockout escalation (v2EscalateAt/v2SilenceAt). Touched only
	// on the serve goroutine (writeResponse), so it needs no lock. Kept here on
	// the face rather than on State (where Python's nsdp_auth_failures lives)
	// for the same reason as salt: State is deep-copied by Snapshot and must
	// stay a pure data projection.
	authFailures int

	boot int // the number of the boot that they belong to

	fault Fault // of the request that handle has just answered
}

// nextSalt issues a fresh 4-byte AUTH_V2_SALT and stores it for the next v2
// write's token validation. Deterministic (Knuth multiplicative hash of a
// counter), so the mock is reproducible.
func (f *NsdpFace) nextSalt() [4]byte {
	f.saltMu.Lock()
	defer f.saltMu.Unlock()
	f.saltCounter++
	binary.BigEndian.PutUint32(f.salt[:], f.saltCounter*2654435761)
	return f.salt
}

// currentSalt returns the last salt nextSalt issued -- the challenge the next
// v2 write token must fold against.
func (f *NsdpFace) currentSalt() [4]byte {
	f.saltMu.Lock()
	defer f.saltMu.Unlock()
	return f.salt
}

// saltIssued reports whether any AUTH_V2_SALT has been handed out yet -- the
// Go analogue of Python's `nsdp_last_salt is not None` guard. A v2 write
// arriving before the client ever read a salt can never present a valid token
// and is treated as an auth failure.
func (f *NsdpFace) saltIssued() bool {
	f.saltMu.Lock()
	defer f.saltMu.Unlock()
	return f.saltCounter != 0
}

// NewNsdpFace returns an NsdpFace serving state on host, normally "127.0.0.1".
// Nothing listens until Start. The write password is State.NsdpPassword, read
// at each write.
func NewNsdpFace(state *State, host string) *NsdpFace {
	return &NsdpFace{state: state, host: host}
}

// SetPort sets the UDP port the next Start listens on. The default, 0, lets the
// operating system choose.
func (f *NsdpFace) SetPort(port int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.port = port
}

// NsdpReply is one datagram that [NsdpFace.SetReplies] makes the face send.
type NsdpReply struct {
	// Packet is what to send.
	Packet nsdp.Packet
	// After is how long to wait first. Later requests are served meanwhile, so
	// replies can overtake each other.
	After time.Duration
}

// SetReplies makes the face answer badly, to test a client. For each request it
// would answer, it calls fn with the request and its proper reply, and sends what
// fn returns instead, in that order. So fn can answer late, twice, not at all,
// with a changed Sequence, or with a reply it kept from an earlier request. The
// request takes effect on the state in any case.
//
// It is not called for a request with which State.Fault makes something go wrong.
//
// fn is called from one goroutine at a time. nil, the default, sends the proper
// reply.
func (f *NsdpFace) SetReplies(fn func(request, reply nsdp.Packet) []NsdpReply) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.replies = fn
}

// Start begins listening and returns the port. Calling it again without a Stop
// is an error.
func (f *NsdpFace) Start() (port int, err error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.conn != nil {
		return 0, fmt.Errorf("virtual: NsdpFace.Start: already started")
	}

	// Resolve f.host rather than parse it: ParseIP gives nil for a name such as
	// "localhost", and ListenUDP takes nil to mean every interface.
	addr, err := net.ResolveUDPAddr("udp", net.JoinHostPort(f.host, strconv.Itoa(f.port)))
	if err != nil {
		return 0, fmt.Errorf("virtual: NsdpFace.Start: listen udp on %s: %w", f.host, err)
	}
	conn, err := net.ListenUDP("udp", addr)
	if err != nil {
		return 0, fmt.Errorf("virtual: NsdpFace.Start: listen udp on %s: %w", f.host, err)
	}
	f.conn = conn
	ctx, stop := context.WithCancel(context.Background())
	f.stop = stop

	f.wg.Add(1)
	go f.serve(ctx, conn)

	udpAddr, ok := conn.LocalAddr().(*net.UDPAddr)
	if !ok {
		// Unreachable: net.ListenUDP("udp", ...) always returns a *net.UDPAddr
		// from LocalAddr().
		return 0, fmt.Errorf("virtual: NsdpFace.Start: unexpected local addr type %T", conn.LocalAddr())
	}
	return udpAddr.Port, nil
}

// Stop closes the socket and waits for the serving goroutine. Replies that
// [NsdpFace.SetReplies] still holds back are not sent. It does nothing if the
// face is not running.
func (f *NsdpFace) Stop() error {
	f.mu.Lock()
	conn := f.conn
	f.conn = nil
	if conn != nil {
		f.stop()
	}
	f.mu.Unlock()

	if conn == nil {
		return nil
	}
	err := conn.Close()
	f.wg.Wait()
	if err != nil {
		return fmt.Errorf("virtual: NsdpFace.Stop: %w", err)
	}
	return nil
}

// serve is the receive loop: decode each incoming datagram with package
// nsdp's own wire codec, dispatch, and reply in kind. A malformed packet is
// silently dropped -- no response at all, matching real hardware's
// silent-drop behavior for anything it can't parse (D-NSDP §7.2). Exits
// when conn is closed (Stop, or any other read error).
func (f *NsdpFace) serve(ctx context.Context, conn *net.UDPConn) {
	defer f.wg.Done()
	buf := make([]byte, 65535)
	for {
		n, raddr, err := conn.ReadFromUDP(buf)
		if err != nil {
			return // socket closed (Stop): stop serving
		}

		req, err := nsdp.DecodePacket(buf[:n])
		if err != nil {
			continue // malformed request datagram: ignore, as hardware does
		}

		boot := f.state.bootNow()
		resp, err := f.handle(req)
		if err != nil {
			continue // e.g. a non-ASCII NsdpPassword: drop, don't ever crash the loop
		}
		if resp == nil {
			continue // unrecognized op: no response, matching real hardware
		}

		if f.fault != (Fault{}) {
			if !f.fault.wait(ctx) {
				return
			}
			if out, err := resp.Encode(); err == nil {
				if out = f.fault.packet(out); out != nil && f.state.bootNow() == boot {
					_, _ = conn.WriteToUDP(out, raddr)
				}
			}
			continue
		}

		f.mu.Lock()
		replies := f.replies
		f.mu.Unlock()
		if replies == nil {
			sendNSDP(conn, raddr, *resp)
			continue
		}
		for _, r := range replies(req, *resp) {
			if r.After <= 0 {
				sendNSDP(conn, raddr, r.Packet)
				continue
			}
			f.wg.Add(1)
			go func() {
				defer f.wg.Done()
				select {
				case <-time.After(r.After):
					if f.state.bootNow() == boot { // a restart loses it
						sendNSDP(conn, raddr, r.Packet)
					}
				case <-ctx.Done():
				}
			}()
		}
	}
}

func sendNSDP(conn *net.UDPConn, to *net.UDPAddr, p nsdp.Packet) {
	if out, err := p.Encode(); err == nil {
		_, _ = conn.WriteToUDP(out, to)
	}
}

// handle dispatches one decoded request packet to the matching op handler.
// Returns a nil packet (no error) for any op this mock doesn't serve
// (READ_RESPONSE/WRITE_RESPONSE echoed back by a misbehaving client) so the
// caller drops it, exactly like real hardware's silent-drop-of-unexpected-op
// behavior.
//
// Holds State's lock for the whole dispatch (Go-only; see State.mu's own
// doc comment): this is the single outermost boundary every NSDP request
// goes through on serve()'s background goroutine, and the SAME *State can
// be live-mutated concurrently by every OTHER bound face's own goroutine
// (SnmpFace, HTTPFace, CliFace via SSHFace/TelnetFace). readResponse/
// writeResponse must NEVER lock again (this mutex is not reentrant); this
// is their one and only caller.
func (f *NsdpFace) handle(req nsdp.Packet) (*nsdp.Packet, error) {
	f.state.LockState()
	defer f.state.UnlockState()
	if f.state.down() {
		return nil, nil
	}
	if number := f.state.currentBoot().number; number != f.boot {
		f.boot, f.authFailures = number, 0
		f.saltMu.Lock()
		f.saltCounter = 0 // the one it gave out before is no longer good
		f.saltMu.Unlock()
	}

	f.fault = Fault{}
	if req.Op == nsdp.OpReadRequest || req.Op == nsdp.OpWriteRequest {
		f.fault = f.state.faultFor(func() Request { return nsdpRequest(req) })
	}
	if !f.fault.acts() {
		resp := &nsdp.Packet{Op: nsdp.OpReadResponse, ClientMAC: req.ClientMAC, ServerMAC: append([]byte(nil), f.state.NsdpMac[:]...), Sequence: req.Sequence}
		if req.Op == nsdp.OpWriteRequest {
			resp.Op = nsdp.OpWriteResponse
		}
		f.fault.refuseNSDP(req, resp)
		return resp, nil
	}
	switch req.Op {
	case nsdp.OpReadRequest:
		resp := f.readResponse(req)
		return &resp, nil
	case nsdp.OpWriteRequest:
		return f.writeResponse(req)
	default:
		return nil, nil
	}
}

// readResponse answers a READ_REQUEST: the response TLVs are exactly
// State.NsdpTlvs's strict per-tag projection of whichever tags req.TLVs
// asked for -- no identity tag is added unconditionally (see NsdpTlvs's own
// doc comment).
func (f *NsdpFace) readResponse(req nsdp.Packet) nsdp.Packet {
	tags := make(map[nsdp.Tag]bool, len(req.TLVs))
	for _, t := range req.TLVs {
		tags[t.Tag] = true
	}
	resp := nsdp.Packet{
		Op:        nsdp.OpReadResponse,
		ClientMAC: req.ClientMAC,
		ServerMAC: append([]byte(nil), f.state.NsdpMac[:]...),
		Sequence:  req.Sequence,
	}
	// AUTH_V2_PASSWORD (0x001A) is write-only: a READ naming it returns error
	// 3 (read-only), live-observed on a GS110EMX (auth.py:38).
	if tags[nsdp.TagAuthV2Password] {
		resp.Result = nsdp.ResultReadOnly
		resp.ErrorAttr = uint16(nsdp.TagAuthV2Password)
		return resp
	}
	resp.TLVs = f.state.NsdpTlvs(tags)
	// AUTH_V2_ENCPASS (0x0014) advertises the write-auth scheme; AUTH_V2_SALT
	// (0x0017) is a fresh rotating challenge -- neither is a NsdpTlvs state
	// projection, so answer them here.
	if tags[nsdp.TagAuthV2Encpass] {
		scheme := byte(nsdp.EncpassV1)
		if f.state.NsdpAuthV2 {
			scheme = byte(nsdp.EncpassV2)
		}
		resp.TLVs = append(resp.TLVs, nsdp.TLVEntry{Tag: nsdp.TagAuthV2Encpass, Value: []byte{0x00, 0x00, 0x00, scheme}})
	}
	if tags[nsdp.TagAuthV2Salt] {
		salt := f.nextSalt()
		resp.TLVs = append(resp.TLVs, nsdp.TLVEntry{Tag: nsdp.TagAuthV2Salt, Value: append([]byte(nil), salt[:]...)})
	}
	// A SOLE unanswerable tag is an ERROR, not an empty success. MEASURED on a
	// real GS110EMX (10.1.5.25, fw 1.0.2.8, 2026-07-30): reading one tag this
	// firmware does not serve comes back with header error code 3 and the
	// error-attribute field naming that tag, whereas the same tag mixed into
	// a multi-tag read is simply OMITTED and the reply is error 0 (checked
	// directly: [MODEL, LOOP_DETECTION] -> error 0, one MODEL TLV). Mirrors
	// pin faces/nsdp.py:135-147 exactly, including the END_OF_MARK exclusion
	// (a bare END_OF_MARK read produces a legitimately empty, still-success
	// response). Without this, nothing in CI could tell a tag this model
	// lacks from a tag it merely has no value for -- which is exactly how
	// "NSDP has no PoE/FDB/LLDP tag" stayed an unfalsifiable claim.
	if len(resp.TLVs) == 0 && len(req.TLVs) == 1 && req.TLVs[0].Tag != nsdp.TagEndOfMark {
		resp.Result = nsdp.ResultReadOnly
		resp.ErrorAttr = uint16(req.TLVs[0].Tag)
	}
	return resp
}

// writeResponse answers a WRITE_REQUEST: validates the v1-XOR-encoded
// PASSWORD TLV against f.state.NsdpPassword (a plain byte-slice compare --
// deliberately NOT constant-time, since this is a loopback-only test mock,
// not a security boundary), and on success applies every non-PASSWORD TLV
// via State.ApplyNsdpWrite in order. A mismatch responds with
// nsdp.ResultBadPassword and applies nothing at all.
//
// Returns an error (dropping the whole response, per serve's doc comment)
// only if f.state.NsdpPassword itself can't be v1-XOR-encoded (a non-ASCII
// byte in it) -- mirroring Python's _write_response, where the equivalent
// encode_password_v1(self._state.nsdp_password) call is UNCAUGHT and
// propagates out through _handle into _serve's own `except ValueError:
// continue`, silently dropping the response. Every seeded NsdpPassword in
// this repo is plain ASCII, so this path is not expected to trigger in
// practice.
func (f *NsdpFace) writeResponse(req nsdp.Packet) (*nsdp.Packet, error) {
	resp := nsdp.Packet{
		Op:        nsdp.OpWriteResponse,
		ClientMAC: req.ClientMAC,
		ServerMAC: append([]byte(nil), f.state.NsdpMac[:]...),
		Sequence:  req.Sequence,
	}

	// v2 SKUs: the write must carry a valid AUTH_V2_PASSWORD token folded
	// against the salt this fake last issued and its own MAC. The library LEADS
	// with the token (BuildWriteRequestV2), but validation is position-
	// independent, matching the pin. A wrong/absent token increments a failure
	// counter driving a deterministic lockout: error 13 (bad password) up to
	// v2EscalateAt, then error 14 (locked), then silence past v2SilenceAt; a
	// successful write resets it. A v1 PASSWORD offered here has no v2 token ->
	// error 13 blamed on PASSWORD (the "v1 to v2-only firmware" wiring case,
	// which CheckResult keys its "use v2" hint off); a wrong token-first packet
	// is blamed on AUTH_V2_PASSWORD -- error_attr echoes req.TLVs[0].Tag.
	if f.state.NsdpAuthV2 {
		// Past the silence threshold the switch stops answering writes entirely:
		// return a nil packet so serve drops it with no reply, exactly as the
		// real switch goes silent under sustained v2 auth failure.
		if f.authFailures > v2SilenceAt {
			return nil, nil
		}
		var token []byte
		for _, t := range req.TLVs {
			if t.Tag == nsdp.TagAuthV2Password {
				token = t.Value
				break
			}
		}
		salt := f.currentSalt()
		expected, err := nsdp.AuthV2Password(f.state.NsdpPassword, f.state.NsdpMac[:], salt[:])
		if err != nil {
			return nil, err
		}
		if token == nil || !f.saltIssued() || !bytes.Equal(token, expected) {
			f.authFailures++
			if f.authFailures > v2EscalateAt {
				resp.Result = nsdp.ResultLockedV2
			} else {
				resp.Result = nsdp.ResultBadPasswordV2
			}
			if len(req.TLVs) > 0 {
				resp.ErrorAttr = uint16(req.TLVs[0].Tag)
			}
			return &resp, nil
		}
		// Authenticated: apply every config TLV (all but the auth token) and
		// reset the lockout counter.
		for _, t := range req.TLVs {
			if t.Tag != nsdp.TagAuthV2Password {
				f.state.ApplyNsdpWrite(t.Tag, t.Value)
			}
		}
		f.authFailures = 0
		resp.Result = nsdp.ResultSuccess
		return &resp, nil
	}

	// v1 SKUs: validate the XOR PASSWORD TLV.
	expected, err := nsdp.EncodePasswordV1(f.state.NsdpPassword)
	if err != nil {
		return nil, err
	}
	passwordOK := false
	for _, t := range req.TLVs {
		if t.Tag == nsdp.TagPassword && bytes.Equal(t.Value, expected) {
			passwordOK = true
			break
		}
	}
	if !passwordOK {
		resp.Result = nsdp.ResultBadPassword
		return &resp, nil
	}
	for _, t := range req.TLVs {
		if t.Tag != nsdp.TagPassword {
			f.state.ApplyNsdpWrite(t.Tag, t.Value)
		}
	}
	resp.Result = nsdp.ResultSuccess
	return &resp, nil
}
