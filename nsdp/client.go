package nsdp

// Ported field-for-field from
// src/netgear_switch/transport/sync/nsdp_udp.py (+ transport/aio/nsdp_udp.py
// deltas) and src/netgear_switch/protocols/nsdp/client.py at pin b26eb1f in
// python-netgear-switch-library (frozen snapshot worktree
// go-port-pin-b26eb1f). Any discrepancy
// between this file and that pin is a bug in this file, not a deliberate
// deviation, unless called out in a comment.
//
// Go has no separate sync/async split, so only one transport client exists
// here (UDPClient), combining the Python sync client's socket lifecycle with
// the aio client's injectable-transceive seam for testability
// (`transceive` plays the role of both `sock_factory` and `_udp_transceive`).

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/mithro/go-netgear-switch-library/model"
)

// Defaults of [NewUDPClient].
const (
	// DefaultClientPort is the local UDP port requests are sent from.
	DefaultClientPort = 63321
	// DefaultServerPort is the UDP port a switch listens on.
	DefaultServerPort = 63322
	// DefaultTimeout is how long to wait for each reply.
	DefaultTimeout = 2 * time.Second

	// recvBufferSize bounds a single received datagram (dossier §5.5); a
	// larger real response is silently truncated by the OS/kernel exactly as
	// Python's sock.recvfrom(4096) would truncate it.
	recvBufferSize = 4096
)

// dummyClientMAC is used as ClientMAC when neither an explicit MAC nor an
// interface was configured (dossier §5.7's _DUMMY_MAC).
var dummyClientMAC = []byte{0x00, 0x00, 0x00, 0x00, 0x00, 0x01}

// zeroMAC is the destination-MAC header field placeholder
// (dossier §5.7's _BROADCAST_MAC) sent as ServerMAC on every outgoing
// request -- read AND write -- regardless of query type.
var zeroMAC = make([]byte, 6)

// errNSDPCause returns an error wrapping both model.ErrNSDP and cause (via a
// Go 1.20+ multi-%w Errorf), so errors.Is matches either the library-wide
// NSDP sentinel or the original underlying cause. Sibling to errNSDP
// (protocol.go), for the handful of call sites in this file that must keep
// a wrapped cause reachable in the error chain (a decode error behind a
// malformed response, or the real net.Error behind a receive timeout) --
// see TestErrNSDPCause_PreservesCauseAndSentinel for the direct proof this
// mechanism actually works.
func errNSDPCause(cause error, format string, a ...any) error {
	return fmt.Errorf("%s: %w: %w", fmt.Sprintf(format, a...), model.ErrNSDP, cause)
}

// errorNames maps an NSDP error code (Result>>8) to its human name, mirroring
// Python protocol.py's ERROR_NAMES verbatim.
var errorNames = map[int]string{
	0:                 "none",
	ErrorReadOnly:     "attribute not readable",
	ErrorWriteOnly:    "attribute not writable",
	0x05:              "invalid value",
	ErrorDenied:       "denied",
	ErrorAuthRejected: "write authentication rejected",
	ErrorLocked:       "write locked out after repeated auth failures",
}

// errorName names an NSDP error code, falling back to "unknown error code N".
func errorName(code int) string {
	if n, ok := errorNames[code]; ok {
		return n
	}
	return fmt.Sprintf("unknown error code %d", code)
}

// attrName names the TLV tag the switch blamed for a rejection, mirroring
// Python client.py's _attr_name ("<NAME> (0x%04x)"), or "no attribute" when
// the switch named none. Go has no enum-name reflection like Python's
// Tag(tag).name, so the tag is rendered as its 4-digit hex value (the
// slice-10 cross-language error-text comparison already folds Python's richer
// wording; the numeric tag is what actually identifies the blamed attribute).
func attrName(attr uint16) string {
	if attr == 0 {
		return "no attribute"
	}
	return fmt.Sprintf("0x%04x", attr)
}

// CheckResult returns nil if packet reports success, and otherwise an error
// wrapping [model.ErrNSDP] that gives the error code and the tag the switch
// blamed.
//
// It explains the common cases:
//
//   - Error 13 on [TagPassword] means a v1 password was sent to a switch that
//     needs v2.
//   - Error 7, or error 13 on another tag, means a wrong password.
//   - Error 14 means the switch has locked writes after repeated wrong
//     passwords. Wait before trying again.
//
// [UDPClient.Write] calls it; [UDPClient.Read] does not.
func CheckResult(packet Packet) error {
	if packet.Result == ResultSuccess {
		return nil
	}
	code := packet.ErrorCode()
	blamed := attrName(packet.ErrorAttr)
	detail := errorName(code)
	if code == ErrorAuthRejected && packet.ErrorAttr == uint16(TagPassword) {
		return errNSDP("NSDP write rejected at %s: error %d (%s) -- %s", blamed, code, detail, AuthV2Unsupported)
	}
	if code == ErrorDenied || code == ErrorAuthRejected {
		return errNSDP("NSDP write rejected: bad password (error 0x%02x) at %s", code, blamed)
	}
	if code == ErrorLocked {
		return errNSDP("NSDP write locked out after repeated auth failures (error 0x%02x) at %s; "+
			"the switch goes silent for a cooldown -- pace writes and retry", code, blamed)
	}
	return errNSDP("NSDP request failed with result 0x%04x (error %d: %s) on %s", packet.Result, code, detail, blamed)
}

// ReadInterfaceMAC returns the 6-byte MAC address of a local network interface.
// It works only on Linux, where it reads /sys/class/net.
//
// If the interface does not exist the error is the one from the file read. An
// address of another length gives an error wrapping [model.ErrNSDP].
func ReadInterfaceMAC(iface string) ([]byte, error) {
	data, err := os.ReadFile(fmt.Sprintf("/sys/class/net/%s/address", iface))
	if err != nil {
		return nil, err
	}
	text := strings.TrimSpace(string(data))
	raw, err := hex.DecodeString(strings.ReplaceAll(text, ":", ""))
	if err != nil {
		return nil, err
	}
	if len(raw) != 6 {
		return nil, errNSDP("interface %q MAC is not 6 bytes: %q", iface, text)
	}
	return raw, nil
}

// Client reads from one switch. [UDPClient] implements it.
type Client interface {
	// Read asks for the given tags and returns the reply. A switch answers only
	// the tags asked for, some of them with several entries, such as one for
	// each port.
	Read(ctx context.Context, tags []Tag) (*Packet, error)
}

// WriteClient reads from and writes to one switch.
type WriteClient interface {
	Client
	// Write sends the entries as one write authenticated with password, and
	// returns the reply. It returns an error if the switch refuses.
	Write(ctx context.Context, tlvs []TLVEntry, password string) (*Packet, error)
}

// transceiveFunc sends payload to host:serverPort over UDP (binding the
// local socket to clientPort, best-effort SO_BINDTODEVICE-ing to iface if
// non-empty) and returns the raw response datagram. realTransceive is the
// production implementation (a real socket per call, mirroring Python's
// per-call socket lifecycle); tests inject a fake here instead, mirroring
// Python's dual seams: the sync client's injectable `sock_factory` and the
// aio client's standalone `_udp_transceive` coroutine.
type transceiveFunc func(ctx context.Context, payload []byte, host string, serverPort, clientPort int, iface string) ([]byte, error)

// UDPClient is a [WriteClient] for one switch, over UDP and IPv4. Make it with
// [NewUDPClient]; the zero value does not work. Set its fields through options,
// not after the first call.
//
// Each request uses its own socket and is sent once; a lost packet is not sent
// again. Requests go only to Host, never to a broadcast address. Do not make
// overlapping calls to one switch. On Windows a second request from the same
// ClientPort, even to another switch, fails while the first is waiting.
//
// The wait for a reply ends at once when the context does.
type UDPClient struct {
	// Host is the switch's name or IPv4 address, without a port.
	Host string
	// ClientPort is the local UDP port requests are sent from. 0 lets the
	// system choose one.
	ClientPort int
	// ServerPort is the UDP port of the switch.
	ServerPort int
	// Interface is the local network interface to send from, or "" to leave it
	// to the routing table. See [WithInterface].
	Interface string
	// ClientMAC is the 6-byte sender address put in each request.
	ClientMAC []byte
	// Timeout is how long to wait for each reply. A context with an earlier
	// deadline shortens it. 0 or less means [DefaultTimeout].
	Timeout time.Duration

	mu       sync.Mutex
	sequence uint32
	// authScheme is the configured write-auth scheme: "auto" (detect via
	// AUTH_V2_ENCPASS on the first write), "v1", or "v2". Default "auto".
	// resolvedScheme caches the outcome ("v1"/"v2") after the first resolve
	// so the ENCPASS read happens at most once. Both guarded by mu.
	authScheme     string
	resolvedScheme string

	transceive transceiveFunc
}

// Option configures a [UDPClient] in [NewUDPClient].
type Option func(*UDPClient)

// WithClientPort sets the local UDP port. The default is [DefaultClientPort]. 0
// lets the system choose a free one, which suits a simulated switch.
func WithClientPort(port int) Option { return func(c *UDPClient) { c.ClientPort = port } }

// WithServerPort sets the switch's UDP port. The default is
// [DefaultServerPort].
func WithServerPort(port int) Option { return func(c *UDPClient) { c.ServerPort = port } }

// WithTimeout sets how long to wait for each reply. The default is
// [DefaultTimeout]. A write can take several exchanges.
func WithTimeout(d time.Duration) Option { return func(c *UDPClient) { c.Timeout = d } }

// WithInterface sets the local network interface to send from. The client also
// puts that interface's MAC address in its requests, unless [WithClientMAC] is
// given; this needs Linux.
//
// Binding to the interface is Linux only and needs privileges (CAP_NET_RAW or
// root). If it is not possible, no error is reported and the routing table
// decides.
func WithInterface(iface string) Option { return func(c *UDPClient) { c.Interface = iface } }

// WithClientMAC sets the 6-byte sender address put in each request. It takes
// precedence over the address of the interface.
func WithClientMAC(mac []byte) Option { return func(c *UDPClient) { c.ClientMAC = mac } }

// withTransceiver overrides the real UDP transceiver with fn. Unexported:
// only this package's own tests use it, to exercise Read/Write's
// request-building, op-check, and CheckResult logic without a real socket.
func withTransceiver(fn transceiveFunc) Option { return func(c *UDPClient) { c.transceive = fn } }

// WithAuthScheme sets how the password is sent: "v1", "v2" or "auto". The
// default is "auto", which asks the switch before the first write and remembers
// the answer. Any other value means "auto".
func WithAuthScheme(scheme string) Option {
	return func(c *UDPClient) {
		if scheme == "v1" || scheme == "v2" {
			c.authScheme = scheme
		} else {
			c.authScheme = "auto"
		}
	}
}

// NewUDPClient returns a client for the switch at host, a name or IPv4 address
// without a port. It sends nothing.
//
// The sender address in requests is the one from [WithClientMAC], or that of
// the interface from [WithInterface], or else 00:00:00:00:00:01.
//
// It returns an error wrapping [model.ErrConfig] if host contains "@", and an
// error if the interface's address cannot be read; see [ReadInterfaceMAC].
func NewUDPClient(host string, opts ...Option) (*UDPClient, error) {
	if err := model.CheckHost(host); err != nil {
		return nil, err
	}
	c := &UDPClient{
		Host:       host,
		ClientPort: DefaultClientPort,
		ServerPort: DefaultServerPort,
		Timeout:    DefaultTimeout,
		authScheme: "auto",
		transceive: realTransceive,
	}
	for _, opt := range opts {
		opt(c)
	}

	switch {
	case c.ClientMAC != nil:
		// explicit WithClientMAC wins; nothing to do.
	case c.Interface != "":
		mac, err := ReadInterfaceMAC(c.Interface)
		if err != nil {
			return nil, err
		}
		c.ClientMAC = mac
	default:
		c.ClientMAC = dummyClientMAC
	}
	return c, nil
}

// nextSeq increments and returns the client's 16-bit sequence counter,
// mirroring Python's _next_seq: starts at 0, PRE-increments (the first
// sequence sent is 1, not 0), wraps at 0xFFFF (dossier §5.6) even though the
// wire header field itself is a full 32 bits (dossier §1.2).
func (c *UDPClient) nextSeq() uint32 {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.sequence = (c.sequence + 1) & 0xFFFF
	return c.sequence
}

// exchange encodes req, sends it via c.transceive, and decodes the response.
// Mirrors Python UdpNsdpClient._exchange's error ordering exactly: any
// transceive error (bind/send/recv failure -- including a receive timeout)
// propagates from c.transceive UNCHANGED; the recv-side timeout-to-"timed
// out" translation happens inside the transceiveFunc itself (realTransceive
// does this only for its actual recv step, matching Python's _exchange only
// special-casing the recvfrom TimeoutError and letting any other OSError
// from bind/sendto propagate raw). A decode failure becomes an error
// wrapping model.ErrNSDP and the decode cause ("malformed NSDP response
// from %s: %v").
//
// Deliberate improvement over the pinned Python reference's deadline
// handling: Python's sock.settimeout(2s) (dossier §5.5) bounds EVERY
// recvfrom call unconditionally, regardless of how the caller got there --
// there is no concept of a caller-supplied deadline overriding it. The
// original Go port instead applied c.Timeout ONLY when ctx had no deadline
// of its own, which meant a caller-supplied ctx with a large request-scoped
// deadline (e.g. a 30s HTTP-request-lifetime ctx passed down through several
// layers) could make a single NSDP exchange block up to THAT deadline
// instead of c.Timeout -- diverging from Python, which always caps it at
// ~2s. This is resolved with min-deadline semantics: the effective read
// deadline for this exchange is min(now+c.Timeout, ctx's own deadline, if
// any) -- so the client's own Timeout always bounds a single exchange no
// matter how generous the caller's ctx is, while a SHORTER caller deadline
// (or outright cancellation) still takes effect exactly as before, since
// context.WithDeadline derives cctx from ctx and therefore still closes
// cctx.Done() the moment ctx itself is cancelled. See
// docs/cross-language-divergences.md, "Slice 05", for the divergence this
// resolves (now CLOSER to Python than before, not further from it) --
// TestUDPClient_ExchangeUsesMinOfClientTimeoutAndCtxDeadline proves a long
// caller ctx deadline no longer defeats c.Timeout.
func (c *UDPClient) exchange(ctx context.Context, req Packet) (Packet, error) {
	payload, err := req.Encode()
	if err != nil {
		return Packet{}, err
	}

	timeout := c.Timeout
	if timeout <= 0 {
		timeout = DefaultTimeout
	}
	deadlineFromTimeout := time.Now().Add(timeout)
	effectiveDeadline := deadlineFromTimeout
	if ctxDeadline, ok := ctx.Deadline(); ok && ctxDeadline.Before(effectiveDeadline) {
		effectiveDeadline = ctxDeadline
	}
	cctx, cancel := context.WithDeadline(ctx, effectiveDeadline)
	defer cancel()

	fn := c.transceive
	if fn == nil {
		fn = realTransceive
	}
	data, err := fn(cctx, payload, c.Host, c.ServerPort, c.ClientPort, c.Interface)
	if err != nil {
		return Packet{}, err
	}

	resp, err := DecodePacket(data)
	if err != nil {
		return Packet{}, errNSDPCause(err, "malformed NSDP response from %s: %v", c.Host, err)
	}
	return resp, nil
}

// Read asks the switch for the given tags and returns its reply.
//
// No reply within the timeout, a malformed reply, or a reply that is not to a
// read gives an error wrapping [model.ErrNSDP]. Other socket errors are
// returned as they are. Read does not look at the result in the reply: pass it
// to [CheckResult] to find out whether the switch refused.
func (c *UDPClient) Read(ctx context.Context, tags []Tag) (*Packet, error) {
	req := BuildReadRequest(c.ClientMAC, zeroMAC, c.nextSeq(), tags)
	resp, err := c.exchange(ctx, req)
	if err != nil {
		return nil, err
	}
	if resp.Op != OpReadResponse {
		return nil, errNSDP("expected READ_RESPONSE from %s, got %s", c.Host, resp.Op)
	}
	return &resp, nil
}

// Write sends the entries as one write authenticated with password, and returns
// the reply. A refusal gives the error of [CheckResult]; other errors are as
// for [UDPClient.Read].
//
// It can make up to three exchanges, each with its own timeout: one to learn
// how to send the password, on the first write only, one to get a salt if the
// switch uses v2, and the write itself. A nil error means the switch accepted
// the write; Write does not read the values back.
func (c *UDPClient) Write(ctx context.Context, tlvs []TLVEntry, password string) (*Packet, error) {
	req, err := c.buildAuthWrite(ctx, tlvs, password)
	if err != nil {
		return nil, err
	}
	resp, err := c.exchange(ctx, req)
	if err != nil {
		return nil, err
	}
	if resp.Op != OpWriteResponse {
		return nil, errNSDP("expected WRITE_RESPONSE from %s, got %s", c.Host, resp.Op)
	}
	if err := CheckResult(resp); err != nil {
		return nil, err
	}
	return &resp, nil
}

// firstTLVValue returns the value of the first TLV in packet with tag, or nil
// if absent. Mirrors Python client.first_tlv_value.
func firstTLVValue(packet Packet, tag Tag) []byte {
	for _, t := range packet.TLVs {
		if t.Tag == tag {
			return t.Value
		}
	}
	return nil
}

// resolveScheme returns the write-auth scheme ("v1" or "v2"), detecting it via
// an AUTH_V2_ENCPASS read the FIRST time when configured "auto" and caching the
// result so at most one ENCPASS read ever happens. A forced "v1"/"v2" skips the
// read. Mirrors Python nsdp_udp.py's _resolve_scheme. The read runs without the
// lock held (it does I/O); the cache write is serialized under mu.
func (c *UDPClient) resolveScheme(ctx context.Context) (string, error) {
	c.mu.Lock()
	if c.resolvedScheme != "" {
		s := c.resolvedScheme
		c.mu.Unlock()
		return s, nil
	}
	forced := c.authScheme
	c.mu.Unlock()

	if forced == "v1" || forced == "v2" {
		c.mu.Lock()
		c.resolvedScheme = forced
		c.mu.Unlock()
		return forced, nil
	}

	resp, err := c.Read(ctx, []Tag{TagAuthV2Encpass})
	if err != nil {
		return "", err
	}
	scheme := "v1"
	if EncpassIsV2(firstTLVValue(*resp, TagAuthV2Encpass)) {
		scheme = "v2"
	}
	c.mu.Lock()
	c.resolvedScheme = scheme
	c.mu.Unlock()
	return scheme, nil
}

// buildAuthWrite builds the authenticated WRITE_REQUEST for the resolved
// scheme, mirroring Python nsdp_udp.py's _build_auth_write. For v2 it reads a
// FRESH AUTH_V2_SALT (the switch rotates it every read), folds the token
// against the salt and the switch's own MAC (the salt response's ServerMAC),
// and builds the token-FIRST v2 write; for v1 it prepends the XOR password TLV.
func (c *UDPClient) buildAuthWrite(ctx context.Context, tlvs []TLVEntry, password string) (Packet, error) {
	scheme, err := c.resolveScheme(ctx)
	if err != nil {
		return Packet{}, err
	}
	if scheme == "v2" {
		saltResp, err := c.Read(ctx, []Tag{TagAuthV2Salt})
		if err != nil {
			return Packet{}, err
		}
		// nil (not just empty) distinguishes an ABSENT AUTH_V2_SALT TLV from
		// one present with a zero-length value: firstTLVValue returns nil
		// only when no TLV with this tag appears in the response at all
		// (DecodeTLV always allocates a non-nil, possibly-empty Value for a
		// TLV that IS present). Mirrors the pin's `salt is None` check
		// exactly (nsdp_udp.py:135-141, transport/sync/nsdp_udp.py, pin
		// b26eb1f) -- including naming the host in the error, which Python's
		// f-string does via self.host.
		salt := firstTLVValue(*saltResp, TagAuthV2Salt)
		if salt == nil {
			return Packet{}, errNSDP("%s advertised v2 auth but returned no AUTH_V2_SALT (0x0017)", c.Host)
		}
		token, err := AuthV2Password(password, saltResp.ServerMAC, salt)
		if err != nil {
			return Packet{}, err
		}
		return BuildWriteRequestV2(c.ClientMAC, zeroMAC, c.nextSeq(), token, tlvs), nil
	}
	return BuildWriteRequest(c.ClientMAC, zeroMAC, c.nextSeq(), password, tlvs)
}

// Compile-time interface satisfaction checks.
var (
	_ Client      = (*UDPClient)(nil)
	_ WriteClient = (*UDPClient)(nil)
)

// realTransceive is the production transceiveFunc: one real UDP socket per
// call (mirroring Python's per-call socket lifecycle), ctx-aware via
// net.Dialer (dial itself derives its deadline from ctx, set up by exchange
// as min(now+c.Timeout, the caller's own ctx deadline, if any) -- see
// exchange's doc comment).
//
// Socket options (dossier §5.3/§5.4) are applied via the platform-specific
// controlFunc: SO_REUSEADDR for a fixed port except on Windows, and -- on
// linux only, via a build-tagged file -- best-effort SO_BINDTODEVICE to iface, suppressing
// any error (needs CAP_NET_RAW/root; an unprivileged caller must still
// attempt the query rather than crash).
//
// The ctx deadline is applied ONLY as a read deadline (conn.SetReadDeadline,
// not conn.SetDeadline), so it bounds the recv step alone -- matching
// Python's _exchange, which only special-cases the recvfrom TimeoutError and
// lets any dial/sendto failure propagate raw (dossier §5.10). Dial and write
// failures here likewise return the raw error unchanged; only a recv-side
// net.Error with Timeout()==true is translated into an error wrapping
// model.ErrNSDP (via errNSDPCause, preserving the original net.Error as the
// cause) with the "NSDP request to %s timed out" message.
func realTransceive(ctx context.Context, payload []byte, host string, serverPort, clientPort int, iface string) ([]byte, error) {
	dialer := &net.Dialer{
		LocalAddr: &net.UDPAddr{Port: clientPort},
		Control:   controlFunc(iface, clientPort == 0),
	}

	conn, err := dialer.DialContext(ctx, "udp4", net.JoinHostPort(host, strconv.Itoa(serverPort)))
	if err != nil {
		return nil, err
	}
	defer func() { _ = conn.Close() }()

	if _, err := conn.Write(payload); err != nil {
		return nil, err
	}

	if dl, ok := ctx.Deadline(); ok {
		if err := conn.SetReadDeadline(dl); err != nil {
			return nil, err
		}
	}

	// A blocked Read does not watch ctx, so cancelling ctx ends it by moving
	// its deadline into the past. Registered after the deadline above is set,
	// so that one cannot overwrite it.
	stop := context.AfterFunc(ctx, func() { _ = conn.SetReadDeadline(time.Unix(1, 0)) })
	defer stop()

	buf := make([]byte, recvBufferSize)
	n, err := conn.Read(buf)
	if err != nil {
		if ctxErr := ctx.Err(); errors.Is(ctxErr, context.Canceled) {
			return nil, errNSDPCause(ctxErr, "NSDP request to %s cancelled before the switch answered", host)
		}
		var netErr net.Error
		if errors.As(err, &netErr) && netErr.Timeout() {
			return nil, errNSDPCause(err, "NSDP request to %s timed out", host)
		}
		return nil, err
	}
	return buf[:n], nil
}
