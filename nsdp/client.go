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
// here (UDPClient). How it matches replies (match.go) and takes turns (turns.go)
// follows Python main d4e885d instead.

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"strings"
	"sync"
	"sync/atomic"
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

	// recvBufferSize holds any UDP datagram whole.
	recvBufferSize = 65535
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
// a wrapped cause reachable in the error chain (the real net.Error behind a
// receive timeout, or the end of the context) --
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
//   - Error 7, or error 13 on another tag, means a wrong password. Error 13 can
//     also mean that another program wrote to the switch at the same moment.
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
	if code == ErrorAuthRejected {
		return errNSDP("NSDP write rejected: bad password (error 0x%02x) at %s, or another program wrote to this switch "+
			"at the same moment, which makes a write's one-time salt stale. The write was not repeated", code, blamed)
	}
	if code == ErrorDenied {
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

// UDPClient is a [WriteClient] for one switch, over UDP and IPv4. Make it with
// [NewUDPClient]; the zero value does not work. Set its fields through options,
// not after the first call.
//
// Each request uses its own socket and is sent once; a lost packet is not sent
// again. Requests go only to Host, never to a broadcast address. Only the reply
// to that request is accepted: one from the switch's address, to a read or a
// write as asked, with the same sequence number.
//
// Several goroutines may use one client, or several. All requests of the program
// from the same ClientPort take turns, also those to different switches, so a
// switch that does not answer holds the others up for its Timeout. These times add
// up: ten silent switches hold up a request behind them in line for 20 s. A context
// that starts when the request joins the line has to allow for that, or give up on
// it before it was sent; the error then says so.
//
// If another program has the port, a request waits up to 10 s for it and then
// fails without having been sent. Requests in line wait these 10 s together, not
// one after the other. The time in which this program had the port does not count.
//
// Waiting for a turn, for the port and for a reply all end at once when the
// context does. The error then also wraps the context's own, such as
// [context.DeadlineExceeded].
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
	// Timeout is how long to wait for each reply, from the moment the request is
	// sent. A context with an earlier deadline shortens it. 0 or less means
	// [DefaultTimeout].
	Timeout time.Duration

	mu sync.Mutex
	// authScheme is the configured write-auth scheme: "auto" (detect via
	// AUTH_V2_ENCPASS on the first write), "v1", or "v2". Default "auto".
	// resolvedScheme caches the outcome ("v1"/"v2") after the first resolve
	// so the ENCPASS read happens at most once. Both guarded by mu.
	authScheme     string
	resolvedScheme string

	answered     atomic.Bool   // whether the switch has answered this client
	settingPlace string        // see [WithSettingPlace]
	portWait     time.Duration // the constant, but for tests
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

// WithSettingPlace sets where in the switch's web UI its setting for NSDP is, for the error
// when nothing at all comes back and the switch has not answered this client before; see
// [SettingPlace].
func WithSettingPlace(place string) Option { return func(c *UDPClient) { c.settingPlace = place } }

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
		portWait:   portWait,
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

// timeout is how long to wait for one reply.
func (c *UDPClient) timeout() time.Duration {
	if c.Timeout <= 0 {
		return DefaultTimeout
	}
	return c.Timeout
}

// resolve looks up the switch's address, before anything is held, so that a slow
// name server does not keep others off the port.
func (c *UDPClient) resolve(ctx context.Context) (netip.AddrPort, error) {
	if c.ServerPort < 1 || c.ServerPort > 0xFFFF {
		return netip.AddrPort{}, errNSDP("server port %d for %s is not between 1 and 65535", c.ServerPort, c.Host)
	}
	if ip, err := netip.ParseAddr(c.Host); err == nil && ip.Is6() && !ip.Is4In6() {
		return netip.AddrPort{}, errNSDP("%s is an IPv6 address, and NSDP works over IPv4 only", c.Host)
	}
	ctx, cancel := context.WithTimeout(ctx, c.timeout())
	defer cancel()
	addrs, err := net.DefaultResolver.LookupNetIP(ctx, "ip4", c.Host)
	if err != nil {
		return netip.AddrPort{}, err
	}
	return netip.AddrPortFrom(addrs[0].Unmap(), uint16(c.ServerPort)), nil
}

// what names a request in an error.
func (c *UDPClient) what(op Op) string { return fmt.Sprintf("an NSDP %s to %s", op, c.Host) }

// exchange sends req in a turn of its own and returns the answer.
func (c *UDPClient) exchange(ctx context.Context, req Packet) (*Packet, error) {
	address, err := c.resolve(ctx)
	if err != nil {
		return nil, err
	}
	p, err := c.takePort(ctx, time.Now(), c.what(req.Op))
	if err != nil {
		return nil, err
	}
	defer p.turn.end()
	return c.ask(ctx, p, req, address)
}

// ask sends req once from a new socket and returns the answer. The caller has the
// turn at p.
//
// It waits until c.Timeout after sending or until ctx's deadline, whichever comes
// first, so a caller's generous deadline does not extend the wait, and neither do
// datagrams that are not the answer.
func (c *UDPClient) ask(ctx context.Context, p *port, req Packet, address netip.AddrPort) (*Packet, error) {
	payload, err := req.Encode()
	if err != nil {
		return nil, err
	}
	conn, err := c.listen(ctx, p, c.what(req.Op))
	if err != nil {
		return nil, err
	}
	defer func() { _ = conn.Close(); p.closed = time.Now() }()

	deadline := time.Now().Add(c.timeout())
	d, ok := ctx.Deadline()
	ctxFirst := ok && d.Before(deadline)
	if ctxFirst {
		deadline = d
	}
	if err := conn.SetDeadline(deadline); err != nil {
		return nil, err
	}
	// The socket can notice ctx's deadline before ctx does.
	ctxErr := func() error {
		if ctx.Err() == nil && ctxFirst && !time.Now().Before(d) {
			return context.DeadlineExceeded
		}
		return ctx.Err()
	}
	// A blocked socket does not watch ctx, so cancelling ctx ends it by moving
	// its deadline into the past. Registered after the deadline above is set,
	// so that one cannot overwrite it.
	stop := context.AfterFunc(ctx, func() { _ = conn.SetDeadline(time.Unix(1, 0)) })
	defer stop()

	if err := ctx.Err(); err != nil {
		return nil, errNSDPCause(err, "nothing was sent for %s", c.what(req.Op))
	}
	// Not a connected socket: that would drop a reply from another port of the
	// switch, and hide what else arrived. See match.go.
	if _, err := conn.WriteToUDPAddrPort(payload, address); err != nil {
		if ended := ctxErr(); ended != nil {
			return nil, errNSDPCause(ended, "nothing was sent for %s", c.what(req.Op))
		}
		return nil, err
	}
	m := matcher{request: req, address: address.Addr()}
	buf := make([]byte, recvBufferSize)
	for {
		n, sender, err := conn.ReadFromUDPAddrPort(buf)
		if err != nil {
			ended := ctxErr()
			if errors.Is(ended, context.Canceled) {
				return nil, errNSDPCause(ended, "NSDP request to %s cancelled before the switch answered%s", c.Host, m.unanswered())
			}
			var netErr net.Error
			if errors.As(err, &netErr) && netErr.Timeout() {
				hint := ""
				if m.ignored == 0 && !c.answered.Load() { // else NSDP is on, and it can be reached
					hint = ". NSDP usually works only from the switch's own network, not through a router or VPN"
					if c.settingPlace != "" {
						hint += ". It may also be turned off on the switch: look in its web UI under " + c.settingPlace
					}
				}
				if ended != nil {
					err = ended
				}
				return nil, errNSDPCause(err, "NSDP request to %s timed out%s%s", c.Host, m.unanswered(), hint)
			}
			return nil, err
		}
		if reply, ok := m.match(buf[:n], sender.Addr().Unmap()); ok {
			c.answered.Store(true)
			return reply, nil
		}
	}
}

// Read asks the switch for the given tags and returns its reply.
//
// Datagrams that do not answer the request are ignored. If the answer does not
// come within the timeout, the error wraps [model.ErrNSDP] and says what came
// instead. Waiting in vain for a turn or for the port also gives an error
// wrapping [model.ErrNSDP]. Other socket errors are returned as they are. Read
// does not look at the result in the reply: pass it to [CheckResult] to find out
// whether the switch refused.
func (c *UDPClient) Read(ctx context.Context, tags []Tag) (*Packet, error) {
	return c.exchange(ctx, BuildReadRequest(c.ClientMAC, zeroMAC, nextSequence(), tags))
}

// Write sends the entries as one write authenticated with password, and returns
// the reply. A refusal gives the error of [CheckResult]; other errors are as
// for [UDPClient.Read]. The write is never sent again. If it was sent and no
// answer came, the error says that whether it took effect is unknown.
//
// It can make up to three exchanges, each with its own timeout: one to learn
// how to send the password, on the first write only, one to get a salt if the
// switch uses v2, and the write itself. The last two are done in one turn, which
// no other v2 write of this program to that switch can come between. A nil error
// means the switch accepted the write; Write does not read the values back.
func (c *UDPClient) Write(ctx context.Context, tlvs []TLVEntry, password string) (*Packet, error) {
	scheme, err := c.resolveScheme(ctx)
	if err != nil {
		return nil, err
	}
	var resp *Packet
	if scheme == "v2" {
		resp, err = c.writeV2(ctx, tlvs, password)
	} else {
		var req Packet
		if req, err = BuildWriteRequest(c.ClientMAC, zeroMAC, nextSequence(), password, tlvs); err != nil {
			return nil, err
		}
		resp, err = c.exchange(ctx, req)
	}
	if err != nil {
		return nil, err
	}
	if err := CheckResult(*resp); err != nil {
		return nil, err
	}
	return resp, nil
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

// writeV2 sends one v2 write. It reads a fresh AUTH_V2_SALT (the switch rotates it
// every read), folds the token against the salt and the switch's own MAC (the salt
// response's ServerMAC), and leads the write with that token.
func (c *UDPClient) writeV2(ctx context.Context, tlvs []TLVEntry, password string) (*Packet, error) {
	address, err := c.resolve(ctx)
	if err != nil {
		return nil, err
	}
	// The switch first, then the port: see turns.go.
	joined, what := time.Now(), c.what(OpWriteRequest)
	write := v2WriteTurn(address)
	if err := write.take(ctx, what); err != nil {
		return nil, err
	}
	defer write.end()
	p, err := c.takePort(ctx, joined, what)
	if err != nil {
		return nil, err
	}
	defer p.turn.end()

	saltResp, err := c.ask(ctx, p, BuildReadRequest(c.ClientMAC, zeroMAC, nextSequence(), []Tag{TagAuthV2Salt}), address)
	if err != nil {
		return nil, err
	}
	// nil (not just empty) distinguishes an ABSENT AUTH_V2_SALT TLV from one
	// present with a zero-length value: DecodeTLV always allocates a Value.
	salt := firstTLVValue(*saltResp, TagAuthV2Salt)
	if salt == nil {
		return nil, errNSDP("%s advertised v2 auth but returned no AUTH_V2_SALT (0x0017)", c.Host)
	}
	token, err := AuthV2Password(password, saltResp.ServerMAC, salt)
	if err != nil {
		return nil, err
	}
	return c.ask(ctx, p, BuildWriteRequestV2(c.ClientMAC, zeroMAC, nextSequence(), token, tlvs), address)
}

// Compile-time interface satisfaction checks.
var (
	_ Client      = (*UDPClient)(nil)
	_ WriteClient = (*UDPClient)(nil)
)
