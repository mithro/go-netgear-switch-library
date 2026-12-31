package snmp

// GoSNMPClient is the real WriteClient transport, backed by
// github.com/gosnmp/gosnmp (SNMP v2c over UDP). It normalizes gosnmp's
// decoded varbinds into the package's Row contract per D-SNMP dossier §5.2
// (the pysnmp transport's semantic-delta contract, which this Go transport
// reproduces byte-for-byte since Go has only one live transport).
//
// ctx handling: each call sets gosnmp.GoSNMP.Context to the caller's ctx
// before connecting. gosnmp honours it two ways (see its marshal.go
// sendOneRequest): it checks ctx.Err() before every request/retry attempt,
// and it computes each request's socket read deadline as the earlier of
// the client's configured Timeout and ctx's Deadline(). So an already-done
// ctx (Err() != nil, e.g. already cancelled) aborts before any I/O; a ctx
// with a Deadline shorter than the client Timeout is honoured as the
// effective per-attempt deadline. A ctx cancelled via CancelFunc with NO
// Deadline is only observed between attempts (at the top of the retry
// loop) -- it cannot interrupt an already in-flight blocking socket Read,
// since gosnmp arms the deadline once per attempt rather than watching
// ctx.Done() concurrently. Callers that need mid-read cancellation should
// use context.WithTimeout/WithDeadline rather than a bare cancel.
//
// Connections are not pooled: every Get/Walk/Set/SetMany opens a fresh
// UDP "connection" (just a bound local socket; UDP has no handshake) and
// closes it before returning, mirroring the pysnmp transport's per-call
// SnmpEngine that is always torn down in a finally block.

import (
	"context"
	"fmt"
	"math"
	"net"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/gosnmp/gosnmp"

	"github.com/mithro/go-netgear-switch-library/internal/hostport"
	"github.com/mithro/go-netgear-switch-library/model"
)

const (
	defaultPort    = 161
	defaultTimeout = 10 * time.Second
	defaultRetries = 1

	// bulkMaxRepetitions is the GETBULK max-repetitions used by Walk,
	// matching the pysnmp transport's bulk_walk_cmd(..., 0, 25, ...) (D-SNMP
	// §5.2): non-repeaters 0 (fixed; Walk always asks for one OID), 25
	// max-repetitions.
	bulkMaxRepetitions = 25
)

// GoSNMPClient is a [WriteClient] for one switch, speaking SNMP v2c over UDP.
// Make it with [NewGoSNMPClient].
//
// Each call opens its own socket and closes it before returning, so there is no
// Close method and the client may be used from several goroutines.
//
// A context deadline shortens the wait for each reply. Cancelling a context
// that has no deadline is noticed only between attempts, so a call in progress
// can still wait for the current timeout; use context.WithTimeout to bound a
// call.
type GoSNMPClient struct {
	hostErr   error // the host cannot be used; every call reports it
	host      string
	port      uint16
	community string
	timeout   time.Duration
	retries   int
}

// String does not show the community.
func (c GoSNMPClient) String() string { return "snmp.GoSNMPClient" }

// GoString is String.
func (c GoSNMPClient) GoString() string { return c.String() }

// ClientOption configures a [GoSNMPClient] in [NewGoSNMPClient].
type ClientOption func(*GoSNMPClient)

// WithTimeout sets how long to wait for the reply to each request. The default
// is 10 s. A walk makes many requests, so it can take longer than this in
// total.
func WithTimeout(d time.Duration) ClientOption {
	return func(c *GoSNMPClient) { c.timeout = d }
}

// WithRetries sets how many times an unanswered request is sent again. The
// default is 1.
func WithRetries(n int) ClientOption {
	return func(c *GoSNMPClient) { c.retries = n }
}

// NewGoSNMPClient returns a client for host, given as a name or address with an
// optional port ("192.0.2.10:1161", "[2001:db8::1]:1161"). The port defaults to 161.
// Nothing is sent, so a wrong host or community shows up only in the first call. If host
// contains "@" or its port is not a number from 1 to 65535, every call returns an error
// wrapping [model.ErrConfig].
func NewGoSNMPClient(host, community string, opts ...ClientOption) *GoSNMPClient {
	h, port, err := splitHostPort(host)
	if bad := model.CheckHost(host); bad != nil {
		err = bad
	}
	c := &GoSNMPClient{
		hostErr:   err,
		host:      h,
		port:      port,
		community: community,
		timeout:   defaultTimeout,
		retries:   defaultRetries,
	}
	for _, opt := range opts {
		opt(c)
	}
	return c
}

// splitHostPort splits "host:port". Without a port it is that of SNMP.
func splitHostPort(host string) (string, uint16, error) {
	name, port, err := hostport.Split(host)
	if err != nil || port == "" {
		return name, defaultPort, err
	}
	n, err := strconv.ParseUint(port, 10, 16)
	return name, uint16(n), err
}

// target renders host:port for error messages.
func (c *GoSNMPClient) target() string {
	return net.JoinHostPort(c.host, strconv.Itoa(int(c.port)))
}

// session builds a fresh, unconnected gosnmp handle for one call. See the
// package-level ctx doc comment above for how ctx.Context is honoured.
func (c *GoSNMPClient) session(ctx context.Context) *gosnmp.GoSNMP {
	return &gosnmp.GoSNMP{
		Target:    c.host,
		Port:      c.port,
		Community: c.community,
		Version:   gosnmp.Version2c,
		Timeout:   c.timeout,
		Retries:   c.retries,
		Context:   ctx,
	}
}

// Get fetches the given instance OIDs in one request, one Row for each in the
// order of the reply. With no OIDs it returns nil and sends nothing.
//
// It returns an error wrapping [model.ErrSNMP] if the switch does not answer,
// if it reports an error, or if it has no value for one of the OIDs.
func (c *GoSNMPClient) Get(ctx context.Context, oids []string) ([]Row, error) {
	if len(oids) == 0 {
		return nil, nil
	}

	if c.hostErr != nil {
		return nil, c.hostErr
	}
	g := c.session(ctx)
	if err := g.Connect(); err != nil {
		return nil, fmt.Errorf("connect to %s for GET %v: %w: %w", c.target(), oids, err, model.ErrSNMP)
	}
	defer func() { _ = g.Close() }()

	pkt, err := g.Get(oids)
	if err != nil {
		return nil, fmt.Errorf("GET %v on %s: %w: %w", oids, c.target(), err, model.ErrSNMP)
	}
	if pkt.Error != gosnmp.NoError {
		return nil, errSNMP("GET %v on %s: agent returned error-status %s at varbind index %d",
			oids, c.target(), pkt.Error, pkt.ErrorIndex)
	}

	rows := make([]Row, 0, len(pkt.Variables))
	for _, pdu := range pkt.Variables {
		row, err := normalizeVarbind(pdu)
		if err != nil {
			return nil, err
		}
		if AbsentTypes[row.SnmpType] {
			return nil, errSNMP("absent OID in GET response: %s", row.OID)
		}
		rows = append(rows, row)
	}
	return rows, nil
}

// Walk returns every row below baseOID, asking for 25 rows per request. A
// subtree the agent does not have gives no rows and no error.
//
// If a request fails or the agent reports an error part way, Walk returns an
// error wrapping [model.ErrSNMP] and no rows, so a short result is never passed
// off as a complete one. An agent whose OIDs do not increase is also an error,
// since following it could loop for ever.
func (c *GoSNMPClient) Walk(ctx context.Context, baseOID string) ([]Row, error) {
	return c.WalkBulk(ctx, baseOID, bulkMaxRepetitions)
}

// WalkBulk is Walk with a chosen number of rows per request. More rows are
// faster, but some agents answer a large request with rows missing and no
// error: a GS728TPP did so for its PoE table. Use it only where the result can
// be checked for completeness.
func (c *GoSNMPClient) WalkBulk(ctx context.Context, baseOID string, maxRepetitions uint32) ([]Row, error) {
	if c.hostErr != nil {
		return nil, c.hostErr
	}
	g := c.session(ctx)
	if err := g.Connect(); err != nil {
		return nil, fmt.Errorf("connect to %s for WALK %s: %w: %w", c.target(), baseOID, err, model.ErrSNMP)
	}
	defer func() { _ = g.Close() }()

	root := strings.TrimLeft(baseOID, ".")
	prefix := root + "."
	oid := baseOID

	position, ok := walkOIDInts(oid)
	if !ok {
		return nil, errOID(oid, "malformed base OID for WALK")
	}

	var rows []Row
	for {
		pkt, err := g.GetBulk([]string{oid}, 0, maxRepetitions)
		if err != nil {
			return nil, fmt.Errorf("WALK %s on %s: %w: %w", baseOID, c.target(), err, model.ErrSNMP)
		}
		if pkt.Error != gosnmp.NoError {
			err := errSNMP("WALK %s on %s: agent returned error-status %s at varbind index %d",
				baseOID, c.target(), pkt.Error, pkt.ErrorIndex)
			switch pkt.Error {
			case gosnmp.NoSuchName, gosnmp.NoAccess, gosnmp.AuthorizationError:
				err = refusedError{err}
			}
			return nil, err
		}
		if len(pkt.Variables) == 0 {
			break
		}

		stop := false
		for _, pdu := range pkt.Variables {
			if pdu.Type == gosnmp.EndOfMibView || pdu.Type == gosnmp.NoSuchObject || pdu.Type == gosnmp.NoSuchInstance {
				stop = true
				break
			}
			name := strings.TrimLeft(pdu.Name, ".")
			if !strings.HasPrefix(name, prefix) {
				stop = true
				break
			}
			next, ok := walkOIDInts(name)
			if !ok {
				return nil, errOID(name, "malformed OID in WALK response")
			}
			if slices.Compare(next, position) <= 0 {
				return nil, errOID(name, "OID not increasing")
			}
			position = next
			row, err := normalizeVarbind(pdu)
			if err != nil {
				return nil, err
			}
			rows = append(rows, row)
		}
		if stop {
			break
		}
		oid = pkt.Variables[len(pkt.Variables)-1].Name
	}
	return rows, nil
}

// WalkNext calls each for every row below baseOID, in order, with a GETNEXT for each row.
// It is slow and asks little of the agent. If each returns an error, the walk ends with
// it. The other errors are those of [GoSNMPClient.Walk], but rows may have come before one.
func (c *GoSNMPClient) WalkNext(ctx context.Context, baseOID string, each func(Row) error) error {
	if c.hostErr != nil {
		return c.hostErr
	}
	position, ok := walkOIDInts(baseOID)
	if !ok {
		return errOID(baseOID, "malformed base OID for WALK")
	}
	g := c.session(ctx)
	if err := g.Connect(); err != nil {
		return fmt.Errorf("connect to %s for WALK %s: %w: %w", c.target(), baseOID, err, model.ErrSNMP)
	}
	defer func() { _ = g.Close() }()
	prefix := strings.TrimLeft(baseOID, ".") + "."
	for oid := baseOID; ; {
		pkt, err := g.GetNext([]string{oid})
		if err != nil {
			return fmt.Errorf("WALK %s on %s: %w: %w", baseOID, c.target(), err, model.ErrSNMP)
		}
		if pkt.Error == gosnmp.NoSuchName {
			return nil // the end, as SNMP v1 says it
		}
		if pkt.Error != gosnmp.NoError || len(pkt.Variables) != 1 {
			return errSNMP("WALK %s on %s: agent answered with error-status %s and %d values", baseOID, c.target(), pkt.Error, len(pkt.Variables))
		}
		pdu := pkt.Variables[0]
		name := strings.TrimLeft(pdu.Name, ".")
		if pdu.Type == gosnmp.EndOfMibView || pdu.Type == gosnmp.NoSuchObject || pdu.Type == gosnmp.NoSuchInstance || !strings.HasPrefix(name, prefix) {
			return nil
		}
		next, ok := walkOIDInts(name)
		if !ok {
			return errOID(name, "malformed OID in WALK response")
		}
		if slices.Compare(next, position) <= 0 {
			return errOID(name, "OID not increasing")
		}
		row, err := normalizeVarbind(pdu)
		if err != nil {
			return err
		}
		if err := each(row); err != nil {
			return err
		}
		oid, position = name, next
	}
}

// walkOIDInts parses a dotted-decimal OID string (with or without a
// leading dot) into its component ints, for Walk's numeric
// OID-monotonicity comparison (slices.Compare requires a same-shaped
// numeric key, never a lexicographic string compare of the OID text --
// e.g. ".8.2" must sort before ".8.10"). Returns ok=false for anything
// that isn't purely numeric dotted components.
func walkOIDInts(oid string) ([]int, bool) {
	oid = strings.TrimLeft(oid, ".")
	if oid == "" {
		return nil, false
	}
	parts := strings.Split(oid, ".")
	out := make([]int, len(parts))
	for i, p := range parts {
		n, err := strconv.Atoi(p)
		if err != nil {
			return nil, false
		}
		out[i] = n
	}
	return out, true
}

// Set writes one value. See [GoSNMPClient.SetMany].
func (c *GoSNMPClient) Set(ctx context.Context, vb SetVarbind) error {
	return c.SetMany(ctx, []SetVarbind{vb})
}

// SetMany writes all the values in one SET request, which the agent applies
// completely or not at all. With no values it does nothing.
//
// It returns an error wrapping [model.ErrSNMP] if a value does not suit its
// type letter, if the switch does not answer, or if the agent refuses. A
// refusal names the OID the agent blamed. A nil error means the agent accepted
// the request; SetMany does not read the value back.
//
// A request without an answer is sent again, by default once, if ctx leaves time for
// it; see [WithRetries]. So the switch may get it more than once. If no answer comes,
// or one is refused after it was sent again, it is not known whether the values were set.
func (c *GoSNMPClient) SetMany(ctx context.Context, vbs []SetVarbind) error {
	return c.setMany(ctx, vbs, c.retries)
}

// SetOnce is Set, but a request without an answer is not sent again. It is for a change
// that must not be made twice, such as one that interrupts a link.
func (c *GoSNMPClient) SetOnce(ctx context.Context, vb SetVarbind) error {
	return c.setMany(ctx, []SetVarbind{vb}, 0)
}

func (c *GoSNMPClient) setMany(ctx context.Context, vbs []SetVarbind, retries int) error {
	if len(vbs) == 0 {
		return nil
	}

	pdus := make([]gosnmp.SnmpPDU, len(vbs))
	for i, vb := range vbs {
		pdu, err := toSetPDU(vb)
		if err != nil {
			return err
		}
		pdus[i] = pdu
	}

	if c.hostErr != nil {
		return c.hostErr
	}
	g := c.session(ctx)
	g.Retries = retries
	again := false
	g.OnRetry = func(*gosnmp.GoSNMP) { again = true }
	if err := g.Connect(); err != nil {
		return fmt.Errorf("connect to %s for SET %v: %w: %w", c.target(), oidsOf(vbs), err, model.ErrSNMP)
	}
	defer func() { _ = g.Close() }()

	pkt, err := g.Set(pdus)
	if err != nil {
		return fmt.Errorf("SET %v on %s: no usable answer, so it is not known whether the switch applied it: %w: %w",
			oidsOf(vbs), c.target(), err, model.ErrSNMP)
	}
	if pkt.Error != gosnmp.NoError {
		failingOID := "?"
		if idx := int(pkt.ErrorIndex); idx >= 1 && idx <= len(vbs) {
			failingOID = vbs[idx-1].OID
		}
		refused := errSNMP("SET %v on %s: agent rejected %s with error-status %s",
			oidsOf(vbs), c.target(), failingOID, pkt.Error)
		// This may be the answer to either: a late one to the first, or one to the second that
		// the first is the reason for, as a row that it removed cannot be removed again.
		if again {
			return fmt.Errorf("%w; the request was sent more than once, since no answer came in time; one was refused, and it is not known whether the switch applied another", refused)
		}
		return refusedError{refused}
	}
	return nil
}

// oidsOf collects the OIDs of vbs, for error messages.
func oidsOf(vbs []SetVarbind) []string {
	out := make([]string, len(vbs))
	for i, vb := range vbs {
		out[i] = vb.OID
	}
	return out
}

// toSetPDU maps a SetVarbind to the gosnmp wire type/value its
// TypeLetter selects. NewSetVarbind already validates TypeLetter is one
// of i/u/s/x/a/o, so the default case below is unreachable via that
// constructor; it stays as defense against a SetVarbind built without it.
func toSetPDU(vb SetVarbind) (gosnmp.SnmpPDU, error) {
	switch vb.TypeLetter {
	case "i":
		v, ok := setIntValue(vb.Value)
		if !ok {
			return gosnmp.SnmpPDU{}, errOID(vb.OID, "non-integer value %v for SET type 'i'", vb.Value)
		}
		if v < math.MinInt32 || v > math.MaxInt32 {
			return gosnmp.SnmpPDU{}, errOID(vb.OID, "value %v does not fit the 32 bits of SET type 'i'", vb.Value)
		}
		return gosnmp.SnmpPDU{Name: vb.OID, Type: gosnmp.Integer, Value: int(v)}, nil
	case "u":
		v, ok := setIntValue(vb.Value)
		if !ok {
			return gosnmp.SnmpPDU{}, errOID(vb.OID, "non-integer value %v for SET type 'u'", vb.Value)
		}
		if v < 0 || v > math.MaxUint32 {
			return gosnmp.SnmpPDU{}, errOID(vb.OID, "value %v does not fit the 32 bits of SET type 'u'", vb.Value)
		}
		return gosnmp.SnmpPDU{Name: vb.OID, Type: gosnmp.Gauge32, Value: uint32(v)}, nil
	case "a":
		s, ok := vb.Value.(string)
		if !ok {
			return gosnmp.SnmpPDU{}, errOID(vb.OID, "non-string value %v for SET type 'a'", vb.Value)
		}
		// gosnmp sends the last four bytes of an IPv6 address, and answers
		// text that is not an address with a recovered panic.
		if ip, err := netip.ParseAddr(s); err != nil || !ip.Is4() {
			return gosnmp.SnmpPDU{}, errOID(vb.OID, "%q is not an IPv4 address", s)
		}
		return gosnmp.SnmpPDU{Name: vb.OID, Type: gosnmp.IPAddress, Value: s}, nil
	case "o":
		s, ok := vb.Value.(string)
		if !ok || !numericOID.MatchString(s) {
			return gosnmp.SnmpPDU{}, errOID(vb.OID, "%v is not a numeric OID for SET type 'o'", vb.Value)
		}
		return gosnmp.SnmpPDU{Name: vb.OID, Type: gosnmp.ObjectIdentifier, Value: s}, nil
	case "s", "x":
		b, ok := toOctetBytes(vb.Value)
		if !ok {
			return gosnmp.SnmpPDU{}, errOID(vb.OID, "unsupported value type %T for SET type %q", vb.Value, vb.TypeLetter)
		}
		return gosnmp.SnmpPDU{Name: vb.OID, Type: gosnmp.OctetString, Value: b}, nil
	default:
		return gosnmp.SnmpPDU{}, errOID(vb.OID, "unsupported SET type letter %q", vb.TypeLetter)
	}
}

var numericOID = regexp.MustCompile(`^[0-2](\.[0-9]+)+$`)

// toOctetBytes converts a SET varbind value to the raw bytes an
// OctetString PDU carries: a []byte value passes through; a string value
// is converted via []byte(s) (latin-1/raw, not UTF-8 re-encoding, mirroring
// the pysnmp transport's `str(value).encode("latin-1")`... for the ASCII
// subrange the two encodings agree, which covers every value this
// package's write call sites ever construct).
func toOctetBytes(v any) ([]byte, bool) {
	switch val := v.(type) {
	case []byte:
		return val, true
	case string:
		return []byte(val), true
	default:
		return nil, false
	}
}

// setIntValue is pduIntValue for a value about to be sent. It refuses an
// unsigned value above the int64 range, which pduIntValue wraps to a negative.
func setIntValue(v any) (int64, bool) {
	switch n := v.(type) {
	case uint:
		if uint64(n) > math.MaxInt64 {
			return 0, false
		}
	case uint64:
		if n > math.MaxInt64 {
			return 0, false
		}
	}
	return pduIntValue(v)
}

// pduIntValue widens any of gosnmp's integer-family Go types (as produced
// by its Integer/Gauge32/Counter32/Counter64/TimeTicks/Uinteger32 decoders,
// and accepted by its Integer/Gauge32 SET encoders) to int64.
func pduIntValue(v any) (int64, bool) {
	switch n := v.(type) {
	case int:
		return int64(n), true
	case int8:
		return int64(n), true
	case int16:
		return int64(n), true
	case int32:
		return int64(n), true
	case int64:
		return n, true
	case uint:
		return int64(n), true
	case uint8:
		return int64(n), true
	case uint16:
		return int64(n), true
	case uint32:
		return int64(n), true
	case uint64:
		return int64(n), true //nolint:gosec // SNMP counters/gauges never approach 2^63 in practice; matches Python's unbounded-int parity contract
	default:
		return 0, false
	}
}

// isPrintableOctets is the printability heuristic (D-SNMP §5.2
// `_octet_value`): empty, or every byte in the printable-ASCII range
// 0x20-0x7E.
func isPrintableOctets(b []byte) bool {
	for _, c := range b {
		if c < 0x20 || c > 0x7E {
			return false
		}
	}
	return true
}

// normalizeVarbind converts one gosnmp.SnmpPDU into the package's Row
// contract, per the token/type dispatch table in D-SNMP §5.2/§5.3:
// Integer -> ("INTEGER", int64); Gauge32/Uinteger32 -> ("Gauge32", int64);
// Counter32/Counter64/TimeTicks(as "Timeticks") -> int64; OctetString ->
// the printability heuristic (string/"STRING" or []byte/"Hex-STRING");
// IPAddress -> (string, "IpAddress"); ObjectIdentifier -> (dotted numeric
// string with any leading dot stripped, "OID"); NoSuchObject/
// NoSuchInstance/EndOfMibView -> (empty string, the matching AbsentTypes
// token). The OID itself always has its leading dot stripped (gosnmp
// always decodes a leading-dot form).
//
// Any other wire type, or a value whose Go type doesn't match what gosnmp
// itself decodes for that Asn1BER tag (see its helper.go decodeValue),
// is an error wrapping model.ErrSNMP naming the OID -- there is no silent
// fallback, matching this package's parse.go convention for drifted data.
func normalizeVarbind(pdu gosnmp.SnmpPDU) (Row, error) {
	oid := strings.TrimLeft(pdu.Name, ".")

	switch pdu.Type {
	case gosnmp.Integer:
		v, ok := pduIntValue(pdu.Value)
		if !ok {
			return Row{}, errOID(oid, "non-integer INTEGER value %v (%T)", pdu.Value, pdu.Value)
		}
		return intRow(oid, v, "INTEGER"), nil
	case gosnmp.Gauge32, gosnmp.Uinteger32:
		v, ok := pduIntValue(pdu.Value)
		if !ok {
			return Row{}, errOID(oid, "non-integer Gauge32 value %v (%T)", pdu.Value, pdu.Value)
		}
		return intRow(oid, v, "Gauge32"), nil
	case gosnmp.Counter32:
		v, ok := pduIntValue(pdu.Value)
		if !ok {
			return Row{}, errOID(oid, "non-integer Counter32 value %v (%T)", pdu.Value, pdu.Value)
		}
		return intRow(oid, v, "Counter32"), nil
	case gosnmp.Counter64:
		v, ok := pduIntValue(pdu.Value)
		if !ok {
			return Row{}, errOID(oid, "non-integer Counter64 value %v (%T)", pdu.Value, pdu.Value)
		}
		return intRow(oid, v, "Counter64"), nil
	case gosnmp.TimeTicks:
		v, ok := pduIntValue(pdu.Value)
		if !ok {
			return Row{}, errOID(oid, "non-integer Timeticks value %v (%T)", pdu.Value, pdu.Value)
		}
		return intRow(oid, v, "Timeticks"), nil
	case gosnmp.OctetString:
		raw, ok := pdu.Value.([]byte)
		if !ok {
			return Row{}, errOID(oid, "non-byte OCTET STRING value %v (%T)", pdu.Value, pdu.Value)
		}
		if isPrintableOctets(raw) {
			return strRow(oid, string(raw), "STRING"), nil
		}
		cp := make([]byte, len(raw))
		copy(cp, raw)
		return bytesRow(oid, cp, "Hex-STRING"), nil
	case gosnmp.IPAddress:
		s, ok := pdu.Value.(string)
		if !ok {
			return Row{}, errOID(oid, "non-string IpAddress value %v (%T)", pdu.Value, pdu.Value)
		}
		return strRow(oid, s, "IpAddress"), nil
	case gosnmp.ObjectIdentifier:
		s, ok := pdu.Value.(string)
		if !ok {
			return Row{}, errOID(oid, "non-string OID value %v (%T)", pdu.Value, pdu.Value)
		}
		return strRow(oid, strings.TrimLeft(s, "."), "OID"), nil
	case gosnmp.NoSuchObject:
		return strRow(oid, "", "NOSUCHOBJECT"), nil
	case gosnmp.NoSuchInstance:
		return strRow(oid, "", "NOSUCHINSTANCE"), nil
	case gosnmp.EndOfMibView:
		return strRow(oid, "", "ENDOFMIBVIEW"), nil
	default:
		return Row{}, errOID(oid, "unsupported SNMP type %s", pdu.Type)
	}
}

// intRow, strRow, and bytesRow build a Row via the package's constructors
// (for the Value-type guarantee they enforce) and then set SnmpType --
// which every constructor deliberately leaves "" for the transport layer
// to fill in.
func intRow(oid string, v int64, typ string) Row {
	r := NewIntRow(oid, v)
	r.SnmpType = typ
	return r
}

func strRow(oid, v, typ string) Row {
	r := NewStrRow(oid, v)
	r.SnmpType = typ
	return r
}

func bytesRow(oid string, v []byte, typ string) Row {
	r := NewBytesRow(oid, v)
	r.SnmpType = typ
	return r
}
