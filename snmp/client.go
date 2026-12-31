package snmp

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/mithro/go-netgear-switch-library/model"
)

// Row is one value read from a switch.
//
// Value holds an int64, a string or a []byte and nothing else. Integers,
// counters, gauges and time ticks are int64. An octet string is a string if
// every byte is printable ASCII and a []byte otherwise. IP addresses and OIDs
// are strings in dotted form. The parsers in this package depend on this, so a
// custom [Client] should build rows with [NewIntRow], [NewStrRow] and
// [NewBytesRow].
type Row struct {
	// OID is the full numeric OID including the instance, without a leading
	// dot.
	OID string
	// Value is an int64, a string or a []byte.
	Value any
	// SnmpType names the SNMP type, such as "INTEGER" or "Hex-STRING". It is
	// empty in rows made by the New functions. The parsers do not use it.
	SnmpType string
}

// NewIntRow returns a Row holding an integer. SnmpType is left empty.
func NewIntRow(oid string, v int64) Row {
	return Row{OID: oid, Value: v, SnmpType: ""}
}

// NewStrRow returns a Row holding text. SnmpType is left empty.
func NewStrRow(oid, v string) Row {
	return Row{OID: oid, Value: v, SnmpType: ""}
}

// NewBytesRow returns a Row holding raw bytes, which are not copied. SnmpType
// is left empty.
func NewBytesRow(oid string, v []byte) Row {
	return Row{OID: oid, Value: v, SnmpType: ""}
}

// AbsentTypes is the set of SnmpType names meaning that the agent has no value
// at an OID. Treat it as read-only.
var AbsentTypes = map[string]bool{
	"NOSUCHOBJECT":   true,
	"NOSUCHINSTANCE": true,
	"ENDOFMIBVIEW":   true,
}

// FullOID joins an OID and an optional instance index into one numeric OID with
// no leading dot. An empty index leaves oid as it is.
func FullOID(oid, index string) string {
	oid = strings.TrimLeft(oid, ".")
	if index != "" {
		return oid + "." + index
	}
	return oid
}

// Client reads from one switch. [GoSNMPClient] implements it.
type Client interface {
	// Get fetches the given instance OIDs in one request and returns one Row
	// for each. It is an error if the agent has no value for any of them.
	Get(ctx context.Context, oids []string) ([]Row, error)
	// Walk returns every row below baseOID, in OID order. A subtree the agent
	// does not have gives no rows and no error.
	Walk(ctx context.Context, baseOID string) ([]Row, error)
}

// BulkWalker is an optional extension of [Client] for a transport that lets the
// caller choose how many rows the agent returns per request.
// [Reader.GetEventLog] and the PoE reads use it when the client has it, and
// Client.Walk otherwise.
type BulkWalker interface {
	// WalkBulk is Client.Walk with a chosen GETBULK max-repetitions.
	WalkBulk(ctx context.Context, baseOID string, maxRepetitions uint32) ([]Row, error)
}

func walkBulk(ctx context.Context, c Client, baseOID string, maxRepetitions uint32) ([]Row, error) {
	if b, ok := c.(BulkWalker); ok {
		return b.WalkBulk(ctx, baseOID, maxRepetitions)
	}
	return c.Walk(ctx, baseOID)
}

// SetVarbind is one value to write. Make it with [NewSetVarbind], which checks
// the type letter.
type SetVarbind struct {
	// OID is the full numeric OID including the instance.
	OID string
	// Value is any Go integer for the letters "i" and "u", a dotted address
	// string for "a", and a string or []byte for "s" and "x".
	Value any
	// TypeLetter is the SNMP type: "i" INTEGER, "u" Gauge32, "s" or "x" OCTET
	// STRING, "a" IpAddress.
	TypeLetter string
}

// NewSetVarbind returns a SetVarbind for the type letters i (INTEGER), u
// (Gauge32), s and x (OCTET STRING), a (IpAddress) and o (OBJECT IDENTIFIER). Any other letter is an
// error, which wraps none of the model.Err values. Whether value suits the
// letter is checked only when it is sent.
func NewSetVarbind(oid string, value any, typeLetter string) (SetVarbind, error) {
	validLetters := map[string]bool{"i": true, "u": true, "s": true, "x": true, "a": true, "o": true}
	if !validLetters[typeLetter] {
		return SetVarbind{}, fmt.Errorf("unknown SET type letter %q; expected one of [a i o s u x]", typeLetter)
	}
	return SetVarbind{OID: oid, Value: value, TypeLetter: typeLetter}, nil
}

// WriteClient reads from and writes to one switch. A [Writer] uses the same
// client to write and to check the result, so its community needs both kinds of
// access.
type WriteClient interface {
	Client
	// Set writes one value.
	Set(ctx context.Context, vb SetVarbind) error
	// SetMany writes all the values in one request, which the agent applies
	// completely or not at all.
	SetMany(ctx context.Context, vbs []SetVarbind) error
}

// errOID is an unexported helper that creates an error wrapping model.ErrSNMP
// with the OID included in the message.
func errOID(oid string, format string, a ...any) error {
	msg := fmt.Sprintf(format, a...)
	return fmt.Errorf("%s at %s: %w", msg, oid, model.ErrSNMP)
}

// errRefused is in the error of a walk that the agent answered with "no such name",
// "no access" or "authorization error", and of a SET that it answered with any error.
var errRefused = errors.New("refused by the agent")

// refusedError makes an error count as errRefused and leaves its text alone.
type refusedError struct{ error }

func (e refusedError) Is(target error) bool { return target == errRefused }

func (e refusedError) Unwrap() error { return e.error }
