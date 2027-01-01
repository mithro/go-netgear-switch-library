package model

import (
	"cmp"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"strconv"
	"strings"
)

// Sentinel errors. Every failure this library classifies wraps one of these, so
// test with errors.Is. The wrapping message carries the detail.
var (
	// ErrUnsupportedCapability means the model, or the backend that was asked,
	// cannot do the operation. Nothing was changed on the switch. Another
	// backend may still support it.
	ErrUnsupportedCapability = errors.New("unsupported capability")
	// ErrProtectedPort means a write was refused because it affects a port
	// configured as protected or a member of a link aggregation group (LAG), would take a
	// trunk port out of trunk mode, could cut the power of a device, or is one of the
	// operations that always needs force. Nothing was written.
	ErrProtectedPort = errors.New("protected port")
	// ErrLockOut means a write was refused because it could cut off access to the switch,
	// and needs force: it turns off the service it uses itself, or the last one that is
	// on, takes away an SNMP community that this library uses or the last read-write one,
	// deletes an SSH host key or the HTTPS certificate, or
	// generates either where that could replace one, make a pin wrong or disturb a stack.
	// Nothing was written. It also matches [ErrProtectedPort]. Force does not always help:
	// over SNMP, a change of the community that the connection itself uses is refused all
	// the same, and so is any change if that one is not known. The text says so.
	ErrLockOut error = lockOutError{}
	// ErrMoreAccess means a write was refused because it would give more access with an
	// SNMP community than before, and the caller asked for that to need force, see
	// [SNMPCommunitySettings]. Nothing was written. It also matches [ErrProtectedPort].
	ErrMoreAccess error = moreAccessError{}
	// ErrNothingChanged means that a write stopped before it sent the switch anything that
	// changes it. Not every error of that kind wraps it.
	ErrNothingChanged = errors.New("nothing was copied or changed")
	// ErrNotReadBack means that the switch accepted a change, and that reading it back then
	// failed, so it is not known to be there. The error of the read is wrapped too. Read the
	// setting again before you repeat the change. See [NotReadBack].
	ErrNotReadBack = errors.New("the switch accepted the change, but it could not be read back")
	// ErrKnownUnimplemented means the switch has the feature but this library
	// does not implement it over the backend that was asked. An example is
	// certificate upload over the web UI of an M4300, where the SCP upload is
	// the way to do it.
	ErrKnownUnimplemented = errors.New("known unimplemented")
	// ErrCredential means a community or password is missing, or could not be
	// resolved from its environment variable or command.
	ErrCredential = errors.New("credential error")
	// ErrConfig means an invalid argument or an invalid inventory file. An argument that a
	// protocol package refuses can also match the error of that protocol, such as
	// [ErrSNMP]; nothing was changed on the switch then either.
	ErrConfig = errors.New("config error")
	// ErrUnknownModel means a model key that is not in the registry.
	ErrUnknownModel = errors.New("unknown switch model")
	// ErrSNMP means an SNMP request failed or its reply could not be decoded.
	ErrSNMP = errors.New("snmp error")
	// ErrNSDP means an NSDP request failed or its reply could not be decoded.
	ErrNSDP = errors.New("nsdp error")
	// ErrHTTP means a web UI request failed. [ErrHTTPAuth] and
	// [ErrHTTPUnexpectedPage] are the two specific cases.
	ErrHTTP = errors.New("http error")
	// ErrCouldNotRead means that the HTTPS certificate or SSH host key of a switch
	// could not be read. It says nothing about whether there is one, or whether
	// HTTPS or SSH is on.
	ErrCouldNotRead = errors.New("could not be read, so nothing is known about it")
	// ErrCertificateNotInUse means that a switch accepted a certificate, but its HTTPS
	// server presents another one.
	ErrCertificateNotInUse = errors.New("but the switch does not use it")
	// ErrIdentityMismatch means that the server at the switch's address presented an
	// SSH host key or HTTPS certificate that is not the pinned one. No user name or
	// password was sent to it, unless the error says that the SSH host key changed
	// later, on a connection that began with the pinned one. The switch may have a new
	// key, or something else answers at its address.
	ErrIdentityMismatch = errors.New("does not have the pinned identity")
)

// lockOutError is a type of its own because text that wraps ErrProtectedPort would
// speak of a port.
type lockOutError struct{}

func (lockOutError) Error() string { return "could lock you out" }
func (lockOutError) Unwrap() error { return ErrProtectedPort }

type moreAccessError struct{}

func (moreAccessError) Error() string { return "gives more access" }
func (moreAccessError) Unwrap() error { return ErrProtectedPort }

// Specific web UI failures. Both also match [ErrHTTP].
var (
	// ErrHTTPAuth means the web UI login was refused or the session was not
	// accepted.
	ErrHTTPAuth = fmt.Errorf("%w: auth", ErrHTTP)
	// ErrHTTPUnexpectedPage means the web UI answered with a page this library
	// cannot interpret.
	ErrHTTPUnexpectedPage = fmt.Errorf("%w: unexpected page", ErrHTTP)
)

// WriteVerificationError reports that a write was sent, but reading the setting
// back did not show the requested value. The switch may have changed. Retrieve
// it with errors.As.
type WriteVerificationError struct {
	// Msg says which setting did not read back.
	Msg string
	// Before is the state read before the write, or nil if it was not recorded.
	// Its type depends on the operation, so treat it as text for a person.
	Before any
	// After is the state read back after the write. Its type depends on the
	// operation.
	After any
}

// Error returns the message with the before and after states.
func (e *WriteVerificationError) Error() string {
	return fmt.Sprintf("%s (before=%s after=%s)", e.Msg, shown(e.Before), shown(e.After))
}

// shown is a state as text, as %v writes it, but with what pointers point to: %v would
// write their addresses.
func shown(state any) string {
	v := reflect.ValueOf(state)
	if !pointsSomewhere(v) {
		return fmt.Sprint(state)
	}
	var b strings.Builder
	show(&b, v)
	return b.String()
}

// pointsSomewhere reports whether %v would write an address for v or something in it.
func pointsSomewhere(v reflect.Value) bool {
	if _, ok := hasText(v); ok {
		return false
	}
	switch v.Kind() {
	case reflect.Pointer:
		return !v.IsNil()
	case reflect.Interface:
		return pointsSomewhere(v.Elem())
	case reflect.Struct:
		for i := range v.NumField() {
			if pointsSomewhere(v.Field(i)) {
				return true
			}
		}
	case reflect.Slice, reflect.Array:
		for i := range v.Len() {
			if pointsSomewhere(v.Index(i)) {
				return true
			}
		}
	case reflect.Map:
		for it := v.MapRange(); it.Next(); {
			if pointsSomewhere(it.Value()) {
				return true
			}
		}
	}
	return false
}

// hasText returns the text of a v that has one of its own. Some types hide a secret so.
func hasText(v reflect.Value) (string, bool) {
	if !v.IsValid() || !v.CanInterface() || v.Kind() == reflect.Pointer && v.IsNil() {
		return "", false
	}
	switch x := v.Interface().(type) {
	case error:
		return x.Error(), true
	case fmt.Stringer:
		return x.String(), true
	}
	return "", false
}

func show(b *strings.Builder, v reflect.Value) {
	if text, ok := hasText(v); ok {
		b.WriteString(text)
		return
	}
	list := func(open, end string, n int, item func(i int)) {
		b.WriteString(open)
		for i := range n {
			if i > 0 {
				b.WriteByte(' ')
			}
			item(i)
		}
		b.WriteString(end)
	}
	switch v.Kind() {
	case reflect.Pointer, reflect.Interface:
		switch e := v.Elem(); {
		case v.IsNil():
			b.WriteString("<nil>")
		case e.Kind() == reflect.String:
			if text, ok := hasText(e); ok {
				b.WriteString(text)
			} else {
				b.WriteString(strconv.Quote(e.String()))
			}
		default:
			show(b, e)
		}
	case reflect.Struct:
		list("{", "}", v.NumField(), func(i int) {
			b.WriteString(v.Type().Field(i).Name + ":")
			show(b, v.Field(i))
		})
	case reflect.Slice, reflect.Array:
		list("[", "]", v.Len(), func(i int) { show(b, v.Index(i)) })
	case reflect.Map:
		keys := v.MapKeys()
		slices.SortFunc(keys, func(a, b reflect.Value) int {
			if a.CanInt() {
				return cmp.Compare(a.Int(), b.Int())
			}
			return cmp.Compare(fmt.Sprint(a), fmt.Sprint(b))
		})
		list("map[", "]", len(keys), func(i int) {
			fmt.Fprint(b, keys[i], ":")
			show(b, v.MapIndex(keys[i]))
		})
	default:
		fmt.Fprint(b, v)
	}
}

// notReadBackError is a change that was accepted, and the error err of reading it back.
type notReadBackError struct {
	what string
	err  error
}

func (e notReadBackError) Error() string {
	return fmt.Sprintf("%s: %v: %v", e.what, ErrNotReadBack, e.err)
}

// Is does not find in err what would say that nothing was changed: that is true of the
// read only.
func (e notReadBackError) Is(target error) bool {
	switch target {
	case ErrNotReadBack:
		return true
	case ErrNothingChanged, ErrUnsupportedCapability, ErrProtectedPort, ErrLockOut, ErrMoreAccess, ErrConfig:
		return false
	}
	return errors.Is(e.err, target)
}

func (e notReadBackError) As(target any) bool { return errors.As(e.err, target) }

// NotReadBack returns the error of a change to what, such as "the PVID of port 3", that the
// switch accepted, if reading it back failed with err. It matches [ErrNotReadBack] and what
// err matched, except for what says that nothing was changed. The packages of this library
// use it for every such change.
func NotReadBack(what string, err error) error { return notReadBackError{what, err} }

// argumentError is an error that also matches ErrConfig, without words of its own.
type argumentError struct{ err error }

func (e argumentError) Error() string        { return e.err.Error() }
func (e argumentError) Unwrap() error        { return e.err }
func (e argumentError) Is(target error) bool { return target == ErrConfig }

// ArgumentError returns err so that it matches [ErrConfig] as well as what it matched
// before. The text stays the same. The packages of this library use it for an argument
// that they refuse before they change anything.
func ArgumentError(err error) error { return argumentError{err} }
