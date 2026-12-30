package fmtx

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"reflect"
	"strings"
	"unicode/utf16"
)

// ToJSON returns v as JSON, indented by two spaces and without a final newline.
// It matches Python's json.dumps: <, > and & are not escaped, a whole number
// held in a float64 keeps its ".0", and a float64 that is not a number is
// written as NaN, which strict JSON parsers reject.
func ToJSON(v any) (string, error) {
	// A FRESH, cryptographically random sentinel set for THIS call only
	// -- see jsonSentinels' doc comment (pyfloat.go) for why a fixed,
	// package-level sentinel is a real corruption bug (a field value
	// that happened to equal it byte-for-byte would be silently mangled
	// by the blind substitution below) and per-call randomness is the
	// fix: there is no fixed text left for any real field to collide
	// with.
	sentinels := newJSONSentinels()

	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(mirrorFloats(withEmptySlices(v), sentinels)); err != nil {
		return "", err
	}
	s := strings.TrimSuffix(buf.String(), "\n")
	// pyFloat.MarshalJSON emits a quoted sentinel string in place of a
	// non-finite value (Go's encoder rejects the bare NaN/Infinity
	// tokens Python's json.dumps writes -- see jsonSentinels' doc
	// comment in pyfloat.go); swap THIS call's sentinels in now that the
	// full document is valid, fully-encoded JSON text. The substituted-
	// out sentinel never survives past this function, so the final
	// output is fully deterministic despite being random internally.
	s = strings.ReplaceAll(s, sentinels.nanJSON, "NaN")
	s = strings.ReplaceAll(s, sentinels.posInfJSON, "Infinity")
	s = strings.ReplaceAll(s, sentinels.negInfJSON, "-Infinity")
	return escapeInvisible(s), nil
}

// escapeInvisible writes the characters that could disturb a terminal, and that the
// encoder left as they are, as \uXXXX. They can only be in a string.
func escapeInvisible(s string) string {
	var out strings.Builder
	for _, r := range s {
		if r == '\n' || harmless(r) == r {
			out.WriteRune(r)
			continue
		}
		for _, unit := range utf16.Encode([]rune{r}) {
			fmt.Fprintf(&out, "\\u%04x", unit)
		}
	}
	return out.String()
}

// withEmptySlices returns a copy of v in which every nil slice that JSON can
// reach is an empty one, except where nil says something. Python's collections are never None, so a reader that
// found nothing prints "[]" there; Go would print "null".
func withEmptySlices(v any) any {
	if v == nil {
		return nil
	}
	return fillSlices(reflect.ValueOf(v)).Interface()
}

func fillSlices(v reflect.Value) reflect.Value {
	t := v.Type()
	if t.Implements(jsonMarshalerType) {
		return v
	}
	switch t.Kind() {
	case reflect.Slice:
		out := reflect.MakeSlice(t, v.Len(), v.Len())
		for i := range v.Len() {
			out.Index(i).Set(fillSlices(v.Index(i)))
		}
		return out
	case reflect.Pointer, reflect.Interface:
		if v.IsNil() {
			return v
		}
		if t.Kind() == reflect.Interface {
			return fillSlices(v.Elem())
		}
		out := reflect.New(t.Elem())
		out.Elem().Set(fillSlices(v.Elem()))
		return out
	case reflect.Struct:
		out := reflect.New(t).Elem()
		out.Set(v)
		for i := range t.NumField() {
			// nil:"null" marks a list in which nil means that it is not known.
			if t.Field(i).IsExported() && (t.Field(i).Tag.Get("nil") != "null" || !v.Field(i).IsNil()) {
				out.Field(i).Set(fillSlices(v.Field(i)))
			}
		}
		return out
	default:
		return v
	}
}

// Emit writes v to w, as JSON if asJSON is true and as tableFn(v) otherwise,
// followed by a newline.
func Emit[T any](w io.Writer, v T, asJSON bool, tableFn func(T) string) error {
	var s string
	if asJSON {
		js, err := ToJSON(v)
		if err != nil {
			return err
		}
		s = js
	} else {
		s = tableFn(v)
	}
	_, err := fmt.Fprintln(w, s)
	return err
}
