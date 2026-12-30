package fmtx

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"strings"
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
	if err := enc.Encode(mirrorFloats(v, sentinels)); err != nil {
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
	return s, nil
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
