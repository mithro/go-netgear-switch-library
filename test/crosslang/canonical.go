//go:build crosslang

package crosslang

import (
	"bytes"
	"encoding/json"
	"fmt"
	"math"
	"reflect"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
)

// canonicalGo and canonicalJSON render a Go value and a Python value (as
// worker.py's plain() sent it) as the same text when they say the same thing:
// field names are the JSON ones, both libraries' names for a field being the
// same by design, and rows are sorted because neither library promises an order.

func canonicalGo(v any) string {
	plain := fromGo(reflect.ValueOf(v))
	dropOnlyInGo(plain)
	return render(plain, true)
}

func canonicalJSON(raw json.RawMessage) (string, error) { return canonicalText(raw, true) }

// canonicalText is canonicalJSON, with rows left in their order unless anyOrder.
func canonicalText(raw json.RawMessage, anyOrder bool) (string, error) {
	v, err := fromJSON(raw)
	if err != nil {
		return "", err
	}
	dropOnlyInGo(v)
	return render(v, anyOrder), nil
}

func fromJSON(raw json.RawMessage) (any, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var v any
	err := dec.Decode(&v)
	return v, err
}

// onlyInGo are the fields of a row that Python's library does not have, by a
// field that both have and only such rows have. They are left out of every
// comparison. TestFieldsOnlyInGo fails when Python has one.
var onlyInGo = map[string][]string{
	"link_up":           {"admin_unknown", "admin_text", "flow_control_active"},
	"remote_chassis_id": lldpOnlyInGo,
}

var lldpOnlyInGo = []string{
	"remote_chassis_id_kind", "remote_port_id_kind", "remote_sys_name_cut", "remote_chassis_id_cut", "remote_port_id_cut",
	"remote_sys_desc", "remote_capabilities", "remote_capabilities_enabled", "remote_mgmt_addresses",
}

// lldpJSONOnlyInGo is such a field in a program's JSON. They are the last ones of a
// neighbour, so the comma before each goes too.
var lldpJSONOnlyInGo = regexp.MustCompile(`,\s*"(?:` + strings.Join(lldpOnlyInGo, "|") + `)": ?(?:null|true|false|"(?:[^"\\]|\\.)*"|\[[^\]]*\])`)

// jsonLineOnlyInGo is a line of a program's JSON with such a field.
var jsonLineOnlyInGo = func() *regexp.Regexp {
	var fields []string
	fields = append(fields, onlyInGo["link_up"]...)
	return regexp.MustCompile(`(?m)^ *"(` + strings.Join(fields, "|") + `)": .*\n`)
}()

// readOnlyByGo are the fields of a port that Go reads over a backend and Python gives
// as null, by model and backend.
var readOnlyByGo = map[string][]string{
	"gsm7252ps/snmp": {"speed_config", "flow_control"},
	"gsm7228ps/snmp": {"speed_config", "flow_control"},
	"m4300-24x/snmp": {"speed_config", "flow_control"},
	"m4300-16x/snmp": {"speed_config", "flow_control"},
	"gsm7252ps/http": {"full_duplex", "speed_config"},
	"gsm7228ps/http": {"full_duplex", "speed_config", "flow_control", "description"},
	"m4300-24x/http": {"full_duplex", "speed_config", "flow_control"},
	"m4300-16x/http": {"full_duplex", "speed_config", "flow_control"},
	"gs110emx/http":  {"full_duplex", "speed_config", "flow_control"},
	"gs305ep/http":   {"full_duplex", "speed_config", "flow_control"},
	"gs105pe/http":   {"speed_config", "flow_control"},
	"gs110emx/nsdp":  {"full_duplex", "flow_control"},
	"gs305ep/nsdp":   {"full_duplex", "flow_control"},
	"gs105pe/nsdp":   {"full_duplex", "flow_control"},
}

func (f *fake) readOnlyByGo() []string { return readOnlyByGo[f.model.Key+"/"+string(f.backend)] }

// canonicalWithoutOnlyGo is a library's plain answer in canonical form, without those
// fields. They go before the rows are sorted by their text. From Python's answer only
// a null is taken, so a difference shows up once Python reads the field too.
func (f *fake) canonicalWithoutOnlyGo(plain any, python bool) string {
	if !python {
		f.countAsPython(plain)
	}
	dropOnlyInGo(plain)
	if rows, ok := plain.([]any); ok {
		for _, row := range rows {
			port, ok := row.(map[string]any)
			if _, has := port["link_up"]; !ok || !has {
				continue
			}
			for _, field := range f.readOnlyByGo() {
				if v, has := port[field]; has && (!python || v == nil) {
					delete(port, field)
				}
			}
		}
	}
	return render(plain, true)
}

// withoutOnlyGo does the same with the JSON that a program printed.
func (f *fake) withoutOnlyGo(text string, python bool) string {
	if !python {
		text = f.printCountersAsPython(text)
	}
	text = lldpJSONOnlyInGo.ReplaceAllString(text, "")
	fields := f.readOnlyByGo()
	if len(fields) == 0 || !strings.Contains(text, "link_up") {
		return text
	}
	value := `(?:null|true|false|"(?:[^"\\]|\\.)*"|\{[^{}]*\})`
	if python {
		value = "null"
	}
	return regexp.MustCompile(`"?\b(?:`+strings.Join(fields, "|")+`)"?: ?`+value+`,?\s*`).ReplaceAllString(text, "")
}

func dropOnlyInGo(v any) {
	switch x := v.(type) {
	case []any:
		for _, e := range x {
			dropOnlyInGo(e)
		}
	case map[string]any:
		for known, fields := range onlyInGo {
			if _, ok := x[known]; ok {
				for _, f := range fields {
					delete(x, f)
				}
			}
		}
		for _, e := range x {
			dropOnlyInGo(e)
		}
	}
}

func fromGo(v reflect.Value) any {
	if !v.IsValid() {
		return nil
	}
	switch v.Kind() {
	case reflect.Pointer, reflect.Interface:
		if v.IsNil() {
			return nil
		}
		return fromGo(v.Elem())
	case reflect.Struct:
		out := map[string]any{}
		for i := range v.NumField() {
			f := v.Type().Field(i)
			name, _, _ := strings.Cut(f.Tag.Get("json"), ",")
			if name == "" {
				name = f.Name // no tag: shows up as a difference in the field names
			}
			out[name] = fromGo(v.Field(i))
		}
		return out
	case reflect.Slice, reflect.Array:
		out := []any{}
		for i := range v.Len() {
			out = append(out, fromGo(v.Index(i)))
		}
		return out
	case reflect.Map:
		out := map[string]any{}
		for _, k := range v.MapKeys() {
			out[fmt.Sprint(k.Interface())] = fromGo(v.MapIndex(k))
		}
		return out
	case reflect.Float32, reflect.Float64:
		return json.Number(strconv.FormatFloat(v.Float(), 'g', -1, 64))
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
		return json.Number(strconv.FormatInt(v.Int(), 10))
	case reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64:
		return json.Number(strconv.FormatUint(v.Uint(), 10))
	case reflect.Bool:
		return v.Bool()
	case reflect.String:
		return v.String()
	default:
		return fmt.Sprintf("<%s>", v.Type())
	}
}

func render(v any, anyOrder bool) string {
	switch x := v.(type) {
	case nil:
		return "null"
	case json.Number:
		return number(string(x))
	case string:
		if x == "nan" {
			return "nan"
		}
		return strconv.Quote(x)
	case []any:
		rows := make([]string, len(x))
		for i, e := range x {
			rows[i] = render(e, anyOrder)
			if pair, ok := e.([]any); ok { // a (port, VLAN) pair: order matters
				parts := make([]string, len(pair))
				for j, p := range pair {
					parts[j] = render(p, anyOrder)
				}
				rows[i] = "(" + strings.Join(parts, ", ") + ")"
			}
		}
		if anyOrder {
			slices.Sort(rows)
		}
		return "[" + strings.Join(rows, ", ") + "]"
	case map[string]any:
		keys := make([]string, 0, len(x))
		for k := range x {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		fields := make([]string, len(keys))
		for i, k := range keys {
			fields[i] = k + ": " + render(x[k], anyOrder)
		}
		return "{" + strings.Join(fields, ", ") + "}"
	default:
		return fmt.Sprint(x)
	}
}

// number spells 3300 and 3300.0 alike: Python keeps the difference between an
// int and a float, and Go's float64 does not.
func number(s string) string {
	if strings.EqualFold(s, "nan") {
		return "nan"
	}
	if !strings.ContainsAny(s, ".eE") {
		return s
	}
	f, err := strconv.ParseFloat(s, 64)
	if err != nil {
		return s
	}
	if f == math.Trunc(f) && math.Abs(f) < 1<<53 {
		return strconv.FormatInt(int64(f), 10)
	}
	return strconv.FormatFloat(f, 'g', -1, 64)
}

// firstDifference shows where two long texts part.
func firstDifference(a, b string) string {
	i := firstDiffIndex(a, b)
	cut := func(s string) string {
		return s[max(0, min(i, len(s))-60):min(len(s), i+100)]
	}
	return fmt.Sprintf("at byte %d:\n    ...%s\n    ...%s", i, cut(a), cut(b))
}

func firstDiffIndex(a, b string) int {
	n := min(len(a), len(b))
	for i := range n {
		if a[i] != b[i] {
			return i
		}
	}
	return n
}
