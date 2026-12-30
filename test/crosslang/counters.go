//go:build crosslang

package crosslang

import (
	"regexp"
	"strings"

	"github.com/mithro/go-netgear-switch-library/model"
)

// Go and Python give two counters different meanings (docs/cross-language-divergences.md,
// "Port counters"). Here Go's answer gets Python's meanings, so that the numbers are
// compared all the same. Once Python has the new fields, the comparison fails: remove this
// file. A new meaning of rx_packets alone would not show over SNMP, where Python's fake
// has no multicast and broadcast columns.

// pythonCounters are the counters that Python has.
var pythonCounters = []string{"rx_bytes", "tx_bytes", "rx_packets", "tx_packets", "rx_errors", "tx_errors"}

// countersFrom says which of Go's counters holds what Python calls rx_packets and so on,
// where that is another one.
func (f *fake) countersFrom() map[string]string {
	switch {
	case f.model.HasBackend(model.BackendNSDP): // over HTTP too
		return map[string]string{"rx_errors": "rx_fcs_errors"}
	case f.backend == model.BackendHTTP:
		return nil
	default:
		return map[string]string{"rx_packets": "rx_unicast", "tx_packets": "tx_unicast"}
	}
}

// countAsPython changes the rows of counters in v.
func (f *fake) countAsPython(v any) {
	switch x := v.(type) {
	case []any:
		for _, e := range x {
			f.countAsPython(e)
		}
	case map[string]any:
		if _, ok := x["rx_unicast"]; ok {
			for python, goes := range f.countersFrom() {
				if _, ok := x[python]; ok {
					x[python] = x[goes]
				}
			}
			for name := range x {
				if name != "port" && !isPythonCounter(name) {
					delete(x, name)
				}
			}
			return
		}
		for _, e := range x {
			f.countAsPython(e)
		}
	}
}

func isPythonCounter(name string) bool {
	for _, c := range pythonCounters {
		if c == name {
			return true
		}
	}
	return false
}

var (
	counterRowRE   = regexp.MustCompile(`\{[^{}]*"rx_unicast"[^{}]*\}`)
	counterFieldRE = regexp.MustCompile(`(\s*"(\w+)": ?)(null|\d+)`)
	counterTableRE = regexp.MustCompile(`(?m)^Port +RxBytes .*RxFCSErrors.*\n(?:[\d-]+ .*(?:\n|$))*`)
)

// printCountersAsPython does the same with the JSON and the tables that a program
// printed.
func (f *fake) printCountersAsPython(text string) string {
	from := f.countersFrom()
	text = counterRowRE.ReplaceAllStringFunc(text, func(row string) string {
		fields := counterFieldRE.FindAllStringSubmatch(row, -1)
		values := map[string]string{}
		for _, field := range fields {
			values[field[2]] = field[3]
		}
		var kept []string
		for _, field := range fields {
			name, value := field[2], field[3]
			if goes := from[name]; goes != "" {
				value = values[goes]
			}
			if name == "port" || isPythonCounter(name) {
				kept = append(kept, field[1]+value)
			}
		}
		end := row[strings.LastIndexFunc(row, func(r rune) bool { return !strings.ContainsRune(" \n}", r) })+1:]
		return "{" + strings.Join(kept, ",") + end
	})
	return counterTableRE.ReplaceAllStringFunc(text, func(table string) string {
		body := strings.TrimSuffix(table, "\n")
		var rows [][]string
		var widths []int
		for i, line := range strings.Split(body, "\n") {
			cells := strings.Fields(line)
			// RxErrors and RxFCSErrors are the last but two and one. The table has no
			// column for the unicast packets: Go's fake counts no others.
			fcs := len(cells) - 2
			if i > 0 && from["rx_errors"] != "" {
				cells[fcs-1] = cells[fcs]
			}
			cells = append(cells[:fcs:fcs], cells[fcs+1:]...)
			rows = append(rows, cells)
			for c, cell := range cells {
				if c == len(widths) {
					widths = append(widths, 0)
				}
				widths[c] = max(widths[c], len(cell))
			}
		}
		lines := make([]string, len(rows))
		for i, row := range rows {
			for c := range row {
				row[c] += strings.Repeat(" ", widths[c]-len(row[c]))
			}
			lines[i] = strings.Join(row, "  ")
		}
		return strings.Join(lines, "\n") + table[len(body):]
	})
}
