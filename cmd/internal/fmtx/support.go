package fmtx

import (
	"fmt"
	"slices"
	"strings"

	"github.com/mithro/go-netgear-switch-library/capabilities"
	"github.com/mithro/go-netgear-switch-library/model"
)

// SupportRow says whether a model can do one operation over one backend. The order
// of the fields is the order of the JSON keys.
type SupportRow struct {
	// Operation is the name, such as "get_ports".
	Operation string `json:"operation"`
	// Kind is "read" or "write".
	Kind string `json:"kind"`
	// Backend is the backend asked about.
	Backend string `json:"backend"`
	// Support is "supported", "unsupported" or "unverified".
	Support string `json:"support"`
	// Reason says why the operation is not supported, and is nil if it is.
	Reason *string `json:"reason"`
	// Caveat is what to know about a supported operation, and usually nil.
	Caveat *string `json:"caveat"`
}

// SupportRows returns the capability table of the model with the given key: each
// operation over each of its backends, the default backend first. With a backend, it
// has only that one, and the error for one that the model lacks wraps
// model.ErrUnsupportedCapability.
func SupportRows(modelKey string, only *model.Backend) ([]SupportRow, error) {
	m, err := model.GetModel(modelKey)
	if err != nil {
		return nil, err
	}
	backends := capabilities.BackendsFor(m)
	if only != nil {
		if c := capabilities.For(m, *only, capabilities.Operations[0]); c.Support == capabilities.SupportNoBackend {
			return nil, fmt.Errorf("%s: %w", c.Reason, model.ErrUnsupportedCapability)
		}
		backends = []model.Backend{*only}
	}
	var rows []SupportRow
	for _, op := range capabilities.Operations {
		for _, backend := range backends {
			c := capabilities.For(m, backend, op)
			rows = append(rows, SupportRow{
				Operation: op.Name, Kind: string(op.Kind), Backend: string(backend),
				Support: string(c.Support), Reason: textOrNil(c.Reason), Caveat: textOrNil(c.Caveat),
			})
		}
	}
	return rows, nil
}

func textOrNil(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}

// SupportText returns a table with a line for each operation and a column for each
// backend. The reasons and caveats follow as numbered notes, each once.
func SupportText(rows []SupportRow) string {
	headers := []string{"operation"}
	var lines [][]string
	var notes []string
	for _, row := range rows {
		if !slices.Contains(headers[1:], row.Backend) {
			headers = append(headers, row.Backend)
		}
		if len(lines) == 0 || lines[len(lines)-1][0] != row.Operation {
			lines = append(lines, []string{row.Operation})
		}
		word := map[string]string{"supported": "yes", "unsupported": "no"}[row.Support]
		if word == "" {
			word = row.Support
		}
		for _, note := range []*string{row.Reason, row.Caveat} {
			if note == nil {
				continue
			}
			n := slices.Index(notes, *note)
			if n < 0 {
				n = len(notes)
				notes = append(notes, *note)
			}
			word += fmt.Sprintf(" [%d]", n+1)
		}
		last := len(lines) - 1
		lines[last] = append(lines[last], word)
	}
	var b strings.Builder
	b.WriteString(table(headers, lines))
	for i, note := range notes {
		if i == 0 {
			b.WriteString("\n")
		}
		fmt.Fprintf(&b, "\n[%d] %s", i+1, note)
	}
	return b.String()
}
