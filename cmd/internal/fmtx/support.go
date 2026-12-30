package fmtx

import (
	"fmt"
	"slices"
	"strings"
	"unicode/utf8"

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

// SupportLegend says what the words of the support table claim, and what they do not.
const SupportLegend = `"yes" means that this library does it, not that it was tried on a real switch. ` +
	`"unverified" means that it refuses, because nothing captured from a switch shows that it would be right.`

// SupportText returns a table with a line for each operation and a column for each
// backend. [SupportLegend] follows, and the reasons and caveats as numbered notes,
// each once. Text longer than width is wrapped, unless width is 0.
func SupportText(rows []SupportRow, width int) string {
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
	b.WriteString("\n\n" + wrap("", SupportLegend, width))
	for i, note := range notes {
		if i == 0 {
			b.WriteString("\n")
		}
		b.WriteString("\n" + wrap(fmt.Sprintf("[%d] ", i+1), note, width))
	}
	return b.String()
}

// wrap returns label and text, with line breaks between words so that no line is
// longer than width, and the lines after the first indented as far as label. A word
// that is too long stays whole. With width 0 it breaks nothing.
func wrap(label, text string, width int) string {
	if width == 0 {
		return label + text
	}
	indent := strings.Repeat(" ", len(label))
	var b strings.Builder
	line := label
	for i, word := range strings.Fields(text) {
		switch {
		case i == 0:
			line += word
		case utf8.RuneCountInString(line)+1+utf8.RuneCountInString(word) > width:
			b.WriteString(line + "\n")
			line = indent + word
		default:
			line += " " + word
		}
	}
	return b.String() + line
}
