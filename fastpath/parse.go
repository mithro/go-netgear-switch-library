// parse.go: the FASTPATH CLI table/ruler parser PRIMITIVES -- the shared
// engine every entity parser (show version, show port all, show vlan ...,
// show mac-addr-table, show lldp remote-device all, show poe port info
// all, show environment, ...) is built from. See package fastpath's doc
// comment (doc.go) for the package overview.
//
// Ported field-for-field from the pinned
// python-netgear-switch-library @ b26eb1f,
// src/netgear_switch/protocols/cli/parse.py, "Primitives" section
// (parse.py:57-204). FASTPATH prints two output shapes device-side (module
// docstring, parse.py:12-25):
//
//   - Labelled scalars: "Label.......... value" dotted-leader lines --
//     handled by labelledValues.
//   - Fixed-width tables: a header, a "----" ruler line, then data rows
//     whose columns are aligned to the ruler. The ruler is the single
//     source of truth for column boundaries -- NOT strings.Fields()/
//     str.split(), which would corrupt any cell that legitimately contains
//     spaces ("Delivering Power", "CPU Interface:  0/5/1", "Not
//     Supported") -- so rulerSpans/iterTableRows slice strictly by the
//     ruler's dash-group spans.
//
// THE HAZARD this file exists to get right: Python's row[start:end]
// silently CLAMPS start/end to len(row) when a data row is shorter than the
// ruler it's sliced against (a down port's blank Physical Status column, a
// bare LLDP interface row with no neighbour yet). Go's native row[start:end]
// slicing PANICS on the same out-of-range input. sliceCell reproduces
// Python's clamp explicitly (see its own doc comment) so every parser built
// on top of it can never panic on a short row.

package fastpath

import (
	"cmp"
	"fmt"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"

	"github.com/mithro/go-netgear-switch-library/internal/adminmode"
	"github.com/mithro/go-netgear-switch-library/internal/counters"
	"github.com/mithro/go-netgear-switch-library/model"
	"github.com/mithro/go-netgear-switch-library/snmp"
)

// Primitive regexes, quoted verbatim from parse.py:57-69 (Python inline
// flags -> Go (?i)-prefix; none of these five need one). Go's RE2 engine
// supports every construct these patterns use (non-greedy quantifiers,
// anchors, character classes, bounded repetition) with no semantic
// difference from Python's re module here.
var (
	// labelRE: label = group 1 (non-greedy, stops at the FIRST run of 2+
	// dots), value = group 2 (non-greedy, trailing whitespace stripped by
	// \s*$). Mirrors Python _LABEL_RE (parse.py:57).
	labelRE = regexp.MustCompile(`^\s*(.+?)\s*\.{2,}\s*(.*?)\s*$`)
	// rulerRE: a ruler line is 2+ dashes, optionally surrounded by/mixed
	// with more dash/space/tab runs -- "----  ----   ----" matches, a line
	// with any other character does not. Mirrors Python _RULER_RE
	// (parse.py:58).
	rulerRE = regexp.MustCompile(`^[ \t]*-{2,}[- \t]*$`)
	// physIfaceRE: ONLY matches "unit/0/port" (the slot must be literal 0)
	// -- captures (unit, port); group 2 is the port number. Mirrors Python
	// _PHYS_IFACE_RE (parse.py:61).
	physIfaceRE = regexp.MustCompile(`^(\d+)/0/(\d+)$`)
	// smartIfaceRE: "unit/gN" or "unit/xgN" (the "x" is optional) --
	// captures the port number in group 1. Mirrors Python _SMART_IFACE_RE
	// (parse.py:64).
	smartIfaceRE = regexp.MustCompile(`^\d+/x?g(\d+)$`)
	// macTextRE: exactly XX:XX:XX:XX:XX:XX, hex pairs, colon-separated.
	// Mirrors Python _MAC_TEXT_RE (parse.py:66); not used by any primitive
	// in this file -- reserved for the mac-addr-table entity parser (later
	// task), included here because the dossier requires every §2.1 regex
	// quoted verbatim in this file.
	macTextRE = regexp.MustCompile(`^([0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}$`)
	// whitespaceRE collapses any run of whitespace to a single space,
	// mirroring the `re.sub(r"\s+", " ", ...)` call inside Python
	// header_columns (parse.py:181).
	whitespaceRE = regexp.MustCompile(`\s+`)
)

// splitLines splits already newline-normalized CLI output into lines,
// matching Python's text.splitlines() for text that contains only "\n" line
// endings (which is all this package ever sees: the CLI transport's
// ShellDriver normalizes "\r\n"/"\r" to "\n" before any parser runs --
// transport/cli/session.py:234). The one behavioral difference from a plain
// strings.Split(text, "\n") that matters is a lone trailing "\n": Python's
// splitlines does NOT emit a trailing empty-string element for it, so a
// single TrimSuffix before splitting reproduces that. "" (the empty string)
// maps to nil (Python: []), not []string{""}.
func splitLines(text string) []string {
	if text == "" {
		return nil
	}
	return strings.Split(strings.TrimSuffix(text, "\n"), "\n")
}

// labelledValues parses "Label.......... value" dotted-leader lines into a
// map, mirroring Python labelled_values (parse.py:72-85) EXACTLY: later
// duplicate labels overwrite earlier ones (only the last wins); a blank
// value ("Bootcode Version...........") maps to "" -- it is never omitted
// from the map.
func labelledValues(text string) map[string]string {
	out := make(map[string]string)
	for _, line := range splitLines(text) {
		m := labelRE.FindStringSubmatch(line)
		if m == nil {
			continue
		}
		out[strings.TrimSpace(m[1])] = strings.TrimSpace(m[2])
	}
	return out
}

// rulerSpan is one table column's byte-offset span within a ruler/data row,
// mirroring one element of Python _ruler_spans' tuple[int, int | None]
// return list. end == -1 stands in for Python's None (an open span running
// to end-of-row) -- unambiguous, since every real span start is >= 0 and a
// non-final column's end is always > its own start.
type rulerSpan struct {
	start int
	end   int // -1 means "to end of row" (Python's None)
}

// rulerSpans derives column (start, end) spans from a "----" ruler line,
// mirroring Python _ruler_spans (parse.py:88-112) EXACTLY, including its
// central subtlety: a column's end is the NEXT column's dash-run START, NOT
// this column's own dash-run end -- so inter-column padding immediately
// after a column's own dashes belongs to the cell on the left. Using each
// dash-run's own end as the boundary instead (the naive reading) would
// corrupt any cell whose header text overhangs past its own ruler's dashes.
// The last column's end is -1 (runs to end-of-line). The ruler is ASCII, so its
// byte offsets are also the character offsets that sliceCell needs.
func rulerSpans(ruler string) []rulerSpan {
	var starts []int
	n := len(ruler)
	for i := 0; i < n; {
		if ruler[i] == '-' {
			start := i
			for i < n && ruler[i] == '-' {
				i++
			}
			starts = append(starts, start)
		} else {
			i++
		}
	}
	spans := make([]rulerSpan, len(starts))
	for idx, start := range starts {
		end := -1
		if idx+1 < len(starts) {
			end = starts[idx+1]
		}
		spans[idx] = rulerSpan{start: start, end: end}
	}
	return spans
}

// sliceCell returns row's span cell, clamped and stripped, mirroring Python
// _slice_cell (parse.py:115-117) EXACTLY -- this is where the module's
// central hazard is defused. Python's row[start:end] silently CLAMPS start
// and end to len(row) when row is a short line (a down port's blank
// Physical Status column, a bare LLDP interface row with no neighbour yet)
// and, once start > end after that clamp, returns "" rather than raising.
// Go's native row[start:end] slicing PANICS on out-of-range indices, so
// both bounds are clamped to len(row) here first, and start>end (which can
// only happen when the row is shorter than span.start) is handled by
// returning "" instead of slicing -- reproducing Python's exact behavior,
// never a panic.
//
// The offsets count characters, not bytes: the session makes one character of
// each byte the switch sent, and one that is not ASCII is two bytes in Go.
func sliceCell(row string, span rulerSpan) string {
	chars := []rune(row)
	n := len(chars)
	start := span.start
	if start > n {
		start = n
	}
	end := span.end
	if end < 0 || end > n {
		end = n
	}
	if start > end {
		return ""
	}
	return strings.TrimSpace(string(chars[start:end]))
}

// sliceRow slices row by spans (ruler columns), mirroring Python
// _slice_row (parse.py:119-120).
func sliceRow(spans []rulerSpan, row string) []string {
	cells := make([]string, len(spans))
	for i, span := range spans {
		cells[i] = sliceCell(row, span)
	}
	return cells
}

// findAfterAndRuler scans lines for the shared iterTableRows/headerColumns
// preamble: optionally skip forward to the first line containing after
// (used to disambiguate "show environment"'s three sub-tables), then skip
// forward from there to the first ruler line. Returns the ruler's line
// index, or ok=false if lines runs out before a ruler is found (mirroring
// Python's `idx >= len(lines)` guard, shared verbatim by both functions:
// parse.py:130-135 / parse.py:159-164). after=="" mirrors Python's
// after=None (no skip) -- an unambiguous sentinel: FASTPATH never calls
// with a genuinely empty disambiguator, and Python's own `after not in
// line` check is a no-op for after="" anyway (the empty string is a
// substring of every line).
func findAfterAndRuler(lines []string, after string) (idx int, ok bool) {
	idx = 0
	if after != "" {
		for idx < len(lines) && !strings.Contains(lines[idx], after) {
			idx++
		}
	}
	for idx < len(lines) && !rulerRE.MatchString(lines[idx]) {
		idx++
	}
	return idx, idx < len(lines)
}

// iterTableRows yields every data row (as sliced, stripped cells) of a
// fixed-width table, mirroring Python iter_table_rows (parse.py:125-146).
// The table is the block of lines following the first ruler line found by
// findAfterAndRuler; iteration stops at the first blank line or the next
// ruler line after the table body (that terminating line is not included).
// Returns nil (Python: an empty generator) if no ruler is found at all, or
// if the table has zero data rows -- neither is an error.
func iterTableRows(text string, after string) [][]string {
	lines := splitLines(text)
	idx, ok := findAfterAndRuler(lines, after)
	if !ok {
		return nil
	}
	spans := rulerSpans(lines[idx])
	var rows [][]string
	for _, line := range lines[idx+1:] {
		if strings.TrimSpace(line) == "" || rulerRE.MatchString(line) {
			break
		}
		rows = append(rows, sliceRow(spans, line))
	}
	return rows
}

// headerColumns reconstructs each table column's header name, in order,
// mirroring Python header_columns (parse.py:149-182). FASTPATH table
// headers often wrap over two or three physical lines ("High Power" / "Max
// Power (mW)" / "Output Current (mA)" stacked above the ruler); each header
// line is sliced by the SAME ruler spans that slice the data rows, and the
// per-column pieces are joined with a single space and whitespace-collapsed
// -- empty pieces are dropped from the join so a column whose header text
// only occupies one of several header lines doesn't pick up stray leading/
// trailing spaces. Returns nil (Python: []) if no ruler is found.
func headerColumns(text string, after string) []string {
	lines := splitLines(text)
	idx, ok := findAfterAndRuler(lines, after)
	if !ok {
		return nil
	}
	spans := rulerSpans(lines[idx])
	// Header lines: the contiguous run of non-blank, non-ruler lines
	// directly above the ruler.
	start := idx - 1
	for start >= 0 && strings.TrimSpace(lines[start]) != "" && !rulerRE.MatchString(lines[start]) {
		start--
	}
	headerLines := lines[start+1 : idx]
	names := make([]string, len(spans))
	for i, span := range spans {
		var pieces []string
		for _, hl := range headerLines {
			if p := sliceCell(hl, span); p != "" {
				pieces = append(pieces, p)
			}
		}
		names[i] = whitespaceRE.ReplaceAllString(strings.Join(pieces, " "), " ")
	}
	return names
}

// parseInt is the integer value of text with surrounding whitespace
// trimmed, or ok=false for empty/non-numeric text, mirroring Python _int
// (parse.py:193-197: plain `int(text.strip())`, which -- like
// strconv.Atoi -- accepts a leading "+"/"-"): never a fabricated zero for
// absent/unparseable text.
func parseInt(text string) (int, bool) {
	v, err := strconv.Atoi(strings.TrimSpace(text))
	if err != nil {
		return 0, false
	}
	return v, true
}

// digitsOnly reports whether s is non-empty and every rune is an ASCII
// digit ('0'-'9') -- no sign, no whitespace, no decimal point -- mirroring
// Python str.isdigit() for the plain-ASCII case that is all FASTPATH CLI
// output ever contains. Unlike parseInt/strconv.Atoi (which accept a
// leading "+"/"-", same as Python's own `int(...)` used elsewhere in this
// file), parse_syslog's host-table row filter and Port-cell parse gate on
// isdigit() specifically (parse.py:881,887, pin b26eb1f) -- a signed cell
// must be treated as absent/non-numeric, not parsed as a negative number.
func digitsOnly(s string) bool {
	if s == "" {
		return false
	}
	for _, r := range s {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}

// physPort is the physical port number encoded in a FASTPATH ifName, or
// ok=false if iface names something else, mirroring Python _phys_port
// (parse.py:192-204): "1/0/7" -> 7 (Fully Managed FASTPATH line, tried
// FIRST via physIfaceRE); "1/g7" -> 7 / "1/xg49" -> 49 (Smart-firmware
// S3300-52X gsm7228ps, tried SECOND via smartIfaceRE as fallback). "lag 1",
// "vlan 5", "CPU Interface: ..." -> ok=false for both patterns. Model-
// agnostic: applied to every table row regardless of which CliModelSpec
// issued the command, since both interface-naming dialects are always
// tried.
func physPort(iface string) (int, bool) {
	s := strings.TrimSpace(iface)
	if m := physIfaceRE.FindStringSubmatch(s); m != nil {
		port, err := strconv.Atoi(m[2])
		return port, err == nil
	}
	if m := smartIfaceRE.FindStringSubmatch(s); m != nil {
		port, err := strconv.Atoi(m[1])
		return port, err == nil
	}
	return 0, false
}

// ---------------------------------------------------------------------
// Entity parsers, part 1: show version / show port all / show vlan brief
// (or its per-model rename) / show vlan <id> / show vlan port all.
// Ported field-for-field from the pinned python-netgear-switch-library @
// b26eb1f,
// src/netgear_switch/protocols/cli/parse.py (parse.py:212-386), dossier
// §2.9-§2.13.
// ---------------------------------------------------------------------

var (
	// vlanHeaderRE / vlanNameRE: the "VLAN ID: 90" / "VLAN Name: iot"
	// scalar header lines atop a "show vlan <id>" detail page. Mirrors
	// Python _VLAN_HEADER_RE / _VLAN_NAME_RE (parse.py:333-334) exactly.
	vlanHeaderRE = regexp.MustCompile(`VLAN ID:\s*(\d+)`)
	vlanNameRE   = regexp.MustCompile(`VLAN Name:\s*(.*)`)
	// speedRE parses a "show port all" Physical Status cell like "1000
	// Full"/"10G Full" into (value, unit). Mirrors Python _SPEED_RE
	// (parse.py:243), applied via re.match() (Python only anchors at
	// position 0, not end-of-string) -- the leading ^ here reproduces
	// that anchoring, since Go's FindStringSubmatch searches anywhere in
	// the string by default.
	speedRE = regexp.MustCompile(`^(\d+(?:\.\d+)?)\s*([GgMm]?)`)
)

// Column indices for parsePortStatus, mirroring Python's
// _PORT_INTF.._PORT_LINK (parse.py:248-249): header is "Intf | Type |
// Admin Mode | Physical Mode | Physical Status | Link Status | Link Trap |
// LACP Mode | Flow Mode". These six are FIXED offsets -- safe because
// nothing before "Flow Mode" has ever been observed to move. Flow Mode
// itself is NOT among them: see portFlowHeader below.
const (
	portIntf = iota
	portType
	portAdmin
	portPhysMode
	portPhysStatus
	portLink
)

// portFlowHeader is the (lower-cased) substring parsePortStatus locates the
// Flow Mode column BY HEADER NAME with, mirroring Python's
// _PORT_FLOW_HEADER (parse.py:261) EXACTLY -- and the reasoning is the
// point, not just the value. Flow Mode used to be read as cells[-1] ("the
// last column, so an omitted intermediate column cannot shift it"), which
// is exactly backwards for a firmware that APPENDS one: the M4300 images'
// table ends "... | LACP Mode | Flow Mode | Stack Capable", so cells[-1]
// there is "Yes"/"No" from Stack Capable, and every M4300 port would report
// FlowControl=false no matter what its Flow Mode said -- a bug that would
// have turned into a false verify-after-write the moment anyone enabled
// flow control. Locating the column by header name, wherever it sits,
// is what defuses that.
const portFlowHeader = "flow"

// speedMbps converts a "show port all" Physical Status cell to megabits
// per second, or ok=false if it doesn't start with a number (a down
// port's blank cell), mirroring Python _speed_mbps (parse.py:246-256):
// "1000 Full" -> 1000, "10G Full" -> 10000, "" -> not ok (never a
// fabricated 0). Only an exact "G"/"g" unit multiplies by 1000; "M"/"m"
// and no suffix both leave the value as-is (Mbps assumed) -- the Python
// unit check is `.upper() == "G"`, so "m" is captured by the regex but is
// a semantic no-op multiplier, reproduced here the same way.
func speedMbps(physStatus string) (int, bool) {
	m := speedRE.FindStringSubmatch(strings.TrimSpace(physStatus))
	if m == nil {
		return 0, false
	}
	value, err := strconv.ParseFloat(m[1], 64)
	if err != nil {
		return 0, false
	}
	if strings.ToUpper(m[2]) == "G" {
		value *= 1000 // 2.5G too: an M4300 has it
	}
	return int(value), true
}

// duplexText reports FULL/HALF from a "show port all" Physical Status (or
// Physical Mode) cell, e.g. "1000 Full" -> (true, true), mirroring Python
// _duplex (parse.py:279-290): blank/neither-substring text -> ok=false,
// never a fabricated false.
func duplexText(text string) (bool, bool) {
	t := strings.ToLower(strings.TrimSpace(text))
	if strings.Contains(t, "full") {
		return true, true
	}
	if strings.Contains(t, "half") {
		return false, true
	}
	return false, false
}

// findFlowColumn returns the index of the first header name containing
// portFlowHeader (case-insensitively), or ok=false if none does -- mirrors
// Python's `next((i for i, name in enumerate(header_columns(text)) if
// _PORT_FLOW_HEADER in name.lower()), None)` (parse.py:335-342).
func findFlowColumn(names []string) (int, bool) {
	for i, n := range names {
		if strings.Contains(strings.ToLower(n), portFlowHeader) {
			return i, true
		}
	}
	return 0, false
}

// parsePhysicalMode decodes a "show port all" Physical Mode cell into the
// port's CONFIGURED model.PortSpeed, or nil, mirroring Python
// parse_physical_mode (parse.py:293-318) EXACTLY. This is the column
// set_port_speed verifies itself against, and it is a DIFFERENT column from
// Physical Status: Physical Mode is what the port is SET to, Physical
// Status what it negotiated -- on a down port the first still reads
// "Auto"/"100 Full" while the second is blank. "" (blank cell) and any text
// neither "Auto" nor a decodable "<rate> <duplex>" pair both yield nil --
// never a guess at a word no measured firmware emits.
func parsePhysicalMode(cell string) *model.PortSpeed {
	text := strings.TrimSpace(cell)
	if text == "" {
		return nil
	}
	if strings.ToLower(text) == "auto" {
		v := model.AutoPortSpeed()
		return &v
	}
	// Same "<rate> <duplex>" shape Physical Status uses, so this goes
	// through the same two measured parsers rather than a second regex.
	rate, rateOK := speedMbps(text)
	duplex, duplexOK := duplexText(text)
	if !rateOK || !duplexOK {
		return nil
	}
	v := model.ForcedPortSpeed(rate, duplex)
	return &v
}

// parseVersion identifies a switch's model from "show version" output,
// mirroring Python parse_version (parse.py:212-230) EXACTLY. Label map:
// "System Description" (primary), falling back to "Machine Model" if
// absent/blank. SysObjectID is ALWAYS nil -- "the CLI exposes no
// sysObjectID". Model matching REUSES the SNMP backend's
// snmp.DetectModelFromSysDescr so CLI and SNMP identify a switch
// identically; the Python reference imports this lazily inside the
// function to avoid a module-level cross-protocol import (parse.py:213)
// -- the Go port expresses the same "reuse, don't duplicate" constraint
// as an ordinary package import instead, since there is no import-cycle
// risk here (fastpath does not import anything that imports fastpath).
func parseVersion(text string, models []*model.SwitchModel) model.DetectedModel {
	fields := labelledValues(text)
	descr := fields["System Description"]
	if descr == "" {
		descr = fields["Machine Model"]
	}
	var key *string
	if descr != "" {
		key = snmp.DetectModelFromSysDescr(&descr, models)
	}
	var sysDescr *string
	if descr != "" {
		sysDescr = &descr
	}
	return model.DetectedModel{Key: key, SysDescr: sysDescr, SysObjectID: nil}
}

// parsePortStatus parses "show port all" into one model.PortStatus per
// physical port, mirroring Python parse_port_status (parse.py:321-377)
// except for unknown words. "lag N" rows are skipped (physPort returns ok=false for them,
// not filtered by name). speedMbps/FullDuplex are only consulted when Link
// Status is exactly "up" -- EVEN IF Physical Status happens to carry stale
// text on a down port, defensive: link down implies neither a negotiated
// rate nor a negotiated duplex is meaningful; both come from the SAME
// Physical Status cell ("1000 Full" carries speed and duplex together).
// FlowControl comes from the Flow Mode column, located BY HEADER NAME (see
// portFlowHeader) -- NOT gated on link_up, unlike the two fields above: a
// down port still has a configured Flow Mode. It is nil for a word that
// is not known. SpeedConfig comes from
// Physical Mode (parsePhysicalMode) and is likewise reported whether the
// port is up or down -- it is a setting, not a negotiation result.
// Description is ALWAYS nil: "this command carries no ifAlias column"
// (honest omission, not a bug).
func parsePortStatus(text string) ([]model.PortStatus, error) {
	return allLinksKnown(parsePortRows(text))
}

// allLinksKnown returns the ports, or the error of the first with an odd link status.
func allLinksKnown(ports []model.PortStatus, odd map[int]error, err error) ([]model.PortStatus, error) {
	if err != nil {
		return nil, err
	}
	for _, p := range ports {
		if err := odd[p.Port]; err != nil {
			return nil, err
		}
	}
	return ports, nil
}

// parsePortRows is parsePortStatus for a caller that needs one port, or none of the
// links. odd has an error for each port whose link status is not known, and whose
// LinkUp therefore means nothing.
func parsePortRows(text string) (out []model.PortStatus, odd map[int]error, err error) {
	odd = map[int]error{}
	flowCol, flowOK := findFlowColumn(headerColumns(text, ""))
	for _, cells := range iterTableRows(text, "") {
		if len(cells) <= portLink {
			continue
		}
		port, ok := physPort(cells[portIntf])
		if !ok {
			continue
		}
		linkUp := strings.EqualFold(cells[portLink], "up")
		if !linkUp && !strings.EqualFold(cells[portLink], "down") {
			odd[port] = errCliCommand("port %d has the link status %q, want Up or Down", port, cells[portLink])
		}
		var speed *int
		var fullDuplex *bool
		if linkUp {
			if v, ok := speedMbps(cells[portPhysStatus]); ok {
				speed = &v
			}
			if v, ok := duplexText(cells[portPhysStatus]); ok {
				fullDuplex = &v
			}
		}
		var flowControl *bool
		if flowOK && flowCol < len(cells) {
			switch strings.ToLower(strings.TrimSpace(cells[flowCol])) {
			// Symmetric and Asymmetric are what an M4300's web page offers. What its
			// command line prints for them was never captured.
			case "enable", "symmetric", "asymmetric":
				flowControl = model.Ptr(true)
			case "disable":
				flowControl = model.Ptr(false)
			}
		}
		name := cells[portIntf]
		status := model.PortStatus{
			Port:        port,
			Name:        &name,
			LinkUp:      linkUp,
			SpeedMbps:   speed,
			FullDuplex:  fullDuplex,
			FlowControl: flowControl,
			SpeedConfig: parsePhysicalMode(cells[portPhysMode]),
		}
		adminmode.Set(&status, adminmode.Word(cells[portAdmin]))
		out = append(out, status)
	}
	if err := adminmode.Check(out); err != nil {
		return nil, nil, errCliCommand("%v", err)
	}
	return out, odd, nil
}

// inLAG reports whether "show port all" has port as a member of a LAG. The captures of
// the GSM7252PS and the M4300-24X have such ports.
func inLAG(text string, port int) bool {
	for _, cells := range iterTableRows(text, "") {
		if len(cells) > portType {
			if p, ok := physPort(cells[portIntf]); ok && p == port {
				return strings.EqualFold(strings.TrimSpace(cells[portType]), "PC Mbr")
			}
		}
	}
	return false
}

// parsePortDescription parses the "Description" field of `show port
// description <iface>`, mirroring Python parse_port_description EXACTLY.
//
// GROUNDED in live output from a GSM7252PS (10.1.5.22, 2026-08-03). ASSUMED: that
// the M4300s and the S3300 print the same, with the port's full name in Interface.
//
//	Interface....... 1/0/8
//	ifIndex......... 8
//	Description.....
//	MAC address..... E0:91:F5:0C:D6:DD
//	Bit Offset Val.. 8
//
// Returns nil for an unset description (the label is present with an empty
// value, exactly as above) so it matches what every other backend reports
// for an absent label, rather than a pointer to "". Unlike Python it refuses a
// page of another port than iface, or one that names none. This command exists
// because "show port all" carries NO description column -- which is why
// parsePortStatus honestly reports Description=nil and why a CLI
// description write has to verify itself through here instead.
func parsePortDescription(text, iface string) (*string, error) {
	fields := labelledValues(text)
	if shown := fields["Interface"]; shown != iface {
		if shown == "" {
			return nil, errAnswer(text, "asked for the description of port %s, but the answer names no port: %q", iface, truncateWords(text, 200))
		}
		return nil, errAnswer(text, "asked for the description of port %s, but the switch showed port %q", iface, shown)
	}
	value, ok := fields["Description"]
	if !ok {
		return nil, errAnswer(text, "show port description: no 'Description' field in the output")
	}
	if value == "" {
		return nil, nil
	}
	return &value, nil
}

// Column indices for parseVLANBrief, mirroring Python's
// _VLAN_BRIEF_ID/_VLAN_BRIEF_NAME (parse.py:301): header is "VLAN ID |
// VLAN Name | VLAN Type" -- only the first two columns are consulted.
const (
	vlanBriefID = iota
	vlanBriefName
)

// vlanBriefRow is one row of "show vlan brief" (gsm7252ps) or its
// model-renamed equivalent "show vlan" (M4300/gsm7228ps, dossier
// §1.5-§1.6) -- VLAN id + name only, NO membership data (that requires a
// follow-up "show vlan <id>" per VLAN via parseVLANDetail, dossier §3.3).
// Mirrors Python parse_vlan_brief's list[tuple[int, str]] return shape.
type vlanBriefRow struct {
	vlan int
	name string
}

// parseVLANBrief parses a VLAN summary table into one vlanBriefRow per
// VLAN, mirroring Python parse_vlan_brief (parse.py:299-312) EXACTLY. A
// row whose VLAN ID cell doesn't parse as an integer is skipped; name
// defaults to "" if the row is short rather than panicking. When the
// device output isn't a table at all (e.g. gsm7228ps's Smart firmware
// rejecting the literal "show vlan brief" with a plain-text error --
// testdata/cli/gsm7228ps_vlan_brief.txt), iterTableRows finds no ruler and
// yields nothing, so this returns nil cleanly -- not an error.
func parseVLANBrief(text string) []vlanBriefRow {
	var out []vlanBriefRow
	for _, cells := range iterTableRows(text, "") {
		if len(cells) == 0 {
			continue
		}
		vid, ok := parseInt(cells[vlanBriefID])
		if !ok {
			continue
		}
		name := ""
		if len(cells) > vlanBriefName {
			name = cells[vlanBriefName]
		}
		out = append(out, vlanBriefRow{vlan: vid, name: name})
	}
	return out
}

// Column indices for parseVLANDetail, mirroring Python's
// _VLAN_D_IFACE/_VLAN_D_CURRENT/_VLAN_D_TAGGING (parse.py:323): header is
// "Interface | Current | Configured | Tagging" -- Configured (index 2) is
// DELIBERATELY skipped, only Current and Tagging are consulted.
const (
	vlanDIface = iota
	vlanDCurrent
	vlanDConfigured
	vlanDTagging
)

// sortedIntKeys returns the keys of set in ascending order, non-nil even
// when set is empty -- the canonical shape model.VLANInfo's port-set
// fields require ("sorted ascending, never nil", model/types.go).
func sortedIntKeys(set map[int]bool) []int {
	out := make([]int, 0, len(set))
	for k := range set {
		out = append(out, k)
	}
	sort.Ints(out)
	return out
}

// parseVLANDetail parses a single "show vlan <id>" detail page into a
// model.VLANInfo, mirroring Python parse_vlan_detail (parse.py:321-358)
// EXACTLY. VlanID defaults to 0 if the "VLAN ID:" header line is absent
// (never panics). name, when non-nil, OVERRIDES the page's own "VLAN
// Name:" line -- this is how CliReader.GetVLANs (a later task) merges the
// "show vlan brief" pass's name with each per-VLAN detail page (dossier
// §2.12/§3.3); when nil, the page's own name is used (nil if that line is
// itself absent). A row's port is an egress member only when Current
// (case-insensitively) equals exactly "include" -- "exclude" (or anything
// else) drops the row entirely, not merely from one of the two sets.
// "lag N" rows drop out via physPort returning ok=false.
func parseVLANDetail(text string, name *string) model.VLANInfo {
	var vlanID int
	if m := vlanHeaderRE.FindStringSubmatch(text); m != nil {
		vlanID, _ = strconv.Atoi(m[1])
	}
	var pageName *string
	if m := vlanNameRE.FindStringSubmatch(text); m != nil {
		pn := strings.TrimSpace(m[1])
		pageName = &pn
	}
	resolvedName := pageName
	if name != nil {
		resolvedName = name
	}

	tagged := make(map[int]bool)
	untagged := make(map[int]bool)
	for _, cells := range iterTableRows(text, "") {
		if len(cells) <= vlanDTagging {
			continue
		}
		port, ok := physPort(cells[vlanDIface])
		if !ok {
			continue
		}
		if strings.ToLower(cells[vlanDCurrent]) != "include" {
			continue
		}
		if strings.ToLower(cells[vlanDTagging]) == "tagged" {
			tagged[port] = true
		} else {
			untagged[port] = true
		}
	}
	member := make(map[int]bool, len(tagged)+len(untagged))
	for p := range tagged {
		member[p] = true
	}
	for p := range untagged {
		member[p] = true
	}

	return model.VLANInfo{
		VlanID:        vlanID,
		Name:          resolvedName,
		MemberPorts:   sortedIntKeys(member),
		TaggedPorts:   sortedIntKeys(tagged),
		UntaggedPorts: sortedIntKeys(untagged),
	}
}

// vlansInUseLabel is a line above the VLAN list of the M4300s and the S3300.
const vlansInUseLabel = "VLAN Entries Currently in Use"

// checkVLANCount returns an error if the VLAN list names another number of VLANs
// than its "in Use" line. Without that line there is nothing to compare. Python
// has no counterpart.
func checkVLANCount(brief string) error {
	inUse, ok := labelledValues(brief)[vlansInUseLabel]
	if !ok {
		return nil
	}
	vlans := map[int]bool{}
	for _, row := range parseVLANBrief(brief) {
		vlans[row.vlan] = true
	}
	if inUse != strconv.Itoa(len(vlans)) {
		return errCliCommand("the VLAN list has %d VLANs, but its in-use line says %q", len(vlans), inUse)
	}
	return nil
}

// checkVLANPage returns an error unless text is the page of vlan and of no other,
// as "show vlan <vlan>" prints it. An answer to an earlier command would otherwise
// pass for this one. Python has no counterpart.
//
// ASSUMED for the S3300, of which no such page was captured: that it prints one ID
// line and one name line, as the GSM7252PS and both M4300s do.
func checkVLANPage(text string, vlan int) error {
	var ids []string
	names := 0
	for _, line := range splitLines(text) {
		// A name can hold "VLAN ID: 7" itself, so its line is only counted.
		if strings.HasPrefix(line, "VLAN Name:") {
			names++
			continue
		}
		for _, m := range vlanHeaderRE.FindAllStringSubmatch(line, -1) {
			ids = append(ids, m[1])
		}
	}
	if len(ids) == 1 && ids[0] == strconv.Itoa(vlan) {
		if names == 1 {
			return nil
		}
		return errAnswer(text, "the page of VLAN %d has %d name lines, not 1", vlan, names)
	}
	return errAnswer(text, "asked for VLAN %d, but the switch showed VLAN %s", vlan, cmp.Or(strings.Join(ids, " and "), "none"))
}

// taggedInVLAN returns whether a port is tagged on the page of "show vlan <vlan>",
// now or as configured. The page must have passed checkVLANPage. Unlike
// parseVLANDetail, which skips what it does not understand, it returns an error for
// anything but the captured format. Python has no counterpart.
//
// iface is the port's full name, because in a stack 2/0/1 is another port than
// 1/0/1. ASSUMED: that a stack lists its ports so; none was captured.
func taggedInVLAN(text string, vlan int, iface string) (bool, error) {
	lines := splitLines(text)
	// All lines count: iterTableRows would stop at a blank one.
	var found [][]string
	if ruler, ok := findAfterAndRuler(lines, ""); ok {
		spans := rulerSpans(lines[ruler])
		for _, line := range lines[ruler+1:] {
			if cells := sliceRow(spans, line); cells[vlanDIface] == iface {
				found = append(found, cells)
			}
		}
	}
	if len(found) != 1 {
		return false, errCliCommand("port %s has %d rows on the page of VLAN %d, not 1", iface, len(found), vlan)
	}
	cells := found[0]
	if len(cells) != vlanDTagging+1 ||
		!slices.Contains([]string{"Include", "Exclude"}, cells[vlanDCurrent]) ||
		!slices.Contains([]string{"Include", "Exclude", "Autodetect"}, cells[vlanDConfigured]) ||
		!slices.Contains([]string{"Tagged", "Untagged"}, cells[vlanDTagging]) {
		return false, errCliCommand("the row of port %s on the page of VLAN %d is not understood: %q", iface, vlan, cells)
	}
	member := cells[vlanDCurrent] == "Include" || cells[vlanDConfigured] == "Include"
	return member && cells[vlanDTagging] == "Tagged", nil
}

// Column indices for parsePVIDs, mirroring Python's
// _PVID_IFACE/_PVID_CONFIGURED (parse.py:373): header is "Interface | Port
// VLAN ID Configured | Current | Acceptable Frame Types | Ingress
// Filtering Configured | Ingress Filtering Current | GVRP | Default
// Priority" -- deliberately the CONFIGURED column (index 1), not Current
// (index 2): "matching what dot1qPvid reports over SNMP" (the persistent
// value, not any transient current value).
const (
	pvidIface = iota
	pvidConfigured
	_ // current PVID
	_ // acceptable frame types
	_ // ingress filtering, configured
	pvidIngressCurrent
	_ // GVRP
	_ // default priority
	pvidColumns
)

// parsePVIDs parses "show vlan port all" into one model.Pvid per physical
// port, mirroring Python parse_pvids (parse.py:371-386) EXACTLY -- the
// SAME model.Pvid type the merged SNMP/NSDP/HTTP backends already use
// (model/types.go), so a caller never has to distinguish which backend
// produced a PVID list. "lag N" rows drop out via physPort returning
// ok=false.
func parsePVIDs(text string) []model.Pvid {
	var out []model.Pvid
	for _, cells := range iterTableRows(text, "") {
		if len(cells) <= pvidConfigured {
			continue
		}
		port, ok := physPort(cells[pvidIface])
		if !ok {
			continue
		}
		pvid, ok := parseInt(cells[pvidConfigured])
		if !ok {
			continue
		}
		out = append(out, model.Pvid{Port: port, Vlan: pvid})
	}
	return out
}

// parseIngressFiltering returns whether a port filters incoming frames now, from
// "show vlan port all". Python has no counterpart. Anything but the captured
// format is an error. iface is the port's full name, as for taggedInVLAN.
func parseIngressFiltering(text, iface string) (bool, error) {
	for _, cells := range iterTableRows(text, "") {
		if cells[pvidIface] != iface {
			continue
		}
		if len(cells) != pvidColumns {
			return false, errCliCommand("port %s has %d columns in the port VLAN table, not %d", iface, len(cells), pvidColumns)
		}
		switch cells[pvidIngressCurrent] {
		case "Enable":
			return true, nil
		case "Disable":
			return false, nil
		}
		return false, errCliCommand("port %s has ingress filtering %q, not Enable or Disable", iface, cells[pvidIngressCurrent])
	}
	return false, errCliCommand("port %s is not in the port VLAN table", iface)
}

// ---------------------------------------------------------------------
// Entity parsers, part 2: show mac-addr-table / show lldp remote-device
// all / show poe port info all / show environment / show network (or
// show ip management) / show interface ethernet <iface>. Ported
// field-for-field from the pinned python-netgear-switch-library @
// b26eb1f,
// src/netgear_switch/protocols/cli/parse.py (parse.py:398-676), dossier
// §2.14-§2.19.
// ---------------------------------------------------------------------

// Column indices for parseMacTable, mirroring Python's
// _MAC_VLAN/_MAC_ADDR/_MAC_IFINDEX (parse.py:716): header is "VLAN ID |
// MAC Address | Interface | IfIndex | Status" -- the Interface column
// (index 2) is DELIBERATELY skipped; MacEntry.Port comes from IfIndex
// (index 3), not any interface-name parsing.
const (
	macVlan = iota
	macAddr
	_ // Interface (unused)
	macIfindex
)

// parseMacTable parses "show mac-addr-table" into one model.MacEntry per
// FDB row, mirroring Python parse_mac_table (parse.py:718-731) EXACTLY.
// Port is the IfIndex column value itself -- "49 for 1/0/49, 418 for lag
// 1, 417 for the CPU/Management row -- the same ifIndex the SNMP FDB join
// yields" -- NEVER a _phys_port-derived physical port number, so LAG and
// CPU rows are kept, not dropped. A malformed MAC (fails macTextRE after
// upper-casing) silently drops the row rather than erroring. VlanID may be
// nil only if that cell fails to parse as an int; a row is dropped only
// when IfIndex itself fails to parse.
func parseMacTable(text string) []model.MacEntry {
	var out []model.MacEntry
	for _, cells := range iterTableRows(text, "") {
		if len(cells) <= macIfindex {
			continue
		}
		mac := strings.ToUpper(strings.TrimSpace(cells[macAddr]))
		if !macTextRE.MatchString(mac) {
			continue
		}
		ifindex, ok := parseInt(cells[macIfindex])
		if !ok {
			continue
		}
		var vlan *int
		if v, ok := parseInt(cells[macVlan]); ok {
			vlan = &v
		}
		out = append(out, model.MacEntry{Mac: mac, Port: ifindex, VlanID: vlan})
	}
	return out
}

// Column indices for parseLLDP, mirroring Python's
// _LLDP_IFACE/_LLDP_CHASSIS/_LLDP_PORTID/_LLDP_SYSNAME (parse.py:746):
// header is "Local Interface | RemID | Chassis ID | Port ID | System
// Name" -- RemID (index 1) is DELIBERATELY never read.
const (
	lldpIface = iota
	_         // RemID (unused)
	lldpChassis
	lldpPortID
	lldpSysName
)

// parseLLDP parses "show lldp remote-device all" into one
// model.LLDPNeighbor per neighbour row, mirroring Python parse_lldp
// (parse.py:748-766) EXACTLY. A local-interface row printed with NO
// neighbour (a bare "1/0/6" with empty trailing cells) is dropped by the
// blank-Chassis-ID check -- not a zero-valued neighbour. RemotePortDesc is
// ALWAYS nil: "this command has no port-description column (SNMP's
// lldpRemPortDesc is the source for it)". Chassis ID is uppercased to
// match the SNMP/HTTP backends. "lag N"/pseudo-interface local ports are
// dropped via physPort returning ok=false.
func parseLLDP(text string) []model.LLDPNeighbor {
	var out []model.LLDPNeighbor
	for _, cells := range iterTableRows(text, "") {
		if len(cells) == 0 {
			continue
		}
		localPort, ok := physPort(cells[lldpIface])
		if !ok {
			continue
		}
		if len(cells) <= lldpSysName || strings.TrimSpace(cells[lldpChassis]) == "" {
			continue
		}
		var sysName, chassisID, portID *string
		if v := strings.TrimSpace(cells[lldpSysName]); v != "" {
			sysName = &v
		}
		if v := strings.ToUpper(strings.TrimSpace(cells[lldpChassis])); v != "" {
			chassisID = &v
		}
		if v := strings.TrimSpace(cells[lldpPortID]); v != "" {
			portID = &v
		}
		out = append(out, model.LLDPNeighbor{
			LocalPort:       localPort,
			RemoteSysName:   sysName,
			RemotePortDesc:  nil,
			RemoteChassisID: chassisID,
			RemotePortID:    portID,
		})
	}
	return out
}

// Column indices for parseEnvironment's three independently-scanned
// sub-tables, mirroring Python's _ENV_TEMP_DESC/_ENV_TEMP_VALUE/
// _ENV_FAN_DESC/_ENV_FAN_SPEED/_ENV_PSU_DESC/_ENV_PSU_STATE
// (parse.py:858-860).
const (
	envTempDesc  = 2
	envTempValue = 3
	envFanDesc   = 2
	envFanSpeed  = 4
	envPsuDesc   = 2
	envPsuState  = 4
)

// parseEnvironment parses "show environment" into a flat []model.Sensor
// spanning all three of its sub-tables (Temperature Sensors / Fans / Power
// supplies), mirroring Python parse_environment (parse.py:862-905)
// EXACTLY. THREE INDEPENDENT calls to iterTableRows, each with a different
// after= substring -- each re-scans from line 0 to find its own marker
// then its own ruler, so the sub-tables are located completely separately,
// never by continuing from where the previous scan left off. Emission
// order is FIXED: all temperature sensors, then all fans, then all power
// sensors (never interleaved). A fan reporting non-numeric text ("Not
// Supported", "-") is SKIPPED entirely -- absent, not a zero-value Sensor.
// PSU health is a synthetic float flag: 1.0 if state case-insensitively
// equals exactly "operational", else 0.0 for ANY other state text. The PSU
// sub-table header text varies by firmware ("Power supplies:" on
// gsm7252ps/gsm7228ps vs "Power Modules:" on M4300 12.0.13.8+) -- resolved
// by a plain substring containment check on the WHOLE input text before
// the third iterTableRows call.
func parseEnvironment(text string) []model.Sensor {
	var out []model.Sensor
	for _, cells := range iterTableRows(text, "Temperature Sensors:") {
		if len(cells) <= envTempValue {
			continue
		}
		value, ok := parseInt(cells[envTempValue])
		if !ok {
			continue
		}
		out = append(out, model.Sensor{
			Name:  strings.TrimSpace(cells[envTempDesc]),
			Kind:  "temperature",
			Value: float64(value),
			Unit:  "C",
		})
	}
	for _, cells := range iterTableRows(text, "Fans:") {
		if len(cells) <= envFanSpeed {
			continue
		}
		rpm, ok := parseInt(cells[envFanSpeed])
		if !ok {
			continue // "Not Supported"/"-" -- absent, not zero
		}
		out = append(out, model.Sensor{
			Name:  strings.TrimSpace(cells[envFanDesc]),
			Kind:  "fan",
			Value: float64(rpm),
			Unit:  "RPM",
		})
	}
	psuAfter := "Power Modules:"
	if strings.Contains(text, "Power supplies:") {
		psuAfter = "Power supplies:"
	}
	for _, cells := range iterTableRows(text, psuAfter) {
		if len(cells) <= envPsuState {
			continue
		}
		state := strings.ToLower(strings.TrimSpace(cells[envPsuState]))
		value := 0.0
		if state == "operational" {
			value = 1.0
		}
		out = append(out, model.Sensor{
			Name:  strings.TrimSpace(cells[envPsuDesc]),
			Kind:  "power",
			Value: value,
			Unit:  "state",
		})
	}
	return out
}

// parseMgmtIP parses "show network" (or M4300's "show ip management") into
// a model.MgmtIPConfig, mirroring Python parse_mgmt_ip (parse.py:934-951)
// EXACTLY. "show network" labels the mode field "Configured IPv4
// Protocol"; M4300's "show ip management" labels the SAME concept
// "Method" -- EITHER label is accepted ("Configured IPv4 Protocol" tried
// first). Mode: exact match "DHCP" (case-normalized) -> DHCP; any OTHER
// non-empty text -> Static; empty/absent -> Unknown. Address/Netmask/
// Gateway are nil if the field is empty/absent (never an empty-string
// pointer). BaseMac is validated against macTextRE after uppercasing --
// an unparseable MAC becomes nil, never a raw invalid string.
func parseMgmtIP(text string) model.MgmtIPConfig {
	fields := labelledValues(text)
	proto := fields["Configured IPv4 Protocol"]
	if proto == "" {
		proto = fields["Method"]
	}
	proto = strings.ToUpper(strings.TrimSpace(proto))
	mode := model.IPModeUnknown
	switch {
	case proto == "DHCP":
		mode = model.IPModeDHCP
	case proto != "":
		mode = model.IPModeStatic
	}
	mac := strings.ToUpper(strings.TrimSpace(fields["Burned In MAC Address"]))
	var baseMac *string
	if macTextRE.MatchString(mac) {
		baseMac = &mac
	}
	var address, netmask, gateway *string
	if v := fields["IP Address"]; v != "" {
		address = &v
	}
	if v := fields["Subnet Mask"]; v != "" {
		netmask = &v
	}
	if v := fields["Default Gateway"]; v != "" {
		gateway = &v
	}
	return model.MgmtIPConfig{
		Mode:    mode,
		Address: address,
		Netmask: netmask,
		Gateway: gateway,
		BaseMac: baseMac,
	}
}

// colonFields parses "Label   : value" lines, which `show logging` uses,
// mirroring Python parse._colon_fields.
//
// Distinct from labelledValues above: that reads the dotted-leader form
// ("Label........ value") which `show hosts`/`show network` use. The
// logging command uses a colon instead, so it needs its own reader.
func colonFields(text string) map[string]string {
	out := make(map[string]string)
	for _, line := range splitLines(text) {
		idx := strings.Index(line, ":")
		if idx < 0 {
			continue
		}
		label := strings.TrimSpace(line[:idx])
		if label != "" {
			out[label] = strings.TrimSpace(line[idx+1:])
		}
	}
	return out
}

// parseSyslog parses "show logging" + "show logging hosts" into
// model.SyslogConfig, mirroring Python parse.parse_syslog
// (protocols/cli/parse.py:835-899) EXACTLY.
//
// Captured 2026-08-02 from m4300-24x (10.1.5.13), m4300-16x (10.1.5.20) and
// gsm7252ps (10.1.5.22):
//
//	Syslog Logging                      : enabled
//	Logging Client Local Port           : 514
//
//	Index   IP Address/Hostname     Severity    Port   Status  Mode  Auth  Cert#
//	----- ------------------------ ---------- ------ --------- ----- ----- -----
//	1     10.1.5.1                 info       514    Active    udp
//
// THE HOST TABLE'S COLUMN SET DIFFERS BY FIRMWARE: the M4300s emit eight
// columns (through Cert#), gsm7252ps only the first five. Both are parsed by
// taking the first five whitespace-separated fields and ignoring anything
// after Status, so neither shape can shift a value into the wrong field.
// Deliberately NOT ruler-based (unlike every other table this package
// parses, iterTableRows): the real output splits cleanly on whitespace
// here, and the host address column can never legitimately contain a
// space -- mirroring Python's own `line.split()`, not `_ruler_spans`.
//
// Raises (wraps ErrCliCommandRejected) if loggingText is not a logging
// block at all. This used to return SyslogConfig{Enabled: false, ...} for
// ANY unparseable input -- so a switch answering "Command not found" was
// reported as "remote logging is off, no collectors, source port 0". That
// is a confident wrong answer to a question that was never answered, and a
// fabricated 0 besides.
func parseSyslog(loggingText, hostsText string) (model.SyslogConfig, error) {
	fields := colonFields(loggingText)
	enabledText, hasEnabled := fields["Syslog Logging"]
	portText, hasPort := fields["Logging Client Local Port"]
	if !hasEnabled || !hasPort {
		return model.SyslogConfig{}, errAnswer(loggingText,
			"`show logging` did not return a logging block (no 'Syslog Logging'/'Logging Client Local Port' line); the device said: %s",
			truncateWords(loggingText, 200))
	}
	enabled := strings.EqualFold(strings.TrimSpace(enabledText), "enabled")
	localPort, ok := parseInt(portText)
	if !ok {
		return model.SyslogConfig{}, fmt.Errorf("%w: `show logging` reported a non-numeric local port %q",
			ErrCliCommandRejected, strings.TrimSpace(portText))
	}

	var servers []model.SyslogServer
	for _, line := range splitLines(hostsText) {
		cells := strings.Fields(line)
		// A data row starts with the integer index; the header and the
		// dashed rule under it do not, which is what filters them out. Gated
		// on digitsOnly (not parseInt) to mirror the pin's `not
		// cells[0].isdigit()` exactly (parse.py:881, pin b26eb1f): a SIGNED
		// first cell ("-1", "+1") is not a real index and must skip the row,
		// not parse as a negative one.
		if len(cells) < 5 || !digitsOnly(cells[0]) {
			continue
		}
		index, ok := parseInt(cells[0])
		if !ok {
			continue
		}
		host, severityWord, portCellText, statusText := cells[1], cells[2], cells[3], cells[4]
		// digitsOnly-gated (not a bare parseInt fallback) to mirror the
		// pin's `int(port) if port.isdigit() else 0` exactly (parse.py:887):
		// a signed Port cell must zero out, not parse as a negative port.
		var port int
		if digitsOnly(portCellText) {
			port, _ = parseInt(portCellText)
		}
		severity, err := model.SyslogSeverity(severityWord)
		if err != nil {
			return model.SyslogConfig{}, err
		}
		idx := index
		servers = append(servers, model.SyslogServer{
			Host:     host,
			Port:     port,
			Severity: severity,
			Active:   strings.EqualFold(statusText, "active"),
			// The table's OWN Index, kept rather than discarded: it is the
			// handle `logging host remove <index>` addresses, and it is
			// SPARSE. Measured on m4300-24x 10.1.5.13 (2026-08-05), where
			// the rows were Index 1 and Index 3 with nothing at 2 -- so a
			// remover using the row's POSITION would have addressed the
			// wrong row (and did, until this was found).
			Index: &idx,
		})
	}
	return model.SyslogConfig{Enabled: enabled, LocalPort: localPort, Servers: servers}, nil
}

// parseHostname parses "show hosts" into the switch's host name, mirroring
// Python parse.parse_hostname EXACTLY. The command reports far more than the
// name -- DNS servers, the domain list, resolver retry counts, the static
// host-to-address table -- and only the first labelled field is wanted.
//
// This is deliberately NOT "show running-config | include hostname": the two
// report different values on real hardware (see snmp.SysName's own doc
// comment for the measured m4300-16x example), and "show hosts" is the one
// that matches SNMP's sysName, so parsing it is what stops the CLI and SNMP
// backends disagreeing about the same switch.
//
// Raises (wraps ErrCliCommandRejected, mirroring Python's CliCommandError)
// rather than returning "" when the label is absent: every FASTPATH switch
// measured answers it, so silence means the command failed or the output
// drifted, and a blank host name would be a fabrication.
func parseHostname(text string) (string, error) {
	name, ok := labelledValues(text)["Host name"]
	if !ok {
		return "", errAnswer(text, "`show hosts` output carries no 'Host name' field; got: %s", truncateWords(text, 200))
	}
	return name, nil
}

// truncateWords collapses text's whitespace to single spaces (mirroring
// Python's `" ".join(text.split())`, via the same whitespaceRE this package
// already uses for that collapse) and truncates to at most n runes,
// mirroring the `[:200]` slice Python's own CliCommandError messages use --
// used only to keep an error message's echoed device output bounded.
func truncateWords(text string, n int) string {
	joined := strings.TrimSpace(whitespaceRE.ReplaceAllString(text, " "))
	r := []rune(joined)
	if len(r) > n {
		r = r[:n]
	}
	return string(r)
}

// parseUint64 is the uint64 value of text with surrounding whitespace
// trimmed, or ok=false for empty/non-numeric/negative text. Traffic
// counters are the only field in this package wide enough to need this
// (rather than parseInt): FASTPATH 64-bit octet counters can exceed
// math.MaxInt32 (dossier §2.19, e.g. an M4300 rx_bytes of
// 15294247267585), and model.PortStats' counter fields are *uint64 to
// match the SNMP/NSDP/HTTP backends' own ifHCInOctets/ifHCOutOctets shape.
// Mirrors Python _int's "unparseable -> None, never a fabricated 0"
// contract for this field width.
func parseUint64(text string) (uint64, bool) {
	v, err := strconv.ParseUint(strings.TrimSpace(text), 10, 64)
	if err != nil {
		return 0, false
	}
	return v, true
}

// The labels of "show interface ethernet <iface>" that parseInterfaceCounters reads.
const (
	counterRxBytesLabel      = "Total Packets Received (Octets)"
	counterTxBytesLabel      = "Total Packets Transmitted (Octets)"
	counterRxPacketsLabel    = "Total Packets Received Without Errors"
	counterTxPacketsLabel    = "Total Packets Transmitted Successfully"
	counterRxErrorsLabel     = "Total Packets Received with MAC Errors"
	counterTxErrorsLabel     = "Total Transmit Errors"
	counterRxUnicastLabel    = "Unicast Packets Received"
	counterRxMulticastLabel  = "Multicast Packets Received"
	counterRxBroadcastLabel  = "Broadcast Packets Received"
	counterTxUnicastLabel    = "Unicast Packets Transmitted"
	counterTxMulticastLabel  = "Multicast Packets Transmitted"
	counterTxBroadcastLabel  = "Broadcast Packets Transmitted"
	counterRxDiscardsLabel   = "Receive Packets Discarded"
	counterTxDiscardsLabel   = "Transmit Packets Discarded"
	counterJabbersLabel      = "Jabbers Received"
	counterFragmentsLabel    = "Fragments Received"
	counterUndersizeLabel    = "Undersize Received"
	counterAlignmentLabel    = "Alignment Errors"
	counterFCSLabel          = "FCS Errors"
	counterOneCollisionLabel = "Single Collision Frames"
	counterCollisionsLabel   = "Multiple Collision Frames"
)

// parseInterfaceCounters parses "show interface ethernet <iface>". The output does
// not say which port it is of, so the caller does. A counter that is missing, or no
// number, is nil.
func parseInterfaceCounters(text string, port int) model.PortStats {
	fields := labelledValues(text)
	get := func(label string) *uint64 {
		if v, ok := parseUint64(fields[label]); ok {
			return &v
		}
		return nil
	}
	return model.PortStats{
		Port:              port,
		RxBytes:           get(counterRxBytesLabel),
		TxBytes:           get(counterTxBytesLabel),
		RxPackets:         get(counterRxPacketsLabel),
		TxPackets:         get(counterTxPacketsLabel),
		RxErrors:          get(counterRxErrorsLabel),
		TxErrors:          get(counterTxErrorsLabel),
		RxUnicast:         get(counterRxUnicastLabel),
		RxMulticast:       get(counterRxMulticastLabel),
		RxBroadcast:       get(counterRxBroadcastLabel),
		TxUnicast:         get(counterTxUnicastLabel),
		TxMulticast:       get(counterTxMulticastLabel),
		TxBroadcast:       get(counterTxBroadcastLabel),
		RxDiscards:        get(counterRxDiscardsLabel),
		TxDiscards:        get(counterTxDiscardsLabel),
		RxFCSErrors:       get(counterFCSLabel),
		RxAlignmentErrors: get(counterAlignmentLabel),
		RxTooShort:        get(counterUndersizeLabel),
		RxFragments:       get(counterFragmentsLabel),
		RxJabbers:         get(counterJabbersLabel),
		Collisions:        counters.Sum(get(counterOneCollisionLabel), get(counterCollisionsLabel)),
	}
}

// ---------------------------------------------------------------------
// show users / show ip http / show telnetcon / show ip ssh -- local login
// accounts and management-service state. Ported field-for-field from the
// pinned python-netgear-switch-library @ b26eb1f, src/netgear_switch/
// protocols/cli/parse.py's parse_users (parse.py:772-809) and
// parse_services (parse.py:707-764).
//
// PRINCIPLE-5 NOTE: unlike every other entity parser in this file, these two
// have NO captured device-transcript FIXTURE FILE on the Python side (no
// tests/fixtures/cli/*users*.txt or *_ip_http*.txt exists at this pin) --
// only an inline docstring transcript in parse_users's own doc comment plus
// the live-verified value tables recorded in the Python commit messages that
// introduced these two ops (4619e3c "feat(cli): read the switch's local user
// accounts", 2c7ddff "feat(cli): read which management services are
// enabled"). The parser LOGIC below is still a faithful field-for-field
// port; the fixture-test data used to exercise it (parse_test.go) is
// labelled per the same caveat rather than claimed as a captured device
// capture.
// ---------------------------------------------------------------------

// enabledText reports whether text is one of FASTPATH's two spellings of
// "on", mirroring Python _enabled (parse.py:702-704): "FASTPATH spells this
// two ways: 'Enabled' and 'Enable'." "yes" is also accepted, mirroring
// Python's exact set literal, even though no FASTPATH command measured so
// far actually emits it.
func enabledText(text string) bool {
	switch strings.ToLower(strings.TrimSpace(text)) {
	case "enabled", "enable", "yes":
		return true
	default:
		return false
	}
}

// parseUsers parses "show users" into the switch's local login accounts,
// mirroring Python parse_users (parse.py:772-809) EXACTLY. Sliced by the
// ruler rather than split on whitespace: an access mode legitimately
// contains a space ("Read Only", "Read/Write"), and a naive split would
// tear it in half. The ACCESS-MODE VOCABULARY differs by firmware -- see
// model.PrivilegedAccessModes -- so the raw text is preserved on
// SwitchUser.AccessMode and only the normalised Privileged flag interprets
// it. A row with a blank first cell (the account-count summary line some
// firmware images print below the table) is skipped, never fabricated into
// a nameless account.
func parseUsers(text string) []model.SwitchUser {
	var out []model.SwitchUser
	for _, cells := range iterTableRows(text, "") {
		if len(cells) == 0 || strings.TrimSpace(cells[0]) == "" {
			continue
		}
		padded := append(append([]string{}, cells...), "", "", "", "")
		name := strings.TrimSpace(padded[0])
		access := strings.TrimSpace(padded[1])
		snmpAccess := strings.TrimSpace(padded[2])
		snmpAuth := strings.TrimSpace(padded[3])
		snmpEnc := strings.TrimSpace(padded[4])
		u := model.SwitchUser{
			Name:       name,
			AccessMode: access,
			Privileged: model.PrivilegedAccess(access),
		}
		if snmpAccess != "" {
			u.SNMPv3Access = model.Ptr(snmpAccess)
		}
		if snmpAuth != "" {
			u.SNMPv3Auth = model.Ptr(snmpAuth)
		}
		if snmpEnc != "" {
			u.SNMPv3Encryption = model.Ptr(snmpEnc)
		}
		out = append(out, u)
	}
	return out
}

// parseServices parses the three commands FASTPATH splits management-
// service state across into the four model.ServiceStatus values, mirroring
// Python parse_services (parse.py:707-764) EXACTLY, including its return
// ORDER (http, https, telnet, ssh -- NOT the webui package's http/https/
// ssh/telnet order; the two backends genuinely disagree here, and this Go
// port preserves that rather than "fixing" it, per the pinned Python
// source's own literal return-list order).
//
// httpText ("show ip http") carries BOTH the plain and secure web servers.
// telnetText ("show telnetcon" -- NOT "show telnet", which reports the
// switch as an outbound telnet CLIENT) reports the INBOUND server. sshText
// ("show ip ssh") writes its labels WITH a trailing colon before the dotted
// leader ("Administrative Mode: ......... Enabled"), unlike every other
// FASTPATH scalar command -- labelledValues's regex captures the colon as
// part of the label, so it is stripped explicitly here before lookup.
//
// Unlike Python, a service whose line is missing, or says something other than
// on or off, is an error and not a disabled service.
func parseServices(httpText, telnetText, sshText string) ([]model.ServiceStatus, error) {
	var out []model.ServiceStatus
	for _, s := range []struct{ name, text, label, port string }{
		{"http", httpText, "HTTP Mode (Unsecure)", "HTTP Port"},
		{"https", httpText, "HTTP Mode (Secure)", "Secure Port"},
		{"telnet", telnetText, "Telnet Server Admin Mode", "Telnet Server Port"},
		{"ssh", sshText, "Administrative Mode", "SSH Port"},
	} {
		on, _, err := serviceState(s.text, s.label)
		if err != nil {
			return nil, err
		}
		out = append(out, model.ServiceStatus{Name: s.name, Enabled: on, Port: parseIntPtr(serviceFields(s.text)[s.port])})
	}
	return out, nil
}

// serviceFields is labelledValues without the colons that end the labels of
// "show ip ssh". It strips all of them, as the pin's `k.rstrip(":")` does.
func serviceFields(text string) map[string]string {
	fields := map[string]string{}
	for k, v := range labelledValues(text) {
		fields[strings.TrimSpace(strings.TrimRight(k, ":"))] = v
	}
	return fields
}

// serviceState reads whether the service that label stands for is on, and the
// switch's own word for it. Only "Enabled" and "Enable" have been captured. The
// words for off are ASSUMED to be their opposites; the captured port and VLAN
// tables do print "Disable".
func serviceState(text, label string) (on bool, shown string, err error) {
	shown = serviceFields(text)[label]
	if enabledText(shown) {
		return true, shown, nil
	}
	switch strings.ToLower(strings.TrimSpace(shown)) {
	case "disabled", "disable":
		return false, shown, nil
	}
	if shown != "" { // the word itself, which a user needs to report
		return false, "", errCliCommand("the switch says %q for %q, which is neither on nor off", truncateWords(shown, 200), label)
	}
	return false, "", errAnswer(text, "the switch does not say whether %q is on or off: %s", label, truncateWords(text, 200))
}

// parseIntPtr returns a pointer to the integer value of text, or nil when
// text is empty/unparseable, mirroring Python's `_int(...)` returning None
// for a label the firmware never printed -- e.g. the gsm7252ps prints no
// "SSH Port" line at all, so that port is honestly nil rather than assumed
// to be 22.
func parseIntPtr(text string) *int {
	v, ok := parseInt(text)
	if !ok {
		return nil
	}
	return model.Ptr(v)
}
