package webui

// Ported field-for-field from
// src/netgear_switch/protocols/http/parse.py at pin b26eb1f in
// python-netgear-switch-library (frozen snapshot worktree
// go-port-pin-b26eb1f). Any discrepancy between this file and that pin is a
// bug in this file, not a deliberate deviation, unless called out in a
// comment.
//
// This file carries the HTMLDialectGS110EMX dialect's parsers, GROUNDED in
// real captures from a physical GS110EMX (webui/testdata/http/
// gs110emx_*.html) -- source lines 66 (_OPEN_ROW_RE), 118-132
// (parse_gambit_token), 204-270 (parse_interface_stats/
// _speed_text_to_mbps), 273-360 (parse_gs110emx_port_status/pvids/
// vlan_ids), 2308-2338 (parse_gs110emx_port_form_fields).
//
// # RE2 has no general lookahead -- the manual open-row split
//
// Real GS110EMX firmware NEVER closes a `<tr class="portID">` row with
// `</tr>` (verified in every gs110emx_*.html capture -- only the enclosing
// table's own closing tags exist between port rows). Python's
// _OPEN_ROW_RE cuts each row at the next `<tr` or `</table>` using a
// zero-width lookahead: `r'<tr class="portID">(.*?)(?=<tr|</table>)'`. Go's
// regexp package (RE2) does not support lookahead at all, so this is NOT a
// literal regex port: splitOpenRows below reproduces the exact same
// semantics by finding every occurrence of the row-start pattern, then for
// each one slicing its content up to whichever comes first in the
// remaining text -- a literal "<tr" substring (ANY tag starting with those
// three characters, not only another portID row) or a literal "</table>"
// substring. This is the single trickiest regex-compat trap in the parser
// set (dossier D-HTTP-P §7.2/§8.1 trap 1) -- see splitOpenRows's own doc
// comment for why this is a faithful, not merely approximate, port of
// Python's non-greedy-`.*?`-plus-lookahead behavior under re.findall's
// leftmost-non-overlapping search order.
//
// parse_gs105pe.go's ParseGS105PE* parsers reuse splitOpenRows with their
// own row-start pattern (gs105peRowStartRE) -- GS105PE's real firmware has
// the identical "never closes the row" quirk, just with an extra optional
// trailing attribute on the open tag.

import (
	"maps"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/mithro/go-netgear-switch-library/internal/adminmode"
	"github.com/mithro/go-netgear-switch-library/model"
)

// gs110emxRowStartRE is the START half of Python's _OPEN_ROW_RE: the literal
// opening tag, with no trailing-attribute tolerance (GS110EMX's own capture
// never carries one; contrast gs105peRowStartRE).
var gs110emxRowStartRE = regexp.MustCompile(`<tr class="portID">`)

// splitOpenRows reproduces Python's `<row-start>(.*?)(?=<tr|</table>)`
// open-row pattern without RE2 lookahead support (see this file's header
// comment). For every non-overlapping match of startRE (found the same way
// Python's re.findall would, leftmost-first), the row's content runs from
// the end of that match to whichever comes first in the remaining text: the
// next literal "<tr" substring or the next literal "</table>" substring.
// This is exactly equivalent to Python's non-greedy `.*?` plus lookahead:
// the lookahead only tests for "<tr"/"</table>" without consuming, so
// Python's next findall search resumes at that same cut point -- and when
// the next real row immediately follows (the common case), startRE matches
// again at that exact position, reproducing Python's per-row boundaries
// precisely. An intervening non-portID "<tr" (or "</table>") correctly
// terminates the PREVIOUS row's content either way, whether or not it goes
// on to start a new match.
func splitOpenRows(html string, startRE *regexp.Regexp) []string {
	starts := startRE.FindAllStringIndex(html, -1)
	rows := make([]string, 0, len(starts))
	for _, s := range starts {
		rest := html[s[1]:]
		cut := len(rest)
		if i := strings.Index(rest, "<tr"); i >= 0 && i < cut {
			cut = i
		}
		if i := strings.Index(rest, "</table>"); i >= 0 && i < cut {
			cut = i
		}
		rows = append(rows, rest[:cut])
	}
	return rows
}

var gambitTokenRE = regexp.MustCompile(`name=["']Gambit["'][^>]*value=["']([^"']*)["']`)

// ParseGambitToken returns the session token in the answer to a gs110emx login.
// ok is false if the page has no such field. An empty token with ok true is a
// refused login; [ParseLoginErrMsg] may say why.
func ParseGambitToken(html string) (string, bool) {
	m := gambitTokenRE.FindStringSubmatch(html)
	if m == nil {
		return "", false
	}
	return m[1], true
}

var speedRE = regexp.MustCompile(`(?i)(\d+(?:\.\d+)?)\s*([GM])`)

// speedTextToMbps converts port-status speed text to Mbps ("10G Full" ->
// 10000, "2.5G" -> 2500, "1000M Full" -> 1000, "No Speed" -> ok=false),
// mirroring Python parse._speed_text_to_mbps (source lines 249-270). Shared
// by ParseGS110EMXPortStatus and parse_gs105pe.go's
// ParseGS105PEPortStatus. The FRACTIONAL form matters: the GS110EMX's
// NBASE-T ports negotiate "2.5G"/"5G" with multi-gig clients -- matching
// only `(\d+)` would backtrack past the "2." in "2.5G" and misread it as
// "5G" -> 5000.
func speedTextToMbps(text string) (int, bool) {
	m := speedRE.FindStringSubmatch(text)
	if m == nil {
		return 0, false
	}
	value, err := strconv.ParseFloat(m[1], 64)
	if err != nil {
		return 0, false
	}
	if strings.EqualFold(m[2], "G") {
		value *= 1000
	}
	return int(value), true
}

// ParseGS110EMXPortStatus parses the gs110emx port page (port_settings.html).
// SpeedMbps is nil on a port that is down, and 2500 and 5000 are possible. The
// page has a description but no name, so Name is nil. Unlike NSDP, this page shows whether
// a port is administratively disabled. Disabled is one of the choices for its speed,
// so SpeedConfig is nil then.
func ParseGS110EMXPortStatus(html string) ([]model.PortStatus, error) {
	return allLinksKnown(parseGS110EMXPorts(html))
}

func parseGS110EMXPorts(html string) (portRows, error) {
	rows := splitOpenRows(html, gs110emxRowStartRE)
	if len(rows) == 0 {
		return portRows{}, errUnexpectedPage(`port_settings.html: expected <tr class="portID"> rows, found none`)
	}
	var out portRows
	for _, row := range rows {
		c := cells(row)
		if len(c) < 7 {
			return portRows{}, errUnexpectedPage("port_settings.html: expected >=7 <td> columns per portID row, got %d", len(c))
		}
		port, ok := parseIntCell(c[1])
		if !ok {
			return portRows{}, errUnexpectedPage("port_settings.html: could not parse a port number from column %q", c[1])
		}
		link := strings.ToLower(strings.TrimSpace(c[3]))
		linkUp := link == "up"
		mode := plusMode(c[4])
		// No capture has a disabled port, so its status word is not known.
		if !linkUp && link != "down" && (mode.On == nil || *mode.On) {
			out.oddLink(port, errUnexpectedPage("port_settings.html: port %d has the status %q, want Up or Down", port, c[3]))
		}
		status := model.PortStatus{
			Port:        port,
			Description: plusDescription(c[2]),
			LinkUp:      linkUp,
			FlowControl: textFlowControl(c[6]),
			SpeedConfig: textSpeedSetting(c[4]),
		}
		if linkUp {
			if v, ok := speedTextToMbps(c[5]); ok {
				status.SpeedMbps = &v
			}
			status.FullDuplex = textDuplex(c[5])
		}
		adminmode.Set(&status, mode)
		out.ports = append(out.ports, status)
	}
	if err := adminmode.Check(out.ports); err != nil {
		return portRows{}, errUnexpectedPage("port_settings.html: %v", err)
	}
	return out, nil
}

// plusMode reads from a port's speed setting whether the port is on: Disable is one of
// the choices.
func plusMode(setting string) adminmode.Mode {
	setting = strings.TrimSpace(setting)
	word := strings.ToLower(setting)
	if !plusSpeedSettings[word] {
		return adminmode.Mode{Text: setting}
	}
	return adminmode.Mode{On: model.Ptr(word != "disable")}
}

// portRows is a port page, of which a writer needs one port only.
type portRows struct {
	ports []model.PortStatus
	// odd has an error for each port whose link status is not known. Its LinkUp
	// means nothing.
	odd map[int]error
}

func (r *portRows) oddLink(port int, err error) {
	if r.odd == nil {
		r.odd = map[int]error{}
	}
	r.odd[port] = err
}

// allLinksKnown returns the ports, or the error of the first with an odd link status.
func allLinksKnown(r portRows, err error) ([]model.PortStatus, error) {
	if err != nil {
		return nil, err
	}
	for _, p := range r.ports {
		if err := r.odd[p.Port]; err != nil {
			return nil, err
		}
	}
	return r.ports, nil
}

// port returns one port, or nil if the page does not have it. What is odd about
// another port does not matter.
func (r portRows) port(port int) (*model.PortStatus, error) {
	for i := range r.ports {
		if r.ports[i].Port == port {
			return &r.ports[i], r.odd[port]
		}
	}
	return nil, nil
}

// plusDescription is the text an operator gave a port, or nil for none, which can
// also be a lone &nbsp;.
func plusDescription(text string) *string {
	if strings.TrimSpace(text) == "" {
		return nil
	}
	return &text
}

// plusSpeedSettings is what the port pages of the gs110emx, gs105pe and gs305ep
// all offer as a port's speed, in lower case.
var plusSpeedSettings = map[string]bool{
	"auto": true, "disable": true, "10m half": true, "10m full": true, "100m half": true, "100m full": true,
}

// ParseGS110EMXPVIDs parses the gs110emx PVID page (vlan_pvidsetting.html). A port
// shown twice, or a label that is not a plain number, is an error. No capture shows a
// row for a link aggregation group, and reading "LAG6" as port 6 would hide that
// port's own PVID.
func ParseGS110EMXPVIDs(html string) ([]model.Pvid, error) {
	rows, err := emxTableRows(html, "vlan_pvidsetting.html", []string{"<tr>", `<tr id="g_1_1" exclusive="">`}, `<tr class="portID">`, "portID")
	if err != nil {
		return nil, err
	}
	seen := map[int]bool{}
	out := make([]model.Pvid, 0, len(rows))
	for _, c := range rows {
		port, pvid := 0, 0
		if len(c) == 3 && isASCIIDigits(c[1]) && isASCIIDigits(c[2]) {
			port, _ = strconv.Atoi(c[1])
			pvid, _ = strconv.Atoi(c[2])
		}
		if port == 0 || pvid == 0 {
			return nil, errUnexpectedPage("vlan_pvidsetting.html: could not parse port/PVID from row %q", c)
		}
		if seen[port] {
			return nil, errUnexpectedPage("vlan_pvidsetting.html: port %d is shown twice", port)
		}
		seen[port] = true
		out = append(out, model.Pvid{Port: port, Vlan: pvid})
	}
	return out, nil
}

// ParseGS110EMXVlanIDs returns the VLAN IDs on the gs110emx VLAN page
// (Cf8021q.html), in ascending order. A row that cannot be read is an error, since
// a VLAN left out would look like one that the switch does not have.
func ParseGS110EMXVlanIDs(html string) ([]int, error) {
	vlans, err := parseEMXVlanRows(html)
	if err != nil {
		return nil, err
	}
	return slices.Sorted(maps.Keys(vlans)), nil
}

// ParseInterfaceStats parses the gs110emx counter page (interface_stats.html).
// It fills RxBytes, TxBytes and RxFCSErrors (CRC errors); the page has no other
// counters, so those are nil.
func ParseInterfaceStats(html string) ([]model.PortStats, error) {
	rows := splitOpenRows(html, gs110emxRowStartRE)
	if len(rows) == 0 {
		return nil, errUnexpectedPage(`interface_stats.html: expected <tr class="portID"> rows, found none`)
	}
	out := make([]model.PortStats, 0, len(rows))
	for _, row := range rows {
		c := cells(row)
		if len(c) < 4 {
			return nil, errUnexpectedPage("interface_stats.html: expected >=4 <td> columns per portID row, got %d", len(c))
		}
		port, ok := parseIntCell(c[0])
		if !ok {
			return nil, errUnexpectedPage("interface_stats.html: could not parse a port number from column %q", c[0])
		}
		out = append(out, model.PortStats{
			Port:        port,
			RxBytes:     uint64CellPtr(c[1]),
			TxBytes:     uint64CellPtr(c[2]),
			RxFCSErrors: uint64CellPtr(c[3]),
		})
	}
	return out, nil
}

// emxHiddenRE mirrors Python parse._EMX_HIDDEN_RE: every
// `name="..." value="..."` hidden-input pair inside a port row, in whatever
// order they appear.
var emxHiddenRE = regexp.MustCompile(`(?i)<input[^>]*name="(\w+)"[^>]*value="([^"]*)"`)

// ParseGS110EMXPortFormFields returns the hidden inputs of each port on the
// gs110emx port page (port_settings.html), by port number and then input name.
// [GS110EMXPortAdminForm] needs FLOW_CONTROL_MODE from it.
func ParseGS110EMXPortFormFields(html string) (map[int]map[string]string, error) {
	rows := splitOpenRows(html, gs110emxRowStartRE)
	out := make(map[int]map[string]string)
	for _, row := range rows {
		fields := make(map[string]string)
		for _, m := range emxHiddenRE.FindAllStringSubmatch(row, -1) {
			fields[m[1]] = m[2]
		}
		if port, ok := parseIntCell(fields["PORT_NO"]); ok {
			out[port] = fields
		}
	}
	if len(out) == 0 {
		return nil, errUnexpectedPage(`port_settings.html: no <tr class="portID"> rows with a PORT_NO`)
	}
	return out, nil
}

// labeledCell mirrors Python parse._labeled_cell: sysInfo.html's
// `<td>Label</td><td>value</td>` row shape, trimmed. Shared by ParseSysInfo
// (this file) and parse_gs105pe.go's ParseGS105PESysInfo -- both dialects'
// identity rows use the exact same two-cell shape, differing only in which
// labels/field names carry the mgmt-IP values (see each function's doc
// comment).
func labeledCell(html, label string) (string, bool) {
	re := regexp.MustCompile(`<td[^>]*>` + regexp.QuoteMeta(label) + `</td>\s*<td[^>]*>([^<]*)</td>`)
	m := re.FindStringSubmatch(html)
	if m == nil {
		return "", false
	}
	return strings.TrimSpace(m[1]), true
}

var (
	tagStartRE     = regexp.MustCompile(`(?i)<input\s`)
	tagAttributeRE = regexp.MustCompile(`\s+([\w:-]+)(?:\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'=<>]+)))?`)
	wholeInputRE   = regexp.MustCompile(`(?i)^<input((?:` + tagAttributeRE.String() + `)*)\s*/?>`)
)

// namedInputValue returns the value of the page's first input called name. Unlike Python's
// parse._named_input_value it ends the value at the quote that began it, so that "tim's
// switch" is not read as "tim". ok is false too if the tag is not well formed, as with a
// quote in the value that the page did not escape: where the value ends is not known then.
// Shared the same way as labeledCell.
func namedInputValue(html, name string) (value string, ok bool) {
	for _, at := range tagStartRE.FindAllStringIndex(html, -1) {
		tag := wholeInputRE.FindStringSubmatch(html[at[0]:])
		if tag == nil {
			continue
		}
		attributes := map[string]string{}
		for _, a := range tagAttributeRE.FindAllStringSubmatch(tag[1], -1) {
			key := strings.ToLower(a[1])
			if _, twice := attributes[key]; twice {
				key = "" // no attribute's name
			}
			attributes[key] = unescapeHTML(a[2] + a[3] + a[4])
		}
		if attributes["name"] == name {
			if _, twice := attributes[""]; twice {
				return "", false
			}
			value, ok = attributes["value"]
			return value, ok
		}
	}
	return "", false
}

// namesInput reports whether html has an attribute that names an input name, however the
// rest of its tag looks.
func namesInput(html, name string) bool {
	return regexp.MustCompile(`(?i)\bname\s*=\s*["']?` + regexp.QuoteMeta(name) + `\b`).MatchString(html)
}

// hostname returns the host name, or an error if the page has one that cannot be read.
func (i HTTPSysInfo) hostname() (string, error) {
	if i.NameUnreadable {
		return "", errUnexpectedPage("the switch name on the system page cannot be read, as with a quote in it that is not escaped")
	}
	return i.SwitchName, nil
}

// dhcpSelectValueRE mirrors Python parse.parse_sysinfo's inline
// `<tr data-select-value="(\d+)">` scrape wrapping the DHCP-mode <select>.
var dhcpSelectValueRE = regexp.MustCompile(`<tr data-select-value="(\d+)"`)

// ParseSysInfo parses the gs110emx system page (sysInfo.html). The error names
// every field that is missing or cannot be read. An unreadable host name alone is not an
// error: see [HTTPSysInfo].
func ParseSysInfo(html string) (HTTPSysInfo, error) {
	productName, okProduct := labeledCell(html, "Product Name")
	serialNumber, okSerial := labeledCell(html, "Serial Number")
	macAddress, okMAC := labeledCell(html, "MAC Address")
	firmwareVersion, okFirmware := labeledCell(html, "Firmware Version")
	switchName, okSwitchName := namedInputValue(html, "switch_name")
	ipAddress, okIP := namedInputValue(html, "IP_ADDRESS")
	subnetMask, okMask := namedInputValue(html, "SUBNET_MASK")
	gatewayAddress, okGateway := namedInputValue(html, "GATEWAY_ADDRESS")

	var missing []string
	for _, f := range []struct {
		name string
		ok   bool
	}{
		{"Product Name", okProduct},
		{"Serial Number", okSerial},
		{"MAC Address", okMAC},
		{"Firmware Version", okFirmware},
		{"switch_name", okSwitchName || namesInput(html, "switch_name")},
		{"IP_ADDRESS", okIP},
		{"SUBNET_MASK", okMask},
		{"GATEWAY_ADDRESS", okGateway},
	} {
		if !f.ok {
			missing = append(missing, f.name)
		}
	}
	dhcpSelect := dhcpSelectValueRE.FindStringSubmatch(html)
	if dhcpSelect == nil {
		missing = append(missing, "DHCP data-select-value")
	}
	if len(missing) > 0 {
		return HTTPSysInfo{}, errUnexpectedPage("sysInfo.html: missing or unreadable field(s): %s", strings.Join(missing, ", "))
	}
	// The capture, a static switch, has 0, and the page's select offers 1 for
	// Enable and 2 for Disable. SetHostname sends the mode back, so a value
	// guessed here could turn DHCP off.
	var ipMode model.IPMode
	switch dhcpSelect[1] {
	case "1":
		ipMode = model.IPModeDHCP
	case "0", "2":
		ipMode = model.IPModeStatic
	default:
		return HTTPSysInfo{}, errUnexpectedPage("sysInfo.html: DHCP data-select-value is %q, want 0, 1 or 2", dhcpSelect[1])
	}
	return HTTPSysInfo{
		ProductName:     productName,
		SwitchName:      switchName,
		NameUnreadable:  !okSwitchName,
		SerialNumber:    serialNumber,
		MacAddress:      macAddress,
		FirmwareVersion: firmwareVersion,
		IPMode:          ipMode,
		IPAddress:       ipAddress,
		SubnetMask:      subnetMask,
		GatewayAddress:  gatewayAddress,
	}, nil
}
