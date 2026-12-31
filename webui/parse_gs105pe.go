package webui

// Ported field-for-field from
// src/netgear_switch/protocols/http/parse.py at pin b26eb1f in
// python-netgear-switch-library (frozen snapshot worktree
// go-port-pin-b26eb1f). Any discrepancy between this file and that pin is a
// bug in this file, not a deliberate deviation, unless called out in a
// comment.
//
// This file carries the HTMLDialectGS105PE dialect's own parsers, LIVE-
// VERIFIED on a real GS105PE (10.1.5.29/.30) -- source lines 363-483
// (_GS105PE_ROW_RE/_HIDDEN_VALUE_RE, parse_gs105pe_port_status/pvids/
// stats). GS105PE's VLAN-checkbox page (8021qCf.cgi), membership page
// (8021qMembe.cgi) and login page (login.cgi) are BYTE-IDENTICAL in shape
// to gs305ep's -- confirmed against webui/testdata/http/gs105pe_vlancfg.html
// /gs105pe_membership.html -- so this dialect reuses parse_standard.go's
// ParseVLANIDs, ParseMembership, ParseSelectedVlan, ParseLoginRand and
// ParseCSRFHash verbatim rather than redefining them; only port-status/
// PVID/stats get their own parser here because GS105PE's own portID row
// shape differs from gs305ep's (never closed, and portStatistics.cgi
// specifically carries a trailing `name="portID"` attribute the other
// GS105PE pages don't).
//
// GS105PE's real firmware never closes a `<tr class="portID">` row either
// (the same quirk GS110EMX has -- see parse_gs110emx.go's header comment
// for why this needs splitOpenRows rather than a literal regexp port of
// Python's `(?=<tr|</table>)` lookahead), so every parser here reuses that
// same helper with gs105peRowStartRE.

import (
	"regexp"
	"strconv"
	"strings"

	"github.com/mithro/go-netgear-switch-library/internal/adminmode"
	"github.com/mithro/go-netgear-switch-library/model"
)

// gs105peRowStartRE mirrors Python parse._GS105PE_ROW_RE's start half: real
// firmware writes `<tr class="portID">` on status.cgi/portPVID.cgi but
// `<tr class="portID" name="portID">` on portStatistics.cgi specifically, so
// (unlike gs110emxRowStartRE) this tolerates trailing attributes.
var gs105peRowStartRE = regexp.MustCompile(`<tr class="portID"[^>]*>`)

// gs105peDescribedRE matches the headings of a status.cgi whose third column is
// the port's description.
var gs105peDescribedRE = regexp.MustCompile(`>Port</td>\s*<td[^>]*>Port Description</td>`)

// ParseGS105PEPortStatus parses the gs105pe port status page (status.cgi).
// SpeedMbps is nil on a port that is down. The page does not say the duplex of a
// link, so FullDuplex is always nil. SpeedConfig is nil for a disabled port, since
// that is one of the choices for its speed.
//
// Firmware V1.6.0.17 has a column with the port's description that V1.6.0.4 does
// not have. Description is nil where the port or the page has none. The page has no
// names, so Name is nil. Any other set of columns is an error.
//
// No capture has a disabled port, so its status word is not known. Any is
// accepted if the port is disabled and its linked speed is "No Speed".
func ParseGS105PEPortStatus(html string) ([]model.PortStatus, error) {
	rows := splitOpenRows(html, gs105peRowStartRE)
	if len(rows) == 0 {
		return nil, errUnexpectedPage(`status.cgi: expected <tr class="portID"> rows, found none`)
	}
	// checkbox, port, status, speed, linked speed, flow control, MTU
	columns, described := 7, gs105peDescribedRE.MatchString(html)
	if described {
		columns = 8
	}
	out := make([]model.PortStatus, 0, len(rows))
	seen := map[int]bool{}
	for _, row := range rows {
		c := cells(row)
		if len(c) != columns {
			return nil, errUnexpectedPage("status.cgi: expected %d <td> columns per portID row (port description: %v), got %d", columns, described, len(c))
		}
		var description *string
		if described {
			description = plusDescription(c[2])
			c = append(c[:2:2], c[3:]...)
		}
		port, ok := parseIntCell(c[1])
		if !ok {
			return nil, errUnexpectedPage("status.cgi: could not parse a port number from column %q", c[1])
		}
		if seen[port] {
			return nil, errUnexpectedPage("status.cgi: port %d occurs more than once", port)
		}
		seen[port] = true
		mode := plusMode(c[3])
		link := strings.ToLower(c[2])
		if link != "up" && link != "down" && (mode.On == nil || *mode.On || c[4] != "No Speed") {
			return nil, errUnexpectedPage("status.cgi: port %d has the status %q, want Up or Down", port, c[2])
		}
		var speed *int
		if link == "up" {
			v, ok := speedTextToMbps(c[4])
			if !ok {
				return nil, errUnexpectedPage("status.cgi: port %d is up with the linked speed %q", port, c[4])
			}
			speed = &v
		}
		status := model.PortStatus{
			Port:        port,
			Description: description,
			LinkUp:      link == "up",
			SpeedMbps:   speed,
			FlowControl: textFlowControl(c[5]),
			SpeedConfig: textSpeedSetting(c[3]),
		}
		adminmode.Set(&status, mode)
		out = append(out, status)
	}
	if err := adminmode.Check(out); err != nil {
		return nil, errUnexpectedPage("status.cgi: %v", err)
	}
	return out, nil
}

// ParseGS105PEPVIDs parses the gs105pe PVID page (portPVID.cgi).
func ParseGS105PEPVIDs(html string) ([]model.Pvid, error) {
	rows := splitOpenRows(html, gs105peRowStartRE)
	if len(rows) == 0 {
		return nil, errUnexpectedPage(`portPVID.cgi: expected <tr class="portID"> rows, found none`)
	}
	out := make([]model.Pvid, 0, len(rows))
	seen := map[int]bool{}
	for _, row := range rows {
		c := cells(row)
		if len(c) < 3 {
			return nil, errUnexpectedPage("portPVID.cgi: expected >=3 <td> columns per portID row, got %d", len(c))
		}
		port, portOK := parseIntCell(c[1])
		pvid, pvidOK := parseIntCell(c[2])
		if !portOK || !pvidOK {
			return nil, errUnexpectedPage("portPVID.cgi: could not parse port/PVID from row %v", c)
		}
		if seen[port] {
			return nil, errUnexpectedPage("portPVID.cgi: port %d occurs more than once", port)
		}
		seen[port] = true
		out = append(out, model.Pvid{Port: port, Vlan: pvid})
	}
	return out, nil
}

// hiddenValueRE mirrors Python parse._HIDDEN_VALUE_RE: a bare
// `<input type="hidden" value="N">` half-counter, with no `name` attribute
// (that's what makes it invisible to the generic cells() <td> scan -- these
// inputs live directly inside the row, not inside a labelled <td>).
var hiddenValueRE = regexp.MustCompile(`<input type="hidden" value="(\d+)">`)

// hiddenCounters reads the three counters of a port on portStatistics.cgi: bytes
// received, bytes sent and CRC errors, each in two hidden halves of 32 bits.
func hiddenCounters(port int, row string) (model.PortStats, error) {
	inputs := hiddenValueRE.FindAllStringSubmatch(row, -1)
	if len(inputs) != 6 {
		return model.PortStats{}, errUnexpectedPage("portStatistics.cgi: port %d expected 6 hidden counter halves (rx/tx/crc hi+lo), got %d", port, len(inputs))
	}
	var counters [3]uint64
	for i, input := range inputs {
		half, err := strconv.ParseUint(input[1], 10, 32)
		if err != nil {
			return model.PortStats{}, errUnexpectedPage("portStatistics.cgi: port %d invalid hidden counter half %q", port, input[1])
		}
		counters[i/2] = counters[i/2]<<32 | half
	}
	return model.PortStats{Port: port, RxBytes: &counters[0], TxBytes: &counters[1], RxFCSErrors: &counters[2]}, nil
}

// ParseGS105PEStats parses the gs105pe counter page (portStatistics.cgi). It
// fills RxBytes, TxBytes and RxFCSErrors (CRC errors) as full 64-bit counters. The
// visible cells are partly filled in by JavaScript, so the values come from the
// hidden inputs behind them, which agreed with the NSDP counters of a real
// switch (10.1.5.30).
func ParseGS105PEStats(html string) ([]model.PortStats, error) {
	rows := splitOpenRows(html, gs105peRowStartRE)
	if len(rows) == 0 {
		return nil, errUnexpectedPage(`portStatistics.cgi: expected <tr class="portID"> rows, found none`)
	}
	out := make([]model.PortStats, 0, len(rows))
	seen := map[int]bool{}
	for _, row := range rows {
		c := cells(row)
		var port int
		var ok bool
		if len(c) > 0 {
			port, ok = parseIntCell(c[0])
		}
		if !ok {
			return nil, errUnexpectedPage("portStatistics.cgi: could not parse a port number from row %v", c)
		}
		if seen[port] {
			return nil, errUnexpectedPage("portStatistics.cgi: port %d occurs more than once", port)
		}
		seen[port] = true
		stats, err := hiddenCounters(port, row)
		if err != nil {
			return nil, err
		}
		out = append(out, stats)
	}
	return out, nil
}

// gs105peDHCPSelectRE mirrors Python parse.parse_gs105pe_sysinfo's inline
// DHCP-mode scrape: a `<select id="dhcpMode">` whose FIRST `<option
// value="1">` carries `selected` means Enable/DHCP; `"0"` means
// Disable/static.
var gs105peDHCPSelectRE = regexp.MustCompile(`(?s)<select[^>]*id="dhcpMode".*?<option value="1"[^>]*selected`)

// ParseGS105PESysInfo parses the gs105pe system page (switch_info.cgi). The
// error names every field that is missing or cannot be read. A host name that is missing or
// cannot be read is not an error: see [HTTPSysInfo].
func ParseGS105PESysInfo(html string) (HTTPSysInfo, error) {
	productName, okProduct := labeledCell(html, "Product Name")
	serialNumber, okSerial := labeledCell(html, "Serial Number")
	macAddress, okMAC := labeledCell(html, "MAC Address")
	firmwareVersion, okFirmware := labeledCell(html, "Firmware Version")
	ipAddress, okIP := namedInputValue(html, "ip_address")
	subnetMask, okMask := namedInputValue(html, "subnet_mask")
	gatewayAddress, okGateway := namedInputValue(html, "gateway_address")
	switchName, okName := namedInputValue(html, "switch_name")

	var missing []string
	for _, f := range []struct {
		name string
		ok   bool
	}{
		{"Product Name", okProduct},
		{"Serial Number", okSerial},
		{"MAC Address", okMAC},
		{"Firmware Version", okFirmware},
		{"ip_address", okIP},
		{"subnet_mask", okMask},
		{"gateway_address", okGateway},
	} {
		if !f.ok {
			missing = append(missing, f.name)
		}
	}
	if len(missing) > 0 {
		return HTTPSysInfo{}, errUnexpectedPage("switch_info.cgi: missing or unreadable field(s): %s", strings.Join(missing, ", "))
	}
	ipMode := model.IPModeStatic
	if gs105peDHCPSelectRE.MatchString(html) {
		ipMode = model.IPModeDHCP
	}
	return HTTPSysInfo{
		ProductName:     productName,
		SwitchName:      switchName,
		NameUnreadable:  !okName && namesInput(html, "switch_name"),
		SerialNumber:    serialNumber,
		MacAddress:      macAddress,
		FirmwareVersion: firmwareVersion,
		IPMode:          ipMode,
		IPAddress:       ipAddress,
		SubnetMask:      subnetMask,
		GatewayAddress:  gatewayAddress,
	}, nil
}
