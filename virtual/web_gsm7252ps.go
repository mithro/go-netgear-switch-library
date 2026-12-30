package virtual

// web_gsm7252ps.go ports src/netgear_switch/virtual/web_gsm7252ps.py (the
// normative source; that repo is read-only from here -- pin b26eb1f,
// branch go-port-pin-b26eb1f). Any discrepancy between this file and that
// pin is a bug here, unless called out in a comment. See
// docs/superpowers/plans/2026-07-31-slice-06-dossier-http-readwrite-face.md
// §4 for the porting dossier this mirrors.
//
// GSM7252PS "XE FASTPATH" page renderers driven by *State.
//
// Reproduces the real page encoding rather than a convenient one. Every data
// cell is a hidden input whose NAME carries the ROW INSTANCE and whose
// id/xid carry the COLUMN COORDINATE, with NO field-name comment --
//
//	<TD class="def alt0" p="1.0.520" id=1_2_10><INPUT xid=1_2_10 TYPE=hidden
//	     NAME=1.0.52.v_1_2_10 VALUE="Link Up">Link Up</TD>
//
// which is exactly what webui.ParseXERows reads back, so the mock exercises
// the same column-coordinate-addressed parsing path real hardware does.
//
// sysInfo.html is NOT an XE page (see RenderXESysinfo): it uses plain
// bold-label/value cells and three status tables, which is what
// webui.ParseXELabelledValues/ParseXEMgmtIP/ParseXESensors read.
//
// See web_fastpath_xui.go's doc comment for why this is plain
// fmt.Sprintf/strings.Builder composition, not a fixture-marker template.

import (
	"fmt"
	"html"
	"strconv"
	"strings"
)

func xeIface(port int) string {
	return fmt.Sprintf("1/0/%d", port)
}

func xeCell(instance, xid, value string) string {
	return fmt.Sprintf(
		"<TD class=\"def alt0\" p=\"%s0\" id=%s><INPUT xid=%s TYPE=hidden NAME=%s.v_%s VALUE=\"%s\">%s</TD>\n",
		instance, xid, xid, instance, xid, value, value)
}

// xeHeaderCol is one XE page header cell (xid, text), kept as an ordered
// slice (not a map) so header column order is deterministic -- see
// fastpathButton's doc comment for why the whole package does this.
type xeHeaderCol struct {
	XID  string
	Text string
}

func xeHeader(cols []xeHeaderCol) string {
	var b strings.Builder
	for _, c := range cols {
		fmt.Fprintf(&b, "<TD class=\"def_TH alt0\" id=%s>%s</TD>\n", c.XID, c.Text)
	}
	return b.String()
}

// xePhysicalStatus is the Physical Status of a port on every managed model. The
// captures have "100 Mbps Full Duplex", "1000 Mbps", "10G Full " and, without link,
// "Unknown". Other speeds are assumed to look like the nearest of these.
func xePhysicalStatus(sim *PortSim) string {
	switch {
	case !sim.Link:
		return "Unknown"
	case sim.Speed < 1000:
		return fmt.Sprintf("%d Mbps Full Duplex", sim.Speed)
	case sim.Speed == 1000:
		return "1000 Mbps"
	default:
		return strconv.FormatFloat(float64(sim.Speed)/1000, 'f', -1, 64) + "G Full "
	}
}

// xePhysicalMode is the Physical Mode of a port on the GSM7252PS. The capture has
// "Auto" and "10G Full "; a slower speed is assumed to look as in the Physical Status.
func xePhysicalMode(sim *PortSim) string {
	speed, duplex := sim.speedSetting()
	if mbps, slow := strings.CutSuffix(speed, "M"); slow {
		return mbps + " Mbps " + duplex + " Duplex"
	}
	if speed == duplex {
		return speed
	}
	return speed + " " + duplex + " "
}

func xePage(body string) string {
	return "<html><body><form>\n<table>\n" + body + "</table></form></body></html>\n"
}

// xePhysicalPorts returns just the PHYSICAL ports, in order -- the real XE
// port/statistics/PVID/PoE pages list only physical ports, so rendering the
// extras (LAG/CPU/VLAN interfaces the SNMP-keyed seeds also carry) would
// make the HTTP reader report interfaces the web UI never shows. Mirrors
// Python web_gsm7252ps._physical_ports.
func xePhysicalPorts(state *State) []int {
	portCount := state.mustModel().PortCount
	var out []int
	for _, p := range sortedIntKeys(state.Ports) {
		if p <= portCount {
			out = append(out, p)
		}
	}
	return out
}

// The per-row selection checkbox names, taken from the LIVE pages (they
// differ per firmware and per page, which is why the writer scrapes them).
const (
	xePortsCheckbox = "gecb5"
	xePoECheckbox   = "gecb234"
)

// RenderXEPorts returns the port page of a gsm7252ps. errMsg is a refusal to
// show, or "".
func RenderXEPorts(state *State, errMsg string) string {
	return renderXEPorts(state, errMsg, xeIface, xePortsCheckbox, "/portsConfiguration.html",
		[]xePortColumn{{"1_2_8", "Physical Mode", xePhysicalMode}})
}

// RenderXEPortsWith is RenderXEPorts for any managed model, without the settings
// that only some models show. iface gives the name of a port, checkbox the name
// prefix of the row checkboxes, and path the page's own path.
func RenderXEPortsWith(state *State, errMsg string, iface func(int) string, checkbox, path string) string {
	return renderXEPorts(state, errMsg, iface, checkbox, path, nil)
}

// xePortColumn is a column that only some models have.
type xePortColumn struct {
	xid, header string
	value       func(*PortSim) string
}

func renderXEPorts(state *State, errMsg string, iface func(int) string, checkbox, path string, more []xePortColumn) string {
	header := []xeHeaderCol{
		{"1_2_1", "Port"},
		{"1_2_6", "Admin <br/> Mode"},
		{"1_2_9", "Physical Status"},
		{"1_2_10", "Link Status"},
		{"1_2_13", "ifindex"},
	}
	for _, c := range more {
		header = append(header, xeHeaderCol{c.xid, c.header})
	}
	body := xeHeader(header)
	ports := xePhysicalPorts(state)
	for index, port := range ports {
		sim := state.Ports[port]
		inst := fastpathInstance(index, len(ports))
		cells := xeCell(inst, "1_2_1", iface(port))
		cells += xeCell(inst, "1_2_6", enableDisable(sim.Admin))
		cells += xeCell(inst, "1_2_9", xePhysicalStatus(sim))
		cells += xeCell(inst, "1_2_10", linkUpDown(sim.Link))
		cells += xeCell(inst, "1_2_13", strconv.Itoa(port))
		for _, c := range more {
			cells += xeCell(inst, c.xid, html.EscapeString(c.value(sim)))
		}
		body += fastpathRow(inst, cells, checkbox)
	}
	return fastpathPage(path, fastpathNavRows()+"<table>\n"+body+"</table>\n",
		[]fastpathButton{{XID: "2_1_1", Label: "CANCEL"}, {XID: "2_1_2", Label: "APPLY"}},
		errMsg, "NetGear - Port Configuration")
}

func enableDisable(admin bool) string {
	if admin {
		return "Enable"
	}
	return "Disable"
}

func linkUpDown(link bool) string {
	if link {
		return "Link Up"
	}
	return "Link Down"
}

// ApplyXEPorts applies a form of the gsm7252ps port page and returns the
// refusal message, or "" if it was applied.
func ApplyXEPorts(state *State, form map[string]string) string {
	return applyFastpathPorts(state, form, xePortsCheckbox, xePhysicalPorts(state),
		fastpathPortColumns{physicalMode: "1_2_8"})
}

// ApplyXEPortsWith is ApplyXEPorts for any managed model; checkbox is as for
// RenderXEPortsWith.
func ApplyXEPortsWith(state *State, form map[string]string, checkbox string) string {
	return ApplyFastpathPortAdmin(state, form, checkbox, xePhysicalPorts(state))
}

// RenderXEPortStatistics returns the port statistics page. It counts packets;
// the switch shows no byte counts there. The gsm7252ps has no column for link down
// events. The time since the counters were cleared is left out.
func RenderXEPortStatistics(state *State) string {
	columns := []struct {
		xeHeaderCol
		value func(*PortSim) uint64
	}{
		{xeHeaderCol{"1_1_2", "Total Packets received without Errors"}, (*PortSim).rxPackets},
		{xeHeaderCol{"1_1_3", "Packets received with Errors"}, func(p *PortSim) uint64 { return total(p.RxErrors) }},
		{xeHeaderCol{"1_1_4", "Broadcast Packets received"}, func(p *PortSim) uint64 { return total(p.RxBcast) }},
		{xeHeaderCol{"1_1_5", "Packets transmitted without Errors"}, (*PortSim).txPackets},
		{xeHeaderCol{"1_1_6", "Transmit Packet Errors"}, func(p *PortSim) uint64 { return total(p.TxErrors) }},
		{xeHeaderCol{"1_1_7", "Collision Frames"}, func(p *PortSim) uint64 { return total(p.SingleCollisions, p.MultipleCollisions) }},
		{xeHeaderCol{"1_1_19", "Link down events"}, func(p *PortSim) uint64 { return total(p.LinkDownEvents) }},
	}
	if state.ModelKey == "gsm7252ps" {
		columns = columns[:len(columns)-1]
	}
	header := []xeHeaderCol{{"1_1_103", "Interface"}}
	for _, col := range columns {
		header = append(header, col.xeHeaderCol)
	}
	body := xeHeader(header)
	ports := xePhysicalPorts(state)
	for row, port := range ports {
		inst := fastpathInstance(row, len(ports))
		body += xeCell(inst, "1_1_103", xeIface(port))
		for _, col := range columns {
			body += xeCell(inst, col.XID, strconv.FormatUint(col.value(state.Ports[port]), 10))
		}
	}
	return xePage(body)
}

// RenderXEPvids returns the PVID page, with the configured and the current PVID
// of each port.
func RenderXEPvids(state *State) string {
	body := xeHeader([]xeHeaderCol{
		{"1_2_1", "Interface"},
		{"1_2_4", "Configured <br/> PVID"},
		{"1_2_9", "Current <br/> PVID"},
	})
	physical := map[int]bool{}
	for _, p := range xePhysicalPorts(state) {
		physical[p] = true
	}
	var rows []int
	for _, p := range sortedIntKeys(state.Pvids) {
		if physical[p] {
			rows = append(rows, p)
		}
	}
	for row, port := range rows {
		inst := fastpathInstance(row, len(rows))
		body += xeCell(inst, "1_2_1", xeIface(port))
		body += xeCell(inst, "1_2_4", strconv.Itoa(state.Pvids[port]))
		body += xeCell(inst, "1_2_9", strconv.Itoa(state.Pvids[port]))
	}
	return xePage(body)
}

// xeVlanEgressParts renders a VLAN's egress port list in the real
// firmware's format ("1/0/N, lag K"), including the lag entries that must
// NOT be expanded into physical ports. Shared by RenderXEVlans and (via its
// own iface func) RenderS3300Vlans.
func xeVlanEgressParts(vsim *VlanSim, portCount int, iface func(int) string) string {
	var physical, lags []int
	for _, p := range sortedIntKeys(vsim.Member) {
		if p <= portCount {
			physical = append(physical, p)
		} else {
			lags = append(lags, p)
		}
	}
	parts := make([]string, 0, len(physical)+len(lags))
	for _, p := range physical {
		parts = append(parts, iface(p))
	}
	for i := range lags {
		parts = append(parts, fmt.Sprintf("lag %d", i+1))
	}
	return strings.Join(parts, ", ")
}

// RenderXEVlans returns the VLAN status page: each VLAN with the ports that
// carry it.
func RenderXEVlans(state *State) string {
	portCount := state.mustModel().PortCount
	body := xeHeader([]xeHeaderCol{
		{"1_1_1", "VLAN <br/> ID"},
		{"1_1_2", "VLAN Name"},
		{"1_1_3", "VLAN Type"},
		{"1_1_4", "Member Ports"},
	})
	vids := sortedIntKeys(state.Vlans)
	for row, vid := range vids {
		vsim := state.Vlans[vid]
		inst := fastpathInstance(row, len(vids))
		body += xeCell(inst, "1_1_1", strconv.Itoa(vid))
		body += xeCell(inst, "1_1_2", vsim.Name)
		body += xeCell(inst, "1_1_3", vlanDefaultOrStatic(vid))
		body += xeCell(inst, "1_1_4", xeVlanEgressParts(vsim, portCount, xeIface))
	}
	return xePage(body)
}

func vlanDefaultOrStatic(vid int) string {
	if vid == 1 {
		return "Default"
	}
	return "Static"
}

// RenderXEMacTable returns the MAC table page.
func RenderXEMacTable(state *State) string {
	body := fmt.Sprintf(
		"<TR id=1_1 class=deftestme>\n"+
			"<TD class=defleft id=1_1_1>Total MAC Addresses</TD>\n"+
			"<TD class=defright id=1_1_1><INPUT xid=1_1_1 TYPE=hidden "+
			"NAME=v_1_1_1 VALUE=\"%d\"></TD>\n</TR>\n", len(state.Macs))
	body += xeHeader([]xeHeaderCol{
		{"1_2_1", "VLAN ID"},
		{"1_2_3", "MAC Address"},
		{"1_2_4", "Port"},
		{"1_2_6", "status"},
	})
	for row, entry := range state.Macs {
		inst := fastpathInstance(row, len(state.Macs))
		mac := formatMacUpper(entry.MacBytes)
		// The page names the INTERFACE an address was learned on (the
		// ifIndex-keyed port), not the raw bridge-port index.
		port := entry.BridgePort
		if p, ok := state.BridgePorts[entry.BridgePort]; ok {
			port = p
		}
		body += xeCell(inst, "1_2_1", strconv.Itoa(entry.Vlan))
		body += xeCell(inst, "1_2_3", mac)
		body += xeCell(inst, "1_2_4", xeIface(port))
		body += xeCell(inst, "1_2_6", "Learned")
	}
	return xePage(body)
}

func formatMacUpper(raw [6]byte) string {
	parts := make([]string, 6)
	for i, b := range raw {
		parts[i] = fmt.Sprintf("%02X", b)
	}
	return strings.Join(parts, ":")
}

// xeDetectText mirrors Python web_gsm7252ps._DETECT_TEXT: RFC3621
// pethPsePortDetectionStatus -> the real page's Status text. Only the codes
// the virtual state actually uses are mapped; anything else renders as the
// firmware's catch-all fault text rather than a fabricated status.
func xeDetectText(detect int) string {
	switch detect {
	case 1:
		return "Disabled"
	case 2:
		return "Searching"
	case 3:
		return "Delivering power"
	default:
		return "Other Fault"
	}
}

// xePoERWColumns is this page's read-write columns, in the order the
// firmware reports failures for them, mapped to the xeleName it prints.
// Mirrors Python web_gsm7252ps._POE_RW_COLUMNS.
var xePoERWColumns = []struct{ column, label string }{
	{"v_1_2_2", "Admin <br/> Mode"},
	{"v_1_2_20", "Port Reset"},
}

// xeNoListUnitRefusal is the refusal a real GSM7252PS answers when the POST
// omits the list unit. Mirrors Python web_gsm7252ps._no_list_unit_refusal.
func xeNoListUnitRefusal(form map[string]string, prefix string) string {
	var lines []string
	for _, c := range xePoERWColumns {
		if v, ok := form[prefix+c.column]; ok {
			lines = append(lines, fmt.Sprintf("Error! Failed to Set '%s' with '%s'", c.label, v))
		}
	}
	return strings.Join(lines, "\r\n")
}

// ApplyXEPoE applies a form of the gsm7252ps PoE page and returns the refusal
// message, or "" if it was applied.
func ApplyXEPoE(state *State, form map[string]string) string {
	return ApplyXEPoEWith(state, form, xePoECheckbox, true)
}

// ApplyXEPoEWith is ApplyXEPoE for any managed model. The form either sets
// whether PoE is enabled, with the configuration, or resets ports, by the button it names, and only
// checked rows change.
//
// unitRequired refuses a form without the page's unit field. The GSM7252PS
// firmware does this; the gsm7228ps and the M4300s carry the unit in each row
// and do not. checkbox is as for RenderXEPortsWith.
func ApplyXEPoEWith(state *State, form map[string]string, checkbox string, unitRequired bool) string {
	if !fastpathIsApply(form) {
		return ""
	}
	ports := sortedIntKeys(state.Poe)
	button, _ := fastpathPressed(form, "v_2_1_3", "v_2_1_2")
	for _, prefix := range fastpathCheckedRows(form, checkbox) {
		if unitRequired && !fastpathHasListUnit(form) {
			return xeNoListUnitRefusal(form, prefix)
		}
		parts := strings.Split(prefix, ".")
		if len(parts) < 2 {
			continue
		}
		row0, err := strconv.Atoi(parts[1])
		if err != nil || row0 < 0 || row0 >= len(ports) {
			continue
		}
		sim := state.Poe[ports[row0]]
		if button == "v_2_1_3" {
			value, hasValue := form[prefix+"v_1_2_20"]
			if hasValue && value != "Reset" && value != "None" {
				return fmt.Sprintf("Error! Failed to Set 'Port Reset' with '%s'", value)
			}
			if value == "Reset" {
				// Re-arm detection: a faulted port leaves FAULT, an idle
				// one stays Searching, a powered one comes back up.
				if sim.PowerMw != 0 {
					sim.Detect = 3
				} else {
					sim.Detect = 2
				}
			}
			continue
		}
		admin, ok := form[prefix+"v_1_2_2"]
		if !ok {
			continue
		}
		if admin != "Enable" && admin != "Disable" {
			return fmt.Sprintf("Error! Failed to Set 'Admin <br/> Mode' with '%s'", admin)
		}
		if refusal := state.setXEPoEConfig(ports[row0], func(column string) (string, bool) {
			value, ok := form[prefix+column]
			return value, ok
		}); refusal != "" {
			return refusal
		}
		if on := admin == "Enable"; on != sim.Admin {
			state.ApplyPoeAdmin(ports[row0], on)
			if on {
				sim.Detect = 2 // searching: "RESET" is what makes this fake deliver again
			}
		}
	}
	return ""
}

// RenderXELLDP returns the LLDP neighbour page. It has no column for
// LldpSim.PortDesc.
func RenderXELLDP(state *State) string {
	body := xeHeader([]xeHeaderCol{
		{"1_1_1", "Port"},
		{"1_1_7", "MAC Address"},
		{"1_1_8", "System Name"},
		{"1_1_9", "Remote Port ID"},
	})
	for row, nb := range state.Lldp {
		inst := fastpathInstance(row, len(state.Lldp))
		chassis := formatChassisHex(nb.Chassis)
		body += xeCell(inst, "1_1_1", xeIface(nb.LocalPort))
		body += xeCell(inst, "1_1_7", chassis)
		body += xeCell(inst, "1_1_8", nb.SysName)
		body += xeCell(inst, "1_1_9", lldpPortIDText(nb.PortID))
	}
	return xePage(body)
}

func formatChassisHex(chassis string) string {
	parts := make([]string, 0, len(chassis))
	for _, c := range []byte(chassis) {
		parts = append(parts, fmt.Sprintf("%02X", c))
	}
	return strings.Join(parts, ":")
}

// isMACShapedLLDPID reports whether raw (an LldpSim.Chassis/PortID value)
// holds a MAC-address-subtype LLDP id as its 6 raw bytes, rather than
// literal interface-name text -- the shared decision behind every LLDP-id
// renderer in this package: lldpPortIDText below (uppercase colon-hex, the
// M4300/GSM72xx XE pages and the FASTPATH CLI) and
// web_gs728tpp.go's goAheadLLDPIDText (lowercase colon-hex, the GS728TPP
// GoAhead page -- see that page's own real capture,
// webui/testdata/http/gs728tpp_lldp.xml, e.g. deviceID
// "2c:cf:67:bb:49:a1"). Each caller keeps its own hardware-observed hex
// casing; only the "is this raw MAC bytes or text" predicate is shared.
//
// A bare len(raw)==6 check is NOT enough: a genuinely textual
// interface-name port-id (e.g. "1/xg51", "1/0/48") is common and is often
// *also* exactly 6 bytes long, so hex-encoding on length alone would
// mangle it. Only treat it as MAC bytes when those 6 bytes are ALSO not
// printable-ASCII text.
//
// Deliberately the STRICT 0x20-0x7E ASCII range (isPrintableASCIIBytes
// below), NOT the wider printable-Latin-1 definition snmp/parse.go's
// formatPortID/isPrintableLatin1 uses (parse.go:840-874) for this exact
// same ambiguity: that function only reaches its printability check for a
// value the SNMP transport itself already decided was text (a Go
// `string`, never `[]byte`) via ITS OWN, stricter isPrintableOctets
// heuristic (snmp/gosnmp.go:430-440, also 0x20-0x7E) -- a raw MAC's 6
// bytes only reach formatPortID as already-known-binary []byte there, so
// formatPortID's own isPrintableLatin1 check never actually has to
// distinguish a raw MAC from text on its own. This package has no such
// upstream transport decision to lean on: LldpSim.Chassis/PortID is a
// bare Go string regardless of which the seed means, so this predicate
// alone carries the full weight of that decision -- and the wider
// Latin-1 definition is unsafe for that job (verified against this
// package's own gs728tpp seed: chassis bytes
// {0x2c,0xcf,0x67,0xbb,0x49,0xa1} are ALL individually "printable" as
// Latin-1 code points -- 0xCF/0xBB/0xA1 are accented-letter/symbol
// characters, not garbage -- so the wide check would wrongly pass a
// genuine raw MAC through as text). A real MAC's bytes landing entirely
// within the narrower 0x20-0x7E ASCII range on all 6 bytes is rare
// (roughly (95/256)^6 =~ 0.25% by chance) rather than merely uncommon,
// which is what makes this predicate safe to use with no upstream type
// signal at all.
func isMACShapedLLDPID(raw string) bool {
	return len(raw) == 6 && !isPrintableASCIIBytes(raw)
}

// isPrintableASCIIBytes reports whether every byte of s is in the
// printable-ASCII range 0x20-0x7E -- mirrors snmp/gosnmp.go's
// isPrintableOctets (gosnmp.go:430-440) exactly, duplicated here rather
// than exported/shared across packages since that function is unexported
// (and package virtual rendering its own LLDP pages has no business
// reaching into snmp's private transport-normalization internals just to
// borrow one predicate).
func isPrintableASCIIBytes(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] > 0x7E {
			return false
		}
	}
	return true
}

// lldpPortIDText renders an lldpRemPortId value (LldpSim.PortID) for the
// XE pages (RenderXELLDP) and the FASTPATH CLI (CliFace.renderLLDP in
// cliface_render.go). GROUND TRUTH: two committed real captures --
// webui/testdata/http/m4300_lldpRemoteInventory.html (row 1.2.11, PortId
// "E4:5F:01:8D:F4:FD") and
// fastpath/testdata/cli/m4300_24x_show_lldp_remote_device_all.txt (port
// 1/0/9, Port ID "1C:34:DA:42:E8:8D") -- show real hardware renders a
// MAC-address-subtype lldpRemPortId as UPPERCASE COLON-HEX, the same as
// Chassis ID, not as raw bytes.
func lldpPortIDText(portID string) string {
	if isMACShapedLLDPID(portID) {
		return formatChassisHex(portID)
	}
	return portID
}

func xeStatusTable(title string, rows []xeStatusRow) string {
	header := "" +
		"<td class=\"messageTableHeaderBorder messageTableHeaderVerticalBorder\">Unit ID</td>\n" +
		"<td class=\"messageTableHeaderBorder messageTableHeaderVerticalBorder\">1</td>\n"
	var body strings.Builder
	for _, r := range rows {
		fmt.Fprintf(&body, "<tr>\n<td class=\"messageTableWhiteBorder font10Bold\">%s</td>\n"+
			"<td class=\"messageTableWhiteBorder font10\">%s</td>\n</tr>\n", r.Label, r.Value)
	}
	return fmt.Sprintf(
		"<tr><td colspan=\"3\"><script>tbhdr('%s','x')</script></td></tr>\n"+
			"<tr class=\"white10Bold\">\n%s</tr>\n%s", title, header, body.String())
}

type xeStatusRow struct{ Label, Value string }

// RenderXESysinfo returns the system information page: management address, base
// MAC and state.SysinfoSensors.
func RenderXESysinfo(state *State) string {
	mac := formatMacUpper(state.NsdpMac)
	sensors := state.SysinfoSensors()
	var temps, fans, device []xeStatusRow
	for _, s := range sensors {
		switch s.Kind {
		case "temperature":
			value := "N/A"
			if isASCIIDigitsFastpath(s.Raw) {
				value = s.Raw + "&degC"
			}
			temps = append(temps, xeStatusRow{s.Instance, value})
		case "fan":
			fans = append(fans, xeStatusRow{s.Instance, s.Raw})
		}
	}
	device = append(device, xeStatusRow{"Firmware Version", state.Firmware}, xeStatusRow{"Serial Number", state.Serial})
	for _, s := range sensors {
		if s.Kind == "power" {
			device = append(device, xeStatusRow{s.Instance, s.Raw})
		}
	}
	return "<html><body><form>\n<table>\n" +
		"<tr><td class=\"font10Bold\">Product Name</td>" +
		"<td class=\"font10\">" + state.ModelName + "</td></tr>\n" +
		"<tr><td class=\"font10Bold\">System Name</td>" +
		"<td><INPUT class=\"input\" type=\"TEXT\" name=\"sysName\" " +
		"VALUE=\"" + state.Hostname + "\"></td></tr>\n" +
		"<tr><td class=\"font10Bold\">IPv4 Network Interface</td>" +
		"<td class=\"font10\"><a href=\"/ipConfiguration.html\">" +
		state.Mgmt.Address + "/" + state.Mgmt.Netmask + "</a></td></tr>\n" +
		"<tr><td class=\"font10Bold\">System MAC Address</td>" +
		"<td class=\"font10\">" + mac + "</td></tr>\n" +
		xeStatusTable("FAN Status", fans) +
		xeStatusTable("Temperature Status", temps) +
		xeStatusTable("Device Status", device) +
		"</table></form></body></html>\n"
}
