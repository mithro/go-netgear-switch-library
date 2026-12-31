package virtual

// web_gsm7228ps.go ports src/netgear_switch/virtual/web_gsm7228ps.py (the
// normative source; that repo is read-only from here -- pin b26eb1f,
// branch go-port-pin-b26eb1f). Any discrepancy between this file and that
// pin is a bug here, unless called out in a comment. See
// docs/superpowers/plans/2026-07-31-slice-06-dossier-http-readwrite-face.md
// §4 for the porting dossier this mirrors.
//
// S3300-52X-PoE+ (gsm7228ps) "XE FASTPATH" page renderers from state.
//
// The S3300 Smart-Managed-Pro web UI shares the sibling gsm7252ps Cheetah XE
// cell grid for ports/stats/PVIDs/VLANs/PoE/LLDP, so those pages are
// rendered by the exact gsm7252ps renderers (RenderXEPortStatistics,
// RenderFastpathPvids, RenderXELLDP -- called directly by httpface.go, no wrapper
// needed here) -- the reader keys off the ifindex/port columns, which are
// identical. Only three pages differ and are rendered here, matching the
// real captures in webui/testdata/http/gsm7228ps_*.html and the
// S3300-specific parsers:
//
//   - basicAddressTable.html -- the MAC/FDB columns are SHIFTED (VLAN in
//     v_1_2_2, not v_1_2_1) and the port ifName is HTML-entity-escaped in
//     the Smart firmware's "1/gN"/"1/xgN" form ("&#x2F;" = "/"); the
//     switch's own base MAC is learned on the CPU interface, rendered
//     "c1" / status "Management", which webui.ParseS3300Macs skips as
//     non-physical.
//   - sysInfo.html -- exposes only the "Base MAC Address" (no IPv4 mgmt
//     address on the statically-reachable page), which is all
//     webui.ParseS3300Mgmt reads.
//
// Sensors are NOT served as a live table: the S3300 sysInfo has no
// fan/temp readings, so get_sensors over HTTP is unsupported (SNMP only).

import (
	"fmt"
	"strconv"
	"strings"
)

// The S3300's per-row selection checkboxes, from the LIVE 10.1.5.11 pages:
// they are NOT the gsm7252ps spellings even though the grid is otherwise
// identical.
const (
	s3300PortsCheckbox = "gecb10"
	s3300PoECheckbox   = "gecb164"
)

// s3300Iface is the S3300 ifName for a port number: "1/gN" (1-48), "1/xgN"
// (49-52), and "c1" for the CPU/management interface (any other ifIndex,
// e.g. the one the switch's own base MAC is learned on). Mirrors Python
// web_gsm7228ps._s3300_iface.
func s3300Iface(port int) string {
	switch {
	case port >= 1 && port <= 48:
		return fmt.Sprintf("1/g%d", port)
	case port >= 49 && port <= 52:
		return fmt.Sprintf("1/xg%d", port)
	default:
		return "c1"
	}
}

// RenderS3300Ports returns the port page of a gsm7228ps. Ports are named
// "1/g12" and "1/xg49". errMsg is a refusal to show, or "".
func RenderS3300Ports(state *State, errMsg string) string {
	return renderXEPorts(state, errMsg, s3300Iface, s3300PortsCheckbox, "/portsConfiguration.html", []xePortColumn{
		{"1_2_2", "Description ", func(sim *PortSim) string {
			if sim.Description == nil {
				return ""
			}
			return *sim.Description
		}},
		{"1_2_7", "Auto-negotiation", func(sim *PortSim) string { speed, _ := managedSpeedSetting(sim); return enableDisable(speed == "Auto") }},
		{"1_2_17", "Speed", func(sim *PortSim) string { speed, _ := managedSpeedSetting(sim); return speed }},
		{"1_2_18", "Duplex Mode", func(sim *PortSim) string { _, duplex := managedSpeedSetting(sim); return duplex }},
		// The word for flow control turned on is assumed.
		{"1_2_20", "Flow Control", func(sim *PortSim) string { return enableDisable(sim.FlowControl) }},
	})
}

// ApplyS3300Ports applies a form of the port page and returns the refusal
// message, or "" if it was applied.
func ApplyS3300Ports(state *State, form map[string]string) string {
	return applyFastpathPorts(state, form, s3300PortsCheckbox, xePhysicalPorts(state),
		fastpathPortColumns{autoneg: "1_2_7", speed: "1_2_17", duplex: "1_2_18", flow: "1_2_20", flowOn: "Enable", description: "1_2_2"})
}

// ApplyS3300PoE applies a form of the PoE page and returns the refusal message,
// or "" if it was applied. The form needs no unit field, unlike that of
// ApplyXEPoE.
func ApplyS3300PoE(state *State, form map[string]string) string {
	return ApplyXEPoEWith(state, form, s3300PoECheckbox, false)
}

// RenderS3300Vlans returns the VLAN status page of a gsm7228ps. Link
// aggregation groups appear as "lag N".
func RenderS3300Vlans(state *State) string {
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
		body += xeCell(inst, "1_1_4", xeVlanEgressParts(vsim, portCount, s3300Iface))
	}
	return xePage(body)
}

// s3300EscapeSlash renders "/" as the "&#x2F;" entity the real S3300 page
// emits in the MAC-table port cell -- webui.ParseXERows html-unescapes it
// back. Mirrors Python web_gsm7228ps._escape_slash.
func s3300EscapeSlash(text string) string {
	return strings.ReplaceAll(text, "/", "&#x2F;")
}

// RenderS3300MacTable returns the MAC table page of a gsm7228ps. Its columns
// are one to the right of those on the GSM7252PS, so it needs
// webui.ParseS3300Macs.
func RenderS3300MacTable(state *State) string {
	body := fmt.Sprintf(
		"<TR id=1_1 class=deftestme>\n"+
			"<TD class=defleft id=1_1_1>Total MAC Addresses</TD>\n"+
			"<TD class=defright id=1_1_1><INPUT xid=1_1_1 TYPE=hidden "+
			"NAME=v_1_1_1 VALUE=\"%d\"></TD>\n</TR>\n", len(state.Macs))
	body += xeHeader([]xeHeaderCol{
		{"1_2_2", "VLAN ID"},
		{"1_2_3", "MAC Address"},
		{"1_2_4", "Port"},
		{"1_2_5", "status"},
	})
	for row, entry := range state.Macs {
		inst := fastpathInstance(row, len(state.Macs))
		mac := formatMacUpper(entry.MacBytes)
		port := entry.BridgePort
		if p, ok := state.BridgePorts[entry.BridgePort]; ok {
			port = p
		}
		iface := s3300EscapeSlash(s3300Iface(port))
		status := "Learned"
		if s3300Iface(port) == "c1" {
			status = "Management"
		}
		body += xeCell(inst, "1_2_2", strconv.Itoa(entry.Vlan))
		body += xeCell(inst, "1_2_3", mac)
		body += xeCell(inst, "1_2_4", iface)
		body += xeCell(inst, "1_2_5", status)
	}
	return xePage(body)
}

// RenderS3300Sysinfo returns the system information page of a gsm7228ps. It
// shows the base MAC, and no management address or sensors, as on the switch.
func RenderS3300Sysinfo(state *State) string {
	mac := formatMacUpper(state.NsdpMac)
	return "<html><body><form>\n<table>\n" +
		"<tr><td class=\"defaultFontBold\" aid=\"1_1_1_left\">Product Name</td>" +
		"<td class=\"defaultFont\" aid=\"1_1_1_right\">" + state.ModelName + "</td></tr>\n" +
		fastpathNameRow(state) +
		"<tr><td class=\"defaultFontBold\" aid=\"1_16_1_left\">Base MAC Address</td>" +
		"<td class=\"defaultFont\" aid=\"1_16_1_right\">" + mac + "</td></tr>\n" +
		"<tr><td class=\"defaultFontBold\">Temperature traps range</td>" +
		"<td class=\"defaultFont\"> 0 to 90 degrees (Celsius)</td></tr>\n" +
		"</table></form></body></html>\n"
}
