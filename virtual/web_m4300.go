package virtual

// web_m4300.go ports src/netgear_switch/virtual/web_m4300.py (the
// normative source; that repo is read-only from here -- pin b26eb1f,
// branch go-port-pin-b26eb1f). Any discrepancy between this file and that
// pin is a bug here, unless called out in a comment. See
// docs/superpowers/plans/2026-07-31-slice-06-dossier-http-readwrite-face.md
// §4 for the porting dossier this mirrors.
//
// M4300 "Cheetah /v1" page renderers driven by *State.
//
// Reproduces the real page encoding rather than a convenient one: every
// value is a hidden input whose NAME carries the ROW INSTANCE, followed by
// an HTML comment naming the field --
//
//	<TD id=1_2_10><INPUT xid=1_2_10 TYPE=hidden NAME=1.0.24.v_1_2_10
//	     VALUE="Link Up">Link Up</TD><!-- baseport_LinkStatus2 -->
//
// which is exactly what webui.ParseCheetahRows reads back, so the mock
// exercises the same field-name-addressed parsing path real hardware does.
// Interface names are HTML-escaped ("1&#x2F;0&#x2F;1") because the real
// firmware escapes them.

import (
	"fmt"
	"strconv"
)

const m4300EscapedSlash = "&#x2F;"

// m4300Iface renders "1/0/<port>" with the slashes HTML-escaped, as real
// firmware emits. Mirrors Python web_m4300._iface.
func m4300Iface(port int) string {
	return fmt.Sprintf("1%s0%s%d", m4300EscapedSlash, m4300EscapedSlash, port)
}

// m4300Cell mirrors Python web_m4300._cell: a Cheetah field-comment cell.
func m4300Cell(instance, xid, value, field string) string {
	return fmt.Sprintf(
		"<TD class=\"def\" id=%s><INPUT xid=%s TYPE=hidden NAME=%s.v_%s VALUE=\"%s\">%s</TD><!-- %s -->\n",
		xid, xid, instance, xid, value, value, field)
}

func m4300Page(body string) string {
	return "<html><body><form>\n" + body + "</form></body></html>\n"
}

// m4300PhysicalPorts returns just the PHYSICAL ports, in order -- the real
// portsConfiguration/portStatistics/portPvidConfiguration pages list ONLY
// physical ports. Mirrors Python web_m4300._physical_ports.
func m4300PhysicalPorts(state *State) []int {
	portCount := state.mustModel().PortCount
	var out []int
	for _, p := range sortedIntKeys(state.Ports) {
		if p <= portCount {
			out = append(out, p)
		}
	}
	return out
}

// The M4300 ports page's per-row selection checkbox, from the LIVE pages on
// BOTH SKUs: "1.<row>.<count>.gecb_1_2" -- a third spelling, different again
// from gsm7252ps's gecb5 and gsm7228ps's gecb10.
const (
	m4300PortsCheckbox = "gecb_1_2"
	m4300PoECheckbox   = "gecb_1_2"
)

// RenderM4300Ports returns the port page of an M4300. errMsg is a refusal to
// show, or "".
func RenderM4300Ports(state *State, errMsg string) string {
	body := ""
	ports := m4300PhysicalPorts(state)
	for index, port := range ports {
		sim := state.Ports[port]
		inst := fastpathInstance(index, len(ports))
		cells := m4300Cell(inst, "1_2_1", m4300Iface(port), "baseinterfaceListing_Interfaces")
		cells += m4300Cell(inst, "1_2_6", enableDisable(sim.Admin), "baseport_AdminMode")
		cells += m4300Cell(inst, "1_2_10", linkUpDown(sim.Link), "baseport_LinkStatus2")
		speed, duplex := managedSpeedSetting(sim)
		flow := "Disable"
		if sim.FlowControl {
			flow = "Symmetric" // the page offers Asymmetric too, but no Enable
		}
		cells += m4300Cell(inst, "1_2_8", enableDisable(speed == duplex), "baseport_AutoNegotiation")
		cells += m4300Cell(inst, "1_2_14", speed, "baseport_PortSpeed")
		cells += m4300Cell(inst, "1_2_15", duplex, "baseport_PortDuplex")
		cells += m4300Cell(inst, "1_2_20", flow, "baseport_FlowControlMode")
		cells += m4300Cell(inst, "1_2_9", xePhysicalStatus(sim), "baseport_PhysicalStatus")
		cells += m4300Cell(inst, "1_2_13", strconv.Itoa(port), "baseport_ifIndex")
		body += fastpathRow(inst, cells, m4300PortsCheckbox)
	}
	return fastpathPage("/v1/portsConfiguration.html", fastpathNavRows()+"<table>\n"+body+"</table>\n",
		[]fastpathButton{{XID: "2_1_1", Label: "Cancel"}, {XID: "2_1_2", Label: "Apply"}},
		errMsg, "NETGEAR -  Port Configuration")
}

// ApplyM4300Ports applies a form of the port page and returns the refusal
// message, or "" if it was applied.
func ApplyM4300Ports(state *State, form map[string]string) string {
	return applyFastpathPorts(state, form, m4300PortsCheckbox, m4300PhysicalPorts(state),
		fastpathPortColumns{autoneg: "1_2_8", speed: "1_2_14", duplex: "1_2_15", flow: "1_2_20", flowOn: "Symmetric"})
}

// ApplyM4300PoE applies a form of the PoE page and returns the refusal message,
// or "" if it was applied. The form needs no unit field.
func ApplyM4300PoE(state *State, form map[string]string) string {
	return ApplyXEPoEWith(state, form, m4300PoECheckbox, false)
}

// RenderM4300PortStatistics returns the port statistics page. It counts packets, not
// bytes, and a nil counter shows as 0. It leaves out the link flaps, the rates and the
// time since the counters were cleared.
func RenderM4300PortStatistics(state *State) string {
	body := ""
	for _, port := range m4300PhysicalPorts(state) {
		sim := state.Ports[port]
		inst := fmt.Sprintf("1.%d.24", port)
		body += m4300Cell(inst, "1_1_103", m4300Iface(port), "baseinterfaceListing_Interfaces")
		for _, cell := range []struct {
			id    string
			value uint64
			name  string
		}{
			{"1_1_2", sim.rxPackets(), "basePortStats_TotalFramesRx"},
			{"1_1_3", total(sim.RxErrors), "basePortStats_TotalErrorFramesRx"},
			{"1_1_4", total(sim.RxBcast), "baseInterfaceInfo_ifInBroadcastPkts"},
			{"1_1_5", sim.txPackets(), "basePortStats_TotalFramesTx"},
			{"1_1_6", total(sim.TxErrors), "basePortStats_TotalErrorFramesTx"},
			{"1_1_7", total(sim.SingleCollisions, sim.MultipleCollisions), "basePortStats_TotalCollisionFramesTx"},
			{"1_1_19", total(sim.LinkDownEvents), "basePortStats_portLinkDownEvent"},
		} {
			body += m4300Cell(inst, cell.id, strconv.FormatUint(cell.value, 10), cell.name)
		}
	}
	return m4300Page(body)
}

// RenderM4300Pvids returns the PVID page.
func RenderM4300Pvids(state *State) string {
	body := ""
	physical := map[int]bool{}
	for _, p := range m4300PhysicalPorts(state) {
		physical[p] = true
	}
	for _, port := range sortedIntKeys(state.Pvids) {
		if !physical[port] {
			continue
		}
		inst := fmt.Sprintf("1.%d.24", port)
		body += m4300Cell(inst, "1_2_1", m4300Iface(port), "baseinterfaceListing_Interfaces")
		body += m4300Cell(inst, "1_2_2", strconv.Itoa(port), "baseport_ifIndex")
		body += m4300Cell(inst, "1_4_1", strconv.Itoa(state.Pvids[port]), "SwitchingVlanPortConfig_Pvid")
	}
	return m4300Page(body)
}

// RenderM4300Vlans returns the VLAN status page. Link aggregation groups appear
// as "lag N".
func RenderM4300Vlans(state *State) string {
	portCount := state.mustModel().PortCount
	body := ""
	for _, vid := range sortedIntKeys(state.Vlans) {
		vsim := state.Vlans[vid]
		inst := fmt.Sprintf("1.%d.30", vid)
		body += m4300Cell(inst, "1_5_1", strconv.Itoa(vid), "SwitchingVlanStaticConfig_VlanIndex")
		body += m4300Cell(inst, "1_5_2", vsim.Name, "SwitchingVlanStaticConfig_VlanName")
		egress := xeVlanEgressParts(vsim, portCount, m4300Iface)
		body += m4300Cell(inst, "1_5_4", egress, "SwitchingVlanCurrentConfig_VlanCurrentEgressPortList")
	}
	return m4300Page(body)
}

// RenderM4300MacTable returns the MAC table page.
func RenderM4300MacTable(state *State) string {
	body := ""
	for i, entry := range state.Macs {
		inst := fmt.Sprintf("1.%d.40", i+1)
		mac := formatMacUpper(entry.MacBytes)
		body += m4300Cell(inst, "1_6_1", mac, "SwitchingmacAddrGroup_MacAddress")
		body += m4300Cell(inst, "1_6_2", m4300Iface(entry.BridgePort), "SwitchingmacAddrGroup_Intf")
		body += m4300Cell(inst, "1_6_3", strconv.Itoa(entry.Vlan), "SwitchingmacAddrGroup_vlanIndex")
	}
	return m4300Page(body)
}

// RenderM4300Sysinfo returns the system information page: management address,
// base MAC and temperatures. The temperatures are from State.Sensors.
func RenderM4300Sysinfo(state *State) string {
	mac := formatMacUpper(state.NsdpMac)
	var temps string
	// Real firmware labels the temperature row with a TEXT name ("MAC"),
	// and webui.ParseM4300Sensors' label group is [A-Za-z ] accordingly.
	for _, s := range state.Sensors {
		if s.Kind == "temperature" && isASCIIDigitsFastpath(s.Raw) {
			temps += fmt.Sprintf("<tr><td>MAC</td><td>%s &#8451;</td></tr>\n", s.Raw)
		}
	}
	return "<html><body><table>\n" +
		fastpathNameRow(state) +
		"<tr><td>IPv4 Management Address</td>" +
		"<td><a href='/v1/mgmtVlanIpv4Configuration.html'>" + state.Mgmt.Address +
		"/" + state.Mgmt.Netmask + "</a></td></tr>\n" +
		"<tr><td>System MAC Address</td><td>" + mac + "</td></tr>\n" +
		temps +
		"</table></body></html>\n"
}
