package virtual

// web_gs728tpp.go ports src/netgear_switch/virtual/web_gs728tpp.py (the
// normative source; that repo is read-only from here -- pin b26eb1f,
// branch go-port-pin-b26eb1f). Any discrepancy between this file and that
// pin is a bug here, unless called out in a comment. See
// docs/superpowers/plans/2026-07-31-slice-06-dossier-http-readwrite-face.md
// §4 for the porting dossier this mirrors.
//
// GS728TPP GoAhead wcd XML-API renderers for the virtual HTTP face.
//
// Each function renders one wcd response from a *State in the SAME shape
// the real switch 10.2.5.10 returns (a trailing <DeviceConfiguration> data
// block of <Object type="section"> elements), so the SAME
// webui.ParseGoAhead* parsers that read the real captures read the mock
// back -- proving seed<->render<->parse round-trips with no hardware.
//
// Only the data block matters to the parsers (they slice it out and ignore
// the surrounding template), so this emits a minimal-but-faithful
// <ResponseData><DeviceConfiguration>.. envelope.
//
// apply_cert_import (goaheadApplyCertImport) already lives in httpface.go
// (Task 8 landed the cert-upload flow before this file's read routing
// existed); this file only adds RenderGS728TPPWcd's read-side routing.

import (
	"bytes"
	"encoding/xml"
	"fmt"
	"strings"
)

// goAheadAdminText/goAheadLinkText are the GoAhead wire codes (see
// webui/parse_goahead.go's docstring): 1=up/enabled, 2=down/disabled.
func goAheadAdminText(admin bool) string {
	if admin {
		return "1"
	}
	return "2"
}

func goAheadLinkText(link bool) string {
	if link {
		return "1"
	}
	return "2"
}

func goAheadWcd(dataBlock string) string {
	return "<?xml version=\"1.0\" encoding=\"UTF-8\" ?>\n<ResponseData>\n" +
		"<DeviceConfiguration>\n<version>1.0</version>\n" +
		dataBlock + "\n</DeviceConfiguration>\n</ResponseData>\n"
}

func goAheadMacText(raw [6]byte) string {
	parts := make([]string, 6)
	for i, b := range raw {
		parts[i] = fmt.Sprintf("%02x", b)
	}
	return strings.Join(parts, ":")
}

// physicalGS728TPPPorts returns the switch's PHYSICAL ports only, in
// order, mirroring Python web_gs728tpp._physical_ports.
//
// The seed carries ifIndex-keyed entries for the eight LAG pseudo-
// interfaces ("po 1".."po 8" at 1000-1007, ifType 161) because the
// switch's Q-BRIDGE bitmaps really do include them (see
// SeedGS728TPP -- GAP-2 fix parity with Python commit 3f25b0b). The real
// wcd pages list ONLY physical ports: a live Standard802_3List fetch
// returns 28 <Entry> rows, and the per-port VLANInterfaceList likewise.
// Rendering the LAGs would make the HTTP reader report interfaces the web
// UI never shows -- and disagree with SNMP, which filters them by ifType
// (snmp.ParseVlans/ParsePvids).
func physicalGS728TPPPorts(state *State) []int {
	portCount := state.mustModel().PortCount
	all := sortedIntKeys(state.Ports)
	out := make([]int, 0, len(all))
	for _, p := range all {
		if p <= portCount {
			out = append(out, p)
		}
	}
	return out
}

// goAheadFlowControlText renders a PortSim.FlowControl bool as the GoAhead
// wire code shared by flowControlOperType/flowControlAdminType: 1 enabled,
// 2 disabled -- decoded against SNMP on the live GS728TPP capture (see
// webui.ParseGoAheadPorts's _GOAHEAD_FLOW_CONTROL doc comment).
func goAheadFlowControlText(on bool) string {
	if on {
		return "1"
	}
	return "2"
}

// RenderGS728TPPPorts returns the port list (Standard802_3List).
func RenderGS728TPPPorts(state *State) string {
	var rows strings.Builder
	for _, p := range physicalGS728TPPPorts(state) {
		sim := state.Ports[p]
		desc := ""
		if sim.Description != nil {
			desc = *sim.Description
		}
		// duplexOperMode: 2 while up, 4 while down -- the codes the live
		// switch returns, decoded against SNMP (webui's _GOAHEAD_DUPLEX_OPER).
		duplexOper := "4"
		if sim.Link {
			duplexOper = "2"
		}
		fmt.Fprintf(&rows,
			"<Entry><interfaceName>g%d</interfaceName>"+
				"<interfaceType>1</interfaceType><interfaceID>%d</interfaceID>"+
				"<interfaceDescription>%s</interfaceDescription>"+
				"<adminState>%s</adminState>"+
				"<linkState>%s</linkState>"+
				"<speedOper>%d</speedOper>"+
				"<duplexOperMode>%s</duplexOperMode>"+
				// The three configured-speed fields, from state rather than
				// hardcoded -- a write has to be able to move them.
				// autoNegotiationAdminEnabled is the authoritative one;
				// speedAdmin keeps reporting a rate beside it.
				"<speedAdmin>%s</speedAdmin>"+
				"<duplexAdminMode>%s</duplexAdminMode>"+
				"<autoNegotiationAdminEnabled>%s</autoNegotiationAdminEnabled>"+
				"<flowControlOperType>%s</flowControlOperType>"+
				"<flowControlAdminType>%s</flowControlAdminType></Entry>",
			p, p, xmlEscape(desc), goAheadAdminText(sim.Admin), goAheadLinkText(sim.Link), sim.Speed,
			duplexOper, sim.speedAdmin(), sim.duplexAdminMode(), sim.autonegAdmin(),
			goAheadFlowControlText(sim.FlowControl), goAheadFlowControlText(sim.FlowControl))
	}
	return goAheadWcd("<Standard802_3List type=\"section\">" + rows.String() + "</Standard802_3List>")
}

// RenderGS728TPPPvidsMembership returns the PVID and VLANs of each port
// (VLANInterfaceList).
func RenderGS728TPPPvidsMembership(state *State) string {
	var rows strings.Builder
	for _, p := range physicalGS728TPPPorts(state) {
		var entries strings.Builder
		for _, vid := range sortedIntKeys(state.Vlans) {
			vlan := state.Vlans[vid]
			if !vlan.Member[p] {
				continue
			}
			tagging := "2"
			if vlan.Untagged[p] {
				tagging = "1"
			}
			fmt.Fprintf(&entries, "<VLANEntry><VLANID>%d</VLANID>"+
				"<taggingMode>%s</taggingMode>"+
				"<customerMulticastTVVLANEnabled>2</customerMulticastTVVLANEnabled>"+
				"</VLANEntry>", vid, tagging)
		}
		pvid := 1
		if v, ok := state.Pvids[p]; ok {
			pvid = v
		}
		fmt.Fprintf(&rows,
			"<Interface><interfaceName>g%d</interfaceName>"+
				"<interfaceType>1</interfaceType><interfaceID>%d</interfaceID>"+
				"<PVID>%d</PVID><frameType>1</frameType>"+
				"<ingressFilteringEnabled>2</ingressFilteringEnabled>"+
				"<JoinVLANList>%s</JoinVLANList></Interface>",
			p, p, pvid, entries.String())
	}
	return goAheadWcd("<VLANInterfaceList type=\"section\">" + rows.String() + "</VLANInterfaceList>")
}

// RenderGS728TPPVlans returns the VLANs (VLANList).
func RenderGS728TPPVlans(state *State) string {
	var rows strings.Builder
	for _, vid := range sortedIntKeys(state.Vlans) {
		vlanType := "2"
		if vid == 1 {
			vlanType = "1"
		}
		fmt.Fprintf(&rows, "<VLAN><VLANID>%d</VLANID><VLANName>%s</VLANName>"+
			"<authorizationType>1</authorizationType>"+
			"<VLANType>%s</VLANType></VLAN>", vid, xmlEscape(state.Vlans[vid].Name), vlanType)
	}
	return goAheadWcd("<VLANList type=\"section\">" + rows.String() + "</VLANList>")
}

// RenderGS728TPPPoE returns the PoE ports (PoEPSEInterfaceList).
func RenderGS728TPPPoE(state *State) string {
	var rows strings.Builder
	for _, p := range sortedIntKeys(state.Poe) {
		sim, config := state.Poe[p], state.PoeConfig[p]
		fmt.Fprintf(&rows,
			"<Interface><interfaceName>g%d</interfaceName>"+
				"<interfaceType>1</interfaceType><interfaceID>%d</interfaceID>"+
				"<adminEnable>%s</adminEnable>"+
				"<detectionStatus>%d</detectionStatus>"+
				"<poweredDevice></poweredDevice><powerPriority>%s</powerPriority>"+
				"<powerClassification>%d</powerClassification>"+
				"<outputVoltage>0</outputVoltage><outputCurrent>0</outputCurrent>"+
				"<outputPower>%d</outputPower>"+
				"<powerLimit>%d</powerLimit></Interface>",
			p, p, goAheadAdminText(sim.Admin), sim.Detect, goAheadPoEPriority(config.Priority), config.Class+1,
			sim.deliveredMw(), config.LimitMw)
	}
	return goAheadWcd("<PoEPSEInterfaceList type=\"section\">" + rows.String() + "</PoEPSEInterfaceList>")
}

// RenderGS728TPPMacs returns the MAC table (ForwardingTable).
func RenderGS728TPPMacs(state *State) string {
	var rows strings.Builder
	for _, m := range state.Macs {
		fmt.Fprintf(&rows,
			"<Entry><VLANName>default</VLANName>"+
				"<VLANID>%d</VLANID>"+
				"<MACAddress>%s</MACAddress>"+
				"<interfaceType>1</interfaceType><interfaceName>g%d"+
				"</interfaceName><addressType>3</addressType></Entry>",
			m.Vlan, goAheadMacText(m.MacBytes), m.BridgePort)
	}
	return goAheadWcd("<ForwardingTable type=\"section\">" + rows.String() + "</ForwardingTable>")
}

// goAheadLLDPIDText renders an LLDP chassis/port-id for the wcd page. A
// MAC-address subtype id is stored in the shared LldpSim field as the 6 raw
// latin-1 bytes; the real GS728TPP web page renders that as lowercase
// colon-hex (webui/testdata/http/gs728tpp_lldp.xml, e.g. deviceID
// "2c:cf:67:bb:49:a1"). A non-MAC id (a plain interface-name string) is
// rendered unchanged.
//
// Shares its "is this raw MAC bytes or text" decision with
// web_gsm7252ps.go's isMACShapedLLDPID/lldpPortIDText rather than a bare
// len(raw)==6 check (what Python web_gs728tpp._lldp_id_text and this
// function both originally used): a length-6 check alone would also
// hex-encode a genuinely textual 6-character interface-name id, corrupting
// it. No such id happens to appear in this model's own captured seed
// today, but the check is still wrong in general -- see
// isMACShapedLLDPID's doc comment for the full rationale (grounded in
// snmp/parse.go's formatPortID, which solves the identical ambiguity for
// live SNMP-sourced LLDP values). This is a deliberate, hardware-grounded
// improvement over the Python source it otherwise mirrors.
func goAheadLLDPIDText(raw string) string {
	if isMACShapedLLDPID(raw) {
		parts := make([]string, 6)
		for i, c := range []byte(raw) {
			parts[i] = fmt.Sprintf("%02x", c)
		}
		return strings.Join(parts, ":")
	}
	return raw
}

// RenderGS728TPPLLDP returns the LLDP neighbours (LLDPMEDNeighborList).
func RenderGS728TPPLLDP(state *State) string {
	var rows strings.Builder
	for _, n := range state.Lldp {
		fmt.Fprintf(&rows,
			"<NeighborEntry><interfaceID>%d</interfaceID>"+
				"<interfaceType>1</interfaceType><interfaceName>g%d"+
				"</interfaceName><deviceIDSubtype>4</deviceIDSubtype>"+
				"<deviceID>%s</deviceID>"+
				"<advertisedPortIDSubtype>3</advertisedPortIDSubtype>"+
				"<advertisedPortID>%s</advertisedPortID>"+
				"<portDescription>%s</portDescription>"+
				"<systemName>%s</systemName></NeighborEntry>",
			n.LocalPort, n.LocalPort,
			xmlEscape(goAheadLLDPIDText(n.Chassis)), xmlEscape(goAheadLLDPIDText(n.PortID)),
			xmlEscape(n.PortDesc), xmlEscape(n.SysName))
	}
	return goAheadWcd("<LLDPMEDNeighborList type=\"section\">" + rows.String() + "</LLDPMEDNeighborList>")
}

// RenderGS728TPPMgmtIP returns the management address and gateway
// (IPv4InterfaceList and IPv4GatewayList).
func RenderGS728TPPMgmtIP(state *State) string {
	m := state.Mgmt
	data := "<IPv4InterfaceList type=\"section\"><ifEntry>" +
		"<interfaceName>VLAN5</interfaceName>" +
		"<IPAddr>" + m.Address + "</IPAddr><subnetMask>" + m.Netmask + "</subnetMask>" +
		"<owner>2</owner></ifEntry></IPv4InterfaceList>" +
		"<IPv4GatewayList type=\"section\"><GWEntry>" +
		"<IPAddr>" + m.Gateway + "</IPAddr><fwdStatus>1</fwdStatus>" +
		"</GWEntry></IPv4GatewayList>"
	return goAheadWcd(data)
}

// RenderGS728TPPDeviceInfoAndSensors returns the identity (DeviceBasicInfo) and
// the sensors (DiagnosticsUnitList). The sensors are state.SysinfoSensors, with
// the XML tag in Instance and the status code in Raw.
func RenderGS728TPPDeviceInfoAndSensors(state *State) string {
	var diag strings.Builder
	for _, s := range state.SysinfoSensors() {
		fmt.Fprintf(&diag, "<%s>%s</%s>", s.Instance, s.Raw, s.Instance)
	}
	dev := "<DeviceBasicInfo type=\"section\">" +
		"<deviceName>" + xmlEscape(state.Hostname) + "</deviceName>" +
		"<model>164</model>" +
		"<firmwareVersion>" + xmlEscape(state.Firmware) + "</firmwareVersion>" +
		"<MacAddre>" + goAheadMacText(state.NsdpMac) + "</MacAddre>" +
		"<serialNumber>" + xmlEscape(state.Serial) + "</serialNumber>" +
		"<bootVersion>2.0.0.11</bootVersion>" +
		"<systemUpTime>1366421600</systemUpTime></DeviceBasicInfo>"
	diagSec := "<DiagnosticsUnitList type=\"section\"><Entry><unitID>1</unitID>" +
		diag.String() + "<upTime>1366421600</upTime></Entry></DiagnosticsUnitList>"
	return goAheadWcd(dev + diagSec)
}

// goAheadWcdRoute is one file= substring -> renderer mapping. An ordered
// slice (not a map) so route matching is deterministic, mirroring Python
// web_gs728tpp._ROUTES's tuple-of-tuples order (not that overlapping
// needles exist today, but a future one should not depend on map
// iteration order to resolve).
type goAheadWcdRoute struct {
	Needle   string
	Renderer func(*State) string
}

var goAheadWcdRoutes = []goAheadWcdRoute{
	{"SystemInfo_master", RenderGS728TPPDeviceInfoAndSensors},
	{"IPConf_master", RenderGS728TPPMgmtIP},
	{"portConfiguration_master", RenderGS728TPPPorts},
	{"PortPvidConf_master", RenderGS728TPPPvidsMembership},
	{"VlanConfBasic_master", RenderGS728TPPVlans},
	{"DynamicAddresses_master", RenderGS728TPPMacs},
	{"PoeInterfaceConf_master", RenderGS728TPPPoE},
	{"NeighborsInformation_master", RenderGS728TPPLLDP},
}

// RenderGS728TPPWcd returns the answer to a wcd query, which must be
// percent-decoded. It returns "" and false for a query the fake does not serve.
func RenderGS728TPPWcd(state *State, query string) (string, bool) {
	for _, route := range goAheadWcdRoutes {
		if strings.Contains(query, route.Needle) {
			return route.Renderer(state), true
		}
	}
	return "", false
}

// UnauthenticatedResponse returns what a GS728TPP answers to a wcd request with
// no valid session: status 200 and an ordinary envelope with statusCode 4, not
// a redirect or a 401. Captured from 10.2.5.10 on firmware 6.0.1.30 with a
// stale session cookie.
func UnauthenticatedResponse() string {
	return "<?xml version='1.0' encoding='UTF-8'?>\n<ResponseData>\n<ActionStatus>\n" +
		"<version>1.0</version>\n<requestURL>wcd</requestURL>\n" +
		"<statusCode>4</statusCode>\n<deviceStatusCode>0</deviceStatusCode>\n" +
		"<statusString>Request Is not authenticated</statusString>\n" +
		"</ActionStatus>\n</ResponseData>\n"
}

// xmlEscape escapes text for embedding as XML character data, mirroring
// Python's xml.sax.saxutils.escape usage throughout web_gs728tpp.py (this
// Go port uses the stdlib encoding/xml escaper -- same one httpface.go's
// goaheadStatusResponse already uses -- rather than hand-rolling a
// replacer, for one shared correct implementation).
func xmlEscape(s string) string {
	var buf bytes.Buffer
	_ = xml.EscapeText(&buf, []byte(s))
	return buf.String()
}
