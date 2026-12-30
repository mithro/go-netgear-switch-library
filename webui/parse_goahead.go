package webui

// Ported field-for-field from
// src/netgear_switch/protocols/http/parse.py at pin b26eb1f in
// python-netgear-switch-library (frozen snapshot worktree
// go-port-pin-b26eb1f). Any discrepancy between this file and that pin is a
// bug in this file, not a deliberate deviation, unless called out in a
// comment.
//
// This file carries the HTMLDialectGoAheadXML dialect's parsers -- source
// lines 2420-2771 -- the ONLY dialect that is real XML parsing rather than
// regex scraping. GS728TPP's "wcd" response is a template of BIND=
// placeholders (NOT well-formed XML -- unclosed <script>/<link>, a literal
// class=xui" typo in the captured markup) followed by a clean
// <DeviceConfiguration> data block; only that trailing block is parsed.
// GROUNDED in real gs728tpp captures (webui/testdata/http/gs728tpp_*.xml).
//
// # XXE/entity-expansion hardening
//
// goaheadDataBlock rejects the sliced block outright if it contains
// "<!DOCTYPE" or "<!ENTITY" BEFORE calling encoding/xml.Unmarshal -- slicing
// to <DeviceConfiguration> already excludes the XML prolog where a DTD
// would normally live, so this catches one embedded INSIDE the data block.
// Go's encoding/xml, like Python's stdlib ElementTree/expat, does not
// resolve external entities, so this is belt-and-braces rather than the
// only defence -- but it is kept explicit to mirror the source 1:1.
//
// # Generic element tree
//
// Go's encoding/xml is normally driven by a fixed set of struct tags, but
// these parsers need Python ElementTree's dynamic find(tag)/findall(tag)/
// .text shape (section names and child tags are runtime strings, not
// compile-time struct fields). xmlNode (below) is a small generic recursive
// element -- its Nodes field (tag `xml:",any"`) captures every direct child
// element regardless of name, and its Content field (tag `xml:",chardata"`)
// captures exactly the element's own direct text, never text belonging to a
// nested child -- reproducing ElementTree.find/.text precisely.

import (
	"encoding/xml"
	"fmt"
	"regexp"
	"strconv"
	"strings"

	"github.com/mithro/go-netgear-switch-library/internal/adminmode"
	"github.com/mithro/go-netgear-switch-library/internal/lldp"
	"github.com/mithro/go-netgear-switch-library/model"
)

// xmlNode is a generic recursive XML element, standing in for Python
// ElementTree.Element: Nodes holds every direct child element (in document
// order), Content holds the element's own direct character data.
type xmlNode struct {
	XMLName xml.Name
	Content string    `xml:",chardata"`
	Nodes   []xmlNode `xml:",any"`
}

// find mirrors ElementTree.Element.find(tag): the first direct child whose
// local name is tag, or nil.
func (n *xmlNode) find(tag string) *xmlNode {
	for i := range n.Nodes {
		if n.Nodes[i].XMLName.Local == tag {
			return &n.Nodes[i]
		}
	}
	return nil
}

// findAll mirrors ElementTree.Element.findall(tag): every direct child
// whose local name is tag, in document order.
func (n *xmlNode) findAll(tag string) []*xmlNode {
	var out []*xmlNode
	for i := range n.Nodes {
		if n.Nodes[i].XMLName.Local == tag {
			out = append(out, &n.Nodes[i])
		}
	}
	return out
}

// gtext mirrors Python parse._gtext: (el.find(tag).text or "").strip(), or
// "" if the child is absent.
func gtext(n *xmlNode, tag string) string {
	c := n.find(tag)
	if c == nil {
		return ""
	}
	return strings.TrimSpace(c.Content)
}

// goaheadDataBlock mirrors Python parse._goahead_data_block: slices out and
// parses just the <DeviceConfiguration>...</DeviceConfiguration> block (the
// surrounding wcd template is NOT well-formed XML and is never parsed).
func goaheadDataBlock(body string) (*xmlNode, error) {
	start := strings.Index(body, "<DeviceConfiguration>")
	end := strings.Index(body, "</DeviceConfiguration>")
	if start < 0 || end < 0 {
		return nil, errUnexpectedPage("wcd response: no <DeviceConfiguration> data block found")
	}
	block := body[start : end+len("</DeviceConfiguration>")]
	if strings.Contains(block, "<!DOCTYPE") || strings.Contains(block, "<!ENTITY") {
		return nil, errUnexpectedPage("wcd response: DTD/entity declaration in data block rejected")
	}
	var root xmlNode
	if err := xml.Unmarshal([]byte(block), &root); err != nil {
		return nil, errUnexpectedPage("wcd response: <DeviceConfiguration> is not valid XML: %v", err)
	}
	return &root, nil
}

// goaheadSection mirrors Python parse._goahead_section: the <name
// type="section"> element of a wcd data block, or an error.
func goaheadSection(body, name string) (*xmlNode, error) {
	root, err := goaheadDataBlock(body)
	if err != nil {
		return nil, err
	}
	sec := root.find(name)
	if sec == nil {
		return nil, errUnexpectedPage("wcd response: no <%s> section (wrong page?)", name)
	}
	return sec, nil
}

var goaheadPortRE = regexp.MustCompile(`^g(\d+)$`)

// goaheadPortNum mirrors Python parse._goahead_port_num: "g24" -> 24. A LAG
// ("LAG3") or any non-physical interface name yields ok=false so callers
// skip it rather than mis-attributing it.
func goaheadPortNum(name string) (int, bool) {
	m := goaheadPortRE.FindStringSubmatch(strings.TrimSpace(name))
	if m == nil {
		return 0, false
	}
	return parseIntCell(m[1])
}

// goaheadDuplexOper mirrors Python parse._GOAHEAD_DUPLEX_OPER: duplexOperMode
// -> FullDuplex, DECODED AGAINST SNMP rather than guessed. Measured on the
// live GS728TPP (10.2.5.10, firmware 6.0.1.30, 2026-08-03) by reading this
// page and dot3StatsDuplexStatus for all 28 ports at once: every link-UP
// port reads 2 here and 3 (fullDuplex) there, every link-DOWN port reads 4
// here and 1 (unknown) there. 4 therefore maps to nothing (not false):
// nothing is claimed about codes 1 and 3 either -- that fleet had no
// half-duplex link to observe, and inventing the rest of an enum from one
// observation is how a plausible-but-wrong mapping gets in. An unmapped
// code (comma-ok false) yields nil, the honest answer for "not known". NOT
// the same enum as duplexAdminMode, where the page's own JS uses 2=half/
// 3=full (see goaheadSpeedConfig below, which decodes that field instead).
var goaheadDuplexOper = map[string]bool{"2": true}

// goaheadFlowControl mirrors Python parse._GOAHEAD_FLOW_CONTROL:
// flowControlOperType -> FlowControlActive, and flowControlAdminType, the setting,
// -> FlowControl. Measured in the same read: every port
// reads 2 here while dot3PauseOperMode and dot3PauseAdminMode read 1 (disabled), so 2 is disabled
// -- consistent with this UI's usual 1=enabled/2=disabled pairing
// (adminState, linkState). Every port on that switch had flow control off,
// so "1 means enabled" is inference from the UI's convention rather than
// observation, and any other code stays nil (comma-ok false).
var goaheadFlowControl = map[string]bool{"1": true, "2": false}

// goaheadSpeedConfig decodes the CONFIGURED speed of one Standard802_3List
// Entry, mirroring Python _goahead_speed_config (parse.py:2820-2844)
// EXACTLY -- decoded exactly as the page's own JS decodes it for display:
//
//	if (field.autoNegotiationAdminEnabled == "1") str = "Auto";
//	else str = field.speedAdmin + "M" + (duplexAdminMode=="3" ? " Full" : " Half");
//
// autoNegotiationAdminEnabled is authoritative and speedAdmin is IGNORED
// while it is "1" -- not a detail one could skip: in the live capture every
// auto-negotiating port carries speedAdmin 1000 alongside
// autoNegotiationAdminEnabled 1, so decoding on the rate alone would report
// the whole switch as forced to 1000.
func goaheadSpeedConfig(e *xmlNode) *model.PortSpeed {
	autoneg := gtext(e, "autoNegotiationAdminEnabled")
	if autoneg == "1" {
		v := model.AutoPortSpeed()
		return &v
	}
	if autoneg != "2" {
		return nil // neither code the page knows: honestly unknown
	}
	rate, rateOK := parseIntCell(gtext(e, "speedAdmin"))
	duplexCode := gtext(e, "duplexAdminMode")
	if !rateOK || (duplexCode != "2" && duplexCode != "3") {
		return nil
	}
	v := model.ForcedPortSpeed(rate, duplexCode == "3")
	return &v
}

// ParseGoAheadPorts parses the gs728tpp port data (Standard802_3List). Only
// physical ports are returned, not LAGs. This is the only web format that fills
// FlowControlActive. SpeedMbps and FlowControlActive are nil on a port that is down.
// A duplex or flow control code of unknown meaning gives
// nil.
func ParseGoAheadPorts(body string) ([]model.PortStatus, error) {
	return allLinksKnown(parseGoAheadPortRows(body))
}

func parseGoAheadPortRows(body string) (portRows, error) {
	sec, err := goaheadSection(body, "Standard802_3List")
	if err != nil {
		return portRows{}, err
	}
	var out portRows
	for _, e := range sec.findAll("Entry") {
		port, ok := goaheadPortNum(gtext(e, "interfaceName"))
		if !ok {
			continue // a LAG/aggregation row, not a physical port
		}
		// The capture has 1 and 2, and 6 on LAGs without ports, as ifOperStatus has
		// them: 1 is up and 2 to 7 are not.
		state, ok := parseIntCell(gtext(e, "linkState"))
		if !ok || state < 1 || state > 7 {
			out.oddLink(port, errUnexpectedPage("port %d: linkState is %q, want 1 to 7", port, gtext(e, "linkState")))
		}
		linkUp := state == 1
		var speed *int
		if linkUp {
			if v, ok := parseIntCell(gtext(e, "speedOper")); ok {
				speed = model.Ptr(v)
			}
		}
		var name, desc *string
		if v := gtext(e, "interfaceName"); v != "" {
			name = model.Ptr(v)
		}
		if v := gtext(e, "interfaceDescription"); v != "" {
			desc = model.Ptr(v)
		}
		var fullDuplex *bool
		if v, ok := goaheadDuplexOper[gtext(e, "duplexOperMode")]; ok {
			fullDuplex = model.Ptr(v)
		}
		var flowControl *bool
		if v, ok := goaheadFlowControl[gtext(e, "flowControlAdminType")]; ok {
			flowControl = &v
		}
		var flowActive *bool
		if v, ok := goaheadFlowControl[gtext(e, "flowControlOperType")]; ok && linkUp {
			flowActive = &v
		}
		mode := adminmode.Mode{Text: gtext(e, "adminState")}
		if mode.Text == "1" || mode.Text == "2" {
			mode = adminmode.Mode{On: model.Ptr(mode.Text == "1")}
		}
		status := model.PortStatus{
			Port:        port,
			Name:        name,
			LinkUp:      linkUp,
			SpeedMbps:   speed,
			Description: desc,
			FullDuplex:  fullDuplex,
			FlowControl: flowControl, FlowControlActive: flowActive,
			SpeedConfig: goaheadSpeedConfig(e),
		}
		adminmode.Set(&status, mode)
		out.ports = append(out.ports, status)
	}
	if len(out.ports) == 0 {
		return portRows{}, errUnexpectedPage("Standard802_3List: no physical-port Entry rows found")
	}
	if err := adminmode.Check(out.ports); err != nil {
		return portRows{}, errUnexpectedPage("Standard802_3List: %v", err)
	}
	return out, nil
}

// goaheadOnOff reads field, an on/off code: 1 is on, as captured, and 2 is
// off, which is what the writer sends and reads back. Anything else is an error:
// taken as off, it made a write look verified and a port look safely restored.
func goaheadOnOff(e *xmlNode, field, port string) (bool, error) {
	switch v := gtext(e, field); v {
	case "1":
		return true, nil
	case "2":
		return false, nil
	default:
		return false, errUnexpectedPage("%s: %s is %q, want 1 (on) or 2 (off)", port, field, v)
	}
}

// ParseGoAheadPVIDs parses the PVIDs of the physical ports of a gs728tpp
// (VLANInterfaceList).
func ParseGoAheadPVIDs(body string) ([]model.Pvid, error) {
	sec, err := goaheadSection(body, "VLANInterfaceList")
	if err != nil {
		return nil, err
	}
	out := make([]model.Pvid, 0)
	for _, iface := range sec.findAll("Interface") {
		port, portOK := goaheadPortNum(gtext(iface, "interfaceName"))
		pvid, pvidOK := parseIntCell(gtext(iface, "PVID"))
		if !portOK || !pvidOK {
			continue
		}
		out = append(out, model.Pvid{Port: port, Vlan: pvid})
	}
	if len(out) == 0 {
		return nil, errUnexpectedPage("VLANInterfaceList: no (port, pvid) pair could be parsed")
	}
	return out, nil
}

// ParseGoAheadVlanNames parses the gs728tpp VLAN list (VLANList) into names by
// VLAN ID. The value is nil for a VLAN without a name.
func ParseGoAheadVlanNames(body string) (map[int]*string, error) {
	sec, err := goaheadSection(body, "VLANList")
	if err != nil {
		return nil, err
	}
	names := make(map[int]*string)
	for _, v := range sec.findAll("VLAN") {
		vid, ok := parseIntCell(gtext(v, "VLANID"))
		if !ok {
			continue
		}
		if n := gtext(v, "VLANName"); n != "" {
			names[vid] = model.Ptr(n)
		} else {
			names[vid] = nil
		}
	}
	if len(names) == 0 {
		return nil, errUnexpectedPage("VLANList: no VLAN row could be parsed")
	}
	return names, nil
}

// GoAheadMembership is the set of physical ports in one VLAN of a gs728tpp.
type GoAheadMembership struct {
	// Tagged lists the tagged ports in ascending order. Never nil when it comes
	// from [ParseGoAheadPortVlanMembership].
	Tagged []int
	// Untagged lists the untagged ports in ascending order. Never nil when it
	// comes from [ParseGoAheadPortVlanMembership].
	Untagged []int
}

// ParseGoAheadPortVlanMembership returns the VLAN membership of a gs728tpp by
// VLAN ID. It reads the same data as [ParseGoAheadPVIDs] (VLANInterfaceList),
// which lists the VLANs of each port. A VLAN without physical ports has no
// entry.
func ParseGoAheadPortVlanMembership(body string) (map[int]GoAheadMembership, error) {
	sec, err := goaheadSection(body, "VLANInterfaceList")
	if err != nil {
		return nil, err
	}
	tagged := make(map[int]map[int]bool)
	untagged := make(map[int]map[int]bool)
	for _, iface := range sec.findAll("Interface") {
		port, ok := goaheadPortNum(gtext(iface, "interfaceName"))
		jvl := iface.find("JoinVLANList")
		if !ok || jvl == nil {
			continue
		}
		for _, ve := range jvl.findAll("VLANEntry") {
			vid, ok := parseIntCell(gtext(ve, "VLANID"))
			if !ok {
				return nil, errUnexpectedPage("port %d: JoinVLANList names no VLAN: %q", port, gtext(ve, "VLANID"))
			}
			var bucket map[int]map[int]bool
			switch v := gtext(ve, "taggingMode"); v {
			case "1":
				bucket = untagged
			case "2":
				bucket = tagged
			default:
				return nil, errUnexpectedPage("port %d in VLAN %d: taggingMode is %q, want 1 (untagged) or 2 (tagged)", port, vid, v)
			}
			if bucket[vid] == nil {
				bucket[vid] = make(map[int]bool)
			}
			bucket[vid][port] = true
		}
	}
	vids := make(map[int]bool)
	for v := range tagged {
		vids[v] = true
	}
	for v := range untagged {
		vids[v] = true
	}
	out := make(map[int]GoAheadMembership, len(vids))
	for vid := range vids {
		out[vid] = GoAheadMembership{
			Tagged:   sortedPortSet(tagged[vid]),
			Untagged: sortedPortSet(untagged[vid]),
		}
	}
	return out, nil
}

// ParseGoAheadVlans combines the gs728tpp VLAN list and membership into VLANs
// in ascending order. vlansBody holds the VLANList data and membershipBody the
// VLANInterfaceList data.
func ParseGoAheadVlans(vlansBody, membershipBody string) ([]model.VLANInfo, error) {
	names, err := ParseGoAheadVlanNames(vlansBody)
	if err != nil {
		return nil, err
	}
	membership, err := ParseGoAheadPortVlanMembership(membershipBody)
	if err != nil {
		return nil, err
	}
	vids := make(map[int]bool, len(names))
	for v := range names {
		vids[v] = true
	}
	for v := range membership {
		vids[v] = true
	}
	sortedVIDs := sortedPortSet(vids)
	out := make([]model.VLANInfo, 0, len(sortedVIDs))
	for _, vid := range sortedVIDs {
		m := membership[vid]
		tagged := m.Tagged
		if tagged == nil {
			tagged = []int{}
		}
		untagged := m.Untagged
		if untagged == nil {
			untagged = []int{}
		}
		memberSet := make(map[int]bool, len(tagged)+len(untagged))
		for _, p := range tagged {
			memberSet[p] = true
		}
		for _, p := range untagged {
			memberSet[p] = true
		}
		out = append(out, model.VLANInfo{
			VlanID:        vid,
			Name:          names[vid],
			MemberPorts:   sortedPortSet(memberSet),
			TaggedPorts:   tagged,
			UntaggedPorts: untagged,
		})
	}
	return out, nil
}

// ParseGoAheadMacs parses the gs728tpp MAC address table (ForwardingTable).
// Entries not learned on a physical port are left out. An empty table is not an
// error.
func ParseGoAheadMacs(body string) ([]model.MacEntry, error) {
	sec, err := goaheadSection(body, "ForwardingTable")
	if err != nil {
		return nil, err
	}
	out := make([]model.MacEntry, 0)
	for _, e := range sec.findAll("Entry") {
		port, ok := goaheadPortNum(gtext(e, "interfaceName"))
		if !ok {
			continue
		}
		mac := strings.ToUpper(gtext(e, "MACAddress"))
		if !macTextFullMatch(mac) {
			continue
		}
		var vlanID *int
		if v, ok := parseIntCell(gtext(e, "VLANID")); ok {
			vlanID = model.Ptr(v)
		}
		out = append(out, model.MacEntry{Mac: mac, Port: port, VlanID: vlanID})
	}
	return out, nil
}

// goaheadLLDPID is an ID and its kind, whose number the page has. A MAC address is in
// lower case there.
func goaheadLLDPID(ne *xmlNode, field, subtypeField string, name func(int64) string) (id, kind *string, err error) {
	text := gtext(ne, field)
	if number := gtext(ne, subtypeField); number != "" {
		subtype, err := strconv.ParseInt(number, 10, 64)
		if err != nil {
			return nil, nil, errUnexpectedPage("LLDPMEDNeighborList: %s %q is not a number", subtypeField, number)
		}
		word := name(subtype)
		kind = &word
		if lldp.IsMAC(word) {
			text = strings.ToUpper(text)
		}
	}
	if text != "" {
		id = &text
	}
	return id, kind, nil
}

// goaheadCapabilities reads one digit for each capability, such as 0011100100000000.
func goaheadCapabilities(ne *xmlNode, field string) ([]string, error) {
	bits := gtext(ne, field)
	if bits == "" {
		return nil, nil
	}
	if strings.Trim(bits, "01") != "" {
		return nil, errUnexpectedPage("LLDPMEDNeighborList: %s is %q, not zeros and ones", field, bits)
	}
	return lldp.Capabilities(len(bits), func(bit int) bool { return bits[bit] == '1' }), nil
}

// ParseGoAheadLLDP parses the gs728tpp LLDP neighbours (LLDPMEDNeighborList).
// MAC addresses used as IDs are in upper case. Having no neighbours is not an
// error.
func ParseGoAheadLLDP(body string) ([]model.LLDPNeighbor, error) {
	sec, err := goaheadSection(body, "LLDPMEDNeighborList")
	if err != nil {
		return nil, err
	}
	out := make([]model.LLDPNeighbor, 0)
	for _, ne := range sec.findAll("NeighborEntry") {
		port, ok := goaheadPortNum(gtext(ne, "interfaceName"))
		if !ok {
			continue
		}
		var sysName, portDesc, sysDesc *string
		if v := gtext(ne, "systemName"); v != "" {
			sysName = model.Ptr(v)
		}
		if v := gtext(ne, "portDescription"); v != "" {
			portDesc = model.Ptr(v)
		}
		if v := gtext(ne, "systemDescription"); v != "" {
			sysDesc = model.Ptr(v)
		}
		chassis, chassisKind, err := goaheadLLDPID(ne, "deviceID", "deviceIDSubtype", lldp.ChassisKind)
		if err != nil {
			return nil, err
		}
		portID, portKind, err := goaheadLLDPID(ne, "advertisedPortID", "advertisedPortIDSubtype", lldp.PortKind)
		if err != nil {
			return nil, err
		}
		supported, err := goaheadCapabilities(ne, "systemCapabilitiesSupported")
		if err != nil {
			return nil, err
		}
		enabled, err := goaheadCapabilities(ne, "systemCapabilitiesEnabled")
		if err != nil {
			return nil, err
		}
		out = append(out, model.LLDPNeighbor{
			LocalPort:       port,
			RemoteSysName:   sysName,
			RemotePortDesc:  portDesc,
			RemoteChassisID: chassis,
			RemotePortID:    portID,

			RemoteChassisIDKind: chassisKind,
			RemotePortIDKind:    portKind,

			RemoteSysDesc:             sysDesc,
			RemoteCapabilities:        supported,
			RemoteCapabilitiesEnabled: enabled,
		})
	}
	return out, nil
}

// goaheadAbsentStatus mirrors Python parse._GOAHEAD_ABSENT_STATUS:
// Diagnostics-status codes meaning the slot is ABSENT (unpopulated fan bay,
// no redundant PSU) -- reported as nothing, not as a failed sensor.
var goaheadAbsentStatus = map[string]bool{"": true, "5": true}

// goaheadStateSensor mirrors Python parse._goahead_state_sensor: one
// unit="state" health-flag Sensor for a Diagnostics status field, or nil
// for an absent slot.
func goaheadStateSensor(entry *xmlNode, tag, name, kind string) *model.Sensor {
	raw := gtext(entry, tag)
	if goaheadAbsentStatus[raw] {
		return nil
	}
	v := 0.0
	if raw == "1" {
		v = 1.0
	}
	return &model.Sensor{Name: name, Kind: kind, Value: v, Unit: "state"}
}

// ParseGoAheadSensors parses the gs728tpp hardware status
// (DiagnosticsUnitList). Fans and power supplies have the unit "state", with 1
// for OK and 0 for anything else; ones that are not fitted are left out. A
// temperature is included only if the switch reports a value above 0.
func ParseGoAheadSensors(body string) ([]model.Sensor, error) {
	sec, err := goaheadSection(body, "DiagnosticsUnitList")
	if err != nil {
		return nil, err
	}
	out := make([]model.Sensor, 0)
	entry := sec.find("Entry")
	if entry == nil {
		return out, nil
	}
	for n := 1; n <= 5; n++ {
		if s := goaheadStateSensor(entry, fmt.Sprintf("fan%dStatus", n), fmt.Sprintf("Fan%d", n), "fan"); s != nil {
			out = append(out, *s)
		}
	}
	if s := goaheadStateSensor(entry, "mainPSStatus", "Main PS", "power"); s != nil {
		out = append(out, *s)
	}
	if s := goaheadStateSensor(entry, "redundantPSStatus", "Redundant PS", "power"); s != nil {
		out = append(out, *s)
	}
	if temp, ok := parseIntCell(gtext(entry, "tempSensorValue")); ok && temp > 0 {
		out = append(out, model.Sensor{Name: "Temperature", Kind: "temperature", Value: float64(temp), Unit: "C"})
	}
	return out, nil
}

// ParseGoAheadBaseMAC returns the base MAC address of a gs728tpp in upper case,
// from its system data (DeviceBasicInfo). ok is false if the field is empty or
// missing.
func ParseGoAheadBaseMAC(body string) (string, bool, error) {
	sec, err := goaheadSection(body, "DeviceBasicInfo")
	if err != nil {
		return "", false, err
	}
	mac := strings.ToUpper(gtext(sec, "MacAddre"))
	if mac == "" {
		return "", false, nil
	}
	return mac, true, nil
}

// ParseGoAheadHostname returns the host name of a gs728tpp from its system data
// (DeviceBasicInfo). It is empty if the switch has not been named. On a real
// switch (10.2.5.10, firmware 6.0.1.30, 2026-08-03) it was identical to the
// SNMP sysName.
func ParseGoAheadHostname(body string) (string, error) {
	sec, err := goaheadSection(body, "DeviceBasicInfo")
	if err != nil {
		return "", err
	}
	return gtext(sec, "deviceName"), nil
}

// ParseGoAheadMgmtIP parses the gs728tpp management address, netmask and
// gateway. The data does not say whether the address is static, so Mode is
// [model.IPModeUnknown]. BaseMac is nil; [ParseGoAheadBaseMAC] reads it from
// other data.
func ParseGoAheadMgmtIP(body string) (model.MgmtIPConfig, error) {
	root, err := goaheadDataBlock(body)
	if err != nil {
		return model.MgmtIPConfig{}, err
	}
	var addr, netmask, gateway *string
	if ifaceList := root.find("IPv4InterfaceList"); ifaceList != nil {
		if ent := ifaceList.find("ifEntry"); ent != nil {
			if v := gtext(ent, "IPAddr"); v != "" {
				addr = model.Ptr(v)
			}
			if v := gtext(ent, "subnetMask"); v != "" {
				netmask = model.Ptr(v)
			}
		}
	}
	if gwList := root.find("IPv4GatewayList"); gwList != nil {
		if ge := gwList.find("GWEntry"); ge != nil {
			if v := gtext(ge, "IPAddr"); v != "" {
				gateway = model.Ptr(v)
			}
		}
	}
	if addr == nil && gateway == nil {
		return model.MgmtIPConfig{}, errUnexpectedPage("IPConf: no IPv4 interface address or gateway found")
	}
	return model.MgmtIPConfig{
		Mode:    model.IPModeUnknown,
		Address: addr,
		Netmask: netmask,
		Gateway: gateway,
	}, nil
}
