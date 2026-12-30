package virtual

// web_gs110emx.go ports src/netgear_switch/virtual/web_gs110emx.py (the
// normative source; that repo is read-only from here -- pin b26eb1f,
// branch go-port-pin-b26eb1f). Any discrepancy between this file and that
// pin is a bug here, unless called out in a comment. See
// docs/superpowers/plans/2026-07-31-slice-06-dossier-http-readwrite-face.md
// §4.2/§9.3 for the porting dossier this mirrors.
//
// Byte-faithful GS110EMX web-UI page templates (Gambit token session). The
// literal HTML in web_gs110emx_templates.go is the REAL captured content
// from a physical GS110EMX (webui/testdata/http/gs110emx_*.html) with only
// the dynamic values swapped for __MARKER__ placeholders -- everything else
// (JS boilerplate, attribute names, and critically the malformed
// NEVER-CLOSED <tr class="portID"> rows on interface_stats.html/
// port_settings.html/vlan_pvidsetting.html -- see webui's splitOpenRows doc
// comment) is copied byte-for-byte from the capture, so the mock is
// byte-equivalent to real hardware whenever seeded with the same values.
//
// Substitution is plain strings.ReplaceAll (NEVER text/template or
// fmt.Sprintf): the captured pages' inline JavaScript is full of literal
// {/} characters that would collide with text/template's {{...}} delimiters
// and require escaping every literal % for fmt.Sprintf -- dossier §4.8/§9.3.
//
// One known, deliberate byte-level deviation (ported as-is, not "fixed"):
// the real capture's LAST portID row (port 10) is followed by 2 fewer
// whitespace characters before </table> than every other row -- a capture
// idiosyncrasy of the real device, not a parsing-relevant difference.
// RenderGS110EMXInterfaceStats renders every row (including the last) with
// the same trailing whitespace for simplicity, so a byte-diff against the
// original 10-port capture differs by exactly those 2 bytes.

import (
	"fmt"
	"html"
	"maps"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// GS110EMXSessionsFull is what the login page says when every session slot is
// taken. Measured 14 Oct 2026 on firmware 1.0.2.8.
const GS110EMXSessionsFull = "Maximum number of sessions reached... Try After Some Time"

// RenderGS110EMXLogin renders the login page, byte-identical to the real one
// but for the rand nonce. errMsg is the reason a login was refused, or "".
func RenderGS110EMXLogin(rand, errMsg string) string {
	return strings.NewReplacer("__RAND__", rand, "__LOGIN_ERR__", errMsg).Replace(gs110emxLogin)
}

// RenderGS110EMXSessionLost renders the page a GS110EMX answers any request
// with when it does not hold the request's Gambit token: idled out, logged out
// or never issued. It answers a logout with it too.
func RenderGS110EMXSessionLost() string { return gs110emxSessionLost }

// RenderGS110EMXRedirect returns the answer to a login, which carries the
// session token in its Gambit field. An empty token means the login was
// refused. It is byte-identical to a saved page but for the token.
func RenderGS110EMXRedirect(token string) string {
	return strings.ReplaceAll(gs110emxRedirect, "__GAMBIT__", token)
}

// formatGS110EMXMac lower-cases and colon-joins a 6-byte MAC, mirroring
// Python web_gs110emx._format_mac.
func formatGS110EMXMac(raw [6]byte) string {
	parts := make([]string, 6)
	for i, b := range raw {
		parts[i] = fmt.Sprintf("%02x", b)
	}
	return strings.Join(parts, ":")
}

// RenderGS110EMXSysinfo returns the sysInfo.html page, byte-identical to a
// saved page but for the identity and address. Its DHCP field is 0 for a static
// address and 1 for DHCP.
func RenderGS110EMXSysinfo(state *State, token string) string {
	dhcpSelect := "0"
	if state.Mgmt.Mode == "dhcp" {
		dhcpSelect = "1"
	}
	productName := state.ModelName
	if productName == "" {
		productName = "GS110EMX"
	}
	replacer := strings.NewReplacer(
		"__GAMBIT__", token,
		"__PRODUCT_NAME__", productName,
		"__SWITCH_NAME__", html.EscapeString(state.Hostname),
		"__SERIAL__", state.Serial,
		"__MAC__", formatGS110EMXMac(state.NsdpMac),
		"__FIRMWARE__", state.Firmware,
		"__DHCP_SELECT__", dhcpSelect,
		"__IP__", state.Mgmt.Address,
		"__NETMASK__", state.Mgmt.Netmask,
		"__GATEWAY__", state.Mgmt.Gateway,
	)
	return replacer.Replace(gs110emxSysinfo)
}

// ApplyGS110EMXSysinfo applies a sysInfo.html form to state and returns the
// page again. It applies every field in the form, so an address sent empty or
// wrong replaces the old one. A field left out is unchanged. What the switch
// answers to this form has not been captured.
func ApplyGS110EMXSysinfo(state *State, token string, form map[string]string) string {
	if name := form["switch_name"]; name != "" {
		state.Hostname = name
	}
	switch form["dhcp_mode"] {
	case emxDHCPModeOn:
		state.Mgmt.Mode = "dhcp"
	case emxDHCPModeOff:
		state.Mgmt.Mode = "static"
	}
	if addr, ok := form["IP_ADDRESS"]; ok {
		state.Mgmt.Address = addr
	}
	if mask, ok := form["SUBNET_MASK"]; ok {
		state.Mgmt.Netmask = mask
	}
	if gw, ok := form["GATEWAY_ADDRESS"]; ok {
		state.Mgmt.Gateway = gw
	}
	return RenderGS110EMXSysinfo(state, token)
}

// emxDHCPModeOn/emxDHCPModeOff mirror webui's own emxDHCPOn/emxDHCPOff wire
// values (the GS110EMX sysInfo page's dhcp_mode select: 1 = Enable (DHCP),
// 2 = Disable (static)) -- duplicated here rather than imported since
// package virtual does not (and should not) depend on package webui.
const (
	emxDHCPModeOn  = "1"
	emxDHCPModeOff = "2"
)

// emxLinkedSpeed is the speed of a link as port_settings.html shows it. The capture has
// "100M Full", "1000M Full" and "10G Full". That 2.5G and 5G look like the last is
// assumed.
func emxLinkedSpeed(mbps int) string {
	if mbps > 1000 {
		return strconv.FormatFloat(float64(mbps)/1000, 'f', -1, 64) + "G Full"
	}
	return strconv.Itoa(mbps) + "M Full"
}

// The page's codes for a port's speed setting and for its flow control.
var emxPhysicalModes = map[string]string{
	"Auto": "1", "10M Half": "2", "10M Full": "3", "100M Half": "4", "100M Full": "5", "Disable": "6",
}

const (
	emxFlowOn  = "4"
	emxFlowOff = "1"
)

// RenderGS110EMXPortSettings returns the port_settings.html page: link, speed
// and description of each port.
func RenderGS110EMXPortSettings(state *State, token string) string {
	var rows strings.Builder
	for _, port := range sortedIntKeys(state.Ports) {
		sim := state.Ports[port]
		desc := ""
		if sim.Description != nil {
			desc = *sim.Description
		}
		link := "Down"
		if sim.Link {
			link = "Up"
		}
		mode := plusSpeedSetting(sim)
		flowCode := emxFlowOff
		if sim.FlowControl {
			flowCode = emxFlowOn
		}
		speed := "No Speed"
		if sim.Link {
			speed = emxLinkedSpeed(sim.Speed)
		}
		row := strings.NewReplacer(
			"__PORT__", strconv.Itoa(port),
			"__DESC__", html.EscapeString(desc),
			"__LINK__", link,
			"__MODE__", mode,
			"__PHYSMODE__", emxPhysicalModes[mode],
			"__FLOWCODE__", flowCode,
			"__FLOW__", enableDisable(sim.FlowControl),
			"__SPEED__", speed,
		).Replace(gs110emxPortSettingsRow)
		rows.WriteString(row)
	}
	return strings.ReplaceAll(gs110emxPortSettingsPrefix, "__GAMBIT__", token) +
		rows.String() + gs110emxPortSettingsSuffix
}

// gs110emxCtrlModeDisable mirrors Python web_gs110emx._EMX_CTRL_MODE_DISABLE
// -- the GS110EMX's PORT_CTRL_MODE wire value for "Disable" (from the
// firmware's own function.js: PHYSICAL_MODE 1 "Auto" -> 1, PHYSICAL_MODE 6
// "Disable" -> 3).
const gs110emxCtrlModeDisable = "3"

// ApplyGS110EMXPortSettings applies a port_settings.html form and returns the
// body "SUCCESS" in place of a page. PORT_NO is a list with a semicolon after
// every port, such as "3;". A bare number selects no port and changes nothing,
// as on the switch.
func ApplyGS110EMXPortSettings(state *State, form map[string]string) string {
	if form["ACTION"] != "apply" {
		return "SUCCESS"
	}
	raw := form["PORT_NO"]
	if !strings.HasSuffix(raw, ";") {
		return "SUCCESS" // nothing selected -- the switch applies nothing
	}
	enabled := form["PORT_CTRL_MODE"] != gs110emxCtrlModeDisable
	for _, part := range strings.Split(raw, ";") {
		trimmed := strings.TrimSpace(part)
		if trimmed == "" || !isAllDigits(trimmed) {
			continue
		}
		port, err := strconv.Atoi(trimmed)
		if err != nil {
			continue
		}
		if sim, ok := state.Ports[port]; ok {
			sim.setAdmin(enabled)
			if enabled {
				sim.setPhysicalMode("Auto") // the only other mode that the library sends
			}
			if text, sent := form["PORT_DESCRIPTION"]; sent {
				setPlusDescription(sim, text)
			}
			switch form["FLOW_CONTROL_MODE"] {
			case emxFlowOn:
				sim.FlowControl = true
			case emxFlowOff:
				sim.FlowControl = false
			}
		}
	}
	return "SUCCESS"
}

// RenderGS110EMXPvid renders vlan_pvidsetting.html, the per-port PVIDs from
// state, byte-identical to the real page for the same values. errMsg is the
// reason an apply was refused, or "".
func RenderGS110EMXPvid(state *State, token, errMsg string) string {
	var rows strings.Builder
	for _, port := range sortedIntKeys(state.Pvids) {
		rows.WriteString(strings.NewReplacer(
			"__PORT__", strconv.Itoa(port),
			"__PVID__", strconv.Itoa(state.Pvids[port]),
		).Replace(gs110emxPvidRow))
	}
	return strings.ReplaceAll(gs110emxPvidPrefix, "__GAMBIT__", token) + rows.String() +
		strings.ReplaceAll(gs110emxPvidSuffix, "__ERRMSG__", errMsg)
}

// ApplyGS110EMXPvid applies a vlan_pvidsetting.html POST and returns the
// re-rendered page. Measured 14 Oct 2026 on firmware 1.0.2.8: a refusal is an
// HTTP 200 with nothing changed and the reason in errMsg. Unlike
// port_settings.html, this page accepts PORT_NO without its trailing ";".
//
// Only single-port requests were measured. A list is applied port by port, but
// what the switch does on a partial refusal is not known; the library never
// sends one.
func ApplyGS110EMXPvid(state *State, token string, form map[string]string) string {
	var ports []int
	for _, part := range strings.Split(form["PORT_NO"], ";") {
		if port, err := strconv.Atoi(strings.TrimSpace(part)); err == nil && port > 0 {
			ports = append(ports, port)
		}
	}
	vid, err := strconv.Atoi(form["PORT_PVID"])
	if err != nil || len(ports) == 0 {
		return RenderGS110EMXPvid(state, token, "")
	}
	vlan := state.Vlans[vid]
	if vlan == nil {
		return RenderGS110EMXPvid(state, token, fmt.Sprintf("VLAN %d does not exist.", vid))
	}
	for _, port := range ports {
		if !vlan.Member[port] {
			return RenderGS110EMXPvid(state, token, fmt.Sprintf("Port %d is not a member of VLAN %d!", port, vid))
		}
	}
	for _, port := range ports {
		if _, ok := state.Pvids[port]; ok {
			state.Pvids[port] = vid
		}
	}
	return RenderGS110EMXPvid(state, token, "")
}

// RenderGS110EMXCf8021q returns the Cf8021q.html page, the VLANs and their member
// ports, byte-identical to the captured page for the same values. errMsg is the
// reason a write was refused, or "". How the page looks with 802.1Q VLANs off is
// ASSUMED: its script reads the state from the attribute that is set here.
func RenderGS110EMXCf8021q(state *State, token, errMsg string) string {
	var rows strings.Builder
	for _, vid := range sortedIntKeys(state.Vlans) {
		members := ""
		for _, p := range sortedIntKeys(state.Vlans[vid].Member) {
			members += strconv.Itoa(p) + " "
		}
		rows.WriteString(strings.NewReplacer("__VID__", strconv.Itoa(vid), "__MEMBERS__", members).Replace(gs110emxCf8021qRow))
	}
	status := "Enable"
	if state.Dot1qVLANsOff {
		status = "Disable"
	}
	return strings.NewReplacer("__GAMBIT__", token, "__STATUS__", status).Replace(gs110emxCf8021qPrefix) +
		rows.String() + strings.ReplaceAll(gs110emxCf8021qSuffix, "__ERRMSG__", errMsg)
}

var gs110emxSelectedVLANsRE = regexp.MustCompile(`^(?:[0-9]+;)+$`)

// HandleGS110EMXCf8021q answers a GET or POST of Cf8021q.html with the reply body.
// The fields are those of gs110emx_vlan_submitted_forms.json, what the captured page
// sent when its buttons were pressed in a browser.
//
// EVERY ANSWER TO A POST IS ASSUMED: none was ever sent to a real switch.
//
//   - A status other than the current one erases every VLAN setting. The page's
//     script warns of it; that VLAN 1 with every port is what remains is a guess.
//   - A form that the page's buttons do not send changes nothing and gets an empty
//     body, as the membership page was measured to do.
//   - A refusal is the page with errMsg set, as measured on the membership and PVID
//     pages. The texts are made up, the one about a PVID after those pages' own.
//   - A new VLAN has no ports, as measured for one created over NSDP.
func HandleGS110EMXCf8021q(state *State, token string, form map[string]string) string {
	if len(form) == 0 {
		return RenderGS110EMXCf8021q(state, token, "")
	}
	status := form["status"]
	if status != "Enable" && status != "Disable" {
		return ""
	}
	if off := status == "Disable"; off != state.Dot1qVLANsOff {
		state.Dot1qVLANsOff = off
		all := &VlanSim{Member: map[int]bool{}, Untagged: map[int]bool{}}
		for port := 1; port <= state.mustModel().PortCount; port++ {
			all.Member[port], all.Untagged[port] = true, true
		}
		state.Vlans = map[int]*VlanSim{1: all}
		for port := range state.Pvids {
			state.Pvids[port] = 1
		}
		return RenderGS110EMXCf8021q(state, token, "")
	}
	if state.Dot1qVLANsOff {
		return RenderGS110EMXCf8021q(state, token, "") // the page hides Add and Delete
	}
	fields := []string{"ACTION", "ADD_VLANID", "Gambit", "selectedVLANs", "status"}
	if form["ACTION"] == "Delete" {
		fields = append(fields, "checkbox") // a ticked row, with an empty value
	}
	slices.Sort(fields)
	if !slices.Equal(slices.Sorted(maps.Keys(form)), fields) {
		return ""
	}
	refuse := func(format string, args ...any) string {
		return RenderGS110EMXCf8021q(state, token, fmt.Sprintf(format, args...))
	}
	switch form["ACTION"] {
	case "Add":
		vid, err := strconv.Atoi(form["ADD_VLANID"])
		if err != nil || vid < 0 || form["selectedVLANs"] != "" {
			return ""
		}
		if vid < 1 || vid > 4094 {
			return refuse("VLAN %d is out of range.", vid)
		}
		if state.Vlans[vid] != nil {
			return refuse("VLAN %d already exists.", vid)
		}
		state.createVlan(vid, "")
	case "Delete":
		if form["ADD_VLANID"] != "" || form["checkbox"] != "" || !gs110emxSelectedVLANsRE.MatchString(form["selectedVLANs"]) {
			return ""
		}
		var vids []int
		for _, text := range strings.Split(strings.TrimSuffix(form["selectedVLANs"], ";"), ";") {
			vid, err := strconv.Atoi(text)
			if err != nil || state.Vlans[vid] == nil {
				return refuse("VLAN %s does not exist.", text)
			}
			if vid == 1 {
				return refuse("VLAN 1 can not be removed.")
			}
			for _, port := range sortedIntKeys(state.Pvids) {
				if state.Pvids[port] == vid {
					return refuse("You can not remove VLAN %d. Change the PVID of port %d first!", vid, port)
				}
			}
			vids = append(vids, vid)
		}
		for _, vid := range vids {
			state.deleteVlan(vid)
		}
	default:
		return ""
	}
	return RenderGS110EMXCf8021q(state, token, "")
}

// gs110emxMemImage maps a hiddenMem wire code to the CSS class the page paints
// that port with.
var gs110emxMemImage = map[rune]string{'1': "untImg", '2': "tagImg", '3': "remImg"}

// gs110emxMembershipCodes is hiddenMem for vid, one code per port: 1 untagged,
// 2 tagged, 3 excluded. A VLAN the switch does not have reads as all excluded,
// which is what the real page renders for one.
func gs110emxMembershipCodes(state *State, vid int) string {
	codes := make([]byte, state.mustModel().PortCount)
	vlan := state.Vlans[vid]
	for i := range codes {
		switch {
		case vlan != nil && vlan.Untagged[i+1]:
			codes[i] = '1'
		case vlan != nil && vlan.Member[i+1]:
			codes[i] = '2'
		default:
			codes[i] = '3'
		}
	}
	return string(codes)
}

// RenderGS110EMXVlanMembership renders one vlanMembership.html page showing
// shownVid, byte-identical to the real page for the same values. The page marks
// no selected option: only the hidden vlanIdSel names the VLAN shown. errMsg is
// the reason an apply was refused, or "".
func RenderGS110EMXVlanMembership(state *State, token string, shownVid int, errMsg string) string {
	codes := gs110emxMembershipCodes(state, shownVid)
	var options, images strings.Builder
	for _, vid := range sortedIntKeys(state.Vlans) {
		fmt.Fprintf(&options, `<option value = "%d">%d </option>`+"\n", vid, vid)
	}
	for i, code := range codes {
		fmt.Fprintf(&images, "<div class='portMember margin'><span class='portword'>%d</span>"+
			"<div class='panels'><div class='portImage %s'></div></div></div>\n", i+1, gs110emxMemImage[code])
	}
	return strings.NewReplacer(
		"__GAMBIT__", token,
		"__VLAN_OPTIONS__", options.String(),
		"__VLAN_SHOWN__", strconv.Itoa(shownVid),
		"__PORT_IMAGES__", images.String(),
		"__HIDDENMEM__", codes,
		"__ERRMSG__", errMsg,
	).Replace(gs110emxVlanmemPage)
}

// HandleGS110EMXVlanMembership answers a GET or POST of vlanMembership.html
// with the reply body. Select, apply and refusal share the URL, and the fields
// decide which a request is. Measured 14 Oct 2026 on three units, all firmware
// 1.0.2.8:
//
//   - A GET shows the first VLAN, always; a select is not remembered.
//   - vlanIdSel absent, empty or 0 gets an empty body.
//   - vlanIdSel != VLAN_ID selects VLAN_ID. This is the browser's dropdown
//     change, which posts the whole form, so any hiddenMem is ignored. A VLAN
//     the switch lacks still renders, as all excluded.
//   - vlanIdSel == VLAN_ID is the Apply. ACTION is empty either way. With no
//     hiddenMem there is nothing to apply and the body is empty.
//   - An apply that would exclude a port from the VLAN its PVID names changes
//     nothing and sets errMsg.
func HandleGS110EMXVlanMembership(state *State, token string, form map[string]string) string {
	vidText, ok := form["VLAN_ID"]
	if !ok {
		first := 0
		if vids := sortedIntKeys(state.Vlans); len(vids) > 0 {
			first = vids[0]
		}
		return RenderGS110EMXVlanMembership(state, token, first, "")
	}
	vid, err := strconv.Atoi(vidText)
	if err != nil {
		return ""
	}
	if shown, err := strconv.Atoi(form["vlanIdSel"]); err != nil || shown <= 0 {
		return ""
	}
	if form["vlanIdSel"] != vidText {
		return RenderGS110EMXVlanMembership(state, token, vid, "")
	}
	hidden, ok := form["hiddenMem"]
	vlan := state.Vlans[vid]
	// Not measured: an apply naming a VLAN the switch lacks, or a hiddenMem of
	// the wrong length or with an unknown code. Refused, so that a writer that
	// sends one cannot pass here by accident.
	if !ok || vlan == nil || len(hidden) != state.mustModel().PortCount || strings.Trim(hidden, "123") != "" {
		return ""
	}
	for i, code := range hidden {
		if code == '3' && state.Pvids[i+1] == vid {
			return RenderGS110EMXVlanMembership(state, token, vid, fmt.Sprintf(
				"You can not remove port %d from this VLAN. Change its PVID first!", i+1))
		}
	}
	for i, code := range hidden {
		delete(vlan.Member, i+1)
		delete(vlan.Untagged, i+1)
		if code != '3' {
			vlan.Member[i+1] = true
		}
		if code == '1' {
			vlan.Untagged[i+1] = true
		}
	}
	return RenderGS110EMXVlanMembership(state, token, vid, "")
}

// RenderGS110EMXInterfaceStats returns the interface_stats.html page. A nil
// counter shows as 0. Like the switch, it never closes the port rows, so
// webui.ParseInterfaceStats is needed to read it.
func RenderGS110EMXInterfaceStats(state *State, token string) string {
	var rows strings.Builder
	for _, port := range sortedIntKeys(state.Ports) {
		sim := state.Ports[port]
		rows.WriteString(`<tr class="portID"> ` + "\n")
		row := strings.NewReplacer(
			"__PORT__", strconv.Itoa(port),
			"__RX__", strconv.FormatUint(u64OrZero(sim.RxOctets), 10),
			"__TX__", strconv.FormatUint(u64OrZero(sim.TxOctets), 10),
			"__CRC__", strconv.FormatUint(u64OrZero(sim.RxFCSErrors), 10),
		).Replace(gs110emxStatsRow)
		rows.WriteString(row)
	}
	return strings.ReplaceAll(gs110emxStatsPrefix, "__GAMBIT__", token) +
		rows.String() + gs110emxStatsSuffix
}
