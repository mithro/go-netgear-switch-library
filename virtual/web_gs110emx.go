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

// RenderGS110EMXRedirect renders the POST /redirect.html login response,
// byte-identical to gs110emx_redirect.html but for the Gambit token.
// token=="" (a rejected login) renders a Gambit field with an empty value,
// which webui.ParseGambitToken reads back as falsy. Mirrors Python
// web_gs110emx.render_redirect.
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

// RenderGS110EMXSysinfo renders GET /iss/specific/sysInfo.html?Gambit=<token>,
// byte-identical to gs110emx_sysinfo.html but for the state-driven device
// identity/mgmt-IP fields. dhcpSelect mirrors the captured page's
// data-select-value attribute (0=static/Disable, 1=DHCP/Enable) -- see
// webui.ParseSysInfo's read-side grounding of this convention. Mirrors
// Python web_gs110emx.render_sysinfo.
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

// ApplyGS110EMXSysinfo applies a sysInfo.html POST (GS110EMXSwitchInfoForm's
// shape -- switch_name/dhcp_mode/IP_ADDRESS/SUBNET_MASK/GATEWAY_ADDRESS/
// ACTION) and returns the freshly re-rendered page. Unlike
// ApplyGS110EMXPortSettings' bare "SUCCESS" (that page's own JS is an AJAX
// apply), this page's submitSwitchInfoForm() does a plain `form1.submit()`
// -- an ordinary whole-form POST-back -- so re-rendering the page here is
// the more faithful response shape for that mechanism, even though (like
// ApplyGS110EMXPortSettings) no direct capture of THIS specific response
// exists; both are consistent with this model's OWN two established
// firmware conventions for its two apply forms.
//
// Applying EVERY field this form carries (not just switch_name) is
// deliberate and load-bearing: webui.Writer.SetHostname's GS110EMX path
// (the DANGEROUS read-modify-write) re-POSTs the CURRENT dhcp_mode/
// IP_ADDRESS/SUBNET_MASK/GATEWAY_ADDRESS alongside the new name specifically
// so this fake's own round trip can prove those fields survive unchanged --
// a fake that silently ignored them would never catch a caller (or a future
// regression in that writer) that stopped echoing them.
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

// speedMbpsToGS110EMXText converts state speed (Mbps) to port_settings.html
// speed text, the inverse of webui.speedTextToMbps so a round trip (state ->
// HTTP page -> reader) reproduces the state value, and HTTP speed_mbps
// equals the NSDP backend's for the same state. Mirrors Python
// web_gs110emx._speed_mbps_to_text.
func speedMbpsToGS110EMXText(mbps int) string {
	if mbps >= 1000 && mbps%1000 == 0 {
		return strconv.Itoa(mbps/1000) + "G Full"
	}
	return strconv.Itoa(mbps) + "M Full"
}

// RenderGS110EMXPortSettings renders GET port_settings.html -- port
// link/speed/description from state, so the HTTP port-status read matches
// the NSDP PORT_STATUS read on this switch. Mirrors Python
// web_gs110emx.render_port_settings.
func RenderGS110EMXPortSettings(state *State, token string) string {
	var rows strings.Builder
	for _, port := range sortedIntKeys(state.Ports) {
		sim := state.Ports[port]
		desc := sim.Name
		if sim.Description != nil {
			desc = *sim.Description
		}
		link := "Down"
		if sim.Link {
			link = "Up"
		}
		// The mode cell IS the admin state on this model (its Physical Mode
		// select's only "off" option is Disable) -- see
		// webui.ParseGS110EMXPortStatus.
		mode := "Disable"
		physMode := "6"
		if sim.Admin {
			mode = "Auto"
			physMode = "1"
		}
		speed := "No Speed"
		if sim.Link {
			speed = speedMbpsToGS110EMXText(sim.Speed)
		}
		row := strings.NewReplacer(
			"__PORT__", strconv.Itoa(port),
			"__DESC__", html.EscapeString(desc),
			"__LINK__", link,
			"__MODE__", mode,
			"__PHYSMODE__", physMode,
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

// ApplyGS110EMXPortSettings applies a port_settings.html POST; returns the
// page's reply BODY. Mirrors Python web_gs110emx.apply_port_settings: the
// real page answers an AJAX apply with a bare "SUCCESS" (its own JS checks
// resText != "SUCCESS"), not a re-rendered page. PORT_NO is the
// SEMICOLON-TERMINATED selected-port list its saveSelectedPorts() builds
// ("3;"), and a body that sends a bare number selects nothing and applies
// nothing -- reproduced here, because that is exactly the mistake that a
// lenient mock would have hidden (it was caught on real hardware instead).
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

// RenderGS110EMXCf8021q renders GET Cf8021q.html -- the VLAN list (with
// member ports) from state. The reader only scrapes the VID column
// (webui.ParseGS110EMXVlanIDs); the member list is rendered for fidelity.
// Mirrors Python web_gs110emx.render_cf8021q.
func RenderGS110EMXCf8021q(state *State, token string) string {
	var rows strings.Builder
	for _, vid := range sortedIntKeys(state.Vlans) {
		vsim := state.Vlans[vid]
		members := make([]string, 0, len(vsim.Member))
		for _, p := range sortedIntKeys(vsim.Member) {
			members = append(members, strconv.Itoa(p))
		}
		row := strings.NewReplacer(
			"__VID__", strconv.Itoa(vid),
			"__MEMBERS__", strings.Join(members, " ")+" ",
		).Replace(gs110emxCf8021qRow)
		rows.WriteString(row)
	}
	return strings.ReplaceAll(gs110emxCf8021qPrefix, "__GAMBIT__", token) +
		rows.String() + gs110emxCf8021qSuffix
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

// RenderGS110EMXInterfaceStats renders GET
// /iss/specific/interface_stats.html?Gambit=<token> -- byte-identical to
// gs110emx_interface_stats.html but for the per-port counters. The real
// device NEVER closes a <tr class="portID"> with </tr> (rows run on until
// the next <tr> or the table close); this reproduces that exact
// malformed-but-real shape row-for-row, which is why
// webui.ParseInterfaceStats (not gs305ep's ParsePortStats) is needed to read
// it back. Missing counters (nil) render as 0, matching the real device's
// own zeroed idle-port rows. Mirrors Python
// web_gs110emx.render_interface_stats.
func RenderGS110EMXInterfaceStats(state *State, token string) string {
	var rows strings.Builder
	for _, port := range sortedIntKeys(state.Ports) {
		sim := state.Ports[port]
		rows.WriteString(`<tr class="portID"> ` + "\n")
		row := strings.NewReplacer(
			"__PORT__", strconv.Itoa(port),
			"__RX__", strconv.FormatUint(u64OrZero(sim.RxOctets), 10),
			"__TX__", strconv.FormatUint(u64OrZero(sim.TxOctets), 10),
			"__CRC__", strconv.FormatUint(u64OrZero(sim.RxErrors), 10),
		).Replace(gs110emxStatsRow)
		rows.WriteString(row)
	}
	return strings.ReplaceAll(gs110emxStatsPrefix, "__GAMBIT__", token) +
		rows.String() + gs110emxStatsSuffix
}
