package virtual

// web_gs105pe.go ports src/netgear_switch/virtual/web_gs105pe.py (the
// normative source; that repo is read-only from here -- pin b26eb1f,
// branch go-port-pin-b26eb1f). Any discrepancy between this file and that
// pin is a bug here, unless called out in a comment. See
// docs/superpowers/plans/2026-07-31-slice-06-dossier-http-readwrite-face.md
// §4.2/§9.3 for the porting dossier this mirrors.
//
// GS105PE web-UI page renderers driven by State. Structurally faithful to
// the REAL captured pages (see webui/testdata/http/gs105pe_*.html) -- same
// row markers, same column order, and critically the same two quirks real
// firmware has, so the mock exercises exactly the code paths real hardware
// does:
//
//   - portStatistics.cgi leaves the first counter's <td> EMPTY and carries
//     every counter as a hidden (hi, lo) 32-bit pair (see
//     webui.ParseGS105PEStats), and writes its rows as
//     <tr class="portID" name="portID"> -- an extra attribute the other
//     pages lack.
//   - 8021qMembe.cgi carries a per-page CSRF hash and marks the currently
//     selected VLAN with <option ... selected>; the reader reuses that page
//     for the selected VLAN rather than re-POSTing it (which makes real
//     hardware drop the connection). gs105peMembershipReply reproduces that,
//     and the way the switch ignores a request without the hash.
//
// Byte-for-byte fidelity to the capture is deliberately NOT attempted here
// (that is what the fixture-driven parser tests in webui/parse_gs105pe_test.go
// prove); this face's job is to serve the SAME STATE the NSDP face serves, so
// the HTTP<->NSDP cross-verification is meaningful. Unlike web_gs110emx.go
// (a byte-faithful fixture transcription with embedded JS), this module has
// no captured-fixture chrome to preserve, so plain string concatenation/
// fmt.Sprintf is used exactly as web.py's own (also non-fixture-based)
// STANDARD-dialect renderer does in httpface.go's renderStandardPage.
//
// The write forms follow Python branch fix/plus-http-vlan-writes: see
// applyGS105PEWrite and gs105peMembershipReply.

import (
	"fmt"
	"html"
	"strconv"
	"strings"
)

// gs105peVirtualCSRFHash mirrors Python web_gs105pe.VIRTUAL_CSRF_HASH: the
// mock's fixed CSRF token. Real firmware regenerates this per page load; the
// reader only has to scrape it and echo it back, so a constant is enough to
// exercise that round trip. Distinct from web.py's "virtualhash" (dossier
// §4.1's three-distinct-CSRF-literals table) -- gs105pe's 8021qCf.cgi/
// 8021qMembe.cgi carry this one specifically.
const gs105peVirtualCSRFHash = "18007"

// gs105peHashInput is the input every captured GS105PE form page carries the
// token in.
const gs105peHashInput = `<input type=hidden name='hash' id='hash' value="` + gs105peVirtualCSRFHash + `">` + "\n"

// gs105peNoReply stands for "the switch closed the connection without
// answering", which is not the same as a page with an empty body.
const gs105peNoReply = "<no reply>"

// applyGS105PEWrite applies a form POSTed to 8021qCf.cgi, 8021qMembe.cgi or
// portPVID.cgi; a form without the page's hash changes nothing. The captured
// pages (10.1.5.30, firmware V1.6.0.4) carry the same controls as the GS305EP's
// form handling expects, so that is shared.
//
// That a missing hash makes the switch ignore the request was measured for
// selecting a VLAN on 8021qMembe.cgi (2026-07-21). It is ASSUMED for the
// writes: no reply to one was ever captured.
func (f *HTTPFace) applyGS105PEWrite(path string, form map[string]string) {
	if form["hash"] == gs105peVirtualCSRFHash {
		f.applyStandardForm(path, form)
	}
}

// gs105peMembershipReply is the reply to a GET (empty form) or POST of
// 8021qMembe.cgi.
//
//   - A GET shows the first VLAN.
//   - A POST without the hash is ignored: the first VLAN's page comes back
//     whatever VLAN_ID said (live, 10.1.5.30, 2026-07-21). A VLAN_ID the switch
//     does not have gets the same page.
//   - A POST selecting the VLAN already shown gets no reply at all: the switch
//     closes the connection (live, 2026-07-21).
func gs105peMembershipReply(state *State, form map[string]string) string {
	shown := lowestVlanID(state, 1)
	if form["hash"] != gs105peVirtualCSRFHash {
		return RenderGS105PEVlanMembership(state, shown)
	}
	requested, err := strconv.Atoi(form["VLAN_ID"])
	if err != nil {
		requested = shown
	}
	if _, applying := form["hiddenMem"]; requested == shown && !applying {
		return gs105peNoReply
	}
	if state.Vlans[requested] == nil {
		requested = shown
	}
	return RenderGS105PEVlanMembership(state, requested)
}

// gs105peSpeedText converts state speed (Mbps) to status.cgi speed text,
// the inverse of webui.speedTextToMbps so a state -> page -> reader round
// trip reproduces the state value exactly. Mirrors Python
// web_gs105pe._speed_text.
func gs105peSpeedText(mbps int) string {
	if mbps >= 1000 && mbps%1000 == 0 {
		return strconv.Itoa(mbps/1000) + "G"
	}
	return strconv.Itoa(mbps) + "M"
}

// RenderGS105PEStatus renders GET /status.cgi -- per-port link + speed, the
// columns webui.ParseGS105PEPortStatus reads ([1]=port, [2]=link,
// [4]=speed). Mirrors Python web_gs105pe.render_status.
func RenderGS105PEStatus(state *State) string {
	var rows strings.Builder
	for _, port := range sortedIntKeys(state.Ports) {
		sim := state.Ports[port]
		link := "Down"
		if sim.Link {
			link = "Up"
		}
		speed := "No Speed"
		if sim.Link {
			speed = gs105peSpeedText(sim.Speed)
		}
		mode := "Auto"
		if !sim.Admin {
			mode = "Disable" // the cell that webui.ParseGS105PEPortStatus reads
		}
		fmt.Fprintf(&rows, "<tr class=\"portID\">\n"+
			"<td class=\"def firstCol def_center\"><input type=\"checkbox\"></td>\n"+
			"<td class=\"def\" sel=\"text\">%d</td>\n"+
			"<td class=\"def\" sel=\"text\">%s</td>\n"+
			"<td class=\"def\" sel=\"text\">%s</td>\n"+
			"<td class=\"def\" sel=\"text\">%s</td>\n"+
			"<td class=\"def\" sel=\"text\">Disable</td>\n"+
			"<td class=\"def\" sel=\"text\">16349</td>\n",
			port, link, mode, speed)
	}
	return "<html><body><form method=post action=status.cgi>" +
		"<table id=\"tbl1\">\n" + rows.String() + "</table></form></body></html>\n"
}

// gs105peHalves renders one 64-bit counter as its (hi, lo) 32-bit hidden
// half-pair, mirroring Python web_gs105pe.render_port_statistics's nested
// halves() closure -- the wire shape webui.ParseGS105PEStats reassembles via
// hi<<32 | lo.
func gs105peHalves(value uint64) string {
	return fmt.Sprintf("<input type=\"hidden\" value=\"%d\">\n<input type=\"hidden\" value=\"%d\">\n",
		value>>32, value&0xFFFFFFFF)
}

// RenderGS105PEPortStatistics renders GET /portStatistics.cgi -- reproduces
// the real page's quirks: rows are <tr class="portID" name="portID">, the
// Bytes-Received cell is rendered EMPTY, and each counter is a hidden
// (hi, lo) 32-bit pair. Mirrors Python web_gs105pe.render_port_statistics.
func RenderGS105PEPortStatistics(state *State) string {
	var rows strings.Builder
	for _, port := range sortedIntKeys(state.Ports) {
		sim := state.Ports[port]
		rx, tx, crc := u64OrZero(sim.RxOctets), u64OrZero(sim.TxOctets), u64OrZero(sim.RxErrors)
		rows.WriteString(`<tr class="portID" name="portID">` + "\n")
		fmt.Fprintf(&rows, "<td class=\"def firstCol\" sel=\"text\">%d</td>\n", port)
		rows.WriteString("<td class=\"def\" sel=\"text\">\n</td>\n")
		rows.WriteString(gs105peHalves(rx))
		fmt.Fprintf(&rows, "<td class=\"def\" sel=\"text\">%d\n</td>\n", tx)
		rows.WriteString(gs105peHalves(tx))
		fmt.Fprintf(&rows, "<td class=\"def\" sel=\"text\">%d\n</td>\n", crc)
		rows.WriteString(gs105peHalves(crc))
	}
	return "<html><body><form method=post action=portStatistics.cgi>" +
		"<table id=\"tbl1\">\n" + rows.String() + "</table></form></body></html>\n"
}

// RenderGS105PEPvid renders GET /portPVID.cgi -- [1]=port, [2]=PVID, plus the
// portN checkboxes and the CSRF hash a write needs, as in gs105pe_pvid.html.
// Mirrors Python web_gs105pe.render_pvid.
func RenderGS105PEPvid(state *State) string {
	var rows strings.Builder
	for _, port := range sortedIntKeys(state.Pvids) {
		fmt.Fprintf(&rows, "<tr class=\"portID\"><td class=\"def firstCol def_center\">"+
			"<input type=\"checkbox\" class='checkbox' name=\"port%d\" rownumber=\"\" value=\"checked\" onclick=\"checkBoxOnclick();\"></td>\n"+
			"<td class=\"def\" sel=\"text\">%d<input type=\"hidden\" value=\"%d\"></td>\n"+
			"<td class=\"def\" sel=\"input\">%d</td>\n</tr>\n",
			port-1, port, port, state.Pvids[port])
	}
	return "<html><body><form method=post action=portPVID.cgi>" +
		"<table id=\"tbl2\">\n" +
		"<input type=\"text\" name=\"pvid\" value=\"\" maxlength=\"4\" size=\"20\" disabled>\n" +
		rows.String() + gs105peHashInput + "</table></form></body></html>\n"
}

// RenderGS105PEVlanConfig renders GET /8021qCf.cgi -- the VLAN list as
// vlanckN checkboxes (the shape gs305ep's webui.ParseVLANIDs reads, which
// gs105pe shares), numbered from 0 as in gs105pe_vlancfg.html. Mirrors Python
// web_gs105pe.render_vlan_config.
func RenderGS105PEVlanConfig(state *State) string {
	var boxes strings.Builder
	for i, vid := range sortedIntKeys(state.Vlans) {
		fmt.Fprintf(&boxes, "<input type=\"checkbox\" name=\"vlanck%d\" value=\"%d\">\n", i, vid)
	}
	return "<html><body><form method=post action=8021qCf.cgi>" +
		"<input class='radioStyle' type='radio' value='Disable' name='status' />\n" +
		"<input class='radioStyle' type='radio' value='Enable' name='status' checked/>\n" +
		"<input type=\"text\" id=\"idSetInput\" name=\"ADD_VLANID\" maxlength=\"4\" value=\"\">\n" +
		boxes.String() + gs105peHashInput +
		"<input name=\"ACTION\" id=\"ACTION\" value=\"\" type=\"hidden\">\n" +
		"</form></body></html>\n"
}

// RenderGS105PEVlanMembership renders GET/POST /8021qMembe.cgi -- the
// per-port hiddenMem wire codes (1=untagged, 2=tagged, 3=excluded) for
// selectedVid, plus the CSRF hash and a <option ... selected> marking which
// VLAN is shown. Mirrors Python web_gs105pe.render_vlan_membership.
func RenderGS105PEVlanMembership(state *State, selectedVid int) string {
	portCount := state.mustModel().PortCount
	vsim := state.Vlans[selectedVid]
	codes := make([]byte, portCount)
	for i := range portCount {
		port := i + 1
		switch {
		case vsim != nil && vsim.Untagged[port]:
			codes[i] = '1'
		case vsim != nil && vsim.Member[port]:
			codes[i] = '2'
		default:
			codes[i] = '3'
		}
	}
	var opts strings.Builder
	for _, vid := range sortedIntKeys(state.Vlans) {
		selected := ""
		if vid == selectedVid {
			selected = " selected"
		}
		fmt.Fprintf(&opts, "<option value=\"%d\"%s>%d</option>\n", vid, selected, vid)
	}
	return "<html><body><form method=post action=8021qMembe.cgi>" +
		gs105peHashInput +
		"<select name=\"VLAN_ID\" id=\"vlanIdOption\">\n" + opts.String() + "</select>\n" +
		fmt.Sprintf("<input name=\"hiddenMem\" id=\"hiddenMem\" value=\"%s\" type=\"hidden\">\n", string(codes)) +
		"</form></body></html>\n"
}

// RenderGS105PESwitchInfo renders GET /switch_info.cgi -- device identity +
// mgmt-IP, in the labelled-cell and lowercase-input shape
// webui.ParseGS105PESysInfo reads. Mirrors Python web_gs105pe.render_switch_info.
func RenderGS105PESwitchInfo(state *State) string {
	mac := formatGS105PEMac(state.NsdpMac)
	dhcpSelected := state.Mgmt.Mode == "dhcp"
	productName := state.ModelName
	if productName == "" {
		productName = "GS105PE"
	}
	disableSelected, enableSelected := " selected", ""
	if dhcpSelected {
		disableSelected, enableSelected = "", " selected"
	}
	var b strings.Builder
	b.WriteString("<html><body><form method=post action=switch_info.cgi>")
	b.WriteString("<table>\n")
	fmt.Fprintf(&b, "<tr><td>Product Name</td><td>%s</td></tr>\n", productName)
	fmt.Fprintf(&b, "<tr><td>Serial Number</td><td>%s</td></tr>\n", state.Serial)
	fmt.Fprintf(&b, "<tr><td>MAC Address</td><td>%s</td></tr>\n", mac)
	fmt.Fprintf(&b, "<tr><td>Firmware Version</td><td>%s</td></tr>\n", state.Firmware)
	b.WriteString("</table>\n")
	fmt.Fprintf(&b, "<input type=\"text\" name=\"switch_name\" value=\"%s\">\n", html.EscapeString(state.Hostname))
	b.WriteString("<select name=\"dhcpMode\" id=\"dhcpMode\">\n")
	fmt.Fprintf(&b, "<option value=\"0\"%s>Disable</option>\n", disableSelected)
	fmt.Fprintf(&b, "<option value=\"1\"%s>Enable</option>\n", enableSelected)
	b.WriteString("</select>\n")
	fmt.Fprintf(&b, "<input type=\"text\" name=\"ip_address\" value=\"%s\">\n", state.Mgmt.Address)
	fmt.Fprintf(&b, "<input type=\"text\" name=\"subnet_mask\" value=\"%s\">\n", state.Mgmt.Netmask)
	fmt.Fprintf(&b, "<input type=\"text\" name=\"gateway_address\" value=\"%s\">\n", state.Mgmt.Gateway)
	b.WriteString("</form></body></html>\n")
	return b.String()
}

// formatGS105PEMac upper-cases and colon-joins a 6-byte MAC, mirroring
// Python web_gs105pe.render_switch_info's inline ":".join(f"{b:02X}" ...)
// (uppercase hex -- contrast web_gs110emx.formatGS110EMXMac's lowercase).
func formatGS105PEMac(raw [6]byte) string {
	parts := make([]string, 6)
	for i, b := range raw {
		parts[i] = fmt.Sprintf("%02X", b)
	}
	return strings.Join(parts, ":")
}
