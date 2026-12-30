package virtual

import (
	"fmt"
	"html"
	"strconv"
	"strings"

	"github.com/mithro/go-netgear-switch-library/internal/poe"
)

// The pages of the GS305EP. The two PoE pages are as in the captures of a real one
// that the ntgrrc project has (webui/testdata/http/ntgrrc). The port status and
// counter pages are as in the py-netgear-plus project's captures of a GS308EP, a
// sister model (webui/testdata/http/py-netgear-plus). Tests compare them.

// renderGS305EPDashboard is the list of ports on dashboard.cgi, and the hash. The
// page has much more, which nothing reads. No capture has a disabled port or flow
// control turned on: their words are from the page's list and its LED setting, the
// numbers from the GS105PE's status.cgi.
func renderGS305EPDashboard(state *State) string {
	var b strings.Builder
	fmt.Fprintf(&b, "<html><body>\n    <input type=hidden name='hash' id='hash' value=\"%s\">\n<ul class=\"list_css\">\n", virtualHTTPCSRFHash)
	for _, port := range sortedIntKeys(state.Ports) {
		sim := state.Ports[port]
		link, speed := "<span>AVAILABLE</span>", "No Speed"
		if sim.Link {
			// The State has no duplex.
			link, speed = `<span class="text-success-1">UP</span>`, fmt.Sprintf("%dM full", sim.Speed)
		}
		setting, code := "Auto", "1"
		if !sim.Admin {
			setting, code = "Disable", "2"
		}
		flow, flowCode := "OFF", "2"
		if sim.FlowControl {
			flow, flowCode = "ON", "1"
		}
		name := ""
		if sim.Description != nil {
			name = html.EscapeString(*sim.Description)
		}
		fmt.Fprintf(&b, `<li class="list_item index_li">
<div name='isShowPot%d' class="li_header_content">
<i class="mid_title_icon icon_color_gray icon_sm accordion_icon accordion_plus pull-right">
<span class="icon-expand"></span>
</i><span class=" padding_r_18 pull-right">
%s</span>
<span class="index_li_title">
<input type="hidden" class="port" value="%d">
<span>%d - %s </span></span></div>
<input type="hidden" class="portName" value="%s">
<div class="port_info">
`, port, link, port, port, name, name)
		for _, cell := range []struct{ label, shown, input, value string }{
			{"ml510", setting, `type="hidden" class="Speed"`, code},
			{"ml382", speed, `type="hidden" class="LinkedSpeed"`, speed},
			{"ml126", "No Limit", `type="hidden"  class="ingressRate"`, "1"},
			{"ml086", "No Limit", `type="hidden" class="egressRate"`, "1"},
			{"ml322", flow, `type="hidden" readOnly="readOnly" class="flowCtr"`, flowCode},
		} {
			b.WriteString(gs305epCell(cell.label, fmt.Sprintf("<span>%s</span>\n<input %s value=\"%s\">", cell.shown, cell.input, cell.value)))
		}
		b.WriteString("</div>\n</li>\n")
	}
	b.WriteString("</ul>\n</body>\n </html>\n")
	return b.String()
}

// renderGS305EPStatistics is portStatistics.cgi. A script fills in the empty
// cells from the hidden halves, which are like the GS105PE's.
func renderGS305EPStatistics(state *State) string {
	var b strings.Builder
	b.WriteString("<ul class='statistic-ul'>\n    <li><span>ml578</span><span>ml711</span><span>ml466</span><span>ml563</span></li>\n")
	for _, port := range sortedIntKeys(state.Ports) {
		sim := state.Ports[port]
		fmt.Fprintf(&b, "<li><span>%d</span><span></span><span></span><span></span></li>\n", port)
		for _, counter := range []*uint64{sim.RxOctets, sim.TxOctets, sim.RxErrors} {
			b.WriteString(gs105peHalves(u64OrZero(counter)))
		}
	}
	fmt.Fprintf(&b, "  </ul>\n<input type=hidden name='hash' id='hash' value=\"%s\">\n", virtualHTTPCSRFHash)
	return b.String()
}

// gs305epPoECodes are the numbers that stand for a word of PoeConfigSim on the
// PoE page. The capture has one of each setting. The others are from ntgrrc, but
// for the words of the detection types, which are from Netgear's manual.
var gs305epPoECodes = struct{ priority, mode, limitType, detection map[string]string }{
	priority:  map[string]string{"Low": "0", "High": "2", "Critical": "3"},
	mode:      map[string]string{"802.3af": "0", "Legacy": "1", "Pre-802.3at": "2", "802.3at": "3"},
	limitType: map[string]string{"None": "0", "Class": "1", "User": "2"},
	detection: map[string]string{"Legacy": "1", "IEEE 802": "2", "4pt 802.3af + Legacy": "3"},
}

// gs305epPoEDetectText is the page's word for a PoeSim.Detect code, which is
// pethPsePortDetectionStatus: 1 disabled, 2 searching, 3 delivering, 4 fault, 6
// other fault. The captures have the first three. One word, Fault, for both faults
// is an assumption.
var gs305epPoEDetectText = map[int]string{1: "Disabled", 2: "Searching", 3: "Delivering Power", 4: "Fault", 6: "Fault"}

// gs305epCell is one line of a port's details. label is a number that the page's
// script turns into words.
func gs305epCell(label, content string) string {
	return `<div class="hid_info_cell col-xs-12 col-sm-6">
<div class="hid_info_title">
<span class='hid-txt wid-full'>` + label + `</span>
</div>
<div>
` + content + `
</div>
</div>
`
}

// gs305epPortHeader starts the list item of a port. kind is its class, header
// the word at its right and second what follows it.
func gs305epPortHeader(kind string, port int, header, second string) string {
	return fmt.Sprintf(`<li class="poe_port_list_item %s index_li">
<div name='isShowPot%d' class="poe_li_header_content">
<i class="mid_title_icon icon_color_gray icon_sm accordion_icon accordion_plus pull-right" style="padding-right:12%%;">
<span class="icon-expand"></span>
</i>
<span class="pull-right poe-power-mode">
<span>%s</span>
%s
</span>
<span class="poe_index_li_title poe-port-index">
<input type="hidden" class="port" value="%d">
<span>%d</span></span></div>
`, kind, port, header, second, port, port)
}

// gs305epWatts writes a power as the pages do, in watts with one decimal.
func gs305epWatts(mw int) string { return strconv.FormatFloat(float64(mw)/1000, 'f', 1, 64) }

// renderGS305EPPoEStatus is getPoePortStatus.cgi.
func renderGS305EPPoEStatus(state *State) string {
	var b strings.Builder
	b.WriteString("<div id=\"poe_port_status_details\" class=\"box_flex\">\n<ul class=\"list_css\">\n")
	for _, port := range sortedIntKeys(state.Poe) {
		sim := state.Poe[port]
		word := "Disabled"
		if known, ok := gs305epPoEDetectText[sim.Detect]; ok && sim.Admin {
			word = known
		}
		class := "Unknown"
		if sim.Admin && sim.Detect == 3 {
			class = fmt.Sprintf("ml003@%d@", state.PoeConfig[port].Class)
		}
		b.WriteString(gs305epPortHeader("poePortStatusListItem", port, word,
			"</span>\n<span class=\"pull-right poe-portPwr-width\">\n<span class=\"powClassShow\">"+class+"</span>"))
		b.WriteString("<div class=\"poe_port_status\">\n")
		// The State has no voltage, current or temperature, so they are 0.
		for _, cell := range [][2]string{{"ml570", "0"}, {"ml572", "0"}, {"ml574", gs305epWatts(sim.deliveredMw())}, {"ml575", "0"}, {"ml581", "No Error"}} {
			b.WriteString(gs305epCell(cell[0], "<span>"+cell[1]+"</span>"))
		}
		b.WriteString("</div>\n</li>\n")
	}
	b.WriteString("</ul>\n</div>\n")
	return b.String()
}

// renderGS305EPPoEConfig is PoEPortConfig.cgi.
func renderGS305EPPoEConfig(state *State) string {
	var b strings.Builder
	b.WriteString("<div id=\"poe_port_details\" class=\"box_flex\">\n<ul class=\"list_css\">\n")
	for _, port := range sortedIntKeys(state.Poe) {
		c := state.PoeConfig[port]
		power, code := "Disable", "0"
		if state.Poe[port].Admin {
			power, code = "Enable", "1"
		}
		b.WriteString(gs305epPortHeader("poePortSettingListItem", port, c.PowerMode, fmt.Sprintf(
			`<input type="hidden" class="pwrMode" id="hidPwrMode" value="%s"></span>
<span class="pull-right poe-portPwr-width">
<span class="portPwr">%s</span>
<input type="hidden" class="hidPortPwr" id="hidPortPwr" value="%s">`, gs305epPoECodes.mode[c.PowerMode], power, code)))
		b.WriteString("<input type=\"hidden\" class=\"portName\" value=\"\">\n<div class=\"poe_port_info\">\n")
		for _, cell := range []struct{ label, shown, word, field, value string }{
			{"ml551", "portPrioShow", c.Priority, `class="portPrio" id="hidPortPrio"`, gs305epPoECodes.priority[c.Priority]},
			{"ml554", "pwrLimTypeShow", c.LimitType, `class="pwrLimitType" id="hidLimitType"`, gs305epPoECodes.limitType[c.LimitType]},
			{"ml557", "pwrLimitShow", gs305epWatts(c.LimitMw), `class="pwrLimit"`, gs305epWatts(c.LimitMw)},
			{"ml559", "detecTypeShow", c.DetectionType, `class="detecType" id="hidDetecType"`, gs305epPoECodes.detection[c.DetectionType]},
		} {
			b.WriteString(gs305epCell(cell.label, fmt.Sprintf("<span class=\"%s\">%s</span>\n<input type=\"hidden\" %s value=\"%s\">",
				cell.shown, cell.word, cell.field, cell.value)))
		}
		b.WriteString("</div>\n</li>\n")
	}
	fmt.Fprintf(&b, "</ul></div></div>\n<input type=hidden name='hash' id='hash' value=\"%s\">\n", virtualHTTPCSRFHash)
	return b.String()
}

// applyGS305EPPoE is what a POST to PoEPortConfig.cgi does. A change that was made
// is answered with SUCCESS alone, as ntgrrc and py-netgear-plus expect. What the
// switch answers one that it refuses is not known; the fake sends the page.
func applyGS305EPPoE(state *State, form map[string]string) string {
	done := false
	switch {
	case form["hash"] != virtualHTTPCSRFHash:
	case form["ACTION"] == "Apply":
		done = setGS305EPPoE(state, form)
	case form["ACTION"] == "Reset":
		done = resetGS305EPPoE(state, form)
	}
	if done {
		return "SUCCESS"
	}
	return renderGS305EPPoEConfig(state)
}

// setGS305EPPoE sets a port to all that the request carries: a setting that a
// client fills in with a fixed value is lost here as on the switch. That an absent
// or empty one is left alone is an assumption.
func setGS305EPPoE(state *State, form map[string]string) bool {
	id, err := strconv.Atoi(form["portID"])
	port := id + 1
	admin := form["ADMIN_MODE"]
	if _, ok := state.Poe[port]; err != nil || !ok || admin != "0" && admin != "1" {
		return false
	}
	c := state.PoeConfig[port]
	for _, setting := range []struct {
		field string
		codes map[string]string
		word  *string
	}{
		{"PORT_PRIO", gs305epPoECodes.priority, &c.Priority},
		{"POW_MOD", gs305epPoECodes.mode, &c.PowerMode},
		{"POW_LIMT_TYP", gs305epPoECodes.limitType, &c.LimitType},
		{"DETEC_TYP", gs305epPoECodes.detection, &c.DetectionType},
	} {
		code := form[setting.field]
		if code == "" {
			continue
		}
		known := false
		for word, number := range setting.codes {
			if number == code {
				*setting.word, known = word, true
			}
		}
		if !known {
			return false
		}
	}
	limit, err := poe.Milliwatts(form["POW_LIMT"], "W")
	if err != nil {
		return false
	}
	if limit != nil {
		c.LimitMw = *limit
	}
	if state.PoeConfig == nil {
		state.PoeConfig = map[int]PoeConfigSim{}
	}
	state.PoeConfig[port] = c
	state.ApplyPoeAdmin(port, admin == "1")
	return true
}

// resetGS305EPPoE power-cycles the ports named as portN, counted from 0. The fake
// delivers power again at once.
func resetGS305EPPoE(state *State, form map[string]string) bool {
	done := false
	for key := range form {
		m := standardPortFormKeyRE.FindStringSubmatch(key)
		if m == nil {
			continue
		}
		id, err := strconv.Atoi(m[1])
		if err != nil {
			continue
		}
		if sim, ok := state.Poe[id+1]; ok {
			done = true
			sim.Detect = 1
			if sim.Admin {
				sim.Detect = 3
			}
		}
	}
	return done
}
