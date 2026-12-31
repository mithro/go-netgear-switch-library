package virtual

// web_fastpath_pvid.go: /portPvidConfiguration.html of the managed models, which shows
// and sets the PVID of each port.
//
// The pages follow the captures {gsm7252ps,gsm7228ps}_portPvidConfiguration.html and
// m4300_pvid.html in webui/testdata/http, and what they submit follows
// fastpath_pvid_submitted_forms.json there. Nothing here uses the library's form
// builders, so that the two can disagree.
//
// MEASURED on a GSM7252PS (10.1.5.23, firmware 10.0.0.53, 2026-12-30): a change is
// answered with the page as the change left it, the Current PVID follows at once, and
// the port need not be in the VLAN (gsm7252ps_pvid_apply_replies.json).
//
// ASSUMED: every answer of the S3300 and M4300, every refusal, and that a port in access
// or trunk mode takes the change and drops it, as the command line does.

import (
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/mithro/go-netgear-switch-library/snmp"
)

// fastpathPvidColumn is a column of the page. field is the comment behind each cell of an
// M4300.
type fastpathPvidColumn struct{ xid, header, field string }

// fastpathPvidPage is how the page of one model looks.
type fastpathPvidPage struct {
	title, checkbox string
	cancel, apply   string
	iface           func(int) string
	columns         []fastpathPvidColumn
}

var fastpathPvidColumns = []fastpathPvidColumn{
	{"1_2_1", "Interface", "baseinterfaceListing_Interfaces"},
	{"1_2_4", "PVID", "SwitchingVlanPortConfig_Pvid"},
	{"1_2_41", "VLAN Member", "SwitchingVlanPortConfig_VlanMember"},
	{"1_2_42", "VLAN Tag", "SwitchingVlanPortConfig_VlanTag"},
	{"1_2_40", "", ""}, // hidden
	{"1_2_5", "Acceptable Frame", "SwitchingVlanPortConfig_AcceptableFrameTypes"},
	{"1_2_6", "Ingress Filtering", "SwitchingVlanPortConfig_IngressFiltering"},
	{"1_2_10", "Current Ingress Filtering", "SwitchingVlanPortConfig_CurrentIngressFiltering"},
	{"1_2_11", "Untagged VLANs", "SwitchingVlanPortConfig_UntaggedVlans"},
	{"1_2_12", "Tagged VLANs", "SwitchingVlanPortConfig_TaggedVlans"},
	{"1_2_13", "Forbidden VLANs", "SwitchingVlanPortConfig_ForbiddenVlans"},
	{"1_2_14", "Dynamic VLANs", "SwitchingVlanPortConfig_DynamicVlans"},
	{"1_2_8", "Port Priority", "SwitchingDot1d_Dot1dPortDefaultUserPriority"},
}

func fastpathPvidPageOf(state *State) fastpathPvidPage {
	switch state.ModelKey {
	case "gsm7252ps":
		return fastpathPvidPage{
			"NetGear - Port PVID Configuration", "gecb297", "CANCEL", "APPLY", xeIface,
			[]fastpathPvidColumn{
				{"1_2_1", "Interface", ""},
				{"1_2_4", "Configured <br/> PVID", ""},
				{"1_2_9", "Current <br/> PVID", ""},
				{"1_2_5", "Acceptable Frame Types", ""},
				{"1_2_6", "Configured Ingress Filtering", ""},
				{"1_2_10", "Current Ingress Filtering", ""},
				{"1_2_8", "Port Priority", ""},
			},
		}
	case "gsm7228ps":
		return fastpathPvidPage{"NetGear - Port PVID Configuration", "gecb243", "CANCEL", "APPLY", s3300Iface, fastpathPvidColumns}
	default:
		return fastpathPvidPage{"NETGEAR -  Port PVID Configuration", "gecb_1_2", "Cancel", "Apply", xeIface, fastpathPvidColumns}
	}
}

// cell is the text of one cell of port.
func (p fastpathPvidPage) cell(state *State, port int, xid string) string {
	sim := state.Ports[port]
	switch xid {
	case "1_2_1":
		return p.iface(port)
	case "1_2_4":
		return strconv.Itoa(state.Pvids[port])
	case "1_2_9":
		if sim.InLAG {
			return "0" // as captured
		}
		return strconv.Itoa(state.Pvids[port])
	case "1_2_5":
		return "Admit All"
	case "1_2_6", "1_2_10":
		return enableDisable(state.ingressFiltering(port))
	case "1_2_40":
		if state.ModelKey == "gsm7228ps" {
			return "0"
		}
		return ""
	case "1_2_8":
		return "0"
	}
	var members, tagged, untagged []int
	for _, vid := range sortedIntKeys(state.Vlans) {
		vlan := state.Vlans[vid]
		if !vlan.Configured()[port] {
			continue
		}
		members = append(members, vid)
		if vlan.Untagged[port] {
			untagged = append(untagged, vid)
		} else {
			tagged = append(tagged, vid)
		}
	}
	switch xid {
	case "1_2_41":
		return fastpathVlanList(members)
	case "1_2_42":
		return fastpathVlanList(tagged)
	case "1_2_11":
		return fastpathVlanList(untagged)
	case "1_2_12":
		if state.isTrunk(port) { // what the port allows, whether it exists or not
			allowed := vlansInBitmap(state.SwitchportAllowedVlans[port])
			delete(allowed, state.SwitchportNativeVlan[port])
			tagged = sortedIntKeys(allowed)
		}
		return fastpathVlanList(tagged)
	default: // forbidden and dynamic ones, which the fake does not have
		return "None"
	}
}

func (s *State) isTrunk(port int) bool {
	return isSwitchportModel(s.mustModel()) && s.switchportMode(port) == snmp.SwitchportModeTrunk
}

// ingressFiltering follows the switchport mode, see CliFace.renderPvids.
func (s *State) ingressFiltering(port int) bool {
	return s.ModelKey != "gsm7252ps" && s.switchportMode(port) != snmp.SwitchportModeGeneral
}

// fastpathVlanList writes vlans as in the captures: "1,4-7,10,20,21", or "None".
func fastpathVlanList(vlans []int) string {
	if len(vlans) == 0 {
		return "None"
	}
	var parts []string
	for i := 0; i < len(vlans); {
		end := i
		for end+1 < len(vlans) && vlans[end+1] == vlans[end]+1 {
			end++
		}
		if end-i >= 2 {
			parts = append(parts, fmt.Sprintf("%d-%d", vlans[i], vlans[end]))
			i = end + 1
			continue
		}
		parts = append(parts, strconv.Itoa(vlans[i]))
		i++
	}
	return strings.Join(parts, ",")
}

// RenderFastpathPvids returns the PVID page of a managed model. path is the page's own,
// and errMsg a refusal to show, or "".
func RenderFastpathPvids(state *State, path, errMsg string) string {
	page := fastpathPvidPageOf(state)
	var header []xeHeaderCol
	for _, c := range page.columns {
		if c.header != "" {
			header = append(header, xeHeaderCol{c.xid, c.header})
		}
	}
	body := xeHeader(header)
	ports := xePhysicalPorts(state)
	for index, port := range ports {
		inst := fastpathInstance(index, len(ports))
		cells := ""
		for _, c := range page.columns {
			cell := xeCell(inst, c.xid, strings.ReplaceAll(page.cell(state, port, c.xid), "/", page.slash()))
			if page.apply == "Apply" && c.field != "" {
				cell = strings.TrimSuffix(cell, "\n") + "<!-- " + c.field + " -->\n"
			}
			cells += cell
		}
		body += fastpathRow(inst, cells, page.checkbox)
	}
	return fastpathPage(path, fastpathNavRows()+"<table>\n"+body+"</table>\n",
		[]fastpathButton{{"3_1_1", page.cancel}, {"3_1_2", page.apply}}, errMsg, page.title)
}

// slash is how the page writes a slash: only the GSM7252PS does not escape it.
func (p fastpathPvidPage) slash() string {
	if p.checkbox == "gecb297" {
		return "/"
	}
	return m4300EscapedSlash
}

var (
	fastpathPvidRowRE = regexp.MustCompile(`^(1\.(\d+)\.(\d+))\.(\w+)$`)
	// fastpathBrowserOnly are fields that a browser sends besides, always the same.
	fastpathBrowserOnly = map[string]string{
		"v_1_1_1_extn": "1", "v_1_3_1_extn": "1", "inputBox_interface_1_1_2": "", "inputBox_interface_1_3_2": "",
	}
)

// AnswerFastpathPvids applies a form sent to the PVID page and returns the switch's
// answer. An empty form is a GET. It is strict: a form that the page's own APPLY would
// not submit for one port changes nothing. The switch may be more lenient.
func AnswerFastpathPvids(state *State, path string, form map[string]string) string {
	if len(form) == 0 {
		return RenderFastpathPvids(state, path, "")
	}
	page := fastpathPvidPageOf(state)
	port, pvid, ok := page.read(state, path, form)
	if !ok {
		return xeNotThisPage
	}
	vlan, err := strconv.Atoi(pvid)
	switch {
	case err != nil || state.Vlans[vlan] == nil || state.Ports[port].InLAG:
		// The wording is the one other pages use for a cell they will not set.
		return RenderFastpathPvids(state, path, "Error! Failed to Set 'PVID' with '"+pvid+"'")
	case state.switchportMode(port) == snmp.SwitchportModeGeneral:
		state.Pvids[port] = vlan
	}
	return RenderFastpathPvids(state, path, "")
}

// read returns the port and the PVID that form asks for.
func (p fastpathPvidPage) read(state *State, path string, form map[string]string) (port int, pvid string, ok bool) {
	target := path[strings.LastIndex(path, "/")+1:]
	want := map[string]string{
		"submit_flag": fastpathSubmitApply, "submit_target": target, "err_flag": "0", "err_msg": "", "clazz_information": target,
		"v_1_1_1": "1", "v_1_1_2": "^Physical$", "v_1_3_1": "1", "v_3_1_2": p.apply,
	}
	ports := xePhysicalPorts(state)
	inst := ""
	for name, value := range form {
		if always, there := want[name]; there && value == always {
			continue
		}
		if only, there := fastpathBrowserOnly[name]; there && value == only || name == "x" || name == "y" {
			continue
		}
		m := fastpathPvidRowRE.FindStringSubmatch(name)
		if m == nil || inst != "" && m[1] != inst || m[3] != strconv.Itoa(len(ports)) {
			return 0, "", false
		}
		inst = m[1]
		index, err := strconv.Atoi(m[2])
		if err != nil || index >= len(ports) {
			return 0, "", false
		}
		port = ports[index]
		if !p.mayHold(state, port, m[4], value) {
			return 0, "", false
		}
	}
	for name := range want {
		if _, there := form[name]; !there {
			return 0, "", false
		}
	}
	if form[inst+"."+p.checkbox] != "on" {
		return 0, "", false
	}
	for _, c := range p.columns {
		if _, there := form[inst+".v_"+c.xid]; !there {
			return 0, "", false
		}
	}
	return port, form[inst+".v_1_2_4"], true
}

// mayHold reports whether the page's form has the field with that value in the row of
// port: only the PVID is free.
func (p fastpathPvidPage) mayHold(state *State, port int, field, value string) bool {
	if field == p.checkbox {
		return value == "on"
	}
	xid, isCell := strings.CutPrefix(field, "v_")
	if !isCell || !slices.ContainsFunc(p.columns, func(c fastpathPvidColumn) bool { return c.xid == xid }) {
		return false
	}
	switch xid {
	case "1_2_4":
		return true
	case "1_2_40":
		return value == "0" // the page's script always sends that, unless the VLANs are changed
	}
	return value == p.cell(state, port, xid)
}
