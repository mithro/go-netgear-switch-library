package virtual

// web_gsm7228ps_vlan.go: the /vlanConfiguration.html of the GSM7228PS (S3300-52X),
// which creates and deletes VLANs. Ported from virtual/web_gsm7228ps_vlan.py on
// Python's branch s3300-http-vlan (0222c93).
//
// The page follows webui/testdata/http/gsm7228ps_vlan_configuration_live.html
// (10.1.5.11, 2026-12-30), and what its buttons submit follows
// gsm7228ps_vlan_submitted_forms.json there. Nothing here uses the library's form
// builders, so that the two can disagree.
//
// NO FORM WAS EVER SENT TO A REAL S3300, so every answer is ASSUMED: the page as the
// change left it, as on the GSM7252PS. This page is strict: a form that is not exactly
// what its own buttons submit changes nothing. The switch may be more lenient. The
// texts for a bad id or name are the page's own messages.

import (
	"fmt"
	"html"
	"maps"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// s3300VlanAlways are the fields that every button submits.
var s3300VlanAlways = []string{
	"submit_flag", "submit_target", "err_flag", "err_msg", "clazz_information", "v_6_1_4",
}

var (
	s3300VlanAddFields = append([]string{
		"v_1_1_1", "v_g_2_1_1", "v_g_2_1_2", "v_g_2_1_4", "v_g_2_1_6", "v_6_1_1",
	}, s3300VlanAlways...)
	s3300VlanRowFieldRE = regexp.MustCompile(`^1\.(\d+)\.(\d+)\.(gecb238|v_2_1_[1234])$`)
)

// s3300VlanKind is the type that the captured page shows. Every VLAN there but these
// two was Static.
func s3300VlanKind(vid int) string {
	switch vid {
	case 1:
		return "Default"
	case 4089:
		return "Auto-Video"
	}
	return "Static"
}

// s3300VlanRow is one table row, character for character as the switch writes it.
func s3300VlanRow(index, count, vid int, name string) string {
	prefix := fastpathInstance(index, count)
	p := fmt.Sprintf(`p="%s0"`, prefix)
	css := fmt.Sprintf("def alt%d", index%2)
	var b strings.Builder
	fmt.Fprintf(&b, "<TR %s id=2_1>\n<!-- gecb.VTableRow start -->\n"+
		"<td id=\"2_1_null\" %s class=\"%s geRight\">\n"+
		"<INPUT id=\"2_1_null\" type=\"checkbox\" name=\"%s.gecb238\" xgc ></td>\n"+
		"<!-- gecb.VTableRow end -->\n", p, p, css, prefix)
	for _, c := range []struct{ xid, value, class string }{
		{"2_1_1", strconv.Itoa(vid), " firstCol"},
		{"2_1_2", name, ""},
		{"2_1_3", s3300VlanKind(vid), ""},
	} {
		fmt.Fprintf(&b, "<TD class=\"%s%s\" %s id=%s>%s%s</TD>\n", css, c.class, p, c.xid,
			xeVlanInput(c.xid, prefix+".v_"+c.xid, c.value, false), html.EscapeString(c.value))
	}
	for _, c := range [][2]string{{"2_1_6", "Disable"}, {"2_1_5", "Static"}, {"2_1_4", "Add"}} {
		fmt.Fprintf(&b, "<TD style=\"display:none\" class=\"%s\" %s id=%s>%s</TD>\n", css, p, c[0],
			xeVlanInput(c[0], prefix+".v_"+c[0], c[1], c[0] == "2_1_5"))
	}
	return b.String() + "</TR>\n\n\n\n"
}

// RenderS3300VlanConfig returns the VLAN Configuration page of a GSM7228PS. errMsg is a
// refusal to show, or "".
func RenderS3300VlanConfig(state *State, path, errMsg string) string {
	var b strings.Builder
	b.WriteString("<TR id=2_1>\n<TD id=2_1_1>VLAN ID</TD>\n<TD id=2_1_2>VLAN Name</TD>\n" +
		"<TD id=2_1_3>VLAN Type</TD>\n</TR>\n<TR id=g_2_1 >\n" +
		"<td><INPUT id=\"2_1_null\" type=\"checkbox\" hidden=\"true\" name=\"gecb237\" xgc ></td>\n")
	for _, c := range [][2]string{
		{"2_1_1", ""}, {"2_1_2", ""}, {"2_1_3", ""}, {"2_1_6", "Disable"}, {"2_1_5", "Static"}, {"2_1_4", "Add"},
	} {
		fmt.Fprintf(&b, "<TD id=g_%s>%s</TD>\n", c[0], xeVlanInput("g_"+c[0], "v_g_"+c[0], c[1], c[0] == "2_1_5"))
	}
	b.WriteString("</TR>\n")
	// In order of id, as captured. That a new VLAN is sorted in is assumed.
	for i, vid := range slices.Sorted(maps.Keys(state.Vlans)) {
		b.WriteString(s3300VlanRow(i, len(state.Vlans), vid, state.Vlans[vid].Name))
	}
	b.WriteString("<TR id=2_2 class=deftestme>\n<TD id=2_2_1>" + xeVlanInput("2_2_1", "v_2_2_1", "0", true) + "</TD>\n</TR>\n" +
		fastpathLabelled("1_1_1", "Reset Configuration", "Disable"))
	return fastpathPage(path, b.String(), []fastpathButton{
		{"6_1_1", "ADD"}, {"6_1_2", "DELETE"}, {"6_1_3", "CANCEL"}, {"6_1_5", "APPLY"}, {"6_1_4", "APPLY"},
	}, errMsg, "NetGear - VLAN Configuration")
}

// AnswerS3300VlanConfig applies a form sent to the VLAN Configuration page of a
// GSM7228PS and returns the switch's answer. An empty form is a GET.
func AnswerS3300VlanConfig(state *State, path string, form map[string]string) string {
	form = maps.Clone(form)
	// The click position, which a browser adds if the page is opened by itself.
	delete(form, "x")
	delete(form, "y")
	reset, sent := form["v_1_1_1"]
	_, resetApply := form["v_6_1_5"]
	switch {
	case len(form) == 0:
		return RenderS3300VlanConfig(state, path, "")
	case sent && reset != "Disable" || resetApply:
		// "Are you sure you want to reset all the VLAN Configuration". Whatever could
		// mean that is taken for it, so that a writer that comes near it loses every
		// VLAN here.
		for _, vid := range slices.Collect(maps.Keys(state.Vlans)) {
			if vid != 1 {
				state.deleteVlan(vid)
			}
		}
		return RenderS3300VlanConfig(state, path, "")
	case !fastpathIsApply(form) || form["v_6_1_4"] != "APPLY":
		return xeNotThisPage
	case form["v_6_1_1"] == "ADD":
		return addS3300Vlan(state, path, form)
	case form["v_6_1_2"] == "DELETE":
		return deleteS3300Vlan(state, path, form)
	}
	return xeNotThisPage
}

func addS3300Vlan(state *State, path string, form map[string]string) string {
	id, name := form["v_g_2_1_1"], form["v_g_2_1_2"]
	if len(form) != len(s3300VlanAddFields) || !hasFields(form, s3300VlanAddFields) ||
		form["v_g_2_1_4"] != "Add" || form["v_g_2_1_6"] != "Disable" ||
		name == "" { // the page's script never leaves it empty
		return xeNotThisPage
	}
	vid, _ := strconv.Atoi(id)
	if !xeVlanIDRE.MatchString(id) || vid < 1 || vid > 4093 {
		return RenderS3300VlanConfig(state, path, "Error! Value "+id+" is out of range for VLAN ID. The valid range is 1 to 4093.")
	}
	if !xeVlanNameRE.MatchString(name) {
		return RenderS3300VlanConfig(state, path, "Error! VLAN Name: Invalid Name string. Name string may include "+
			"alphabetic, numeric, dash, blank-space or underscore characters only. Size of the name string must be "+
			"less than or equal to 32 characters.")
	}
	if _, exists := state.Vlans[vid]; exists {
		return RenderS3300VlanConfig(state, path, "Error! Failed to Set 'VLAN ID' with '"+id+"'")
	}
	state.createVlan(vid, name) // without ports, as on the GSM7252PS
	return RenderS3300VlanConfig(state, path, "")
}

// deleteS3300Vlan deletes one VLAN. With several selected the page sends other fields,
// which the library never does.
func deleteS3300Vlan(state *State, path string, form map[string]string) string {
	if !hasFields(form, s3300VlanAlways) {
		return xeNotThisPage
	}
	vids := slices.Sorted(maps.Keys(state.Vlans))
	index, cells := "", map[string]string{}
	for name, value := range form {
		if slices.Contains(s3300VlanAlways, name) || name == "v_6_1_2" || name == "v_2_2_1" {
			continue
		}
		m := s3300VlanRowFieldRE.FindStringSubmatch(name)
		if m == nil || m[2] != strconv.Itoa(len(vids)) || index != "" && m[1] != index {
			return xeNotThisPage
		}
		index = m[1]
		cells[m[3]] = value
	}
	row, err := strconv.Atoi(index)
	if err != nil || row >= len(vids) {
		return xeNotThisPage
	}
	vid := vids[row]
	// Every cell is what the page showed, except the status, which the button sets. The
	// name of VLAN 1 is not sent. That this goes for the Auto-Video VLAN too, and that
	// both are refused, is assumed.
	kind := s3300VlanKind(vid)
	shown := map[string]string{
		"gecb238": "on", "v_2_1_1": strconv.Itoa(vid), "v_2_1_2": state.Vlans[vid].Name,
		"v_2_1_3": kind, "v_2_1_4": "Delete",
	}
	if kind != "Static" {
		delete(shown, "v_2_1_2")
	}
	if !maps.Equal(cells, shown) || form["v_2_2_1"] != strconv.Itoa(vid) {
		return xeNotThisPage
	}
	if kind != "Static" {
		return RenderS3300VlanConfig(state, path, "Error! Failed to Set 'VLAN ID' with '"+strconv.Itoa(vid)+"'")
	}
	state.deleteVlan(vid)
	return RenderS3300VlanConfig(state, path, "")
}
