package virtual

// web_gsm7252ps_vlan.go: the GSM7252PS's /vlanConfiguration.html, which creates
// and deletes VLANs. Ported from Python's virtual/web_gsm7252ps_vlan.py (#41).
//
// The page follows webui/testdata/http/gsm7252ps_vlan_configuration_live.html
// (10.1.5.22, 2026-08-02), and what its buttons submit follows
// gsm7252ps_vlan_submitted_forms.json there. Nothing here uses the library's form
// builders, so that the two can disagree.
//
// MEASURED on 10.1.5.23 (firmware 10.0.0.53, 2026-12-30): a create and a delete,
// each answered with this page as the change left it
// (gsm7252ps_vlan_live_write.json).
//
// No refusal was measured. This page is strict there: a form that is not exactly
// what its own buttons submit changes nothing. The switch may be more lenient. The
// texts for a bad id or name are the page's own messages; the others are assumed.

import (
	"fmt"
	"html"
	"maps"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// xeNotThisPage is the switch's whole answer on 2026-08-02 to a hand-made ADD that
// carried the reset field and no new VLAN: nothing was created. It is given here to
// every form that the page could not have submitted.
const xeNotThisPage = "/index.html "

// xeVlanAlways are the fields that every button submits: the control fields, the
// settings, and the APPLY input, which the page enables as it loads.
var xeVlanAlways = []string{
	"submit_flag", "submit_target", "err_flag", "err_msg", "clazz_information",
	"v_4_1_1", "v_4_2_1", "v_6_1_4",
}

var (
	xeVlanAddFields  = append([]string{"v_g_2_1_1", "v_g_2_1_2", "v_g_2_1_4", "v_6_1_1"}, xeVlanAlways...)
	xeVlanRowFieldRE = regexp.MustCompile(`^1\.(\d+)\.(\d+)\.(gecb302|v_2_1_[1234])$`)
	xeVlanIDRE       = regexp.MustCompile(`^[0-9]{1,9}$`)
	xeVlanNameRE     = regexp.MustCompile(`^[A-Za-z0-9 _-]{0,32}$`)
)

func xeVlanKind(vid int) string {
	if vid == 1 {
		return "Default"
	}
	return "Static"
}

func xeVlanInput(xid, name, value string, disabled bool) string {
	off := ""
	if disabled {
		off = " DISABLED"
	}
	return fmt.Sprintf(`<INPUT xid=%s TYPE=hidden NAME=%s%s VALUE="%s">`, xid, name, off, html.EscapeString(value))
}

// xeVlanRow is one table row, character for character as the switch writes it.
func xeVlanRow(index, count, vid int, name string) string {
	prefix := fastpathInstance(index, count)
	p := fmt.Sprintf(`p="%s0"`, prefix)
	css := fmt.Sprintf("def alt%d", index%2)
	kind := xeVlanKind(vid)
	var b strings.Builder
	fmt.Fprintf(&b, "<TR %s id=2_1>\n<!-- gecb.VTableRow start -->\n"+
		"<td id=\"2_1_null\" %s class=\"%s geRight\">\n"+
		"<INPUT id=\"2_1_null\" type=\"checkbox\" name=\"%s.gecb302\" xgc ></td>\n"+
		"<!-- gecb.VTableRow end -->\n", p, p, css, prefix)
	for _, c := range []struct{ xid, value, class string }{
		{"2_1_1", strconv.Itoa(vid), " firstCol"},
		{"2_1_2", name, ""},
		{"2_1_3", kind, ""},
		{"2_1_6", "Disable", ""},
	} {
		fmt.Fprintf(&b, "<TD class=\"%s%s\" %s id=%s>%s%s</TD>\n", css, c.class, p, c.xid,
			xeVlanInput(c.xid, prefix+".v_"+c.xid, c.value, c.xid == "2_1_6"), html.EscapeString(c.value))
	}
	for _, c := range [][2]string{{"2_1_5", kind}, {"2_1_4", "Add"}} {
		fmt.Fprintf(&b, "<TD style=\"display:none\" class=\"%s\" %s id=%s>%s</TD>\n", css, p, c[0],
			xeVlanInput(c[0], prefix+".v_"+c[0], c[1], c[0] == "2_1_5"))
	}
	return b.String() + "</TR>\n\n\n\n"
}

// RenderXEVlanConfig returns the VLAN Configuration page of a GSM7252PS. errMsg is
// a refusal to show, or "".
func RenderXEVlanConfig(state *State, path, errMsg string) string {
	var b strings.Builder
	b.WriteString(fastpathLabelled("1_1_1", "Reset Configuration", "Disable") +
		fastpathLabelled("4_1_1", "Internal VLAN Allocation Base", "4093") +
		fastpathLabelled("4_2_1", "Internal VLAN Allocation Policy", "Descending") +
		"<TR id=2_1>\n<TD id=2_1_1>VLAN ID</TD>\n<TD id=2_1_2>VLAN Name</TD>\n" +
		"<TD id=2_1_3>VLAN Type</TD>\n<TD id=2_1_6>Make Static</TD>\n</TR>\n" +
		"<TR id=g_2_1 >\n" +
		"<td><INPUT id=\"2_1_null\" type=\"checkbox\" name=\"gecb301\" xgc ></td>\n")
	for _, c := range []struct {
		xid, value string
		disabled   bool
	}{
		{"2_1_1", "", false}, {"2_1_2", "", false}, {"2_1_3", "", false},
		{"2_1_6", "Disable", true}, {"2_1_5", "", true}, {"2_1_4", "Add", false},
	} {
		fmt.Fprintf(&b, "<TD id=g_%s>%s</TD>\n", c.xid, xeVlanInput("g_"+c.xid, "v_g_"+c.xid, c.value, c.disabled))
	}
	b.WriteString("</TR>\n")
	// In order of id. That a new VLAN is sorted in, and not appended, is assumed:
	// the one the live run created had the highest id.
	for i, vid := range slices.Sorted(maps.Keys(state.Vlans)) {
		b.WriteString(xeVlanRow(i, len(state.Vlans), vid, state.Vlans[vid].Name))
	}
	return fastpathPage(path, b.String(), []fastpathButton{
		{"6_1_1", "ADD"}, {"6_1_2", "DELETE"}, {"6_1_3", "CANCEL"}, {"6_1_5", "APPLY"}, {"6_1_4", "APPLY"},
	}, errMsg, "NetGear - VLAN Configuration")
}

// AnswerXEVlanConfig applies a form sent to the VLAN Configuration page of a
// GSM7252PS and returns the switch's answer. An empty form is a GET.
func AnswerXEVlanConfig(state *State, path string, form map[string]string) string {
	form = maps.Clone(form)
	// The click position, which a browser adds for the page's image buttons.
	delete(form, "x")
	delete(form, "y")
	switch {
	case len(form) == 0:
		return RenderXEVlanConfig(state, path, "")
	case form["v_1_1_1"] == "Enable":
		// "Are you sure you want to reset all the VLAN Configuration": a writer
		// that sends this loses every VLAN.
		for _, vid := range slices.Collect(maps.Keys(state.Vlans)) {
			if vid != 1 {
				state.deleteVlan(vid)
			}
		}
		return RenderXEVlanConfig(state, path, "")
	case !fastpathIsApply(form) || form["v_6_1_4"] != "APPLY":
		return xeNotThisPage
	case form["v_6_1_1"] == "ADD":
		return addXEVlan(state, path, form)
	case form["v_6_1_2"] == "DELETE":
		return deleteXEVlans(state, path, form)
	}
	return xeNotThisPage
}

func addXEVlan(state *State, path string, form map[string]string) string {
	if len(form) != len(xeVlanAddFields) || !hasFields(form, xeVlanAddFields) || form["v_g_2_1_4"] != "Add" {
		return xeNotThisPage
	}
	id, name := form["v_g_2_1_1"], form["v_g_2_1_2"]
	vid, _ := strconv.Atoi(id)
	if !xeVlanIDRE.MatchString(id) || vid < 1 || vid > 4093 {
		return RenderXEVlanConfig(state, path, "Error! Value "+id+" is out of range for VLAN ID. The valid range is 1 to 4093.")
	}
	if !xeVlanNameRE.MatchString(name) {
		return RenderXEVlanConfig(state, path, "Error! VLAN Name: Invalid Name string. Name string may include "+
			"alphabetic, numeric, dash, blank-space or underscore characters only. Size of the name string must be "+
			"less than or equal to 32 characters.")
	}
	if _, exists := state.Vlans[vid]; exists {
		// ASSUMED: that it is refused. The wording is the one other pages of this
		// switch use for a cell they will not set.
		return RenderXEVlanConfig(state, path, "Error! Failed to Set 'VLAN ID' with '"+id+"'")
	}
	vlan := state.createVlan(vid, name)
	// Measured in dot1qVlanStaticUntaggedPorts: a VLAN made here has no member, but
	// the untagged bits of all 52 ports and of lag 1 to lag 64.
	for port := 1; port <= 52; port++ {
		vlan.Untagged[port] = true
	}
	for lag := 418; lag <= 481; lag++ {
		vlan.Untagged[lag] = true
	}
	return RenderXEVlanConfig(state, path, "")
}

func deleteXEVlans(state *State, path string, form map[string]string) string {
	if !hasFields(form, xeVlanAlways) {
		return xeNotThisPage
	}
	rows := map[int]map[string]string{}
	for name, value := range form {
		if slices.Contains(xeVlanAlways, name) || name == "v_6_1_2" {
			continue
		}
		m := xeVlanRowFieldRE.FindStringSubmatch(name)
		if m == nil || m[2] != strconv.Itoa(len(state.Vlans)) {
			return xeNotThisPage
		}
		index, _ := strconv.Atoi(m[1])
		if rows[index] == nil {
			rows[index] = map[string]string{}
		}
		rows[index][m[3]] = value
	}
	vids := slices.Sorted(maps.Keys(state.Vlans))
	var doomed []int
	for index, cells := range rows {
		if index >= len(vids) {
			return xeNotThisPage
		}
		vid := vids[index]
		// Every cell of a selected row is what the page showed, except the status,
		// which the button sets. The Default VLAN's name is not sent.
		shown := map[string]string{
			"gecb302": "on", "v_2_1_1": strconv.Itoa(vid), "v_2_1_2": state.Vlans[vid].Name,
			"v_2_1_3": xeVlanKind(vid), "v_2_1_4": "Delete",
		}
		if vid == 1 {
			delete(shown, "v_2_1_2")
		}
		if !maps.Equal(cells, shown) {
			return xeNotThisPage
		}
		doomed = append(doomed, vid)
	}
	switch {
	case len(doomed) == 0:
		return xeNotThisPage
	case slices.Contains(doomed, 1):
		// ASSUMED: that it is refused, and the wording, as above.
		return RenderXEVlanConfig(state, path, "Error! Failed to Set 'VLAN ID' with '1'")
	}
	// ASSUMED for a VLAN with ports: the one the live run deleted had none.
	for _, vid := range doomed {
		state.deleteVlan(vid)
	}
	return RenderXEVlanConfig(state, path, "")
}

func hasFields(form map[string]string, names []string) bool {
	for _, name := range names {
		if _, ok := form[name]; !ok {
			return false
		}
	}
	return true
}
