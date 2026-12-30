package webui

// gs110emx_vlan_rows.go: creating and deleting VLANs on the GS110EMX's VLAN
// Configuration page, /iss/specific/Cf8021q.html. Ported from Python #42
// (http_write.py and protocols/http at 23af0e1).
//
// NONE OF THIS WAS EVER SENT TO A REAL SWITCH, so the root package refuses it
// ([VLANWriteUnverified]). Known are the page, from a capture, and the forms it
// sends: the Python project pressed its buttons in a browser with the scripts of
// 10.1.5.25, .26 and .27 (gs110emx_vlan_submitted_forms.json).
//
// ASSUMED, from this model's other pages (firmware 1.0.2.8): that a refusal is the
// page again with the reason in errMsg, that a request it cannot use gets an empty
// reply, and that a new VLAN has no ports.
//
// The page also turns 802.1Q VLANs on and off, and warns that changing that either
// way "will erase all current VLAN settings". A browser sends that setting, status,
// with every form. So it is sent here, but only as Enable, and only if the page
// shows Enable.

import (
	"context"
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

const (
	emxVlansOn = "Enable"
	// emxVlansKey is where vlanTable has the page's 802.1Q status.
	emxVlansKey = "802.1Q VLANs"
)

var (
	emxTableRE      = regexp.MustCompile(`(?is)<table\b[^>]*\bid="tbl1"[^>]*>(.*?)</table>`)
	emxTrRE         = regexp.MustCompile(`(?i)<tr\b[^>]*>`)
	emxVlanFormRE   = regexp.MustCompile(`(?i)<form\b[^>]*>`)
	emxVlanActionRE = regexp.MustCompile(`^<form method="post" action="([^"]*)">$`)
	emxVlanStatusRE = regexp.MustCompile(`<tr data-select-value="([^"]*)">`)
	emxSelectRE     = regexp.MustCompile(`(?i)data-select-value`)
	emxInputRE      = regexp.MustCompile(`(?i)<input\b[^>]*>`)
	emxControlRE    = regexp.MustCompile(`(?i)<(?:input|select|textarea|button)\b[^>]*>`)
	emxNameRE       = regexp.MustCompile(`(?i)\sname\s*=\s*["']?([^"'\s>]+)`)

	// emxVlanControls are the controls of the captured page, sorted. checkALL is
	// sent only if ticked, and errMsg never, as it is disabled.
	emxVlanControls = []string{"ACTION", "ADD_VLANID", "Gambit", "checkALL", "checkbox", "errMsg", "selectedVLANs", "status"}

	// emxVlanRadios are the two buttons of the status on the captured page. Neither is
	// checked: a script does that, from data-select-value.
	emxVlanRadios = []string{
		`<input class="radioStyle" type='radio' value='Disable' name='status' disabled />`,
		`<input class="radioStyle" type='radio' value='Enable' name='status' disabled />`,
	}
)

// emxTableRows returns the cells of each row of a page's table "tbl1". The table
// must hold exactly the rows headers and then rows tagged rowTag, as in the
// captures, and no row of class may stand outside it: a row that was skipped could
// be a VLAN or a PVID that the caller is then told does not exist.
func emxTableRows(html, page string, headers []string, rowTag, class string) ([][]string, error) {
	tables := emxTableRE.FindAllStringSubmatch(html, -1)
	if len(tables) != 1 {
		return nil, errUnexpectedPage("%s: expected one table 'tbl1', found %d", page, len(tables))
	}
	table := tables[0][1]
	tags := emxTrRE.FindAllStringIndex(table, -1)
	var out [][]string
	for i, at := range tags {
		tag, end := table[at[0]:at[1]], len(table)
		if i+1 < len(tags) {
			end = tags[i+1][0]
		}
		want := rowTag
		if i < len(headers) {
			want = headers[i]
		}
		if tag != want {
			return nil, errUnexpectedPage("%s: row %d of the table is %q, which is not understood; expected %q", page, i+1, tag, want)
		}
		if i >= len(headers) {
			out = append(out, cells(table[at[1]:end]))
		}
	}
	if len(out) == 0 {
		return nil, errUnexpectedPage("%s: expected %s rows, found none", page, rowTag)
	}
	everywhere := len(regexp.MustCompile(`(?i)<tr\b[^>]*\b`+class+`\b[^>]*>`).FindAllString(html, -1))
	if everywhere != len(out) {
		return nil, errUnexpectedPage("%s: %d %s rows on the page, but %d in its table", page, everywhere, class, len(out))
	}
	return out, nil
}

// parseEMXVlanRows returns the VLANs of Cf8021q.html with their "Port Members"
// cells. If the page also says that 802.1Q VLANs are off, so does the error: how
// the table looks then is not known.
func parseEMXVlanRows(html string) (map[int]string, error) {
	vlans, err := emxVlanCells(html)
	if status, serr := emxVlanStatus(html); err != nil && serr == nil && status == "Disable" {
		return nil, fmt.Errorf("%w (Advanced 802.1Q VLANs are 'Disable' on this switch)", err)
	}
	return vlans, err
}

// emxVlanStatus returns the page's 802.1Q status. The page must say it once, in the
// captured form: a second status, in whatever form, could be the true one, and the
// form sent with the wrong one erases every VLAN.
func emxVlanStatus(html string) (string, error) {
	states := emxVlanStatusRE.FindAllStringSubmatch(html, -1)
	if n := len(emxSelectRE.FindAllString(html, -1)); len(states) != 1 || n != 1 {
		return "", errUnexpectedPage("Cf8021q.html: expected one 802.1Q VLAN status, found %d, and data-select-value %d times", len(states), n)
	}
	if strings.Contains(html, "<!--") {
		return "", errUnexpectedPage("Cf8021q.html: the page has a comment, which the captured page has not; its 802.1Q VLAN status may be in it")
	}
	var radios []string
	for _, tag := range emxInputRE.FindAllString(html, -1) {
		if m := emxNameRE.FindStringSubmatch(tag); m != nil && strings.EqualFold(m[1], "status") {
			radios = append(radios, tag)
		}
	}
	if !slices.Equal(radios, emxVlanRadios) {
		return "", errUnexpectedPage("Cf8021q.html: the buttons for the 802.1Q VLAN status are %q, not the captured %q", radios, emxVlanRadios)
	}
	return states[0][1], nil
}

func emxVlanCells(html string) (map[int]string, error) {
	rows, err := emxTableRows(html, "Cf8021q.html",
		[]string{`<tr class="trBgColor">`, `<tr id="g_1_1" class="tableHead">`}, `<tr class="vlanID tableTr">`, "vlanID")
	if err != nil {
		return nil, err
	}
	out := map[int]string{}
	for _, c := range rows {
		vid := 0
		if len(c) == 3 && isASCIIDigits(c[1]) {
			vid, _ = strconv.Atoi(c[1])
		}
		if _, twice := out[vid]; vid == 0 || twice {
			return nil, errUnexpectedPage("Cf8021q.html: VLAN row %q is not a checkbox, a new VLAN ID and its ports", c)
		}
		out[vid] = strings.Join(strings.Fields(c[2]), " ")
	}
	return out, nil
}

// emxVlanPage is what a write needs of one Cf8021q.html.
type emxVlanPage struct {
	status   string
	vlans    map[int]string // the "Port Members" cells, which do not tell tagged ports from untagged
	controls []string       // the names, sorted, each once
}

func parseEMXVlanPage(html, path string) (emxVlanPage, error) {
	forms := emxVlanFormRE.FindAllString(html, -1)
	if len(forms) != 1 {
		return emxVlanPage{}, errUnexpectedPage("Cf8021q.html: expected one form, found %d", len(forms))
	}
	status, err := emxVlanStatus(html)
	if err != nil {
		return emxVlanPage{}, err
	}
	if m := emxVlanActionRE.FindStringSubmatch(forms[0]); m == nil || m[1] != path {
		return emxVlanPage{}, errUnexpectedPage("Cf8021q.html: the form %q does not post to %s", forms[0], path)
	}
	vlans, err := parseEMXVlanRows(html)
	if err != nil {
		return emxVlanPage{}, err
	}
	names := map[string]bool{}
	for _, tag := range emxControlRE.FindAllString(html, -1) {
		name := ""
		if m := emxNameRE.FindStringSubmatch(tag); m != nil {
			name = m[1]
		}
		names[name] = true
	}
	return emxVlanPage{status: status, vlans: vlans, controls: slices.Sorted(maps.Keys(names))}, nil
}

func (p emxVlanPage) table() vlanTable {
	out := vlanTable{emxVlansKey: p.status}
	for vid, ports := range p.vlans {
		out[vlanKey(vid)] = strconv.Quote(ports)
	}
	return out
}

// emxVlanForm returns the request of the page's Add or Delete button: create vlan,
// or delete it, with only its row ticked. The VLAN is named by its number; the
// ticked checkbox has no value on any row. The session adds Gambit.
//
// It refuses a page on which 802.1Q VLANs are not on, since the form would turn them
// on, and one with other controls than the captured page. Such a control could be
// another action on the whole switch.
func emxVlanForm(page emxVlanPage, vlan int, create bool) (map[string]string, error) {
	if page.status != emxVlansOn {
		return nil, errUnexpectedPage("Cf8021q.html: Advanced 802.1Q VLANs are %q, not %q. This form would turn them on, which erases the VLAN settings; refusing to send it",
			page.status, emxVlansOn)
	}
	if !slices.Equal(page.controls, emxVlanControls) {
		return nil, errUnexpectedPage("Cf8021q.html: the page has the controls %q, not the captured %q; refusing to build a VLAN write from it",
			page.controls, emxVlanControls)
	}
	if create {
		return map[string]string{"status": emxVlansOn, "ADD_VLANID": itoa(vlan), "selectedVLANs": "", "ACTION": "Add"}, nil
	}
	return map[string]string{"status": emxVlansOn, "ADD_VLANID": "", "checkbox": "", "selectedVLANs": itoa(vlan) + ";", "ACTION": "Delete"}, nil
}

func (w *Writer) emxVlanPage(ctx context.Context) (emxVlanPage, error) {
	html, err := w.session.GetPage(ctx, w.spec.VlanRowsPath)
	if err != nil {
		return emxVlanPage{}, err
	}
	return parseEMXVlanPage(html, w.spec.VlanRowsPath)
}

// writeEMXVlan creates or deletes a VLAN with the page's Add or Delete button.
//
// NOT ATOMIC. If somebody turns 802.1Q VLANs off between the read and the write,
// the form may turn them on again, which erases every VLAN. The page is read
// immediately before the write to keep that time short, and the read-back reports
// it, but cannot undo it.
func (w *Writer) writeEMXVlan(ctx context.Context, vlan int, create bool) error {
	if vlan == 1 {
		return errHTTP("VLAN 1 is the default VLAN: it is not created or deleted")
	}
	what := fmt.Sprintf("create VLAN %d", vlan)
	if !create {
		what = fmt.Sprintf("delete VLAN %d", vlan)
		if err := w.requireNoEMXPVID(ctx, vlan); err != nil {
			return err
		}
	}
	page, err := w.emxVlanPage(ctx)
	if err != nil {
		return err
	}
	if _, exists := page.vlans[vlan]; create && exists {
		return &vlanError{errUnexpectedPage("VLAN %d already exists", vlan)}
	} else if !create && !exists {
		return &vlanError{errUnexpectedPage("VLAN %d not present to delete", vlan)}
	}
	form, err := emxVlanForm(page, vlan, create)
	if err != nil {
		return err
	}
	before := page.table()
	want := maps.Clone(before)
	if create {
		want[vlanKey(vlan)] = strconv.Quote("")
	} else {
		delete(want, vlanKey(vlan))
	}

	reply, err := w.session.PostForm(ctx, w.spec.VlanRowsPath, form)
	if err != nil {
		return errWrite(what, err)
	}
	if isLoginPage(w.spec, reply) {
		return errLoginReply(what)
	}
	// The table tells more than the reply, so it is read even after a refusal: the
	// switch could refuse the VLAN and still act on the status.
	refusal, note := ParseGS110EMXErrMsg(reply), ""
	if refusal != "" {
		note = fmt.Sprintf("; the switch refused, saying %q", refusal)
	} else if !errMsgRE.MatchString(reply) {
		note = fmt.Sprintf("; the switch answered %q", reply[:min(len(reply), 80)])
	}
	page, err = w.emxVlanPage(ctx)
	if err != nil {
		return errSentUnverified(what+note, err)
	}
	after := page.table()
	if refusal != "" && maps.Equal(after, before) {
		return errHTTP("Cf8021q.html: switch refused to %s; it said: %q", what, refusal)
	}
	if maps.Equal(after, want) {
		if refusal != "" {
			return errHTTP("%s: the switch refused, saying %q, but the change was made", what, refusal)
		}
		return nil
	}
	return vlanTableError(what, vlan, note, before, after, want)
}

// requireNoEMXPVID refuses to delete a VLAN that is a port's PVID. Measured for a
// membership change only: the switch does not take a port out of the VLAN that its
// PVID names. That it treats a delete the same way is assumed, so this does not
// leave it to the switch.
func (w *Writer) requireNoEMXPVID(ctx context.Context, vlan int) error {
	path, err := requirePath(w.model.Key, w.spec.PvidPath, "PVID")
	if err != nil {
		return err
	}
	pvids, err := w.gs110emxPVIDs(ctx, path)
	if err != nil {
		return err
	}
	var users []int
	for port := 1; port <= w.model.PortCount; port++ {
		pvid, ok := pvids[port]
		if !ok || len(pvids) != w.model.PortCount {
			return errUnexpectedPage("%s: shows ports %v, not 1 to %d; cannot tell whether VLAN %d is still a PVID",
				membershipPageName(path), slices.Sorted(maps.Keys(pvids)), w.model.PortCount, vlan)
		}
		if pvid == vlan {
			users = append(users, port)
		}
	}
	if len(users) > 0 {
		return errHTTP("VLAN %d is still the PVID of port(s) %v; change that first. Nothing was sent", vlan, users)
	}
	return nil
}
