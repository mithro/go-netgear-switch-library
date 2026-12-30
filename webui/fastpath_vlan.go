package webui

// fastpath_vlan.go: creating and deleting VLANs on the gsm7252ps's VLAN
// Configuration page, /vlanConfiguration.html. Ported from Python #41
// (http_write.py and protocols/http/forms.py at d4e885d).
//
// MEASURED by the Python project:
//   - the page, on 10.1.5.22 (2026-08-02);
//   - the forms it sends, by pressing its buttons in a browser with the switch's
//     own scripts (gsm7252ps_vlan_submitted_forms.json). A browser also repeats
//     four fields and adds the click position; the switch does not need them;
//   - a create and a delete of VLAN 4001, each run twice on 10.1.5.23 (firmware
//     10.0.0.53, 2026-12-30), with both replies (gsm7252ps_vlan_live_write.json).
//     SNMP showed no change to other VLANs, PVIDs or port settings.
//
// NOT measured: how the switch refuses, a blank name, deleting a VLAN that has
// ports, and a table that changes between the read and the write.

import (
	"context"
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/mithro/go-netgear-switch-library/model"
)

const (
	xuiVlanID     = "v_2_1_1"
	xuiVlanName   = "v_2_1_2"
	xuiVlanType   = "v_2_1_3"
	xuiVlanStatus = "v_2_1_4"

	xuiVlanAdd    = "v_6_1_1"
	xuiVlanDelete = "v_6_1_2"
	// xuiVlanApply is sent along with either button: the page enables it as it
	// loads, and nothing disables it again. It creates nothing by itself.
	xuiVlanApply = "v_6_1_4"

	// xuiVlanReset is the page's "Reset Configuration", which erases every VLAN
	// on the switch. No request may contain it.
	xuiVlanReset = "v_1_1_1"

	// The page's own limits, from its messages.
	xuiVlanMax = 4093
)

var (
	xuiVlanNameRE = regexp.MustCompile(`^[A-Za-z0-9 _-]{0,32}$`)
	// xuiVlanNeverSent are the cells that the page disables on every submit.
	xuiVlanNeverSent = []string{"v_2_1_5", "v_2_1_6"}
	// xuiVlanSettings are the internal VLAN allocation settings. A browser sends
	// them back unchanged.
	xuiVlanSettings = []string{"v_4_1_1", "v_4_2_1"}
	xuiVlanLabels   = map[string]string{xuiVlanAdd: "ADD", xuiVlanDelete: "DELETE", xuiVlanApply: "APPLY"}
)

// vlanWriteMissing is what is still needed to write the VLANs of a managed model
// other than the gsm7252ps. Its web UI has a VLAN Configuration page too.
//
//   - gsm7228ps: its scripts are captured and differ from the gsm7252ps's. ADD
//     disables nothing, so the page's own values decide what is sent, and DELETE
//     fills in a "Last VLAN To Delete" field.
//   - M4300: the -24X's scripts are captured, but the pages carry cell metadata
//     of their own.
//
// Python's tests/fixtures/http/fastpath_vlan_scripts.json lists those scripts by
// SHA-256. They are NETGEAR's and in neither repository.
var vlanWriteMissing = map[string]string{
	"gsm7228ps": "the served HTML of /vlanConfiguration.html",
	"m4300-24x": "the served HTML of its VLAN Configuration page",
	"m4300-16x": "the served HTML of its VLAN Configuration page, and its NetGearAppJS.js and NetGearGlobalJS.js",
}

// VLANWriteUnverified says why op, "create_vlan" or "delete_vlan", is held back for
// the model of spec although [Writer] has it, or returns "" if it is not: nobody has
// run it on a real switch. The root package then refuses it.
func VLANWriteUnverified(spec *HTTPModelSpec, op string) string {
	if spec.VlanRowsPath == "" || spec.VlanRowsVerified {
		return ""
	}
	return fmt.Sprintf("model %q: HTTP %s was never run on a real switch, and the web page it uses can also erase every VLAN. Use NSDP",
		spec.ModelKey, op)
}

// VLANWriteRefusal says why op, "create_vlan" or "delete_vlan", is not possible
// for the model of spec, or returns "" if it is. Package capabilities reports the
// same text.
func VLANWriteRefusal(spec *HTTPModelSpec, op string) string {
	if spec.VlanRowsPath != "" || isGoAheadDialect(spec) || DialectHasCSRFHash(spec.HTMLDialect) {
		return ""
	}
	if missing, ok := vlanWriteMissing[spec.ModelKey]; ok {
		return fmt.Sprintf("model %q: HTTP %s is not implemented. The switch's web UI offers it, but no capture establishes the request it sends; still needed: %s. Use SNMP or the CLI",
			spec.ModelKey, op, missing)
	}
	return fmt.Sprintf("model %q web UI carries no CSRF 'hash' token, which the HTTP %s writer requires", spec.ModelKey, op)
}

func requireVLANWrite(spec *HTTPModelSpec, op string) error {
	if reason := VLANWriteRefusal(spec, op); reason != "" {
		return fmt.Errorf("%s: %w", reason, model.ErrUnsupportedCapability)
	}
	return nil
}

// vlanTable is everything that a write to a VLAN Configuration page could change,
// as text: here the name and type of each VLAN, and the page's settings.
type vlanTable map[string]string

func vlanKey(vlan int) string { return fmt.Sprintf("VLAN %d", vlan) }

func readXUIVlanState(page XuiListPage) (vlanTable, error) {
	out := vlanTable{}
	for _, row := range page.Rows {
		id, ok := row.Field(xuiVlanID)
		key := "VLAN " + id
		if _, twice := out[key]; !ok || twice {
			return nil, errUnexpectedPage("%s: row %q shows VLAN id %q, which is missing or shown twice", page.Action, row.Prefix, id)
		}
		name, hasName := row.Field(xuiVlanName)
		kind, hasKind := row.Field(xuiVlanType)
		if !hasName || !hasKind {
			return nil, errUnexpectedPage("%s: row %q shows VLAN %s without a name or a type", page.Action, row.Prefix, id)
		}
		out[key] = xuiVlanValue(name, kind)
	}
	for _, name := range xuiVlanSettings {
		value, ok := page.Nav[name]
		if !ok {
			return nil, errUnexpectedPage("%s: the page does not show its setting %s", page.Action, name)
		}
		out[name] = value
	}
	return out, nil
}

func xuiVlanValue(name, kind string) string { return fmt.Sprintf("%q %s", name, kind) }

// checkXUIVlanForm returns body if it holds exactly want and the fields that
// every form of the page has. So whatever a malformed page put in a row, no other
// field is sent: above all not the reset, and no cell of another row.
func checkXUIVlanForm(page XuiListPage, body map[string]string, want ...string) (map[string]string, error) {
	want = append(want, xuiVlanApply, "submit_flag", "submit_target", "err_flag", "err_msg", "clazz_information")
	want = append(want, xuiVlanSettings...)
	want = slices.AppendSeq(want, maps.Keys(page.Tokens))
	slices.Sort(want)
	got := slices.Sorted(maps.Keys(body))
	if _, reset := body[xuiVlanReset]; reset || !slices.Equal(got, want) {
		return nil, errUnexpectedPage("page %q: refusing to send a VLAN write with the fields %v, not %v", page.Action, got, want)
	}
	return body, nil
}

// xuiVlanPageWithoutReset returns page without the reset control. It refuses a
// form that belongs to another page, one with other page-level fields than the
// captured one, since they could be another action on the whole switch, and one
// with other button labels, since the label names the action.
//
// The fields and buttons come after the table, so a page that was cut off inside
// the table is refused too.
func xuiVlanPageWithoutReset(page XuiListPage, path string) (XuiListPage, error) {
	// The captured page posts to its own path and "/a1".
	target := strings.TrimPrefix(path, "/")
	if page.Action != path+"/a1" || page.Hidden["submit_target"] != target {
		return page, errUnexpectedPage("page %q has a form for %q with the target %q, not for itself; refusing to use it",
			path, page.Action, page.Hidden["submit_target"])
	}
	nav := maps.Clone(page.Nav)
	delete(nav, xuiVlanReset)
	if len(page.Nav) != len(xuiVlanSettings)+1 || len(nav) != len(xuiVlanSettings) {
		return page, errUnexpectedPage("page %q shows the page-level fields %v, not the ones captured; refusing to build a VLAN write from it",
			page.Action, slices.Sorted(maps.Keys(page.Nav)))
	}
	for _, name := range xuiVlanSettings {
		if _, ok := nav[name]; !ok {
			return page, errUnexpectedPage("page %q does not show %s; refusing to build a VLAN write from it", page.Action, name)
		}
	}
	for name, label := range xuiVlanLabels {
		if page.Buttons[name] != label {
			return page, errUnexpectedPage("page %q labels its button %s %q, not %q; refusing to build a VLAN write from it",
				page.Action, name, page.Buttons[name], label)
		}
	}
	page.Nav = nav
	return page, nil
}

// xuiVlanAddForm returns the request of the ADD button. The new VLAN goes in the
// page's blank row, whose type cell a browser leaves out.
func xuiVlanAddForm(page XuiListPage, vlan int, name string) (map[string]string, error) {
	status := page.Template["v_g_2_1_4"]
	if status != "Add" {
		return nil, errUnexpectedPage("page %q: the status cell of the blank row is %q, not \"Add\"; refusing to build a VLAN create from it", page.Action, status)
	}
	body := map[string]string{}
	maps.Copy(body, page.Tokens)
	maps.Copy(body, page.Nav)
	maps.Copy(body, page.Hidden)
	maps.Copy(body, map[string]string{
		"v_g_2_1_1": strconv.Itoa(vlan), "v_g_2_1_2": name, "v_g_2_1_4": status,
		"submit_flag": XUIOperationSubmit, "err_flag": "0", "err_msg": "",
		xuiVlanAdd: page.Buttons[xuiVlanAdd], xuiVlanApply: page.Buttons[xuiVlanApply],
	})
	return checkXUIVlanForm(page, body, "v_g_2_1_1", "v_g_2_1_2", "v_g_2_1_4", xuiVlanAdd)
}

// xuiVlanDeleteForm returns the request of the DELETE button with only row
// selected. It is right for a row of type Static; for others the page sends
// different cells.
func xuiVlanDeleteForm(page XuiListPage, row XuiRow) (map[string]string, error) {
	if row.Checkbox == nil {
		return nil, errUnexpectedPage("page %q: row %q has no usable checkbox, so it cannot be selected; refusing to send a DELETE that selects nothing", page.Action, row.Prefix)
	}
	body, err := XuiRowApplyForm(page, row, map[string]string{xuiVlanStatus: "Delete"}, xuiVlanDelete, xuiVlanNeverSent)
	if err != nil {
		return nil, errUnexpectedPage("%v", err)
	}
	body[xuiVlanApply] = page.Buttons[xuiVlanApply]
	return checkXUIVlanForm(page, body, *row.Checkbox, xuiVlanDelete,
		row.Prefix+xuiVlanID, row.Prefix+xuiVlanName, row.Prefix+xuiVlanType, row.Prefix+xuiVlanStatus)
}

// xuiVlanPage reads the page, for a write or to check one, and refuses it if any
// part is missing.
func (w *Writer) xuiVlanPage(ctx context.Context) (XuiListPage, vlanTable, error) {
	html, err := w.session.GetPage(ctx, w.spec.VlanRowsPath)
	if err != nil {
		return XuiListPage{}, nil, err
	}
	page, err := ParseXUIListPage(html, w.spec.VlanRowsPath)
	if err != nil {
		return XuiListPage{}, nil, err
	}
	if page, err = xuiVlanPageWithoutReset(page, w.spec.VlanRowsPath); err != nil {
		return XuiListPage{}, nil, err
	}
	state, err := readXUIVlanState(page)
	return page, state, err
}

// xuiCreateVlan creates a VLAN with the page's ADD button. The switch makes it
// Static and without ports.
func (w *Writer) xuiCreateVlan(ctx context.Context, vlan int, name string) error {
	if vlan > xuiVlanMax {
		return errHTTP("VLAN %d is out of range: this web UI takes 1 to %d", vlan, xuiVlanMax)
	}
	if !xuiVlanNameRE.MatchString(name) {
		return errHTTP("VLAN name %q: this web UI takes up to 32 letters, digits, dashes, spaces and underscores", name)
	}
	page, before, err := w.xuiVlanPage(ctx)
	if err != nil {
		return err
	}
	if _, exists := before[vlanKey(vlan)]; exists {
		return errUnexpectedPage("VLAN %d already exists", vlan)
	}
	form, err := xuiVlanAddForm(page, vlan, name)
	if err != nil {
		return err
	}
	want := maps.Clone(before)
	want[vlanKey(vlan)] = xuiVlanValue(name, "Static")
	return w.applyXUIVlan(ctx, page.Action, form, fmt.Sprintf("create VLAN %d", vlan), vlan, before, want)
}

// xuiDeleteVlan deletes a VLAN with the page's DELETE button.
//
// NOT ATOMIC. The request names a row by its place in the table and also carries
// the VLAN id. If someone else changes the table between the read and the write,
// the place may be another VLAN's, and which of the two the switch obeys is not
// known. The page is read immediately before the write to keep that time short,
// and the read-back reports a VLAN that went instead.
func (w *Writer) xuiDeleteVlan(ctx context.Context, vlan int) error {
	page, before, err := w.xuiVlanPage(ctx)
	if err != nil {
		return err
	}
	row, ok := page.RowFor(xuiVlanID, strconv.Itoa(vlan))
	if !ok {
		return errUnexpectedPage("VLAN %d not present to delete", vlan)
	}
	if kind, _ := row.Field(xuiVlanType); kind != "Static" {
		return fmt.Errorf("VLAN %d has type %q; only the request that deletes a \"Static\" VLAN is established for this web UI: %w", vlan, kind, model.ErrUnsupportedCapability)
	}
	form, err := xuiVlanDeleteForm(page, row)
	if err != nil {
		return err
	}
	want := maps.Clone(before)
	delete(want, vlanKey(vlan))
	return w.applyXUIVlan(ctx, page.Action, form, fmt.Sprintf("delete VLAN %d", vlan), vlan, before, want)
}

// applyXUIVlan sends form and reads the whole page back. Everything on it must be
// as in want, not only the one VLAN: the page can also erase all of them, and
// every write sends the settings back.
//
// If vlan is as it should be and something else is not, the error says so.
//
// Unlike apply, it also reads back after a reply without an err_flag. The switch
// gave such a reply, "/index.html ", to a form that it ignored, and the table
// tells more than the reply.
func (w *Writer) applyXUIVlan(ctx context.Context, action string, form map[string]string, what string, vlan int, before, want vlanTable) error {
	reply, err := w.session.PostForm(ctx, action, form)
	if err != nil {
		return fmt.Errorf("%s: the request failed, and it is not known whether the change was applied: %w", what, err)
	}
	if isLoginPage(w.spec, reply) {
		return errLoginReply(what)
	}
	odd, unverified := "", errUnverified
	if !fastpathErrFlagRE.MatchString(reply) {
		odd = fmt.Sprintf("; it answered %q", reply[:min(len(reply), 80)])
		unverified = errSentUnverified
	} else if msg, refused := ParseFastpathErr(reply); refused {
		return fmt.Errorf("switch refused %s: %s: %w", what, msg, model.ErrHTTP)
	}
	_, after, err := w.xuiVlanPage(ctx)
	if err != nil {
		return unverified(what, err)
	}
	if maps.Equal(after, want) {
		return nil
	}
	return vlanTableError(what, vlan, odd, before, after, want)
}

// vlanTableError is the error for a write to a VLAN Configuration page after which
// the table is not as in want. note, if any, says what the switch answered.
func vlanTableError(what string, vlan int, note string, before, after, want vlanTable) error {
	// Name only what differs: the table can hold hundreds of VLANs.
	var wrong []string
	shownBefore, shownAfter := vlanTable{}, vlanTable{}
	all := maps.Clone(want)
	maps.Copy(all, after)
	for _, key := range slices.Sorted(maps.Keys(all)) {
		is, there := after[key]
		if should, wanted := want[key]; is == should && there == wanted {
			continue
		}
		wrong = append(wrong, key)
		if v, ok := before[key]; ok {
			shownBefore[key] = v
		}
		if there {
			shownAfter[key] = is
		}
	}
	applied := ""
	if !slices.Contains(wrong, vlanKey(vlan)) {
		applied = "this was applied, but something else changed too, and "
	}
	return &model.WriteVerificationError{
		Msg:    fmt.Sprintf("%s: %sthe VLAN table did not read back as expected: %s%s", what, applied, strings.Join(wrong, ", "), note),
		Before: shownBefore,
		After:  shownAfter,
	}
}
