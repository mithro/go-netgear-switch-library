package webui

// fastpath_vlan.go: creating and deleting VLANs on the VLAN Configuration page,
// /vlanConfiguration.html, of the gsm7252ps and gsm7228ps (S3300). Ported from Python
// #41 (http_write.py and protocols/http/forms.py at d4e885d) and, for the gsm7228ps,
// from its branch s3300-http-vlan (0222c93), which is not in its main branch.
//
// MEASURED by the Python project on the gsm7252ps:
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
//
// On the gsm7228ps NO WRITE WAS EVER SENT TO A REAL SWITCH, so the root package
// refuses it ([VLANWriteUnverified]). The Python project captured there, on
// 10.1.5.11 (firmware 6.6.4.26) on 2026-12-30:
//   - the page, with 53 VLANs (gsm7228ps_vlan_configuration_live.html);
//   - the forms it sends, by pressing its buttons in a browser with the switch's own
//     scripts (gsm7228ps_vlan_submitted_forms.json). Nine more scripts and the outer
//     frame were never captured, so stand-ins took their place, and one script is the
//     M4300-24X's. That the real ones change no field is ASSUMED.
//
// The writer sends the same fields with the same values. Their order is another, and it
// leaves out what the browser sends twice. That an S3300 takes that is ASSUMED.
//
// ASSUMED there too: every answer to a form, and that a new VLAN is Static and has no
// ports, as on the gsm7252ps.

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
	// on the switch. The gsm7252ps's page never sends it with a VLAN. The
	// gsm7228ps's ADD does, and there it must be xuiVlanOff: the control is a checkbox
	// that gives "Enable" if ticked and "Disable" if not. Recorded both ways.
	xuiVlanReset = "v_1_1_1"
	xuiVlanOff   = "Disable"
	// xuiVlanResetApply is the APPLY that the gsm7228ps's page sends in place of
	// xuiVlanApply when the reset is ticked. No request may contain it.
	xuiVlanResetApply = "v_6_1_5"
	// xuiVlanResetKey is where vlanTable has the reset, on the gsm7228ps.
	xuiVlanResetKey = "Reset Configuration"

	// The page's own limits, from its messages.
	xuiVlanMax = 4093
)

var (
	// xuiVlanResetNameRE is the name of the reset in any tag, and xuiControlRE any tag
	// that a form can send.
	xuiVlanResetNameRE = regexp.MustCompile(`(?i)\bname\s*=\s*["']?` + xuiVlanReset + `\b`)
	xuiControlRE       = regexp.MustCompile(`(?i)<(?:input|select|textarea|button)\b[^>]*>`)

	xuiVlanNameRE = regexp.MustCompile(`^[A-Za-z0-9 _-]{0,32}$`)
	// xuiVlanNeverSent are the cells that the page disables on every submit.
	xuiVlanNeverSent = []string{"v_2_1_5", "v_2_1_6"}
	xuiVlanLabels    = map[string]string{xuiVlanAdd: "ADD", xuiVlanDelete: "DELETE", xuiVlanApply: "APPLY"}
)

// xuiVlanLayout is how the page of one model differs in what its buttons send.
type xuiVlanLayout struct {
	// settings are settings of the whole page. Both buttons send them back unchanged.
	settings []string
	// addOff are the fields that ADD sends as "Disable". Nothing is sent, by either
	// button, if the page shows the reset as anything else.
	addOff []string
	// deleteID is where DELETE repeats the number of the VLAN, of the last one if it is
	// to delete several. The page has the field disabled until then.
	deleteID string
	// fillsName says that the page never sends an empty name: it makes one up.
	fillsName bool
}

// xuiVlanLayouts has every model whose VlanRowsPath is such a page.
var xuiVlanLayouts = map[string]xuiVlanLayout{
	// The internal VLAN allocation base and policy.
	"gsm7252ps": {settings: []string{"v_4_1_1", "v_4_2_1"}},
	"gsm7228ps": {
		addOff:    []string{xuiVlanReset, "v_g_2_1_6"}, // the second is "Make Static"
		deleteID:  "v_2_2_1",                           // "Last VLAN To Delete"
		fillsName: true,
	},
}

func (l xuiVlanLayout) addSendsReset() bool { return slices.Contains(l.addOff, xuiVlanReset) }

// vlanWriteMissing is what is still needed to write the VLANs of a managed model
// other than the gsm7252ps and gsm7228ps: the M4300s. Their web UI has a VLAN
// Configuration page too. The -24X's scripts are captured, but the pages carry cell
// metadata of their own, and those of the gsm7252ps and gsm7228ps differ too, so
// neither says what an M4300 sends.
//
// Python's tests/fixtures/http/fastpath_vlan_scripts.json lists those scripts by
// SHA-256. They are NETGEAR's and in neither repository.
var vlanWriteMissing = map[string]string{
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
	instead := "SNMP or the CLI"
	if isGS110EMXDialect(spec) {
		instead = "NSDP"
	}
	return fmt.Sprintf("model %q: HTTP %s was never run on a real switch, and the web page it uses can also erase every VLAN. Use %s",
		spec.ModelKey, op, instead)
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

func readXUIVlanState(page XuiListPage, layout xuiVlanLayout) (vlanTable, error) {
	if len(page.Rows) == 0 {
		return nil, errUnexpectedPage("%s: the page shows no VLANs, not even VLAN 1", page.Action)
	}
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
	for _, name := range layout.settings {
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
// field is sent: above all not the reset, unless it is in off, and no cell of another
// row. The fields in off are wanted too, and each must be "Disable".
func checkXUIVlanForm(page XuiListPage, layout xuiVlanLayout, body map[string]string, off []string, want ...string) (map[string]string, error) {
	want = append(want, xuiVlanApply, "submit_flag", "submit_target", "err_flag", "err_msg", "clazz_information")
	want = append(want, layout.settings...)
	want = append(want, off...)
	want = slices.AppendSeq(want, maps.Keys(page.Tokens))
	slices.Sort(want)
	got := slices.Sorted(maps.Keys(body))
	_, reset := body[xuiVlanReset]
	_, resetApply := body[xuiVlanResetApply]
	if reset && !slices.Contains(off, xuiVlanReset) || resetApply || !slices.Equal(got, want) {
		return nil, errUnexpectedPage("page %q: refusing to send a VLAN write with the fields %v, not %v", page.Action, got, want)
	}
	for _, name := range off {
		if body[name] != xuiVlanOff {
			return nil, errUnexpectedPage("page %q: refusing to send a VLAN write with %s=%q, not %q", page.Action, name, body[name], xuiVlanOff)
		}
	}
	return body, nil
}

// refuseXUIVlanReset returns an error if the page of a model whose ADD sends the reset
// shows it as anything but "Disable". The writes send their own "Disable" and never
// what the page shows, but the switch would then be in a state that nobody has seen.
func refuseXUIVlanReset(page XuiListPage, layout xuiVlanLayout, state vlanTable) error {
	if shown := state[xuiVlanResetKey]; layout.addSendsReset() && shown != xuiVlanOff {
		return errUnexpectedPage("page %q shows Reset Configuration as %q, not %q; refusing to send a VLAN write, since it could erase every VLAN",
			page.Action, shown, xuiVlanOff)
	}
	return nil
}

// checkXUIVlanResetRow returns an error unless the page has the reset once, as a hidden
// field alone in a row of its own, as captured from both models. A second one, or a box
// beside it, would leave open which of them says whether the reset is on.
func checkXUIVlanResetRow(path, html string) error {
	if n := len(xuiVlanResetNameRE.FindAllString(html, -1)); n != 1 {
		return errUnexpectedPage("page %q has its Reset Configuration %d times, not once; refusing to use it", path, n)
	}
	for _, row := range xuiNavRowRE.FindAllStringSubmatch(html, -1) {
		if !xuiVlanResetNameRE.MatchString(row[1]) {
			continue
		}
		controls := xuiControlRE.FindAllString(row[1], -1)
		if len(controls) != 1 || !strings.EqualFold(tagAttrs(controls[0])["type"], "hidden") {
			return errUnexpectedPage("page %q has more or something else than the captured hidden field in the row of its Reset Configuration: %q; refusing to use it", path, controls)
		}
		return nil
	}
	return errUnexpectedPage("page %q has its Reset Configuration outside the row it was captured in; refusing to use it", path)
}

// xuiVlanPageWithoutReset returns page without the reset control. It refuses a
// form that belongs to another page, one with other page-level fields than the
// captured one, since they could be another action on the whole switch, and one
// with other button labels, since the label names the action.
//
// The fields and buttons come after the table, so a page that was cut off inside
// the table is refused too.
func xuiVlanPageWithoutReset(page XuiListPage, layout xuiVlanLayout, path string) (XuiListPage, error) {
	// The captured page posts to its own path and "/a1".
	target := strings.TrimPrefix(path, "/")
	if page.Action != path+"/a1" || page.Hidden["submit_target"] != target {
		return page, errUnexpectedPage("page %q has a form for %q with the target %q, not for itself; refusing to use it",
			path, page.Action, page.Hidden["submit_target"])
	}
	nav := maps.Clone(page.Nav)
	delete(nav, xuiVlanReset)
	if len(page.Nav) != len(layout.settings)+1 || len(nav) != len(layout.settings) {
		return page, errUnexpectedPage("page %q shows the page-level fields %v, not the ones captured; refusing to build a VLAN write from it",
			page.Action, slices.Sorted(maps.Keys(page.Nav)))
	}
	for _, name := range layout.settings {
		if _, ok := nav[name]; !ok {
			return page, errUnexpectedPage("page %q does not show %s; refusing to build a VLAN write from it", page.Action, name)
		}
	}
	if layout.deleteID != "" && !slices.Equal(page.NavDisabled, []string{layout.deleteID}) {
		return page, errUnexpectedPage("page %q has the disabled page-level fields %v, not [%s]; refusing to build a VLAN write from it",
			page.Action, page.NavDisabled, layout.deleteID)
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
func xuiVlanAddForm(page XuiListPage, layout xuiVlanLayout, vlan int, name string) (map[string]string, error) {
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
	for _, name := range layout.addOff {
		if shown := page.Template[name]; name != xuiVlanReset && shown != xuiVlanOff {
			return nil, errUnexpectedPage("page %q: the cell %s of the blank row is %q, not %q; refusing to build a VLAN create from it",
				page.Action, name, shown, xuiVlanOff)
		}
		body[name] = xuiVlanOff
	}
	return checkXUIVlanForm(page, layout, body, layout.addOff, "v_g_2_1_1", "v_g_2_1_2", "v_g_2_1_4", xuiVlanAdd)
}

// xuiVlanDeleteForm returns the request of the DELETE button with only row
// selected. It is right for a row of type Static; for others the page sends
// different cells.
func xuiVlanDeleteForm(page XuiListPage, layout xuiVlanLayout, row XuiRow) (map[string]string, error) {
	if row.Checkbox == nil {
		return nil, errUnexpectedPage("page %q: row %q has no usable checkbox, so it cannot be selected; refusing to send a DELETE that selects nothing", page.Action, row.Prefix)
	}
	body, err := XuiRowApplyForm(page, row, map[string]string{xuiVlanStatus: "Delete"}, xuiVlanDelete, xuiVlanNeverSent)
	if err != nil {
		return nil, errUnexpectedPage("%v", err)
	}
	body[xuiVlanApply] = page.Buttons[xuiVlanApply]
	want := []string{
		*row.Checkbox, xuiVlanDelete,
		row.Prefix + xuiVlanID, row.Prefix + xuiVlanName, row.Prefix + xuiVlanType, row.Prefix + xuiVlanStatus,
	}
	if layout.deleteID != "" {
		body[layout.deleteID], _ = row.Field(xuiVlanID)
		want = append(want, layout.deleteID)
	}
	return checkXUIVlanForm(page, layout, body, nil, want...)
}

// xuiVlanLayout returns what the page of this model sends.
func (w *Writer) xuiVlanLayout() (xuiVlanLayout, error) {
	layout, ok := xuiVlanLayouts[w.spec.ModelKey]
	if !ok {
		return layout, fmt.Errorf("model %q: what its VLAN Configuration page sends is not known: %w", w.spec.ModelKey, model.ErrUnsupportedCapability)
	}
	return layout, nil
}

// xuiVlanPage reads the page, for a write or to check one, and refuses it if any
// part is missing.
func (w *Writer) xuiVlanPage(ctx context.Context, layout xuiVlanLayout) (XuiListPage, vlanTable, error) {
	html, err := w.session.GetPage(ctx, w.spec.VlanRowsPath)
	if err != nil {
		return XuiListPage{}, nil, err
	}
	page, err := ParseXUIListPage(html, w.spec.VlanRowsPath)
	if err != nil {
		return XuiListPage{}, nil, err
	}
	shown := page.Nav[xuiVlanReset]
	if page, err = xuiVlanPageWithoutReset(page, layout, w.spec.VlanRowsPath); err != nil {
		return XuiListPage{}, nil, err
	}
	if err := checkXUIVlanResetRow(w.spec.VlanRowsPath, html); err != nil {
		return XuiListPage{}, nil, err
	}
	state, err := readXUIVlanState(page, layout)
	if err == nil && layout.addSendsReset() {
		state[xuiVlanResetKey] = shown
	}
	return page, state, err
}

// xuiCreateVlan creates a VLAN with the page's ADD button. The switch makes it
// Static and without ports.
func (w *Writer) xuiCreateVlan(ctx context.Context, vlan int, name string) error {
	if vlan > xuiVlanMax {
		return model.ArgumentError(errHTTP("VLAN %d is out of range: this web UI takes 1 to %d", vlan, xuiVlanMax))
	}
	if !xuiVlanNameRE.MatchString(name) {
		return model.ArgumentError(errHTTP("VLAN name %q: this web UI takes up to 32 letters, digits, dashes, spaces and underscores", name))
	}
	layout, err := w.xuiVlanLayout()
	if err != nil {
		return err
	}
	if name == "" && layout.fillsName {
		return errHTTP("VLAN %d: this web UI makes no VLAN without a name. Its page fills in VLAN%04d; give that name to get the same", vlan, vlan)
	}
	page, before, err := w.xuiVlanPage(ctx, layout)
	if err != nil {
		return err
	}
	if err := refuseXUIVlanReset(page, layout, before); err != nil {
		return err
	}
	if _, exists := before[vlanKey(vlan)]; exists {
		return &vlanError{errUnexpectedPage("VLAN %d already exists", vlan)}
	}
	form, err := xuiVlanAddForm(page, layout, vlan, name)
	if err != nil {
		return err
	}
	want := maps.Clone(before)
	want[vlanKey(vlan)] = xuiVlanValue(name, "Static")
	return w.applyXUIVlan(ctx, layout, page.Action, form, fmt.Sprintf("create VLAN %d", vlan), vlan, before, want)
}

// xuiDeleteVlan deletes a VLAN with the page's DELETE button.
//
// NOT ATOMIC. The request names a row by its place in the table and also carries
// the VLAN id. If someone else changes the table between the read and the write,
// the place may be another VLAN's, and which of the two the switch obeys is not
// known. The page is read immediately before the write to keep that time short,
// and the read-back reports a VLAN that went instead.
func (w *Writer) xuiDeleteVlan(ctx context.Context, vlan int) error {
	layout, err := w.xuiVlanLayout()
	if err != nil {
		return err
	}
	page, before, err := w.xuiVlanPage(ctx, layout)
	if err != nil {
		return err
	}
	if err := refuseXUIVlanReset(page, layout, before); err != nil {
		return err
	}
	row, ok := page.RowFor(xuiVlanID, strconv.Itoa(vlan))
	if !ok {
		return &vlanError{errUnexpectedPage("VLAN %d not present to delete", vlan)}
	}
	if kind, _ := row.Field(xuiVlanType); kind != "Static" {
		return fmt.Errorf("VLAN %d has type %q; only the request that deletes a \"Static\" VLAN is established for this web UI: %w", vlan, kind, model.ErrUnsupportedCapability)
	}
	form, err := xuiVlanDeleteForm(page, layout, row)
	if err != nil {
		return err
	}
	want := maps.Clone(before)
	delete(want, vlanKey(vlan))
	return w.applyXUIVlan(ctx, layout, page.Action, form, fmt.Sprintf("delete VLAN %d", vlan), vlan, before, want)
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
func (w *Writer) applyXUIVlan(ctx context.Context, layout xuiVlanLayout, action string, form map[string]string, what string, vlan int, before, want vlanTable) error {
	reply, err := w.session.PostForm(ctx, action, form)
	if err != nil {
		return errWrite(what, err)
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
	_, after, err := w.xuiVlanPage(ctx, layout)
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
