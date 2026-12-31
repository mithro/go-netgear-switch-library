package webui

// fastpath_pvid.go: setting a port's PVID on the PVID Configuration page,
// /portPvidConfiguration.html, of the managed models. Ported from Python #48 (917750d),
// which is not in its main branch.
//
// MEASURED by the Python project on the gsm7252ps:
//   - the page, on 10.1.5.22, and the form that its APPLY sends in a browser with the
//     switch's own scripts (fastpath_pvid_submitted_forms.json). A browser also sends
//     the "_extn" copies of the page-level fields and two empty search boxes;
//   - four writes on 10.1.5.23 (firmware 10.0.0.53, 2026-12-30), port 1/0/45 without
//     link to VLAN 4001 and back, twice (gsm7252ps_pvid_apply_replies.json). Only the
//     Configured and the Current PVID of that port changed, both at once. VLAN 4001 had
//     no ports, so the switch takes a PVID of a VLAN that the port is not in.
//
// NOT measured: how the switch refuses, and what it does with a port in a LAG.
//
// On the gsm7228ps (S3300) and the m4300-24x NO WRITE WAS EVER SENT TO A REAL SWITCH, so
// the root package refuses it ([PVIDWriteUnverified]). Their pages and forms were
// captured in the same way. ASSUMED: the replies, and that the scripts which were not
// captured change no field of the form.

import (
	"context"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"

	"github.com/mithro/go-netgear-switch-library/internal/trunk"
	"github.com/mithro/go-netgear-switch-library/model"
)

// Fields of the page.
const (
	xuiPvidConfigured = "v_1_2_4"
	xuiPvidMembers    = "v_1_2_41" // the VLANs of the port
	xuiPvidTagged     = "v_1_2_42" // those of them that it sends tagged
	xuiPvidMemberTag  = "v_1_2_40" // hidden, for a change of the two above
	xuiPvidApply      = "v_3_1_2"

	// xuiPortType is a column of the port page: "Normal", or "Trunk Member" for a port
	// in a LAG, in every capture.
	xuiPortType = "v_1_2_4"
)

// xuiPvidNav are the page-level fields that every form carries.
var xuiPvidNav = []string{"v_1_1_1", "v_1_1_2", "v_1_3_1"}

// xuiPvidLayout is the PVID page of one model.
type xuiPvidLayout struct {
	columns map[string]string // every column of a row, with its header
	// follows are the columns that must show the new PVID after a write.
	follows []string
	// inEffect are the columns that show what is in effect now. They may change by
	// themselves, so for the other ports, and other than follows, they are not compared.
	inEffect []string
	apply    string // the label of the button
}

// xuiPvidLayouts has every model whose page was captured. The gsm7252ps has no lists of
// the port's VLANs there; the other two have no Current PVID.
var xuiPvidLayouts = map[string]xuiPvidLayout{
	"gsm7252ps": {
		columns: map[string]string{
			"v_1_2_1": "Interface", xuiPvidConfigured: "Configured PVID", "v_1_2_9": "Current PVID",
			"v_1_2_5": "Acceptable Frame Types", "v_1_2_6": "Configured Ingress Filtering",
			"v_1_2_10": "Current Ingress Filtering", "v_1_2_8": "Port Priority",
		},
		follows:  []string{xuiPvidConfigured, "v_1_2_9"},
		inEffect: []string{"v_1_2_9", "v_1_2_10"},
		apply:    "APPLY",
	},
	"gsm7228ps": xuiPvidLayoutWithLists("APPLY"),
	"m4300-24x": xuiPvidLayoutWithLists("Apply"),
}

func xuiPvidLayoutWithLists(apply string) xuiPvidLayout {
	return xuiPvidLayout{
		columns: map[string]string{
			"v_1_2_1": "Interface", xuiPvidConfigured: "PVID", xuiPvidMembers: "VLAN Member", xuiPvidTagged: "VLAN Tag",
			xuiPvidMemberTag: "VLAN Member Tag", "v_1_2_5": "Acceptable Frame", "v_1_2_6": "Ingress Filtering",
			"v_1_2_10": "Current Ingress Filtering", "v_1_2_11": "Untagged VLANs", "v_1_2_12": "Tagged VLANs",
			"v_1_2_13": "Forbidden VLANs", "v_1_2_14": "Dynamic VLANs", "v_1_2_8": "Port Priority",
		},
		follows:  []string{xuiPvidConfigured},
		inEffect: []string{"v_1_2_10", "v_1_2_14", xuiPvidMemberTag},
		apply:    apply,
	}
}

// hasLists reports whether the page shows the VLANs of each port.
func (l xuiPvidLayout) hasLists() bool { return l.columns[xuiPvidMembers] != "" }

// PVIDWriteRefusal says why [Writer.SetPVID] is not possible for the model of spec, or
// returns "" if it is. Package capabilities reports the same text.
func PVIDWriteRefusal(spec *HTTPModelSpec) string {
	if spec.ModelKey != "m4300-16x" {
		return ""
	}
	// The -24X's page and scripts are captured, but the two run other firmware.
	return fmt.Sprintf("model %q: HTTP set_pvid is not implemented. The switch's web UI offers it, but no capture establishes the request it sends; still needed: the served HTML of its %s, and its NetGearAppJS.js and NetGearGlobalJS.js. Use SNMP or the CLI",
		spec.ModelKey, spec.PvidPath)
}

// PVIDWriteUnverified says why setting a PVID is held back for the model of spec although
// [Writer.SetPVID] has it, or returns "" if it is not: nobody has run it on a real
// switch. The root package then refuses it.
func PVIDWriteUnverified(spec *HTTPModelSpec) string {
	if _, ok := xuiPvidLayouts[spec.ModelKey]; !ok || spec.PvidRowsVerified {
		return ""
	}
	return fmt.Sprintf("model %q: HTTP set_pvid was never run on a real switch. Use SNMP or the CLI", spec.ModelKey)
}

// setXUIPVID sets the PVID of port with the APPLY button of the page, for a VLAN that is
// known to exist.
func (w *Writer) setXUIPVID(ctx context.Context, path string, port, vlan int, force bool) error {
	layout, ok := xuiPvidLayouts[w.spec.ModelKey]
	if !ok {
		return fmt.Errorf("model %q: what its PVID page sends is not known: %w", w.spec.ModelKey, model.ErrUnsupportedCapability)
	}
	if err := w.refuseLAGPort(ctx, port); err != nil {
		return err
	}
	page, before, err := w.xuiPvidPage(ctx, path, layout)
	if err != nil {
		return err
	}
	row, err := findXUIRow(page, port, xuiPortIfname, fmt.Sprintf("%q PVID", w.model.Key))
	if err != nil {
		return err
	}
	if layout.hasLists() {
		if err := checkXUIPvidLists(row, port, vlan, force); err != nil {
			return err
		}
	} else if has, _ := row.Field(xuiPvidConfigured); !force && has != strconv.Itoa(vlan) {
		if err := w.refuseTaggedPort(ctx, port, has); err != nil {
			return err
		}
	}
	form, err := xuiPvidForm(page, layout, row, vlan)
	if err != nil {
		return err
	}
	what := fmt.Sprintf("PVID for port %d -> %d", port, vlan)
	if err := w.apply(ctx, page.Action, form, what); err != nil {
		return err
	}
	_, after, err := w.xuiPvidPage(ctx, path, layout)
	if err != nil {
		return errUnverified(what, err)
	}
	name, _ := row.Field(xuiPortIfname)
	return layout.compare(what, name, vlan, before, after)
}

// refuseLAGPort returns an error if port is in a link aggregation group. Nobody knows
// what the PVID page then does, and the captured gsm7252ps shows no current PVID there.
func (w *Writer) refuseLAGPort(ctx context.Context, port int) error {
	html, err := w.session.GetPage(ctx, w.spec.DashboardPath)
	if err != nil {
		return err
	}
	page, err := ParseXUIListPage(html, w.spec.DashboardPath)
	if err != nil {
		return err
	}
	row, err := findXUIRow(page, port, xuiPortIfname, fmt.Sprintf("%q port configuration", w.model.Key))
	if err != nil {
		return err
	}
	switch kind, ok := row.Field(xuiPortType); {
	case !ok:
		return errUnexpectedPage("%s: port %d has no Port Type, so it could be in a LAG", w.spec.DashboardPath, port)
	case kind != "Normal":
		return fmt.Errorf("port %d has the type %q, so it may be in a LAG, and what this web UI does with the PVID of such a port is not known. Use SNMP or the CLI: %w",
			port, kind, model.ErrUnsupportedCapability)
	}
	return nil
}

// refuseTaggedPort returns an error if port is tagged in a VLAN, on a model whose PVID page
// does not say so. The list of VLANs names the ports of each, in the captures of a
// gsm7252ps all but those in a LAG, which refuseLAGPort has refused. So only the VLANs of
// the port are asked for, one request each, up to the first in which it is tagged. pvid is
// its PVID, in which it is most likely untagged, so that comes last.
func (w *Writer) refuseTaggedPort(ctx context.Context, port int, pvid string) error {
	html, err := w.session.GetPage(ctx, w.spec.VlanConfigPath)
	if err != nil {
		return err
	}
	vlans, err := parseVlans(w.spec, html)
	if err != nil {
		return err
	}
	vlans = slices.DeleteFunc(vlans, func(v model.VLANInfo) bool { return !slices.Contains(v.MemberPorts, port) })
	if len(vlans) == 0 {
		return nil
	}
	if i := slices.IndexFunc(vlans, func(v model.VLANInfo) bool { return strconv.Itoa(v.VlanID) == pvid }); i >= 0 {
		vlans = append(slices.Delete(slices.Clone(vlans), i, i+1), vlans[i])
	}
	reader, err := NewReader(w.session, w.model)
	if err != nil {
		return err
	}
	tagged := func(page FastpathMembership) bool { return slices.Contains(page.TaggedPorts, port) }
	pages, err := reader.fastpathMembershipUntil(ctx, vlans, tagged)
	if err != nil {
		return err
	}
	for vlan, page := range pages {
		switch {
		case tagged(page):
			return trunk.Refusal(port, []int{vlan}, len(pages) < len(vlans))
		case !slices.Contains(page.UntaggedPorts, port):
			err = trunk.Unknown(port, errUnexpectedPage("the list of VLANs has the port in VLAN %d, and the page of that VLAN does not", vlan))
		}
	}
	return err
}

// xuiPvidPage reads the page, for a write or to check one, and refuses it unless it is
// the captured one: a page for itself, with the same page-level fields, button and
// columns. The second result has every cell of the table.
func (w *Writer) xuiPvidPage(ctx context.Context, path string, layout xuiPvidLayout) (XuiListPage, xuiPvidTable, error) {
	html, err := w.session.GetPage(ctx, path)
	if err != nil {
		return XuiListPage{}, nil, err
	}
	page, err := ParseXUIListPage(html, path)
	if err != nil {
		return page, nil, err
	}
	target := path[strings.LastIndex(path, "/")+1:]
	if page.Action != path+"/a1" || page.Hidden["submit_target"] != target {
		return page, nil, errUnexpectedPage("page %q has a form for %q with the target %q, not for itself; refusing to use it",
			path, page.Action, page.Hidden["submit_target"])
	}
	if nav := slices.Sorted(maps.Keys(page.Nav)); !slices.Equal(nav, xuiPvidNav) {
		return page, nil, errUnexpectedPage("page %q shows the page-level fields %v, not %v; refusing to use it", path, nav, xuiPvidNav)
	}
	// The unit of a stack and the kind of ports, and the name of the page.
	if unit, kind, class := page.Nav["v_1_1_1"], page.Nav["v_1_1_2"], page.Hidden["clazz_information"]; unit == "" || kind != "^Physical$" || class != target {
		return page, nil, errUnexpectedPage("page %q shows the unit %q, the ports %q and the class %q, not a unit, %q and %q as captured; refusing to use it",
			path, unit, kind, class, "^Physical$", target)
	}
	if label := page.Buttons[xuiPvidApply]; label != layout.apply {
		return page, nil, errUnexpectedPage("page %q labels its button %s %q, not %q; refusing to use it", path, xuiPvidApply, label, layout.apply)
	}
	table, err := layout.table(page)
	return page, table, err
}

// xuiPvidCell is one cell: the port's name on the page, and the column.
type xuiPvidCell struct{ port, column string }

type xuiPvidTable map[xuiPvidCell]string

func (l xuiPvidLayout) table(page XuiListPage) (xuiPvidTable, error) {
	out := xuiPvidTable{}
	for _, row := range page.Rows {
		name, _ := row.Field(xuiPortIfname)
		if _, twice := out[xuiPvidCell{name, xuiPortIfname}]; twice || name == "" {
			return nil, errUnexpectedPage("%s: row %q has the port %q, which is missing or shown twice", page.Action, row.Prefix, name)
		}
		for column := range l.columns {
			value, ok := row.Field(column)
			if !ok || len(row.Fields) != len(l.columns) {
				return nil, errUnexpectedPage("%s: port %s has the fields %v, not the columns that were captured; refusing to use it",
					page.Action, name, slices.Sorted(maps.Keys(row.Fields)))
			}
			out[xuiPvidCell{name, column}] = value
		}
	}
	return out, nil
}

// checkXUIPvidLists refuses what the page's own lists speak against: a port with tagged
// VLANs, which may be a trunk, unless force is set, and a VLAN that the port is not in.
// The page does not show the switchport mode.
func checkXUIPvidLists(row XuiRow, port, vlan int, force bool) error {
	members, _ := row.Field(xuiPvidMembers)
	in, ok := vlanListHas(members, vlan)
	switch {
	case !ok:
		return errUnexpectedPage("port %d: the page shows its VLANs as %q, so whether it is in VLAN %d is not known; use SNMP or the CLI", port, members, vlan)
	case !in:
		return fmt.Errorf("port %d is not in VLAN %d (it is in %s), and what this web UI does with such a PVID is not known; put the port in the VLAN first: %w",
			port, vlan, members, model.ErrConfig)
	}
	for _, column := range []string{xuiPvidTagged, "v_1_2_12"} {
		if tagged, _ := row.Field(column); tagged != "None" && !force {
			return fmt.Errorf("port %d has tagged VLANs (%s), so it may be a trunk, such as an uplink; use force to change its PVID: %w",
				port, tagged, model.ErrProtectedPort)
		}
	}
	return nil
}

// vlanListHas reports whether a list such as "1,4-7,10", or "None", has vlan. ok is false
// if it is not such a list: a long one is replaced by "Exceeded data limit to display".
func vlanListHas(list string, vlan int) (has, ok bool) {
	if list == "None" {
		return false, true
	}
	for part := range strings.SplitSeq(list, ",") {
		first, last, isRange := strings.Cut(strings.TrimSpace(part), "-")
		if !isRange {
			last = first
		}
		low, errLow := strconv.Atoi(first)
		high, errHigh := strconv.Atoi(last)
		if errLow != nil || errHigh != nil || low > high {
			return false, false
		}
		has = has || low <= vlan && vlan <= high
	}
	return has, true
}

// xuiPvidForm returns the request of the APPLY button with only row selected. The page
// sends "0" for the hidden VLAN Member Tag unless the port's VLANs are changed.
func xuiPvidForm(page XuiListPage, layout xuiPvidLayout, row XuiRow, vlan int) (map[string]string, error) {
	if row.Checkbox == nil {
		return nil, errUnexpectedPage("page %q: row %q has no usable checkbox, so it cannot be selected; refusing to send an APPLY that selects nothing", page.Action, row.Prefix)
	}
	changes := map[string]string{xuiPvidConfigured: strconv.Itoa(vlan)}
	if layout.hasLists() {
		changes[xuiPvidMemberTag] = "0"
	}
	return XuiRowApplyForm(page, row, changes, xuiPvidApply, nil)
}

// compare returns nil if after is before with the new PVID of port name. Every cell of
// every port counts, except for those that only show what is in effect.
func (l xuiPvidLayout) compare(what, name string, vlan int, before, after xuiPvidTable) error {
	want := maps.Clone(before)
	for _, column := range l.follows {
		want[xuiPvidCell{name, column}] = strconv.Itoa(vlan)
	}
	all := maps.Clone(want)
	maps.Copy(all, after)
	var wrong []string
	applied := "this was applied, but something else changed too: "
	shownBefore, shownAfter := map[string]string{}, map[string]string{}
	for _, cell := range slices.SortedFunc(maps.Keys(all), func(a, b xuiPvidCell) int {
		return strings.Compare(a.port+" "+a.column, b.port+" "+b.column)
	}) {
		followed := cell.port == name && slices.Contains(l.follows, cell.column)
		_, wanted := want[cell]
		is, there := after[cell]
		if is == want[cell] && there == wanted || !followed && there && wanted && slices.Contains(l.inEffect, cell.column) {
			continue
		}
		if followed {
			applied = ""
		}
		text := fmt.Sprintf("port %s %s", cell.port, l.columns[cell.column])
		wrong = append(wrong, text)
		if v, ok := before[cell]; ok {
			shownBefore[text] = v
		}
		if there {
			shownAfter[text] = is
		}
	}
	if len(wrong) == 0 {
		return nil
	}
	return &model.WriteVerificationError{
		Msg:    fmt.Sprintf("%s: %sthe PVID page did not read back as expected: %s", what, applied, strings.Join(wrong, ", ")),
		Before: shownBefore,
		After:  shownAfter,
	}
}
