package virtual

import (
	"maps"
	"os"
	"regexp"
	"slices"
	"testing"

	"github.com/mithro/go-netgear-switch-library/model"
	"github.com/mithro/go-netgear-switch-library/webui"
)

// The parts of a page that a reader can go by: classes, ids, labels and names.
var gs305epMarkRE = regexp.MustCompile(`(?:class|id|name)=["'][^"']*["']|ml\d+`)

func gs305epMarks(html string) map[string]bool {
	marks := map[string]bool{}
	for _, m := range gs305epMarkRE.FindAllString(html, -1) {
		marks[m] = true
	}
	return marks
}

// The fake has nothing in its pages that the captured ones do not have.
func TestGS305EPPagesLookLikeTheCaptures(t *testing.T) {
	st := SeedGS305EP()
	for file, page := range map[string]string{
		"ntgrrc/gs305ep_getPoePortStatus.html":        renderGS305EPPoEStatus(st),
		"ntgrrc/gs305ep_PoEPortConfig.html":           renderGS305EPPoEConfig(st),
		"py-netgear-plus/gs308ep_dashboard.html":      renderGS305EPDashboard(st),
		"py-netgear-plus/gs308ep_vlan.html":           renderGS305EPVLANs(st),
		"py-netgear-plus/gs308ep_portStatistics.html": renderGS305EPStatistics(st),
	} {
		capture, err := os.ReadFile("../webui/testdata/http/" + file)
		if err != nil {
			t.Fatal(err)
		}
		captured, marks := gs305epMarks(string(capture)), gs305epMarks(page)
		if len(marks) < 5 {
			t.Errorf("%s: only %d marks in the fake's page", file, len(marks))
		}
		for _, mark := range slices.Sorted(maps.Keys(marks)) {
			if !captured[mark] {
				t.Errorf("%s: the fake has %s, the capture does not", file, mark)
			}
		}
	}
}

func gs305epForm(t *testing.T, st *State, changes map[string]string) map[string]string {
	t.Helper()
	form, err := webui.PoeApplyForm(2, false, renderGS305EPPoEConfig(st))
	if err != nil {
		t.Fatal(err)
	}
	maps.Copy(form, changes)
	return form
}

func TestGS305EPPoEChangeStoresWhatItCarries(t *testing.T) {
	st := SeedGS305EP()
	form := gs305epForm(t, st, map[string]string{
		"PORT_PRIO": "3", "POW_MOD": "1", "POW_LIMT_TYP": "0", "POW_LIMT": "16.2", "DETEC_TYP": "1",
	})
	if got := applyGS305EPPoE(st, form); got != "SUCCESS" {
		t.Fatalf("answer = %q", got)
	}
	want := PoeConfigSim{Priority: "Critical", PowerMode: "Legacy", LimitType: "None", LimitMw: 16200, DetectionType: "Legacy"}
	if st.PoeConfig[2] != want || st.Poe[2].Admin {
		t.Errorf("port 2 = %+v, on=%v, want %+v and off", st.PoeConfig[2], st.Poe[2].Admin, want)
	}
	if st.PoeConfig[1] != SeedGS305EP().PoeConfig[1] {
		t.Errorf("port 1 changed too: %+v", st.PoeConfig[1])
	}
}

func TestGS305EPPoERefusals(t *testing.T) {
	for name, changes := range map[string]map[string]string{
		"wrong hash":        {"hash": "0"},
		"unknown action":    {"ACTION": "Nonsense"},
		"no such port":      {"portID": "77"},
		"port no number":    {"portID": "x"},
		"neither on or off": {"ADMIN_MODE": "2"},
		"unknown priority":  {"PORT_PRIO": "9"},
		"limit no number":   {"POW_LIMT": "much"},
		"reset of nothing":  {"ACTION": "Reset"},
		"reset, no port":    {"ACTION": "Reset", "port77": "checked"},
	} {
		st := SeedGS305EP()
		if got := applyGS305EPPoE(st, gs305epForm(t, st, changes)); got == "SUCCESS" {
			t.Errorf("%s: answered SUCCESS", name)
		}
		if !maps.Equal(st.PoeConfig, SeedGS305EP().PoeConfig) || !st.Poe[2].Admin {
			t.Errorf("%s: the port changed", name)
		}
	}
}

// A name is free text, and may have the characters that mean something in HTML.
func TestGS305EPPortNameIsEscaped(t *testing.T) {
	state := SeedGS305EP()
	const name = `a "b" & <c>`
	state.Ports[1].Description = model.Ptr(name)
	ports, err := webui.ParsePortStatus(renderGS305EPDashboard(state))
	if err != nil || ports[0].Description == nil || *ports[0].Description != name || ports[0].Name != nil || ports[1].Description != nil {
		t.Errorf("port 1 = %+v, %v, want the name %s", ports, err, name)
	}
}

// What py-netgear-plus found of the VLAN pages, and that a request takes effect only
// if it is complete.
func TestGS305EPVLANRequests(t *testing.T) {
	add := map[string]string{"ACTION": "Add", "VLAN_ID": "7", "VLAN_NAME": "seven", "hiddenMem": "12333"}
	with := func(form map[string]string, changes ...string) map[string]string {
		form = maps.Clone(form)
		form["hash"] = virtualHTTPCSRFHash
		for i := 0; i < len(changes); i += 2 {
			form[changes[i]] = changes[i+1]
		}
		return form
	}
	apply90 := map[string]string{"ACTION": "Apply", "VLAN_ID": "90", "VLAN_NAME": "iot", "hiddenMem": "22133"}
	pvid := map[string]string{"PORT": "1", "PVID": "1"}
	for name, tc := range map[string]struct {
		do      func(*State, map[string]string) string
		form    map[string]string
		changes bool
		answer  string // or the page
	}{
		"add":                          {applyGS305EPVLAN, with(add), true, ""},
		"add, exists":                  {applyGS305EPVLAN, with(add, "VLAN_ID", "90"), false, ""},
		"add, no name":                 {applyGS305EPVLAN, with(add, "VLAN_NAME", ""), false, ""},
		"add, a port too few":          {applyGS305EPVLAN, with(add, "hiddenMem", "1233"), false, ""},
		"add, unknown code":            {applyGS305EPVLAN, with(add, "hiddenMem", "12334"), false, ""},
		"wrong hash":                   {applyGS305EPVLAN, with(add, "hash", "0"), false, ""},
		"change":                       {applyGS305EPVLAN, with(apply90), true, ""},
		"change, no such VLAN":         {applyGS305EPVLAN, with(apply90, "VLAN_ID", "7"), false, ""},
		"change, port out of its PVID": {applyGS305EPVLAN, with(apply90, "hiddenMem", "32133"), false, ""},
		"delete a PVID's VLAN":         {applyGS305EPVLAN, with(map[string]string{"ACTION": "Delete", "VLAN_ID": "90"}), false, ""},
		"delete, no such VLAN":         {applyGS305EPVLAN, with(map[string]string{"ACTION": "Delete", "VLAN_ID": "7"}), false, ""},
		"PVID":                         {applyGS305EPPVID, with(pvid), true, ""},
		"PVID, wrong hash":             {applyGS305EPPVID, with(pvid, "hash", "0"), false, ""},
		"PVID, port not in the VLAN":   {applyGS305EPPVID, with(pvid, "PORT", "3", "PVID", "90"), false, "@3@(90)"},
		"PVID, no such port":           {applyGS305EPPVID, with(pvid, "PORT", "9"), false, ""},
	} {
		st := SeedGS305EP()
		before := renderGS305EPVLANs(st)
		got := tc.do(st, tc.form)
		after := renderGS305EPVLANs(st)
		if (after != before) != tc.changes {
			t.Errorf("%s: changed = %v", name, after != before)
		}
		if tc.answer == "" {
			tc.answer = after
		}
		if got != tc.answer {
			t.Errorf("%s: answer = %.80s", name, got)
		}
	}
}

// VLAN 1 stays even if it is no port's PVID; that is an assumption.
func TestGS305EPKeepsVLAN1(t *testing.T) {
	st := SeedGS305EP()
	for port := range st.Pvids {
		st.Pvids[port] = 90
	}
	applyGS305EPVLAN(st, map[string]string{"ACTION": "Delete", "VLAN_ID": "1", "hash": virtualHTTPCSRFHash})
	if st.Vlans[1] == nil {
		t.Error("VLAN 1 was deleted")
	}
}
