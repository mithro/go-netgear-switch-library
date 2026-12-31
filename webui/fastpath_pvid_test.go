package webui_test

// Setting a PVID on the web page of the managed models, against the fake. The fake is
// compared with the captures in virtual/web_fastpath_pvid_test.go.

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"maps"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/mithro/go-netgear-switch-library/model"
	"github.com/mithro/go-netgear-switch-library/virtual"
	"github.com/mithro/go-netgear-switch-library/webui"
)

// pvidPorts has, for each model whose page can be written, a port that is not in a LAG
// and a VLAN that exists, and where the page shows lists, that the port is in.
var pvidPorts = map[string]struct{ port, vlan int }{
	"gsm7252ps": {45, 99},
	"gsm7228ps": {5, 21},
	"m4300-24x": {9, 1},
}

// pvidWriter returns a writer for a fake of the model, and what it sends to the PVID page.
func pvidWriter(t *testing.T, key string, opts ...webui.WriterOption) (*virtual.State, *webui.Writer, *xeVlanWire) {
	t.Helper()
	st := newState(t, key)
	at := pvidPorts[key]
	st.Pvids[at.port] = 1
	if key != "gsm7252ps" {
		// A port in general mode with two untagged VLANs, so that the PVID can move.
		st.SwitchportMode[at.port] = 3
		for vid, vlan := range st.Vlans {
			in := vid == 1 || vid == 21 || vid == 5
			delete(vlan.Member, at.port)
			if in {
				vlan.Member[at.port], vlan.Untagged[at.port] = true, true
			}
		}
		st.Pvids[at.port] = 5
		if st.SwitchportGeneralUntagged != nil && key == "m4300-24x" {
			st.SwitchportGeneralUntagged[at.port] = map[int]bool{1: true, 21: true, 5: true}
		}
	}
	_, addr := startFace(t, key, st)
	wire := &xeVlanWire{path: webui.HTTPSpecs[key].PvidPath, left: map[string]time.Duration{}}
	client := webui.NewHTTPClient(addr, "password", webui.HTTPSpecs[key], webui.WithTransport(wire))
	m, err := model.GetModel(key)
	if err != nil {
		t.Fatal(err)
	}
	w, err := webui.NewWriter(client, m, opts...)
	if err != nil {
		t.Fatal(err)
	}
	return st, w, wire
}

func TestSetPVIDOnTheFastpathPage(t *testing.T) {
	for key, at := range pvidPorts {
		st, w, wire := pvidWriter(t, key)
		want := maps.Clone(st.Pvids)
		want[at.port] = at.vlan
		if err := w.SetPVID(context.Background(), at.port, at.vlan, false); err != nil {
			t.Errorf("%s: %v", key, err)
		}
		if !maps.Equal(st.Pvids, want) {
			t.Errorf("%s: PVIDs %v, want %v", key, st.Pvids, want)
		}
		if !slices.Equal(wire.log, []string{"GET", "POST", "GET"}) {
			t.Errorf("%s: %v, want one POST between two GETs", key, wire.log)
		}
	}
}

// The writer sends what a real GSM7252PS took, and what the pages of all three sent in a
// browser, but for what only a browser sends.
func TestSetPVIDSendsWhatThePageSends(t *testing.T) {
	var live struct {
		Posts []struct{ Form map[string]string }
	}
	if err := json.Unmarshal([]byte(readFixture(t, "gsm7252ps_pvid_apply_replies.json")), &live); err != nil {
		t.Fatal(err)
	}
	st, w, wire := pvidWriter(t, "gsm7252ps")
	st.Vlans[4001] = &virtual.VlanSim{}
	for _, vlan := range []int{4001, 1} {
		if err := w.SetPVID(context.Background(), 45, vlan, false); err != nil {
			t.Fatal(err)
		}
	}
	for i, form := range wire.forms {
		if !maps.Equal(form, live.Posts[i].Form) {
			t.Errorf("write %d sent %v\nwant %v", i, form, live.Posts[i].Form)
		}
	}

	var browser map[string]json.RawMessage
	if err := json.Unmarshal([]byte(readFixture(t, "fastpath_pvid_submitted_forms.json")), &browser); err != nil {
		t.Fatal(err)
	}
	for key, page := range map[string]string{"gsm7252ps": "gsm7252ps_portPvidConfiguration.html", "gsm7228ps": "gsm7228ps_portPvidConfiguration.html", "m4300-24x": "m4300_pvid.html"} {
		var doc struct {
			Runs map[string]struct {
				Run  struct{ Port string }
				Sent []struct{ Fields [][2]string }
			}
		}
		if err := json.Unmarshal(browser[key], &doc); err != nil {
			t.Fatal(err)
		}
		run := doc.Runs["apply"]
		want := map[string]string{}
		for _, f := range run.Sent[0].Fields {
			if !strings.HasSuffix(f[0], "_extn") && !strings.HasPrefix(f[0], "inputBox_") {
				want[f[0]] = f[1]
			}
		}
		list, err := webui.ParseXUIListPage(readFixture(t, page), webui.HTTPSpecs[key].PvidPath)
		if err != nil {
			t.Fatal(err)
		}
		row, ok := list.RowFor("v_1_2_1", run.Run.Port)
		if !ok {
			t.Fatalf("%s: no port %s", key, run.Run.Port)
		}
		got, err := webui.XuiPvidForm(webui.HTTPSpecs[key], list, row, 4007)
		if err != nil || !maps.Equal(got, want) {
			t.Errorf("%s: %v\n got %v\nwant %v", key, err, got, want)
		}
	}
}

// Nothing is sent if the switch or its page speaks against it.
func TestSetPVIDRefusals(t *testing.T) {
	for name, tt := range map[string]struct {
		key        string
		port, vlan int // 0 for the ones that work
		force      bool
		change     func(*virtual.State, *xeVlanWire)
		want       error
		text       string
	}{
		"protected":               {key: "gsm7252ps", port: 1, want: model.ErrProtectedPort, text: "port 1"},
		"VLAN 0":                  {key: "gsm7252ps", vlan: -1, want: model.ErrHTTP, text: "-1"},
		"VLAN 4095":               {key: "gsm7252ps", vlan: 4095, want: model.ErrHTTP, text: "4095"},
		"no such VLAN":            {key: "gsm7252ps", vlan: 4001, want: model.ErrHTTPUnexpectedPage, text: "VLAN 4001 does not exist"},
		"no such port":            {key: "gsm7252ps", port: 77, want: model.ErrConfig, text: "port 77 is not on this page"},
		"LAG":                     {key: "gsm7252ps", port: 50, want: model.ErrUnsupportedCapability, text: "LAG"},
		"LAG, forced":             {key: "m4300-24x", port: 21, vlan: 10, force: true, want: model.ErrUnsupportedCapability, text: "LAG"},
		"S3300 not a member":      {key: "gsm7228ps", vlan: 121, force: true, want: model.ErrConfig, text: "port 5 is not in VLAN 121"},
		"M4300 not a member":      {key: "m4300-24x", vlan: 90, force: true, want: model.ErrConfig, text: "port 9 is not in VLAN 90"},
		"S3300 tagged, no force":  {key: "gsm7228ps", change: tagPort(5), want: model.ErrProtectedPort, text: "may be a trunk"},
		"M4300 tagged, no force":  {key: "m4300-24x", change: tagPort(9), want: model.ErrProtectedPort, text: "may be a trunk"},
		"only one tagged list":    {key: "m4300-24x", change: edits(`v_1_2_42 VALUE="None"`, `v_1_2_42 VALUE="99"`), want: model.ErrProtectedPort, text: "(99)"},
		"M4300 allows more VLANs": {key: "m4300-24x", change: edits(`v_1_2_12 VALUE="None"`, `v_1_2_12 VALUE="2-4093"`), want: model.ErrProtectedPort, text: "2-4093"},
		"a list that is too long": {key: "gsm7228ps", force: true, change: edits(`v_1_2_41 VALUE="1,5,21"`, `v_1_2_41 VALUE="Exceeded data limit to display"`), want: model.ErrHTTPUnexpectedPage, text: "Exceeded"},
		"tagged, no force":        {key: "gsm7252ps", change: tagPort(45), want: model.ErrProtectedPort, text: "(tagged in VLAN 99)"},
		"a page without the port": {key: "gsm7252ps", change: membershipPage(`1/0/45`, `1/0/44`), want: model.ErrHTTPUnexpectedPage, text: "cannot tell whether port 45 is a trunk"},
		"no port type":            {key: "gsm7252ps", change: portsPage(`v_1_2_4 `, `v_1_2_44 `), want: model.ErrHTTPUnexpectedPage, text: "no Port Type"},
		"page for another":        {key: "gsm7252ps", change: edits(`VALUE="portPvidConfiguration.html"`, `VALUE="vlanConfiguration.html"`), want: model.ErrHTTPUnexpectedPage, text: "not for itself"},
		"form for another page":   {key: "gsm7252ps", change: edits(`/portPvidConfiguration.html/a1`, `/vlanConfiguration.html/a1`), want: model.ErrHTTPUnexpectedPage, text: "not for itself"},
		"no unit":                 {key: "gsm7252ps", change: edits(`NAME=v_1_1_1 VALUE="1"`, `NAME=v_1_1_1 VALUE=""`), want: model.ErrHTTPUnexpectedPage, text: `the unit ""`},
		"LAGs, not ports":         {key: "gsm7252ps", change: edits(`^Physical$`, `^LAG$`), want: model.ErrHTTPUnexpectedPage, text: "^LAG$"},
		"another class":           {key: "gsm7252ps", change: edits(`NAME="clazz_information" XC=hidden VALUE="portPvidConfiguration.html"`, `NAME="clazz_information" XC=hidden VALUE="x.html"`), want: model.ErrHTTPUnexpectedPage, text: `the class "x.html"`},
		"unknown port type":       {key: "gsm7252ps", change: portsPage(`VALUE="Normal"`, `VALUE="Mirrored"`), want: model.ErrUnsupportedCapability, text: `the type "Mirrored"`},
		"other button":            {key: "gsm7252ps", change: edits(`VALUE="APPLY"`, `VALUE="RESET"`), want: model.ErrHTTPUnexpectedPage, text: "RESET"},
		"no page field":           {key: "gsm7252ps", change: edits(`NAME=v_1_3_1 `, `NAME=v_1_3_9 `), want: model.ErrHTTPUnexpectedPage, text: "page-level fields"},
		"another column":          {key: "gsm7252ps", change: edits(`v_1_2_8 `, `v_1_2_7 `), want: model.ErrHTTPUnexpectedPage, text: "columns that were captured"},
		"one more column":         {key: "gsm7252ps", change: edits(`NAME=1.44.52.v_1_2_8 `, `NAME=1.44.52.v_1_2_7 VALUE="0"><INPUT TYPE=hidden NAME=1.44.52.v_1_2_8 `), want: model.ErrHTTPUnexpectedPage, text: "columns that were captured"},
		"no checkbox":             {key: "gsm7252ps", change: edits(`name="1.44.52.gecb297"`, ``), want: model.ErrHTTPUnexpectedPage, text: "checkbox"},
		"a port twice":            {key: "gsm7252ps", change: edits(`VALUE="1/0/45"`, `VALUE="1/0/44"`), want: model.ErrHTTPUnexpectedPage, text: "twice"},
	} {
		t.Run(name, func(t *testing.T) {
			st, w, wire := pvidWriter(t, tt.key, webui.WithProtectedPorts(1))
			at := pvidPorts[tt.key]
			if tt.port != 0 {
				at.port = tt.port
			}
			if tt.vlan != 0 {
				at.vlan = tt.vlan
			}
			if tt.change != nil {
				tt.change(st, wire)
			}
			want := maps.Clone(st.Pvids)
			err := w.SetPVID(context.Background(), at.port, at.vlan, tt.force)
			if !errors.Is(err, tt.want) || !strings.Contains(err.Error(), tt.text) {
				t.Errorf("err = %v, want %v with %q", err, tt.want, tt.text)
			}
			asks := wire.path == webui.HTTPSpecs["gsm7252ps"].VlanMembershipPostPath // which only selects a VLAN
			if !asks && slices.Contains(wire.log, "POST") || !maps.Equal(st.Pvids, want) {
				t.Errorf("something was sent: %v", wire.log)
			}
		})
	}
}

// tagPort makes port a tagged member of VLAN 99 too.
func tagPort(port int) func(*virtual.State, *xeVlanWire) {
	return func(st *virtual.State, _ *xeVlanWire) {
		vlan := st.Vlans[99]
		if vlan == nil {
			vlan = &virtual.VlanSim{Member: map[int]bool{}, Untagged: map[int]bool{}}
			st.Vlans[99] = vlan
		}
		vlan.Member[port] = true
		delete(vlan.Untagged, port)
	}
}

// edits replaces old in the page before it is written.
func edits(old, replacement string) func(*virtual.State, *xeVlanWire) {
	return func(_ *virtual.State, wire *xeVlanWire) {
		wire.edit = func(_, html string) string { return strings.ReplaceAll(html, old, replacement) }
	}
}

// portsPage is edits for the page that shows which ports are in a LAG.
func portsPage(old, replacement string) func(*virtual.State, *xeVlanWire) {
	return func(st *virtual.State, wire *xeVlanWire) {
		wire.path = webui.HTTPSpecs["gsm7252ps"].DashboardPath
		edits(old, replacement)(st, wire)
	}
}

// membershipPage is edits for the page of a VLAN's ports.
func membershipPage(old, replacement string) func(*virtual.State, *xeVlanWire) {
	return func(st *virtual.State, wire *xeVlanWire) {
		wire.path = webui.HTTPSpecs["gsm7252ps"].VlanMembershipPostPath
		edits(old, replacement)(st, wire)
	}
}

// With force, a port with tagged VLANs is written.
func TestSetPVIDOfATaggedPortWithForce(t *testing.T) {
	for _, key := range []string{"gsm7252ps", "gsm7228ps", "m4300-24x"} {
		st, w, _ := pvidWriter(t, key)
		at := pvidPorts[key]
		tagPort(at.port)(st, nil)
		if err := w.SetPVID(context.Background(), at.port, at.vlan, true); err != nil || st.Pvids[at.port] != at.vlan {
			t.Errorf("%s: PVID %d, %v", key, st.Pvids[at.port], err)
		}
	}
}

// With 102 VLANs, as on the switch of the live run, only the port's own are asked for: the
// list, the page as it opens, which shows VLAN 1, and one request for each other VLAN up to
// the first in which the port is tagged.
func TestSetPVIDAsksOnlyForTheVLANsOfThePort(t *testing.T) {
	const port = 45
	for name, tc := range map[string]struct {
		untagged, tagged []int
		pvid, more       int
		want             error
	}{
		"in no VLAN":              {nil, nil, 1, 1, nil},
		"access port in VLAN 1":   {[]int{1}, nil, 1, 2, nil},
		"access port in VLAN 5":   {[]int{5}, nil, 5, 3, nil},
		"untagged in three":       {[]int{1, 5, 20}, nil, 5, 4, nil},
		"trunk with many VLANs":   {[]int{1}, []int{5, 20, 90, 99, 3001, 3002, 3003, 3050}, 1, 3, model.ErrProtectedPort},
		"trunk, PVID not VLAN 1":  {[]int{1}, []int{90, 99}, 5, 3, model.ErrProtectedPort},
		"tagged after untagged":   {[]int{1, 5, 20}, []int{90}, 1, 5, model.ErrProtectedPort},
		"tagged in the PVID only": {[]int{1, 5}, []int{20}, 20, 4, model.ErrProtectedPort},
	} {
		requests := map[bool][]string{}
		for _, force := range []bool{false, true} {
			st, w, wire := pvidWriter(t, "gsm7252ps")
			for vid := 3001; len(st.Vlans) < 102; vid++ {
				st.Vlans[vid] = &virtual.VlanSim{Member: map[int]bool{}, Untagged: map[int]bool{}}
			}
			for _, vlan := range st.Vlans {
				delete(vlan.Member, port)
			}
			for _, vid := range tc.untagged {
				st.Vlans[vid].Member[port], st.Vlans[vid].Untagged[port] = true, true
			}
			for _, vid := range tc.tagged {
				st.Vlans[vid].Member[port] = true
				delete(st.Vlans[vid].Untagged, port)
			}
			st.Pvids[port] = tc.pvid
			wire.path = "" // every request
			err := w.SetPVID(context.Background(), port, 141, force)
			if force && err != nil || !force && !errors.Is(err, tc.want) {
				t.Errorf("%s, force %t: %v, want %v", name, force, err, tc.want)
			}
			requests[force] = wire.log
		}
		more := len(requests[false]) - len(requests[true])
		if tc.want != nil {
			more += 2 // the write and the reading back, which a refusal leaves out
		}
		if more != tc.more {
			t.Errorf("%s: the check took %d requests, want %d: %v, with force %v", name, more, tc.more, requests[false], requests[true])
		}
	}
}

// Everything on the page is compared after the write, and it is never repeated.
func TestSetPVIDChecksTheWholePage(t *testing.T) {
	afterwards := func(old, replacement string) func(*virtual.State, *xeVlanWire) {
		return func(_ *virtual.State, wire *xeVlanWire) {
			written := false
			wire.edit = func(method, html string) string {
				if written && !strings.Contains(html, old) {
					return "not on the page: " + old
				}
				if written {
					html = strings.Replace(html, old, replacement, 1)
				}
				written = written || method == "POST"
				return html
			}
		}
	}
	for name, tt := range map[string]struct {
		key    string
		change func(*virtual.State, *xeVlanWire)
		want   error // nil for a write that is fine
		text   []string
	}{
		"not taken":             {"gsm7252ps", func(st *virtual.State, wire *xeVlanWire) { wire.afterWrite = func() { st.Pvids[45] = 1 } }, errVerify, []string{"port 1/0/45 Configured PVID, port 1/0/45 Current PVID"}},
		"not in effect":         {"gsm7252ps", afterwards(`1.44.52.v_1_2_9 VALUE="99"`, `1.44.52.v_1_2_9 VALUE="0"`), errVerify, []string{"port 1/0/45 Current PVID"}},
		"another port's PVID":   {"gsm7252ps", func(st *virtual.State, wire *xeVlanWire) { wire.afterWrite = func() { st.Pvids[44] = 99 } }, errVerify, []string{"something else changed too", "port 1/0/44 Configured PVID"}},
		"another setting":       {"gsm7252ps", afterwards(`1.44.52.v_1_2_8 VALUE="0"`, `1.44.52.v_1_2_8 VALUE="7"`), errVerify, []string{"something else changed too", "port 1/0/45 Port Priority"}},
		"a row went":            {"gsm7252ps", afterwards(`VALUE="1/0/52"`, `VALUE="1/0/53"`), errVerify, []string{"port 1/0/52"}},
		"its VLANs":             {"gsm7228ps", afterwards(`1.4.52.v_1_2_41 VALUE="1,5,21"`, `1.4.52.v_1_2_41 VALUE="21"`), errVerify, []string{"something else changed too", "port 1/g5 VLAN Member"}},
		"another's current one": {"gsm7252ps", afterwards(`1.43.52.v_1_2_9 VALUE="90"`, `1.43.52.v_1_2_9 VALUE="0"`), nil, nil},
		"filtering in effect":   {"gsm7252ps", afterwards(`1.43.52.v_1_2_10 VALUE="Disable"`, `1.43.52.v_1_2_10 VALUE="Enable"`), nil, nil},
		"the member tag":        {"gsm7228ps", afterwards(`1.4.52.v_1_2_40 VALUE="0"`, `1.4.52.v_1_2_40 VALUE="1"`), nil, nil},
		"dynamic VLANs":         {"gsm7228ps", afterwards(`1.4.52.v_1_2_14 VALUE="None"`, `1.4.52.v_1_2_14 VALUE="7"`), nil, nil},
		"another page":          {"gsm7252ps", afterwards(`NAME=v_1_1_2 `, `NAME=v_1_1_3 `), model.ErrHTTPUnexpectedPage, []string{"the switch accepted the change"}},
		"refused":               {"gsm7252ps", afterReply(`NAME="err_flag" XC=hidden VALUE="0"`, `NAME="err_flag" XC=hidden VALUE="1"`), model.ErrHTTP, []string{"switch refused PVID for port 45 -> 99"}},
		"not its reply":         {"gsm7252ps", func(_ *virtual.State, wire *xeVlanWire) { wire.answer = "/index.html " }, model.ErrHTTPUnexpectedPage, []string{"the change was sent"}},
		"connection lost":       {"gsm7252ps", func(_ *virtual.State, wire *xeVlanWire) { wire.afterWrite = func() { wire.fail = io.EOF } }, model.ErrHTTP, []string{"PVID for port 45 -> 99"}},
	} {
		t.Run(name, func(t *testing.T) {
			st, w, wire := pvidWriter(t, tt.key)
			at := pvidPorts[tt.key]
			tt.change(st, wire)
			err := w.SetPVID(context.Background(), at.port, at.vlan, false)
			var verify *model.WriteVerificationError
			switch {
			case tt.want == nil && err != nil,
				errors.Is(tt.want, errVerify) && !errors.As(err, &verify),
				tt.want != nil && !errors.Is(tt.want, errVerify) && !errors.Is(err, tt.want):
				t.Errorf("err = %v, want %v", err, tt.want)
			}
			for _, text := range tt.text {
				if !strings.Contains(err.Error(), text) {
					t.Errorf("err = %v, want %q in it", err, text)
				}
			}
			if name != "not taken" && verify != nil && reflect.DeepEqual(verify.Before, verify.After) {
				t.Errorf("before and after are the same: %v", verify.Before)
			}
			if posts := len(wire.forms); posts != 1 {
				t.Errorf("%d POSTs, want 1", posts)
			}
		})
	}
}

var errVerify = errors.New("a *model.WriteVerificationError")

// afterReply changes only the answer to the write.
func afterReply(old, replacement string) func(*virtual.State, *xeVlanWire) {
	return func(_ *virtual.State, wire *xeVlanWire) {
		wire.edit = func(method, html string) string {
			if method == "POST" {
				html = strings.Replace(html, old, replacement, 1)
			}
			return html
		}
	}
}

func TestVlanListHas(t *testing.T) {
	for _, tt := range []struct {
		list    string
		vlan    int
		has, ok bool
	}{
		{"None", 1, false, true},
		{"1,4-7,10", 1, true, true},
		{"1,4-7,10", 4, true, true},
		{"1,4-7,10", 7, true, true},
		{"1,4-7,10", 8, false, true},
		{"2-4093", 1, false, true},
		{"", 1, false, false},
		{"1,x", 1, false, false},
		{"7-4", 5, false, false},
		{"Exceeded data limit to display", 1, false, false},
	} {
		if has, ok := webui.VlanListHas(tt.list, tt.vlan); has != tt.has || ok != tt.ok {
			t.Errorf("%q, %d: %v, %v", tt.list, tt.vlan, has, ok)
		}
	}
}
