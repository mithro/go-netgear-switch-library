package virtual

// The fake's PVID pages must look like the captured ones, and must take what those sent
// in a browser and what a real GSM7252PS was sent.

import (
	"encoding/json"
	"maps"
	"os"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/mithro/go-netgear-switch-library/snmp"
	"github.com/mithro/go-netgear-switch-library/webui"
)

const pvidPath = "/portPvidConfiguration.html"

var pvidPages = map[string]struct {
	capture string
	path    string
	seed    func() *State
}{
	"gsm7252ps": {"gsm7252ps_portPvidConfiguration.html", pvidPath, SeedGSM7252PS},
	"gsm7228ps": {"gsm7228ps_portPvidConfiguration.html", pvidPath, SeedGSM7228PS},
	"m4300-24x": {"m4300_pvid.html", "/v1" + pvidPath, SeedM4300_24X},
}

func pvidFixture(t *testing.T, name string) string {
	t.Helper()
	data, err := os.ReadFile("../webui/testdata/http/" + name)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func pvidList(t *testing.T, path, html string) webui.XuiListPage {
	t.Helper()
	page, err := webui.ParseXUIListPage(html, path)
	if err != nil {
		t.Fatal(err)
	}
	return page
}

func TestFastpathPvidPageIsTheCapturedOne(t *testing.T) {
	for key, p := range pvidPages {
		captured := pvidList(t, p.path, pvidFixture(t, p.capture))
		fake := pvidList(t, p.path, RenderFastpathPvids(p.seed(), p.path, ""))
		if fake.Action != captured.Action || !maps.Equal(fake.Hidden, captured.Hidden) || !maps.Equal(fake.Buttons, captured.Buttons) || !maps.Equal(fake.Nav, captured.Nav) {
			t.Errorf("%s: the form is not the captured one:\n%+v\n%+v", key, fake, captured)
		}
		if len(fake.Rows) != len(captured.Rows) {
			t.Fatalf("%s: %d rows, captured %d", key, len(fake.Rows), len(captured.Rows))
		}
		for i, row := range captured.Rows {
			got := fake.Rows[i]
			if got.Prefix != row.Prefix || *got.Checkbox != *row.Checkbox || !slices.Equal(slices.Sorted(maps.Keys(got.Fields)), slices.Sorted(maps.Keys(row.Fields))) {
				t.Errorf("%s row %d: %+v, captured %+v", key, i, got, row)
			}
			for name, want := range row.Fields {
				// The seeds have no forbidden VLANs, and what ports 1 and 2 of the M4300-24X
				// allow is from another day.
				other := strings.HasSuffix(name, "v_1_2_13") || key == "m4300-24x" && i < 2 && strings.HasSuffix(name, "v_1_2_12")
				if got.Fields[name] != want && !other {
					t.Errorf("%s: %s is %q, captured %q", key, name, got.Fields[name], want)
				}
			}
		}
	}
}

// pvidForms are the forms that the captured pages sent in a browser, and the ones that a
// real GSM7252PS took.
func pvidForms(t *testing.T) map[string][]map[string]string {
	t.Helper()
	var browser map[string]json.RawMessage
	if err := json.Unmarshal([]byte(pvidFixture(t, "fastpath_pvid_submitted_forms.json")), &browser); err != nil {
		t.Fatal(err)
	}
	out := map[string][]map[string]string{}
	for key := range pvidPages {
		var page struct {
			Runs map[string]struct {
				Sent []struct{ Fields [][2]string }
			}
		}
		if err := json.Unmarshal(browser[key], &page); err != nil {
			t.Fatal(err)
		}
		for _, sent := range page.Runs["apply"].Sent {
			form := map[string]string{}
			for _, f := range sent.Fields {
				form[f[0]] = f[1]
			}
			out[key] = append(out[key], form)
		}
	}
	var live struct {
		Posts []struct{ Form map[string]string }
	}
	if err := json.Unmarshal([]byte(pvidFixture(t, "gsm7252ps_pvid_apply_replies.json")), &live); err != nil {
		t.Fatal(err)
	}
	if len(live.Posts) != 4 {
		t.Fatalf("%d live forms", len(live.Posts))
	}
	out["live"] = append(out["live"], live.Posts[0].Form, live.Posts[1].Form)
	return out
}

func TestFastpathPvidPageTakesTheRecordedForms(t *testing.T) {
	for key, forms := range pvidForms(t) {
		p, port, model := pvidPages[key], map[string]int{"gsm7252ps": 6, "gsm7228ps": 49, "m4300-24x": 5, "live": 45}[key], key
		if key == "live" {
			p, model = pvidPages["gsm7252ps"], "gsm7252ps"
		}
		st := p.seed()
		st.Vlans[4001], st.Vlans[4007] = &VlanSim{}, &VlanSim{}
		if model == "m4300-24x" {
			// As captured the port is no access port, and the page does not show which of
			// the other two modes it is in. In this one the fake's page has the same cells.
			st.setSwitchportMode(port, snmp.SwitchportModeGeneral)
			for _, vid := range []int{1, 6, 7, 10, 20, 41, 90, 99, 121, 141} {
				st.SwitchportGeneralTagged[port][vid] = true
				delete(st.SwitchportGeneralUntagged[port], vid)
			}
			st.SwitchportGeneralUntagged[port][5] = true
			st.applySwitchportMembership(port)
			forms = pvidIngressOff(forms)
		}
		if key == "live" {
			st.Pvids[port] = 1
		}
		for i, form := range forms {
			if key != "live" {
				st.Pvids[port] = map[string]int{"gsm7252ps": 1, "gsm7228ps": st.Pvids[port], "m4300-24x": 5}[key]
				if i > 0 {
					continue // the same form, sent by the other button
				}
			}
			want := maps.Clone(st.Pvids)
			before := pvidList(t, p.path, RenderFastpathPvids(st, p.path, ""))
			reply := AnswerFastpathPvids(st, p.path, form)
			want[port] = map[bool]int{true: map[int]int{0: 4001, 1: 1}[i], false: 4007}[key == "live"]
			if !maps.Equal(st.Pvids, want) {
				t.Fatalf("%s form %d: port %d has PVID %d, want %d; reply %.80q", key, i, port, st.Pvids[port], want[port], reply)
			}
			if after := pvidList(t, p.path, reply); after.Hidden["err_flag"] != "0" || reflect.DeepEqual(after.Rows, before.Rows) {
				t.Errorf("%s form %d: the reply does not show the change", key, i)
			}
		}
	}
}

// pvidIngressOff has the ingress filtering of the fake's general mode, which is off.
func pvidIngressOff(forms []map[string]string) []map[string]string {
	for _, form := range forms {
		form["1.4.24.v_1_2_6"], form["1.4.24.v_1_2_10"] = "Disable", "Disable"
	}
	return forms
}

func TestFastpathPvidPageIsStrict(t *testing.T) {
	good := pvidForms(t)["live"][0]
	seed := func() *State {
		st := SeedGSM7252PS()
		st.Vlans[4001], st.Pvids[45] = &VlanSim{}, 1
		return st
	}
	for name, edit := range map[string]func(map[string]string){
		"no checkbox":        func(f map[string]string) { delete(f, "1.44.52.gecb297") },
		"no page field":      func(f map[string]string) { delete(f, "v_1_3_1") },
		"no button":          func(f map[string]string) { delete(f, "v_3_1_2") },
		"other button":       func(f map[string]string) { f["v_3_1_1"] = "CANCEL" },
		"reload":             func(f map[string]string) { f["submit_flag"] = "1" },
		"a missing cell":     func(f map[string]string) { delete(f, "1.44.52.v_1_2_8") },
		"a changed cell":     func(f map[string]string) { f["1.44.52.v_1_2_8"] = "1" },
		"a cell of another":  func(f map[string]string) { f["1.43.52.v_1_2_4"] = "1" },
		"other row count":    func(f map[string]string) { f["1.44.51.v_1_2_4"] = "1" },
		"unknown page field": func(f map[string]string) { f["v_9_9_9"] = "1" },
	} {
		st, form := seed(), maps.Clone(good)
		edit(form)
		want := maps.Clone(st.Pvids)
		if reply := AnswerFastpathPvids(st, pvidPath, form); reply != xeNotThisPage || !maps.Equal(st.Pvids, want) {
			t.Errorf("%s: PVID %d, reply %.80q", name, st.Pvids[45], reply)
		}
	}
	// Refused with a message, which is assumed.
	for name, change := range map[string]func(*State, map[string]string){
		"no such VLAN": func(st *State, _ map[string]string) { delete(st.Vlans, 4001) },
		"not a number": func(_ *State, f map[string]string) { f["1.44.52.v_1_2_4"] = "x" },
		"in a LAG":     func(st *State, f map[string]string) { st.Ports[45].InLAG = true; f["1.44.52.v_1_2_9"] = "0" },
	} {
		st, form := seed(), maps.Clone(good)
		change(st, form)
		want := maps.Clone(st.Pvids)
		if msg, refused := webui.ParseFastpathErr(AnswerFastpathPvids(st, pvidPath, form)); !refused || !strings.Contains(msg, "Failed to Set") || !maps.Equal(st.Pvids, want) {
			t.Errorf("%s: %q, PVID %d", name, msg, st.Pvids[45])
		}
	}
}

// The port pages say which ports are in a LAG, as captured.
func TestPortTypeIsTheCapturedOne(t *testing.T) {
	for key, p := range map[string]struct {
		capture, path string
		fake          string
	}{
		"gsm7252ps": {"gsm7252ps_portsConfiguration.html", "/portsConfiguration.html", RenderXEPorts(SeedGSM7252PS(), "")},
		"gsm7228ps": {"gsm7228ps_portsConfiguration.html", "/portsConfiguration.html", RenderS3300Ports(SeedGSM7228PS(), "")},
		"m4300-24x": {"m4300_ports.html", "/v1/portsConfiguration.html", RenderM4300Ports(SeedM4300_24X(), "")},
	} {
		captured, fake := pvidList(t, p.path, pvidFixture(t, p.capture)), pvidList(t, p.path, p.fake)
		for i, row := range captured.Rows {
			want, ok := row.Field("v_1_2_4")
			if got, _ := fake.Rows[i].Field("v_1_2_4"); !ok || got != want {
				t.Errorf("%s row %d: %q, captured %q", key, i, got, want)
			}
		}
	}
}

// Assumed: a port that is not in general mode takes the change and drops it.
func TestFastpathPvidOfAnAccessPortIsDropped(t *testing.T) {
	const path = "/v1" + pvidPath
	st := SeedM4300_24X()
	page := pvidList(t, path, RenderFastpathPvids(st, path, ""))
	row, _ := page.RowFor("v_1_2_1", "1/0/9")
	form, err := webui.XuiRowApplyForm(page, row, map[string]string{"v_1_2_4": "1", "v_1_2_40": "0"}, "v_3_1_2", nil)
	if err != nil {
		t.Fatal(err)
	}
	for mode, want := range map[int]int{snmp.SwitchportModeAccess: 5, snmp.SwitchportModeTrunk: 5, snmp.SwitchportModeGeneral: 1} {
		st := SeedM4300_24X()
		st.SwitchportMode[9] = mode
		for _, name := range []string{"v_1_2_6", "v_1_2_10"} {
			form[row.Prefix+name] = enableDisable(mode != snmp.SwitchportModeGeneral)
		}
		form[row.Prefix+"v_1_2_12"] = fastpathPvidPageOf(st).cell(st, 9, "1_2_12")
		if msg, refused := webui.ParseFastpathErr(AnswerFastpathPvids(st, path, form)); refused || st.Pvids[9] != want {
			t.Errorf("mode %d: PVID %d, want %d; %q", mode, st.Pvids[9], want, msg)
		}
	}
}

// The form of the M4300-16X's page was never captured, so its fake takes none.
func TestOnlyCapturedPvidPagesTakeForms(t *testing.T) {
	for key, want := range map[string]bool{"gsm7252ps": true, "gsm7228ps": true, "m4300-24x": true, "m4300-16x": false, "gs110emx": false} {
		spec := webui.HTTPSpecs[key]
		if got := xuiWriteHTTPPaths(spec)[spec.PvidPath+"/a1"] != ""; got != want {
			t.Errorf("%s: %v, want %v", key, got, want)
		}
	}
}
