package virtual

// The fake's VLAN Configuration page must answer like the GSM7252PS did. See
// web_gsm7252ps_vlan.go for the captures.

import (
	"encoding/json"
	"fmt"
	"maps"
	"os"
	"reflect"
	"regexp"
	"strings"
	"testing"

	"github.com/mithro/go-netgear-switch-library/webui"
)

const xeVlanPath = "/vlanConfiguration.html"

var xeRowRE = regexp.MustCompile(`(?s)<TR p=.*?</TR>\s*`)

func xeVlanFixture(t *testing.T, name string) string {
	t.Helper()
	data, err := os.ReadFile("../webui/testdata/http/gsm7252ps_vlan_" + name)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

// xeVlanRuns are the forms that the page sent in a browser, by run.
func xeVlanRuns(t *testing.T) map[string][]map[string]string {
	t.Helper()
	var doc struct {
		Runs map[string]struct {
			Problems []string
			Sent     []struct {
				Action string
				Fields [][2]string
			}
		}
	}
	if err := json.Unmarshal([]byte(xeVlanFixture(t, "submitted_forms.json")), &doc); err != nil {
		t.Fatal(err)
	}
	out := map[string][]map[string]string{}
	for run, r := range doc.Runs {
		if len(r.Problems) != 0 || len(r.Sent) == 0 {
			t.Fatalf("%s: problems %v, %d forms", run, r.Problems, len(r.Sent))
		}
		for _, sent := range r.Sent {
			form := map[string]string{}
			for _, f := range sent.Fields {
				form[f[0]] = f[1]
			}
			out[run] = append(out[run], form)
		}
	}
	return out
}

type xeLiveWrite struct {
	Path        string
	VlansBefore [][2]any `json:"vlans_before"`
	Create      struct {
		Form  map[string]string
		Reply string
	}
	Delete struct{ Form map[string]string }
}

func xeLive(t *testing.T) (xeLiveWrite, *State) {
	t.Helper()
	var live xeLiveWrite
	if err := json.Unmarshal([]byte(xeVlanFixture(t, "live_write.json")), &live); err != nil {
		t.Fatal(err)
	}
	st := SeedGSM7252PS()
	st.Vlans = map[int]*VlanSim{}
	for _, v := range live.VlansBefore {
		st.createVlan(int(v[0].(float64)), v[1].(string))
	}
	return live, st
}

func xeVlanNames(st *State) map[int]string {
	out := map[int]string{}
	for vid, v := range st.Vlans {
		out[vid] = v.Name
	}
	return out
}

func mustXUIPage(t *testing.T, html string) webui.XuiListPage {
	t.Helper()
	page, err := webui.ParseXUIListPage(html, "")
	if err != nil {
		t.Fatal(err)
	}
	return page
}

func TestXEVlanPageMatchesTheCapture(t *testing.T) {
	capture := xeVlanFixture(t, "configuration_live.html")
	page := RenderXEVlanConfig(SeedGSM7252PS(), xeVlanPath, "")
	got, want := xeRowRE.FindAllString(page, -1), xeRowRE.FindAllString(capture, -1)
	if len(want) != 14 || !reflect.DeepEqual(got, want) {
		t.Errorf("rows differ from the switch's own (%d of them):\n%q\nwant\n%q", len(want), got, want)
	}
	if got, want := mustXUIPage(t, page), mustXUIPage(t, capture); !reflect.DeepEqual(got, want) {
		t.Errorf("page parses as\n%+v\nwant\n%+v", got, want)
	}
}

// Every form the real page sent is taken as it is, with the click position or not.
func TestXEVlanPageTakesWhatTheRealPageSends(t *testing.T) {
	runs := xeVlanRuns(t)
	for run, change := range map[string]func(map[int]string){
		"add":                func(v map[int]string) { v[4007] = "throwaway" },
		"add_text_button":    func(v map[int]string) { v[4007] = "throwaway" },
		"add_blank_name":     func(v map[int]string) { v[4007] = "" },
		"delete":             func(v map[int]string) { delete(v, 141) },
		"delete_text_button": func(v map[int]string) { delete(v, 141) },
		"delete_default":     nil, // assumed to be refused
	} {
		if len(runs[run]) == 0 {
			t.Errorf("no form for %s", run)
		}
		for _, form := range runs[run] {
			st := SeedGSM7252PS()
			want := xeVlanNames(st)
			answer := AnswerXEVlanConfig(st, xeVlanPath, form)
			if msg, refused := webui.ParseFastpathErr(answer); refused != (change == nil) {
				t.Errorf("%s: refused = %v (%q)", run, refused, msg)
			}
			if change != nil {
				change(want)
			}
			if got := xeVlanNames(st); !maps.Equal(got, want) {
				t.Errorf("%s left %v, want %v", run, got, want)
			}
		}
	}
}

func TestXEVlanPageAnswersTheLiveRunAsTheSwitchDid(t *testing.T) {
	live, st := xeLive(t)
	before := RenderXEVlanConfig(st, xeVlanPath, "")
	if len(st.Vlans) != 102 || live.Path != xeVlanPath+"/a1" {
		t.Fatalf("the fixture has %d VLANs and path %s", len(st.Vlans), live.Path)
	}

	answer := AnswerXEVlanConfig(st, xeVlanPath, live.Create.Form)
	rows, captured := xeRowRE.FindAllString(answer, -1), xeRowRE.FindAllString(live.Create.Reply, -1)
	// The fixture leaves out the first 101 rows.
	if len(rows) != 103 || !reflect.DeepEqual(rows[101:], captured) {
		t.Errorf("%d rows after the create, the last being %q; want %q", len(rows), rows[max(0, len(rows)-2):], captured)
	}
	whole := strings.Replace(live.Create.Reply, captured[0], strings.Join(rows[:101], "")+captured[0], 1)
	got, want := mustXUIPage(t, answer), mustXUIPage(t, whole)
	if !reflect.DeepEqual(got, want) {
		t.Errorf("the answer parses as %+v, want %+v", got, want)
	}

	// dot1qVlanStaticTable for VLAN 4001, read from the switch.
	vlan := st.Vlans[4001]
	if len(vlan.Member) != 0 || len(vlan.Untagged) != 52+64 || !vlan.Untagged[1] || !vlan.Untagged[52] || !vlan.Untagged[418] || !vlan.Untagged[481] {
		t.Errorf("the new VLAN has members %v and untagged bits %v", vlan.Member, vlan.Untagged)
	}

	if answer := AnswerXEVlanConfig(st, xeVlanPath, live.Delete.Form); answer != before {
		t.Error("the answer to the delete is not the page from before the create")
	}
}

// A form that the page's buttons do not send changes nothing.
func TestXEVlanPageIgnoresOtherForms(t *testing.T) {
	runs := xeVlanRuns(t)
	for _, c := range []struct {
		run, field, value string // no value: without the field
		answer            string
	}{
		{"add", "v_g_2_1_4", "Active", xeNotThisPage},
		{"add", "v_g_2_1_3", "Static", xeNotThisPage},
		{"add", "submit_flag", "1", xeNotThisPage},
		{"add", "v_6_1_4", "ADD", xeNotThisPage},
		{"add", "v_1_1_1", "Disable", xeNotThisPage},
		{"add", "1.0.14.gecb302", "on", xeNotThisPage},
		{"add", "v_6_1_1", "", xeNotThisPage},
		{"add", "v_g_2_1_1", "4094", "Error! Value 4094 is out of range for VLAN ID. The valid range is 1 to 4093."},
		{"add", "v_g_2_1_1", "0", "Error! Value 0 is out of range"},
		{"add", "v_g_2_1_2", "a/b", "Invalid Name string"},
		{"add", "v_g_2_1_2", strings.Repeat("x", 33), "Invalid Name string"},
		{"add", "v_g_2_1_1", "141", "Failed to Set"},
		{"delete", "1.13.14.gecb302", "", xeNotThisPage},
		{"delete", "1.13.14.v_2_1_1", "", xeNotThisPage},
		{"delete", "1.13.14.v_2_1_1", "121", xeNotThisPage},
		{"delete", "v_4_1_1", "", xeNotThisPage},
		{"delete", "1.99.14.gecb302", "on", xeNotThisPage},
		{"delete", "1.1.13.gecb302", "on", xeNotThisPage},
	} {
		st := SeedGSM7252PS()
		want := xeVlanNames(st)
		form := maps.Clone(runs[c.run][0])
		form[c.field] = c.value
		if c.value == "" {
			delete(form, c.field)
		}
		if answer := AnswerXEVlanConfig(st, xeVlanPath, form); !strings.Contains(answer, c.answer) {
			t.Errorf("%s with %s=%q: answer has no %q", c.run, c.field, c.value, c.answer)
		}
		if got := xeVlanNames(st); !maps.Equal(got, want) {
			t.Errorf("%s with %s=%q left %v", c.run, c.field, c.value, got)
		}
	}

	st := SeedGSM7252PS()
	form := maps.Clone(runs["add"][0])
	maps.DeleteFunc(form, func(k, _ string) bool { return k == "v_6_1_1" })
	form["v_6_1_2"] = "DELETE"
	for _, name := range []string{"v_g_2_1_1", "v_g_2_1_2", "v_g_2_1_4"} {
		delete(form, name)
	}
	if answer := AnswerXEVlanConfig(st, xeVlanPath, form); answer != xeNotThisPage {
		t.Error("a delete of no row was answered with a page")
	}
}

// The page's reset erases every VLAN, so a writer that sends it is found out.
func TestXEVlanPageReset(t *testing.T) {
	st := SeedGSM7252PS()
	form := maps.Clone(xeVlanRuns(t)["add"][0])
	form["v_1_1_1"] = "Enable"
	AnswerXEVlanConfig(st, xeVlanPath, form)
	if len(st.Vlans) != 1 || st.Vlans[1] == nil {
		t.Errorf("VLANs after a reset: %v", xeVlanNames(st))
	}
}

// dot1qVlanStaticTable for the VLAN of the live run, as the switch gave it.
func TestXEVlanFromThePageOverSNMP(t *testing.T) {
	live, st := xeLive(t)
	AnswerXEVlanConfig(st, xeVlanPath, live.Create.Form)
	oids := st.OIDMap()
	const table = "1.3.6.1.2.1.17.7.1.4.3.1."
	for column, want := range map[string]string{
		"2": strings.Repeat("00", 79),
		"4": strings.Repeat("FF", 6) + "F0" + strings.Repeat("00", 45) + "7F" + strings.Repeat("FF", 7) + "80" + strings.Repeat("00", 18),
	} {
		if got := fmt.Sprintf("%X", oids[table+column+".4001"].Value); got != want {
			t.Errorf("column %s is %s, want %s", column, got, want)
		}
	}
}
