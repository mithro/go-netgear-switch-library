package virtual

// The fake's VLAN Configuration page must be the S3300's own. See
// web_gsm7228ps_vlan.go for the captures. What it answers is assumed.

import (
	"encoding/json"
	"maps"
	"os"
	"reflect"
	"strconv"
	"strings"
	"testing"

	"github.com/mithro/go-netgear-switch-library/webui"
)

func s3300VlanFixture(t *testing.T, name string) string {
	t.Helper()
	data, err := os.ReadFile("../webui/testdata/http/gsm7228ps_vlan_" + name)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

// s3300Captured is a fake with the 53 VLANs of the captured page.
func s3300Captured(t *testing.T) *State {
	t.Helper()
	st := SeedGSM7228PS()
	st.Vlans = map[int]*VlanSim{}
	for _, row := range mustXUIPage(t, s3300VlanFixture(t, "configuration_live.html")).Rows {
		id, _ := row.Field("v_2_1_1")
		name, _ := row.Field("v_2_1_2")
		vid, err := strconv.Atoi(id)
		if err != nil {
			t.Fatal(err)
		}
		st.createVlan(vid, name)
	}
	if len(st.Vlans) != 53 {
		t.Fatalf("the capture has %d VLANs", len(st.Vlans))
	}
	return st
}

// s3300VlanRuns are the forms that the page sent in a browser, by run.
func s3300VlanRuns(t *testing.T) map[string]map[string]string {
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
	if err := json.Unmarshal([]byte(s3300VlanFixture(t, "submitted_forms.json")), &doc); err != nil {
		t.Fatal(err)
	}
	out := map[string]map[string]string{}
	for run, r := range doc.Runs {
		if len(r.Problems) != 0 || len(r.Sent) != 1 || r.Sent[0].Action != xeVlanPath+"/a1" {
			t.Fatalf("%s: %+v", run, r)
		}
		out[run] = map[string]string{}
		for _, f := range r.Sent[0].Fields {
			out[run][f[0]] = f[1]
		}
	}
	return out
}

func TestS3300VlanPageMatchesTheCapture(t *testing.T) {
	capture := s3300VlanFixture(t, "configuration_live.html")
	page := RenderS3300VlanConfig(s3300Captured(t), xeVlanPath, "")
	got, want := xeRowRE.FindAllString(page, -1), xeRowRE.FindAllString(capture, -1)
	if len(want) != 53 || !reflect.DeepEqual(got, want) {
		t.Errorf("rows differ from the switch's own (%d of them)", len(want))
	}
	parsed := mustXUIPage(t, page)
	if want := mustXUIPage(t, capture); !reflect.DeepEqual(parsed, want) {
		t.Errorf("page parses as\n%+v\nwant\n%+v", parsed, want)
	}
	if !reflect.DeepEqual(parsed.NavDisabled, []string{"v_2_2_1"}) {
		t.Errorf("disabled fields: %v", parsed.NavDisabled)
	}
}

func TestS3300VlanPageTakesWhatTheRealPageSends(t *testing.T) {
	add := func(v map[int]string) { v[4007] = "throwaway" }
	del := func(v map[int]string) { delete(v, 2203) }
	reset := func(v map[int]string) { maps.DeleteFunc(v, func(vid int, _ string) bool { return vid != 1 }) }
	runs := s3300VlanRuns(t)
	changes := map[string]func(map[int]string){
		"add": add, "add_inner_button": add, "add_text_button": add,
		"add_blank_name":          func(v map[int]string) { v[4007] = "VLAN4007" },
		"add_blank_name_short_id": func(v map[int]string) { v[7] = "VLAN0007" },
		"delete":                  del, "delete_inner_button": del, "delete_text_button": del,
		"add_reset_ticked": reset, "delete_reset_ticked": reset,
		"delete_default": nil, // assumed to be refused
		"delete_two":     func(map[int]string) {},
	}
	if len(changes) != len(runs) {
		t.Errorf("%d recorded forms, %d tested", len(runs), len(changes))
	}
	for run, change := range changes {
		st := s3300Captured(t)
		want := xeVlanNames(st)
		answer := AnswerS3300VlanConfig(st, xeVlanPath, runs[run])
		if _, refused := webui.ParseFastpathErr(answer); refused != (change == nil) {
			t.Errorf("%s: refused = %v", run, refused)
		}
		if change != nil {
			change(want)
		}
		if got := xeVlanNames(st); !maps.Equal(got, want) {
			t.Errorf("%s left %v, want %v", run, got, want)
		}
	}
}

// A form that the page's buttons do not send changes nothing.
func TestS3300VlanPageIgnoresOtherForms(t *testing.T) {
	runs := s3300VlanRuns(t)
	check := func(run, field, value, answer string) {
		t.Helper()
		st := s3300Captured(t)
		want := xeVlanNames(st)
		form := maps.Clone(runs[run])
		form[field] = value
		if value == "" {
			delete(form, field)
		}
		if got := AnswerS3300VlanConfig(st, xeVlanPath, form); !strings.Contains(got, answer) {
			t.Errorf("%s with %s=%q: answer has no %q", run, field, value, answer)
		}
		if got := xeVlanNames(st); !maps.Equal(got, want) {
			t.Errorf("%s with %s=%q changed the VLANs", run, field, value)
		}
	}
	for _, run := range []string{"add", "delete"} {
		for field := range runs[run] {
			check(run, field, "", xeNotThisPage)
		}
	}
	for _, c := range [][4]string{
		{"add", "v_g_2_1_6", "Enable", xeNotThisPage},
		{"add", "v_g_2_1_3", "Static", xeNotThisPage},
		{"add", "v_g_2_1_1", "4094", "The valid range is 1 to 4093."},
		{"add", "v_g_2_1_2", "a/b", "Invalid Name string"},
		{"add", "v_g_2_1_1", "121", "Failed to Set"},
		{"delete", "v_2_2_1", "121", xeNotThisPage},
		{"delete", "1.6.53.v_2_1_1", "121", xeNotThisPage},
		{"delete", "1.3.53.gecb238", "on", xeNotThisPage},
		{"delete", "1.6.52.gecb238", "on", xeNotThisPage},
	} {
		check(c[0], c[1], c[2], c[3])
	}
	for _, value := range []string{"Enable", "on", "disable"} {
		st, form := s3300Captured(t), maps.Clone(runs["add"])
		form["v_1_1_1"] = value
		AnswerS3300VlanConfig(st, xeVlanPath, form)
		if len(st.Vlans) != 1 {
			t.Errorf("reset %q left %d VLANs", value, len(st.Vlans))
		}
	}
}
