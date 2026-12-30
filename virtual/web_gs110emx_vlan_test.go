package virtual

// The fake's VLAN Configuration page for the GS110EMX. The page is compared with the
// capture, and it is fed what the captured page sent when its buttons were pressed in
// a browser. How a real switch answers is not known.

import (
	"encoding/json"
	"maps"
	"os"
	"slices"
	"testing"

	"github.com/mithro/go-netgear-switch-library/webui"
)

// emxVlanSent returns the form of each run that sent one.
func emxVlanSent(t *testing.T) map[string]map[string]string {
	t.Helper()
	data, err := os.ReadFile("../webui/testdata/http/gs110emx_vlan_submitted_forms.json")
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Runs map[string]struct {
			Sent     []struct{ Fields [][2]string }
			Problems []string
		}
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		t.Fatal(err)
	}
	out := map[string]map[string]string{}
	for name, run := range doc.Runs {
		if len(run.Problems) != 0 || len(run.Sent) > 1 || (len(run.Sent) == 0) != (name == "delete_not_confirmed") {
			t.Fatalf("run %s: %+v", name, run)
		}
		if len(run.Sent) == 0 {
			continue
		}
		out[name] = map[string]string{}
		for _, f := range run.Sent[0].Fields {
			out[name][f[0]] = f[1]
		}
	}
	return out
}

func TestEMXVlanConfigPageMatchesTheCapture(t *testing.T) {
	want, err := os.ReadFile("../webui/testdata/http/gs110emx_cf8021q.html")
	if err != nil {
		t.Fatal(err)
	}
	st := SeedGS110EMX()
	st.Vlans = map[int]*VlanSim{}
	for _, vid := range emxVIDs {
		st.Vlans[vid] = &VlanSim{Member: map[int]bool{}, Untagged: map[int]bool{}}
		for port := 1; port <= 10; port++ {
			st.Vlans[vid].Member[port] = true
		}
	}
	if got := RenderGS110EMXCf8021q(st, "GAMBITTOKEN", ""); got != string(want) {
		t.Errorf("the page differs from the capture:\n%s", got)
	}
}

func TestEMXVlanConfigTakesWhatThePageSends(t *testing.T) {
	sent := emxVlanSent(t)
	for run, want := range map[string]struct {
		vlans []int
		msg   string
	}{
		"add":            {vlans: append(slices.Clone(emxVIDs), 4007)},
		"delete":         {vlans: emxVIDs[:11]},
		"delete_two":     {vlans: emxVIDs[:10]},
		"delete_default": {vlans: emxVIDs, msg: "VLAN 1 can not be removed."},
		"turn_off":       {vlans: []int{1}},
	} {
		st := emxState(t)
		reply := HandleGS110EMXCf8021q(st, "GAMBITTOKEN", sent[run])
		if got := sortedIntKeys(st.Vlans); !slices.Equal(got, want.vlans) || webui.ParseGS110EMXErrMsg(reply) != want.msg {
			t.Errorf("%s: VLANs %v, message %q", run, got, webui.ParseGS110EMXErrMsg(reply))
		}
		if st.Dot1qVLANsOff != (run == "turn_off") {
			t.Errorf("%s: off is %v", run, st.Dot1qVLANsOff)
		}
	}
	// Turning them on erases too, and so does the form that adds a VLAN.
	for _, run := range []string{"turn_on", "add"} {
		st := emxState(t)
		st.Dot1qVLANsOff = true
		HandleGS110EMXCf8021q(st, "GAMBITTOKEN", sent[run])
		if st.Dot1qVLANsOff || len(st.Vlans) != 1 || st.Pvids[6] != 1 || len(st.Vlans[1].Untagged) != 10 {
			t.Errorf("%s on a switch with them off: off %v, VLANs %v", run, st.Dot1qVLANsOff, sortedIntKeys(st.Vlans))
		}
	}
}

func TestEMXVlanConfigIgnoresOtherForms(t *testing.T) {
	sent := emxVlanSent(t)
	for _, run := range []string{"add", "delete"} {
		for _, change := range []map[string]string{ // "-" leaves the field out
			{"status": "-"}, {"status": "on"}, {"selectedVLANs": "-"}, {"ADD_VLANID": "-"}, {"Gambit": "-"},
			{"ACTION": "Remove"}, {"ACTION": ""}, {"checkALL": "checkALL"}, {"ADD_VLANID": "x", "selectedVLANs": "x"},
		} {
			form := maps.Clone(sent[run])
			maps.Copy(form, change)
			maps.DeleteFunc(form, func(_, v string) bool { return v == "-" })
			st := emxState(t)
			if reply := HandleGS110EMXCf8021q(st, "GAMBITTOKEN", form); reply != "" || !slices.Equal(sortedIntKeys(st.Vlans), emxVIDs) {
				t.Errorf("%s with %v: VLANs %v, reply %.60q", run, change, sortedIntKeys(st.Vlans), reply)
			}
		}
	}
}

func TestEMXVlanConfigRefusals(t *testing.T) {
	sent := emxVlanSent(t)
	for _, c := range []struct{ run, field, value, want string }{
		{"add", "ADD_VLANID", "4095", "VLAN 4095 is out of range."},
		{"add", "ADD_VLANID", "121", "VLAN 121 already exists."},
		{"delete", "selectedVLANs", "4007;", "VLAN 4007 does not exist."},
		{"delete", "selectedVLANs", "121;4;", "You can not remove VLAN 4. Change the PVID of port 6 first!"},
	} {
		form := maps.Clone(sent[c.run])
		form[c.field] = c.value
		st := emxState(t)
		if got := webui.ParseGS110EMXErrMsg(HandleGS110EMXCf8021q(st, "GAMBITTOKEN", form)); got != c.want || !slices.Equal(sortedIntKeys(st.Vlans), emxVIDs) {
			t.Errorf("%s %s=%s: %q, VLANs %v", c.run, c.field, c.value, got, sortedIntKeys(st.Vlans))
		}
	}
}
