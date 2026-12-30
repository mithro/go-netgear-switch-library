package virtual

// The fake GS110EMX's VLAN pages must answer like the real one. What is
// asserted here was measured on 14 October 2026 on firmware 1.0.2.8, and the
// pages are compared with the captures byte for byte.

import (
	"fmt"
	"os"
	"reflect"
	"regexp"
	"strings"
	"testing"

	"github.com/mithro/go-netgear-switch-library/model"
	"github.com/mithro/go-netgear-switch-library/webui"
)

var emxVIDs = []int{1, 4, 5, 6, 7, 10, 20, 21, 41, 90, 99, 121}

func emxCapture(t *testing.T, name string) string {
	t.Helper()
	data, err := os.ReadFile("../webui/testdata/http/gs110emx_fw1028_" + name + ".html")
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

// emxState is a switch holding exactly what the captures show.
func emxState(t *testing.T) *State {
	t.Helper()
	st := SeedGS110EMX()
	st.Vlans = map[int]*VlanSim{}
	for _, vid := range emxVIDs {
		modes, err := webui.ParseMembership(emxCapture(t, fmt.Sprintf("vlanmembership_vlan%d", vid)), 10)
		if err != nil {
			t.Fatal(err)
		}
		vlan := &VlanSim{Member: map[int]bool{}, Untagged: map[int]bool{}}
		for port, mode := range modes {
			if mode != model.VlanExcluded {
				vlan.Member[port] = true
			}
			if mode == model.VlanUntagged {
				vlan.Untagged[port] = true
			}
		}
		st.Vlans[vid] = vlan
	}
	pvids, err := webui.ParseGS110EMXPVIDs(emxCapture(t, "pvid"))
	if err != nil {
		t.Fatal(err)
	}
	st.Pvids = map[int]int{}
	for _, p := range pvids {
		st.Pvids[p.Port] = p.Vlan
	}
	return st
}

func emxCodes(t *testing.T, page string) string {
	t.Helper()
	_, rest, ok := strings.Cut(page, `id="hiddenMem" value="`)
	if !ok {
		t.Fatalf("page has no hiddenMem (%d bytes)", len(page))
	}
	return rest[:10]
}

func TestGS110EMXPagesMatchCaptures(t *testing.T) {
	st := emxState(t)
	const token = "GAMBITTOKEN"
	for _, vid := range emxVIDs {
		want := emxCapture(t, fmt.Sprintf("vlanmembership_vlan%d", vid))
		form := map[string]string{"VLAN_ID": fmt.Sprint(vid), "vlanIdSel": "1"}
		if vid == 1 {
			form = nil // what a GET shows
		}
		if got := HandleGS110EMXVlanMembership(st, token, form); got != want {
			t.Errorf("VLAN %d page differs from the capture", vid)
		}
	}
	if got := RenderGS110EMXPvid(st, token, ""); got != emxCapture(t, "pvid") {
		t.Error("PVID page differs from the capture")
	}
}

func TestGS110EMXMembershipRequestRule(t *testing.T) {
	st := emxState(t)
	before := st.Snapshot()
	for _, form := range []map[string]string{
		{"VLAN_ID": "4", "vlanIdSel": "4"}, // an apply with nothing to apply
		{"VLAN_ID": "4", "vlanIdSel": "0"},
		{"VLAN_ID": "4", "vlanIdSel": ""},
		{"VLAN_ID": "4"},
	} {
		if got := HandleGS110EMXVlanMembership(st, "", form); got != "" {
			t.Errorf("%v answered %d bytes, want none", form, len(got))
		}
	}
	// A dropdown change carries the shown VLAN's hiddenMem, which is ignored.
	page := HandleGS110EMXVlanMembership(st, "", map[string]string{"VLAN_ID": "90", "vlanIdSel": "1", "hiddenMem": "1111121122"})
	if got := emxCodes(t, page); got != "2222222222" {
		t.Errorf("VLAN 90 codes = %s, want 2222222222", got)
	}
	// A VLAN the switch lacks renders as all excluded.
	page = HandleGS110EMXVlanMembership(st, "", map[string]string{"VLAN_ID": "4094", "vlanIdSel": "1"})
	if got := emxCodes(t, page); got != "3333333333" {
		t.Errorf("VLAN 4094 codes = %s, want 3333333333", got)
	}
	if !reflect.DeepEqual(st.Vlans, before.Vlans) {
		t.Error("a select changed a VLAN")
	}
}

func TestGS110EMXSessionPagesMatchCaptures(t *testing.T) {
	if got := RenderGS110EMXSessionLost(); got != emxCapture(t, "session_lost") {
		t.Error("session-lost page differs from the capture")
	}
	want := emxCapture(t, "login_sessions_full")
	rand := regexp.MustCompile(`id='rand' value="(\d+)"`).FindStringSubmatch(want)
	if rand == nil {
		t.Fatal("the capture has no rand")
	}
	if got := RenderGS110EMXLogin(rand[1], GS110EMXSessionsFull); got != want {
		t.Error("sessions-full page differs from the capture")
	}
}

func TestGS110EMXMembershipApply(t *testing.T) {
	st := emxState(t)
	apply := func(vid, hidden string) string {
		return HandleGS110EMXVlanMembership(st, "", map[string]string{"VLAN_ID": vid, "vlanIdSel": vid, "hiddenMem": hidden})
	}
	if got := emxCodes(t, apply("90", "2312222222")); got != "2312222222" {
		t.Errorf("codes = %s after an apply", got)
	}
	if v := st.Vlans[90]; v.Member[2] || !v.Member[3] || !v.Untagged[3] || v.Untagged[1] {
		t.Errorf("VLAN 90 = %+v", v)
	}
	before := st.Snapshot()
	page := apply("4", "2222232222") // port 6's PVID is 4
	if !strings.Contains(page, "You can not remove port 6 from this VLAN. Change its PVID first!") || emxCodes(t, page) != "2222212222" {
		t.Error("excluding a port from its PVID's VLAN was not refused")
	}
	for _, bad := range [][2]string{{"4000", "3333333333"}, {"90", "222"}, {"90", "222222222x"}} {
		if got := apply(bad[0], bad[1]); got != "" {
			t.Errorf("apply %v answered %d bytes, want none", bad, len(got))
		}
	}
	if !reflect.DeepEqual(st.Vlans, before.Vlans) {
		t.Error("a refused apply changed a VLAN")
	}
}

func TestGS110EMXPvidApply(t *testing.T) {
	st := emxState(t)
	delete(st.Vlans[90].Member, 3)
	apply := func(port, vid string) string {
		return ApplyGS110EMXPvid(st, "", map[string]string{"PORT_NO": port, "PORT_PVID": vid})
	}
	// The page takes the port list with or without its trailing semicolon.
	for port, no := range map[int]string{2: "2;", 4: "4"} {
		if got := webui.ParseGS110EMXErrMsg(apply(no, "90")); got != "" || st.Pvids[port] != 90 {
			t.Errorf("PORT_NO=%s: PVID %d, message %q", no, st.Pvids[port], got)
		}
	}
	before := st.Snapshot()
	for _, tt := range [][3]string{
		{"3;", "90", "Port 3 is not a member of VLAN 90!"},
		{"2;", "4094", "VLAN 4094 does not exist."},
		{"", "90", ""},
		{"2;", "", ""},
	} {
		if got := webui.ParseGS110EMXErrMsg(apply(tt[0], tt[1])); got != tt[2] {
			t.Errorf("PORT_NO=%s PORT_PVID=%s: message %q, want %q", tt[0], tt[1], got, tt[2])
		}
	}
	if !reflect.DeepEqual(st.Pvids, before.Pvids) {
		t.Error("a refused apply changed a PVID")
	}
}
