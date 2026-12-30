package virtual

// The fake GS110EMX's VLAN pages must answer like the real one. What is
// asserted here was measured on 14 October 2026 on firmware 1.0.2.8, and the
// pages are compared with the captures byte for byte.

import (
	"context"
	"errors"
	"fmt"
	"os"
	"reflect"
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

func emxClients(t *testing.T, st *State) (*webui.Reader, *webui.Writer) {
	t.Helper()
	m, err := model.GetModel("gs110emx")
	if err != nil {
		t.Fatal(err)
	}
	spec, err := webui.HTTPSpec(m)
	if err != nil {
		t.Fatal(err)
	}
	addr, _ := startHTTPFace(t, st, spec, "password")
	client := webui.NewHTTPClient(addr, "password", spec)
	r, err := webui.NewReader(client, m)
	if err != nil {
		t.Fatal(err)
	}
	w, err := webui.NewWriter(client, m)
	if err != nil {
		t.Fatal(err)
	}
	return r, w
}

func TestGS110EMXReadsEveryVLAN(t *testing.T) {
	st := emxState(t)
	r, _ := emxClients(t, st)
	vlans, err := r.GetVLANs(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(vlans) != len(emxVIDs) {
		t.Fatalf("got %d VLANs, want %d", len(vlans), len(emxVIDs))
	}
	for _, v := range vlans {
		sim := st.Vlans[v.VlanID]
		if !reflect.DeepEqual(portSetFromSlice(v.MemberPorts), sim.Member) || !reflect.DeepEqual(portSetFromSlice(v.UntaggedPorts), sim.Untagged) {
			t.Errorf("VLAN %d = %+v, want members %v, untagged %v", v.VlanID, v, sim.Member, sim.Untagged)
		}
	}
}

func TestGS110EMXWritesMembership(t *testing.T) {
	st := emxState(t)
	before := st.Snapshot()
	_, w := emxClients(t, st)
	ctx := context.Background()
	for _, mode := range []model.VlanMode{model.VlanExcluded, model.VlanTagged, model.VlanUntagged} {
		// VLAN 1 is the page a GET shows; VLAN 90 has to be selected.
		for vid, port := range map[int]int{1: 6, 90: 2} {
			if err := w.SetVlanMembership(ctx, vid, port, mode, false); err != nil {
				t.Fatalf("VLAN %d port %d -> %s: %v", vid, port, mode, err)
			}
			if st.Vlans[vid].Member[port] != (mode != model.VlanExcluded) || st.Vlans[vid].Untagged[port] != (mode == model.VlanUntagged) {
				t.Errorf("VLAN %d port %d is not %s on the switch", vid, port, mode)
			}
		}
	}
	for _, vid := range emxVIDs {
		if vid != 1 && vid != 90 && !reflect.DeepEqual(st.Vlans[vid], before.Vlans[vid]) {
			t.Errorf("VLAN %d changed too", vid)
		}
	}
	if !reflect.DeepEqual(st.Pvids, before.Pvids) {
		t.Error("a PVID changed")
	}
}

func TestGS110EMXWritesPVID(t *testing.T) {
	st := emxState(t)
	_, w := emxClients(t, st)
	if err := w.SetPVID(context.Background(), 2, 90, false); err != nil {
		t.Fatal(err)
	}
	if st.Pvids[2] != 90 {
		t.Errorf("port 2 PVID = %d, want 90", st.Pvids[2])
	}
}

func TestGS110EMXWriteRefusals(t *testing.T) {
	st := emxState(t)
	delete(st.Vlans[90].Member, 3)
	before := st.Snapshot()
	_, w := emxClients(t, st)
	ctx := context.Background()
	pvidVLAN := st.Pvids[6]
	for _, tt := range []struct {
		name string
		do   func() error
		want string
		is   error
	}{
		{"exclude from its PVID's VLAN", func() error { return w.SetVlanMembership(ctx, pvidVLAN, 6, model.VlanExcluded, false) },
			"Change its PVID first!", model.ErrHTTP},
		{"membership in no such VLAN", func() error { return w.SetVlanMembership(ctx, 4000, 2, model.VlanTagged, false) },
			"VLAN 4000 does not exist", model.ErrHTTPUnexpectedPage},
		{"membership of no such port", func() error { return w.SetVlanMembership(ctx, 90, 11, model.VlanTagged, false) },
			"not one of this switch's 10 ports", model.ErrConfig},
		{"PVID the port is not in", func() error { return w.SetPVID(ctx, 3, 90, false) },
			"Port 3 is not a member of VLAN 90!", model.ErrHTTP},
		{"PVID of no such VLAN", func() error { return w.SetPVID(ctx, 3, 4000, false) },
			"VLAN 4000 does not exist", model.ErrHTTPUnexpectedPage},
		{"PVID of no such port", func() error { return w.SetPVID(ctx, 11, 1, false) },
			"not one of this switch's ports", model.ErrConfig},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if err := tt.do(); !errors.Is(err, tt.is) || !strings.Contains(err.Error(), tt.want) {
				t.Errorf("error = %v, want %v containing %q", err, tt.is, tt.want)
			}
		})
	}
	if !reflect.DeepEqual(st.Vlans, before.Vlans) || !reflect.DeepEqual(st.Pvids, before.Pvids) {
		t.Error("a refused write changed the switch")
	}
}

// The switch encodes names in its pages: this one was read as
// "Nicole&#39;s Room" on 14 October 2026.
func TestGS110EMXNamesAreDecoded(t *testing.T) {
	const name = `Nicole's "A&B" <Room> &lt;`
	st := emxState(t)
	st.Ports[6].Name = name
	st.Hostname = name
	r, _ := emxClients(t, st)
	ports, err := r.GetPorts(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if got := ports[5].Name; got == nil || *got != name {
		t.Errorf("port 6 name = %v, want %q", got, name)
	}
	host, err := r.GetHostname(context.Background())
	if err != nil || host != name {
		t.Errorf("hostname = %q, %v, want %q", host, err, name)
	}
}
