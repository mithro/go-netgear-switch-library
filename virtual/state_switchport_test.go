package virtual

import (
	"context"
	"fmt"
	"maps"
	"slices"
	"testing"

	"github.com/mithro/go-netgear-switch-library/snmp"
)

func cliRun(t *testing.T, face *CliFace, commands ...string) {
	t.Helper()
	for _, c := range commands {
		if out, err := face.Run(context.Background(), c); err != nil || out != "" {
			t.Fatalf("%q = %q, %v; want it accepted", c, out, err)
		}
	}
}

// A mode set over the CLI is the one SNMP reads, and the reverse.
func TestSwitchportModeIsOneSettingForSNMPAndCLI(t *testing.T) {
	st := SeedM4300_24X()
	face, _ := newTestCliFace(t, "m4300-24x", st)
	const port, vid = 3, 90
	column, _ := oidToInts(snmp.FastpathSwitchportMode + ".3")
	view := NewMibView(st)

	cliRun(t, face, "configure", "interface 1/0/3", "switchport mode general", "end")
	if got, _ := view.Get(column); got.Value != "3" {
		t.Errorf("SNMP reads mode %q after the CLI set general, want 3", got.Value)
	}

	cliRun(t, face, "configure", "interface 1/0/3", "vlan participation include 90", "end")
	if !st.Vlans[vid].Member[port] {
		t.Fatal("general mode ignored vlan participation")
	}
	// An SNMP write to the port works the membership out again.
	view.ApplyWrite(snmp.FastpathSwitchportMode+".3", snmp.SwitchportModeGeneral)
	if !st.Vlans[vid].Member[port] {
		t.Error("an SNMP write undid the membership set over the CLI")
	}

	view.ApplyWrite(snmp.FastpathSwitchportMode+".3", snmp.SwitchportModeAccess)
	cliRun(t, face, "configure", "interface 1/0/3", "vlan participation include 90", "end")
	if st.Vlans[vid].Member[port] {
		t.Error("the CLI changed the VLANs of a port that SNMP put into access mode")
	}
}

// VLAN 1 of the GSM7252PS has ports 50 and 51 configured but not taking part.
// Changing another port leaves that alone, and taking 50 out does so everywhere.
func TestConfiguredOnlyPortsOverSNMPAndCLI(t *testing.T) {
	configured := func(st *State) []int { return sortedIntKeys(st.Vlans[1].ConfiguredOnly) }
	for _, tt := range []struct {
		name   string
		remove func(t *testing.T, st *State, port int)
	}{
		{"snmp", func(_ *testing.T, st *State, port int) {
			ports := st.Vlans[1].Configured()
			delete(ports, port)
			raw := snmp.EncodePortBitmap(sortedIntKeys(ports), 128)
			st.ApplyWrite(snmp.Dot1qVlanStaticEgress+".1", raw)
		}},
		{"cli", func(t *testing.T, st *State, port int) {
			face, _ := newTestCliFace(t, "gsm7252ps", st)
			cliRun(t, face, "configure", "interface "+st.Ports[port].Name, "vlan participation exclude 1", "end")
		}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			st := SeedGSM7252PS()
			tt.remove(t, st, 6)
			if got := configured(st); st.Vlans[1].Member[6] || !slices.Equal(got, []int{50, 51}) {
				t.Errorf("after removing port 6: member %v, configured only %v; want false and 50, 51", st.Vlans[1].Member[6], got)
			}
			tt.remove(t, st, 50)
			if got := configured(st); st.Vlans[1].Configured()[50] || !slices.Equal(got, []int{51}) {
				t.Errorf("after removing port 50: configured only %v, want 51", got)
			}
		})
	}
}

func TestDeleteVlanLeavesNothingPointingAtIt(t *testing.T) {
	for key, seed := range map[string]func() *State{"gsm7252ps": SeedGSM7252PS, "m4300-24x": SeedM4300_24X} {
		st := seed()
		const vid = 5
		if !slices.Contains(pvidValues(st), vid) {
			t.Fatalf("%s: no port has PVID %d", key, vid)
		}
		st.ApplyWrite(snmp.Dot1qVlanStaticRowStatus+".5", snmp.RowStatusDestroy)
		if _, exists := st.Vlans[vid]; exists || slices.Contains(pvidValues(st), vid) {
			t.Errorf("%s: VLAN %d is still there or still a PVID", key, vid)
		}
		if key == "m4300-24x" && (st.SwitchportAccessVlan[3] != 1 || !st.Vlans[1].Untagged[3]) {
			t.Errorf("%s: port 3 did not fall back to VLAN 1", key)
		}
	}
}

// Creating and deleting a VLAN leaves everything else as it was: also a PVID
// that is not the port's access or native VLAN, and the ports that are no
// physical ports.
func TestCreateAndDeleteVlanLeavesTheRestAlone(t *testing.T) {
	for _, key := range []string{"m4300-16x", "m4300-24x"} {
		st := savedState(key)
		st.ApplyWrite(snmp.Dot1qPvid+".16", 7)
		st.saveNow()
		pvids := maps.Clone(st.Pvids)
		st.ApplyWrite(snmp.Dot1qVlanStaticRowStatus+".3777", snmp.RowStatusCreateAndGo)
		if !st.Unsaved() {
			t.Errorf("%s: the new VLAN left nothing unsaved", key)
		}
		st.ApplyWrite(snmp.Dot1qVlanStaticRowStatus+".3777", snmp.RowStatusDestroy)
		if !maps.Equal(st.Pvids, pvids) {
			t.Errorf("%s: PVIDs changed from %v to %v", key, pvids, st.Pvids)
		}
		if st.Unsaved() {
			t.Errorf("%s: something is unsaved with the VLAN gone again", key)
		}
	}
}

// Every protocol that creates a VLAN on an M4300 puts the trunks that allow it
// in, and no other port.
func TestNewVlanHasTheTrunksThatAllowIt(t *testing.T) {
	for name, create := range map[string]func(t *testing.T, st *State, vid int){
		"snmp row": func(_ *testing.T, st *State, vid int) {
			st.ApplyWrite(colOID(snmp.Dot1qVlanStaticRowStatus, vid), snmp.RowStatusCreateAndGo)
		},
		"snmp name": func(_ *testing.T, st *State, vid int) {
			st.ApplyWrite(colOID(snmp.Dot1qVlanStaticName, vid), "new")
		},
		"cli": func(t *testing.T, st *State, vid int) {
			face, _ := newTestCliFace(t, "m4300-24x", st)
			cliRun(t, face, "vlan database", fmt.Sprintf("vlan %d", vid), "exit")
		},
	} {
		st := SeedM4300_24X()
		create(t, st, 3777)
		create(t, st, 3990) // ports 1 and 2 do not allow it
		for vid, want := range map[int][]int{3777: {1, 2}, 3990: {}} {
			if v := st.Vlans[vid]; !slices.Equal(sliceFromPortSet(v.Member), want) || len(sliceFromPortSet(v.Untagged)) != 0 {
				t.Errorf("%s: VLAN %d has members %v, untagged %v; want %v, all tagged", name, vid, v.Member, v.Untagged, want)
			}
		}
	}
}

// A membership write leaves a PVID alone that was set by itself.
func TestMembershipWriteKeepsThePVID(t *testing.T) {
	st := SeedM4300_24X()
	const port = 1 // a trunk with native VLAN 1
	st.ApplyWrite(snmp.Dot1qPvid+".1", 7)
	st.ApplyWrite(snmp.FastpathSwitchportAllowedVlans+".1", vlanBitmapBytes(map[int]bool{5: true}))
	if st.Pvids[port] != 7 || !st.Vlans[5].Member[port] || st.Vlans[6].Member[port] {
		t.Errorf("PVID %d, in VLAN 5 %v, in VLAN 6 %v; want 7, true, false", st.Pvids[port], st.Vlans[5].Member[port], st.Vlans[6].Member[port])
	}
}

// Assumed, not measured: only access mode was tried on a real switch.
func TestCLIIgnoresVlanCommandsOnATrunkPort(t *testing.T) {
	st := savedState("m4300-24x")
	face, _ := newTestCliFace(t, "m4300-24x", st)
	const port = 5 // a trunk that carries VLAN 5 untagged and not VLAN 4
	if st.switchportMode(port) != snmp.SwitchportModeTrunk || st.Vlans[4].Member[port] {
		t.Fatal("port 5 is no longer such a trunk")
	}
	for _, c := range []string{"vlan participation include 4", "vlan participation exclude 5", "vlan tagging 5", "vlan pvid 4"} {
		cliRun(t, face, "configure", "interface 1/0/5", c, "end")
		if st.Unsaved() {
			t.Fatalf("%q changed a trunk port", c)
		}
	}
}

func pvidValues(st *State) []int {
	var out []int
	for _, v := range st.Pvids {
		out = append(out, v)
	}
	return out
}

// The measured modes and the measured membership agree, so working a port's
// membership out again, for whatever reason, changes nothing.
func TestSwitchportSeedsAreSettled(t *testing.T) {
	for key, seed := range map[string]func() *State{"m4300-16x": SeedM4300_16X, "m4300-24x": SeedM4300_24X} {
		st, want := seed(), seed()
		for port := range st.SwitchportMode {
			st.setSwitchportMode(port, st.switchportMode(port))
		}
		if !maps.Equal(st.Pvids, want.Pvids) {
			t.Errorf("%s: PVIDs changed from %v to %v", key, want.Pvids, st.Pvids)
		}
		for vid, v := range want.Vlans {
			for port := range want.Ports {
				got := st.Vlans[vid]
				if got.Member[port] != v.Member[port] || got.Member[port] && got.Untagged[port] != v.Untagged[port] {
					t.Errorf("%s VLAN %d port %d: membership changed", key, vid, port)
				}
			}
		}
	}
}
