package netgearswitch_test

import (
	"context"
	"errors"
	"reflect"
	"strings"
	"testing"

	netgearswitch "github.com/mithro/go-netgear-switch-library"
	"github.com/mithro/go-netgear-switch-library/model"
	"github.com/mithro/go-netgear-switch-library/snmp"
	"github.com/mithro/go-netgear-switch-library/virtual"
)

// trunkGuardCase is a fake whose port `trunk` carries VLAN 5 tagged. The mode of
// the S3300's uplink was not read, and its seed has it in general mode.
type trunkGuardCase struct {
	model string
	trunk int
	open  func(*testing.T, *virtual.VirtualSwitch, *model.SwitchModel) *netgearswitch.Switch
}

var trunkGuardCases = map[string]trunkGuardCase{
	"m4300-24x/ssh":    {"m4300-24x", 1, cliFacadeOverSSH},
	"m4300-24x/telnet": {"m4300-24x", 1, cliFacadeOverTelnet},
	"m4300-16x/ssh":    {"m4300-16x", 9, cliFacadeOverSSH},
	"m4300-16x/telnet": {"m4300-16x", 9, cliFacadeOverTelnet},
	"gsm7228ps/telnet": {"gsm7228ps", 49, cliFacadeOverTelnet},
}

func (c trunkGuardCase) start(t *testing.T) (*virtual.VirtualSwitch, *netgearswitch.Switch) {
	t.Helper()
	vsw := startCLICapstoneVSW(t, c.model)
	return vsw, c.open(t, vsw, mustCapstoneModel(t, c.model))
}

// portVlans is what a port's VLAN writes can change: its mode, PVID and VLANs.
type portVlans struct {
	mode, pvid       int
	tagged, untagged map[int]bool
}

func portVlansOf(vsw *virtual.VirtualSwitch, port int) portVlans {
	vsw.State.LockState()
	defer vsw.State.UnlockState()
	got := portVlans{vsw.State.SwitchportMode[port], vsw.State.Pvids[port], map[int]bool{}, map[int]bool{}}
	for vid, vlan := range vsw.State.Vlans {
		switch {
		case vlan.Member[port] && vlan.Untagged[port]:
			got.untagged[vid] = true
		case vlan.Member[port]:
			got.tagged[vid] = true
		}
	}
	return got
}

var portVlanWrites = map[string]func(context.Context, *netgearswitch.Switch, int, netgearswitch.Write) error{
	"SetPVID": func(ctx context.Context, sw *netgearswitch.Switch, port int, o netgearswitch.Write) error {
		return sw.SetPVID(ctx, port, 5, o)
	},
	"SetVlanMembership": func(ctx context.Context, sw *netgearswitch.Switch, port int, o netgearswitch.Write) error {
		return sw.SetVlanMembership(ctx, 5, port, netgearswitch.VlanUntagged, o)
	},
}

func TestTrunkPortNeedsForceOverTheCommandLine(t *testing.T) {
	for name, c := range trunkGuardCases {
		for op, write := range portVlanWrites {
			t.Run(name+"/"+op, func(t *testing.T) {
				ctx := context.Background()
				vsw, sw := c.start(t)
				before := portVlansOf(vsw, c.trunk)

				err := write(ctx, sw, c.trunk, netgearswitch.Write{})
				if !errors.Is(err, netgearswitch.ErrProtectedPort) {
					t.Fatalf("without Force: error = %v, want ErrProtectedPort", err)
				}
				for _, want := range []string{"a trunk", "switchport mode general", "other VLANs", "force=true"} {
					if !strings.Contains(err.Error(), want) {
						t.Errorf("error %q does not say %q", err, want)
					}
				}
				if after := portVlansOf(vsw, c.trunk); !reflect.DeepEqual(after, before) {
					t.Errorf("the refused write changed %+v to %+v", before, after)
				}

				if err := write(ctx, sw, c.trunk, netgearswitch.Write{Force: true}); err != nil {
					t.Fatalf("with Force: %v", err)
				}
				after := portVlansOf(vsw, c.trunk)
				if after.mode != snmp.SwitchportModeGeneral {
					t.Errorf("with Force the mode is %d, want general", after.mode)
				}
				if c.model == "m4300-24x" && (after.tagged[90] || !before.tagged[90]) {
					t.Errorf("the forced write should cost the port VLAN 90: %+v, then %+v", before, after)
				}
			})
		}
	}
}

func TestAccessAndGeneralPortsNeedNoForce(t *testing.T) {
	for name, tc := range map[string]struct {
		trunkGuardCase
		port int
	}{
		"access":  {trunkGuardCases["m4300-24x/ssh"], 3},
		"general": {trunkGuardCases["m4300-16x/ssh"], 1},
	} {
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			vsw, sw := tc.start(t)
			// Tagged in a VLAN, a general port must still not pass for a trunk.
			if err := sw.SetVlanMembership(ctx, 5, tc.port, netgearswitch.VlanTagged, netgearswitch.Write{}); err != nil {
				t.Fatal(err)
			}
			if err := sw.SetPVID(ctx, tc.port, 5, netgearswitch.Write{}); err != nil {
				t.Fatal(err)
			}
			if got := portVlansOf(vsw, tc.port); !got.tagged[5] || got.pvid != 5 {
				t.Errorf("port %d is %+v, want VLAN 5 tagged and as PVID", tc.port, got)
			}
		})
	}
}

// On the S3300 a port may be a trunk as soon as it is tagged in a VLAN.
func TestS3300PortNeedsForceOnceItIsTagged(t *testing.T) {
	ctx := context.Background()
	_, sw := trunkGuardCases["gsm7228ps/telnet"].start(t)
	if err := sw.SetPVID(ctx, 3, 5, netgearswitch.Write{}); err != nil {
		t.Fatal(err)
	}
	if err := sw.SetVlanMembership(ctx, 5, 3, netgearswitch.VlanTagged, netgearswitch.Write{}); err != nil {
		t.Fatal(err)
	}
	if err := sw.SetPVID(ctx, 3, 21, netgearswitch.Write{}); !errors.Is(err, netgearswitch.ErrProtectedPort) {
		t.Errorf("error = %v, want ErrProtectedPort", err)
	}
}

// SNMP keeps a trunk in its other VLANs, so it is not refused.
func TestTrunkPortNeedsNoForceOverSNMP(t *testing.T) {
	vsw := startCLICapstoneVSW(t, "m4300-24x")
	sw := writableFacadeFor(t, vsw, "m4300-24x")
	before := portVlansOf(vsw, 1)
	if err := sw.SetVlanMembership(context.Background(), 5, 1, netgearswitch.VlanExcluded, netgearswitch.Write{}); err != nil {
		t.Fatal(err)
	}
	delete(before.tagged, 5)
	if after := portVlansOf(vsw, 1); !reflect.DeepEqual(after, before) {
		t.Errorf("port 1 is %+v, want %+v", after, before)
	}
}

// Over SNMP, NSDP and the web page of the GSM7252PS, exactly the ports that are tagged in a
// VLAN need Force for another PVID, on every port of every fake that has VLANs.
func TestPVIDOfATaggedPortNeedsForce(t *testing.T) {
	refused := map[string]int{}
	for _, m := range model.Models() {
		for _, b := range m.Backends {
			if b != model.BackendSNMP && b != model.BackendNSDP && (b != model.BackendHTTP || m.Key != "gsm7252ps") {
				continue
			}
			name := m.Key + "/" + string(b)
			t.Run(name, func(t *testing.T) {
				ctx := context.Background()
				vsw := startVirtualSwitch(t, m.Key)
				sw := newOSClients(t, vsw, m)[b]
				for port := 1; port <= m.PortCount; port++ {
					before := portVlansOf(vsw, port)
					tagged, vlan := len(before.tagged) > 0, 0
					vsw.State.LockState()
					for vid, sim := range vsw.State.Vlans {
						if vid != before.pvid {
							vlan = max(vlan, vid)
						}
						tagged = tagged || sim.ConfiguredOnly[port] && !sim.Untagged[port] // in a LAG
					}
					vsw.State.UnlockState()
					if before.pvid == 0 || vlan == 0 || b == model.BackendHTTP && (port == 50 || port == 51) {
						continue // no PVID, no other VLAN, or in a LAG, which is always refused there
					}
					err := sw.SetPVID(ctx, port, vlan, netgearswitch.Write{})
					after := portVlansOf(vsw, port)
					if !tagged {
						if err != nil || after.pvid != vlan {
							t.Errorf("port %d, %+v: %v, PVID %d", port, before, err, after.pvid)
						}
						continue
					}
					refused[name]++
					if !errors.Is(err, netgearswitch.ErrProtectedPort) || !strings.Contains(err.Error(), "may be a trunk") || !reflect.DeepEqual(after, before) {
						t.Errorf("port %d, %+v: %v, now %+v", port, before, err, after)
					}
					if refused[name] > 1 {
						continue
					}
					if err := sw.SetPVID(ctx, port, before.pvid, netgearswitch.Write{}); err != nil {
						t.Errorf("port %d, with the PVID it has: %v", port, err)
					}
					if err := sw.SetPVID(ctx, port, vlan, netgearswitch.Write{Force: true}); err != nil || portVlansOf(vsw, port).pvid != vlan {
						t.Errorf("port %d with Force: %v", port, err)
					}
				}
			})
		}
	}
	// The numbers in docs/cross-language-divergences.md, less two ports in a LAG over http.
	want := map[string]int{"gsm7252ps/snmp": 40, "gsm7252ps/http": 38, "gsm7228ps/snmp": 4, "m4300-24x/snmp": 3, "m4300-16x/snmp": 8, "gs728tpp/snmp": 26, "gs110emx/nsdp": 2, "gs305ep/nsdp": 2, "gs105pe/nsdp": 1}
	if !reflect.DeepEqual(refused, want) {
		t.Errorf("refused %v, want %v", refused, want)
	}
}
