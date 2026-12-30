package capabilities

import "github.com/mithro/go-netgear-switch-library/model"

// What the web operations of the gs305ep rest on. Nobody has saved a page of one
// for this library; docs/hardware-findings.md has the details.
const (
	gs305epPoECaveat = "the GS305EP's PoE pages are known only from another project's captures of a real switch " +
		"of unknown firmware; this library has never used them on one"
	gs305epSisterCaveat = "nobody has published this page of a GS305EP; it is read as its sister GS308EP sends it, " +
		"in another project's captures, and this library has never used it on a GS305EP"
	gs305epVLANCaveat      = gs305epSisterCaveat + "; it works only in the switch's VLAN mode \"advanced 802.1Q\""
	gs305epVLANWriteCaveat = gs305epVLANCaveat + "; the change is sent as that project sends it, " +
		"and is refused while the switch has a voice VLAN"
	gs305epPVIDCaveat = gs305epVLANCaveat + "; the change is sent as that project sends it"
)

// webCaveats are what a supported web operation rests on where that is not this
// project's own capture, by model and operation.
var webCaveats = map[string]map[string]string{
	"gs305ep": {
		"get_poe":             gs305epPoECaveat,
		"set_poe":             gs305epPoECaveat,
		"cycle_poe":           gs305epPoECaveat,
		"clear_poe_fault":     gs305epPoECaveat,
		"get_ports":           gs305epSisterCaveat,
		"get_stats":           gs305epSisterCaveat,
		"get_pvids":           gs305epVLANCaveat,
		"get_vlans":           gs305epVLANCaveat,
		"set_pvid":            gs305epPVIDCaveat,
		"set_vlan_membership": gs305epVLANWriteCaveat,
		"create_vlan":         gs305epVLANWriteCaveat,
		"delete_vlan":         gs305epPVIDCaveat,
	},
}

func webCaveat(m *model.SwitchModel, op Operation) string { return webCaveats[m.Key][op.Name] }
