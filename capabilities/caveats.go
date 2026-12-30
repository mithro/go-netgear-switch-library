package capabilities

import "github.com/mithro/go-netgear-switch-library/model"

// What the web operations of the gs305ep rest on. Nobody has saved a page of one
// for this library; docs/hardware-findings.md has the details.
const (
	gs305epPoECaveat = "the GS305EP's PoE pages are known only from another project's captures of a real switch " +
		"of unknown firmware; this library has never used them on one"
	gs305epSisterCaveat = "nobody has published this page of a GS305EP; it is read as its sister GS308EP sends it, " +
		"in another project's captures, and this library has never used it on a GS305EP"
	gs305epInventedCaveat = "the page this uses is invented: nobody has published the GS305EP's, and its sister GS308EP " +
		"has its VLANs on another page, vlan.cgi, so this probably fails on a real switch; NSDP has the VLANs too"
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
		"get_pvids":           gs305epInventedCaveat,
		"get_vlans":           gs305epInventedCaveat,
		"set_pvid":            gs305epInventedCaveat,
		"set_vlan_membership": gs305epInventedCaveat,
		"create_vlan":         gs305epInventedCaveat,
		"delete_vlan":         gs305epInventedCaveat,
	},
}

func webCaveat(m *model.SwitchModel, op Operation) string { return webCaveats[m.Key][op.Name] }
