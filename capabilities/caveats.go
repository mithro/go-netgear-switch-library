package capabilities

import (
	"github.com/mithro/go-netgear-switch-library/fastpath"
	"github.com/mithro/go-netgear-switch-library/model"
)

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

// saveConfigCaveat is SAVE-1 in docs/hardware-findings.md.
const saveConfigCaveat = "a real switch of this model accepted the request from another program; this library's own save " +
	"was never run on one, and nobody has checked what was saved"

// dataSheetCaveat is for the models that are not [model.SwitchModel.Verified].
const dataSheetCaveat = "this model is registered from data sheets: nothing was ever captured from one, " +
	"and this library has never been used on one"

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

// hostKeyCaveat is what the command line's host key operations rest on: KEYS-1 in
// docs/hardware-findings.md.
func hostKeyCaveat(m *model.SwitchModel, op Operation) string {
	spec, err := fastpath.CLISpec(m)
	if err != nil {
		return ""
	}
	if op.Kind == OperationKindRead {
		return "what the switch prints about its keys comes from a manual and was never recorded on a switch: " + spec.ServiceWriteSource
	}
	sshOff := "; that SSH must be off is from the user manual of the M4300"
	if m.Key == "gsm7252ps" {
		sshOff += ", and assumed for this model"
	}
	return "the command comes from a manual and was never recorded on a switch: " + spec.ServiceWriteSource + sshOff
}

// poeConfigCaveat is what a change of the PoE configuration rests on. None was
// ever tried on a real switch.
func poeConfigCaveat(m *model.SwitchModel, backend model.Backend) string {
	const untried = "; never tried on a real switch, and whether the port loses power for a moment is not known"
	switch {
	case backend == model.BackendSNMP:
		return "changes the priority alone; its codes are from Netgear's MIB, and only the one for low was seen on a switch" + untried
	case m.Key == "gs728tpp":
		return "changes the priority alone; its codes are the page's own, and it is assumed that a request may leave out " +
			"the other settings, as the one that switches PoE may" + untried
	case m.Key == "gs305ep":
		return gs305epPoECaveat + "; most codes are those that the other project sends" + untried
	case m.Key == "gsm7252ps":
		return "it is the request that switches PoE, with other values from the page's own lists; the page calls one power mode " +
			"\"Disable\", and what that is there is not known" + untried
	}
	return "it is the request that switches PoE, with other values from the page's own lists" + untried
}
