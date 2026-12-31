package capabilities

import (
	"strings"

	"github.com/mithro/go-netgear-switch-library/fastpath"
	"github.com/mithro/go-netgear-switch-library/model"
	"github.com/mithro/go-netgear-switch-library/snmp"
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

// saveByCLICaveat is SAVE-2 in docs/hardware-findings.md.
func saveByCLICaveat(m *model.SwitchModel) string {
	if m.Key == "gsm7228ps" {
		return "no manual describes the command line of this model, so that it has \"write memory\" is assumed; " +
			"the save counts as confirmed only if the switch's log shows it, and nobody has checked what was saved"
	}
	return "\"write memory\" is from a manual, and the switch's answer was never recorded; the save counts as confirmed only if " +
		"the switch's log shows it, which was seen on an S3300 only, and nobody has checked what was saved"
}

// dataSheetCaveat is for the models that are not [model.SwitchModel.Verified].
const dataSheetCaveat = "this model is registered from data sheets: nothing was ever captured from one, " +
	"and this library has never been used on one"

// webCaveats are what a supported web operation rests on where that is not this
// project's own capture, by model and operation.
var webCaveats = map[string]map[string]string{
	"gs110emx": {
		"set_mgmt_ip": "it is the request that sets the host name, which was run on a real switch, with another address in it; never tried on one, " +
			"and since the switch then moves, the change can end in an error although it worked",
	},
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

// certificateCaveat is what the operations for the HTTPS certificate rest on: CERT-1 in
// docs/hardware-findings.md.
func certificateCaveat(m *model.SwitchModel, op Operation) string {
	if op.Kind == OperationKindRead {
		return "what the switch prints about its certificate comes from a manual, which does not give the words, and was never recorded on a switch: " + fastpath.CertificateWriteSource(m)
	}
	return "the command comes from a manual and was never recorded on a switch: " + fastpath.CertificateWriteSource(m)
}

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

// accessCaveat is what the operations on SNMP communities rest on: SNMP-1 in
// docs/hardware-findings.md.
func accessCaveat(m *model.SwitchModel, backend model.Backend) string {
	if backend == model.BackendSNMP {
		return snmp.AccessCaveat
	}
	spec, err := fastpath.CLISpec(m)
	if err != nil {
		return ""
	}
	return fastpath.SNMPAccessCaveat + ": " + spec.ServiceWriteSource
}

// portSettingCaveats are what a change of a port's speed or flow control over the web
// rests on, by model. None was ever tried on a real switch.
var portSettingCaveats = map[string]string{
	"m4300-16x": managedPortCaveat + "; 100 is from the manual, and Auto and 10G were seen on the page",
	"m4300-24x": managedPortCaveat + "; 100 is from the manual, and Auto and 10G were seen on the page",
	"gsm7228ps": managedPortCaveat + "; 10, 100 and the word for flow control turned on are from the manual, and Auto and 10G were seen on the page",
	"gsm7252ps": managedPortCaveat + "; auto and 10G full alone, the two settings seen on the page",
	"gs110emx":  "it is the request that switches the port, with auto and the page's own codes for flow control; fixed speeds are refused, since their codes are not known",
	"gs105pe": "the codes are those of the page's own lists, and the request is the one that the py-netgear-plus project sends " +
		"to switch a port",
	"gs305ep": "the request and the codes are those of the ntgrrc and py-netgear-plus projects, and the page is read as that of " +
		"the sister model GS308EP; it always sends the priority 0, which may be the PoE priority, so a port whose PoE priority is not low is refused",
	"gs728tpp": "the request is what the page's own script makes",
}

const managedPortCaveat = "it is the request that switches the port, with other values from the page"

// portDescriptionCaveats are the same for a port's description, where they say more than
// that the web UI has it.
var portDescriptionCaveats = map[string]string{
	"gsm7228ps": managedPortCaveat + "; up to 64 characters, as in the manual",
	"gs110emx": "it is the request that switches the port, with the field for the text added, as the py-netgear-plus project sends it; up to 20 characters, and a port with a fixed speed is " +
		"refused, since the request sends the speed too and its code is not known",
	"gs305ep": "it is the request of the ntgrrc project, and the page is read as that of the sister model GS308EP; up to 16 characters; it " +
		"always sends the priority 0, which may be the PoE priority, so a port whose PoE priority is not low is refused",
}

func portSettingCaveat(m *model.SwitchModel) string {
	return portSettingCaveats[m.Key] + "; never tried on a real switch"
}

// snmpPortSettingCaveat is what a change of a port's speed or flow control over SNMP
// rests on.
func snmpPortSettingCaveat(m *model.SwitchModel, op Operation) string {
	caveat := snmp.PortSettingsCaveat
	switch {
	case op.Name == "set_flow_control" && m.Key == "gsm7252ps":
		caveat += "; its three values may be only two on this model, and then turning flow control off is refused"
	case op.Name == "set_flow_control" && m.Key == "gsm7228ps":
		caveat += "; its MIB has two values, and if the firmware has the three of the managed switches, turning flow control off sets asymmetric and reads back as off"
	case op.Name == "set_flow_control":
	case strings.HasPrefix(m.Key, "m4300-"):
		caveat += "; auto, and 100 on a copper port"
	default:
		caveat += "; auto, and 10 and 100 on a copper port"
	}
	if NeedsNamedBackend(m, model.BackendSNMP, op.Name) {
		caveat += "; so SNMP has to be named, although it is the default backend"
	}
	return caveat
}

// NeedsNamedBackend reports whether the operation goes over backend only if the caller
// names that backend, even where it is the model's default. That is so for a change that
// the library can send but nobody has tried on a switch, if it was refused before.
func NeedsNamedBackend(m *model.SwitchModel, backend model.Backend, operation string) bool {
	return backend == model.BackendSNMP && portSettingOps[operation] && snmp.PortSettingsNeedName(m)
}

// poeConfigCaveat is what a change of the PoE configuration rests on. None was
// ever tried on a real switch.
func poeConfigCaveat(m *model.SwitchModel, backend model.Backend) string {
	const untried = "; never tried on a real switch, and whether the port loses power for a moment is not known"
	switch {
	case backend == model.BackendSSH || backend == model.BackendTelnet:
		source := ""
		if spec, err := fastpath.CLISpec(m); err == nil {
			source = spec.ServiceWriteSource
		}
		return "the commands, and the table that shows whether they worked, come from a manual and were never recorded on a switch: " +
			source + "; its sample of the table has only some of the words, and any other than those of the commands is an error" + untried
	case backend == model.BackendSNMP:
		return "changes the priority, whose codes are from Netgear's MIB, and only the one for low was seen on a switch; " +
			"changes the power limit, limit type and detection type only if SNMP is named, although it is the default backend: they " +
			snmp.PoETableCaveat + "; not the power mode, which the MIB that NETGEAR offers does not have" + untried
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
