package capabilities

// support_nsdp.go: the NSDP-backend derivation, ported field-for-field from
// src/netgear_switch/capabilities.py's _nsdp_support (pin go-port-pin-b26eb1f,
// lines 469-487). Any discrepancy between this file and that pin is a bug in
// this file. The refusals map is unchanged by the b26eb1f refresh: none of
// the 11 new operations gained an NSDP-specific refusal there -- the ones
// NSDP cannot serve (get_users/get_services/get_syslog/set_port_speed/
// set_flow_control/set_syslog_enabled/add_syslog_collector) are excluded at
// the Operation.Backends level instead (types.go), so nsdpSupport is never
// even asked about them; the one NSDP DOES serve (set_hostname, via the
// HOSTNAME tag) needed no model-dependent gate either.
//
// WARNING (R1, dossier): create_vlan/delete_vlan are DELIBERATELY absent
// from nsdpRefusals below -- nsdp/writer.go's CreateVlan/DeleteVlan are real,
// verified-after-write NSDP implementations (see that file's own doc
// comment: "VLAN create/delete ARE implemented here"). Do not add either to
// this map without first confirming nsdp.Writer has regressed.

import (
	"github.com/mithro/go-netgear-switch-library/model"
	"github.com/mithro/go-netgear-switch-library/nsdp"
)

// nsdpRefusals maps an operation name to the reader's/writer's own message
// constant, so a change to what NSDP refuses updates this table in the same
// edit as the constant itself -- mirrors Python's _nsdp_support refusals
// dict verbatim (capabilities.py:227-236).
var nsdpRefusals = map[string]string{
	"get_ipv6_config": "no NSDP tag for IPv6 is known",
	"get_macs":        nsdp.NoMACsMsg,
	"get_lldp":        nsdp.NoLLDPMsg,
	"get_sensors":     nsdp.NoSensorsMsg,
	"get_poe":         nsdp.NoPoEReadMsg,
	"set_poe":         nsdp.NoPoEWriteMsg,
	"set_poe_config":  nsdp.NoPoEWriteMsg,
	"cycle_poe":       nsdp.NoPoEWriteMsg,
	"clear_poe_fault": nsdp.NoPoEWriteMsg,
}

// nsdpSupport derives the NSDP-backend verdict for op. Only the reason depends on
// the model: it names another backend where that one can do it.
func nsdpSupport(m *model.SwitchModel, op Operation) (Support, string) {
	if op.Name == "set_port_enabled" {
		return SupportUnsupported, nsdp.PortAdminRefusal(m)
	}
	if reason, ok := nsdpRefusals[op.Name]; ok {
		return SupportUnsupported, reason
	}
	return SupportSupported, ""
}
