// types.go: the capability data model -- Support/OperationKind/Operation/
// Capability plus the fixed Operations table, ported field-for-
// field from capabilities.py lines 62-372. See package capabilities' doc
// comment (doc.go) for the package overview.

package capabilities

import (
	"errors"
	"fmt"

	"github.com/mithro/go-netgear-switch-library/model"
)

// Support is the verdict on one model, backend and operation. The zero value is
// not a verdict.
type Support string

// The verdicts.
const (
	// SupportSupported means the operation is implemented for this model and
	// backend.
	SupportSupported Support = "supported"
	// SupportNoBackend means the model does not have the backend at all.
	SupportNoBackend Support = "no-backend"
	// SupportUnsupported means the model has the backend, but the backend
	// cannot do the operation there. The protocol may lack it, the switch may
	// lack the hardware, or the switch may refuse it.
	SupportUnsupported Support = "unsupported"
	// SupportUnverified means the library has the code, but refuses to run it
	// because nothing captured from this model shows that it is right.
	SupportUnverified Support = "unverified"
)

// OperationKind says whether an operation reads or writes.
type OperationKind string

// The kinds of operation.
const (
	// OperationKindRead is an operation that only reads.
	OperationKindRead OperationKind = "read"
	// OperationKindWrite is an operation that changes the switch.
	OperationKindWrite OperationKind = "write"
)

// Operation is one read or write operation of the root package's Switch.
type Operation struct {
	// Name is the operation's name in snake case, such as "get_ports" for
	// Switch.GetPorts.
	Name string
	// Kind says whether it reads or writes.
	Kind OperationKind
	// Summary is a short description.
	Summary string
	// Backends lists the only backends that can ever serve the operation, such
	// as NSDP alone for "nsdp_device". Nil means there is no such limit.
	Backends []model.Backend
}

var cliBackends = []model.Backend{model.BackendSSH, model.BackendTelnet, model.BackendConsole}

// ReadOperations lists the operations that read. Treat it as read-only.
var ReadOperations = []Operation{
	{Name: "get_ports", Kind: OperationKindRead, Summary: "Per-port link/admin status"},
	{Name: "get_stats", Kind: OperationKindRead, Summary: "Per-port byte, packet and error counters"},
	{Name: "get_vlans", Kind: OperationKindRead, Summary: "VLAN list with tagged/untagged members"},
	{Name: "get_pvids", Kind: OperationKindRead, Summary: "Per-port PVID"},
	{Name: "get_lldp", Kind: OperationKindRead, Summary: "LLDP neighbour table"},
	{Name: "get_macs", Kind: OperationKindRead, Summary: "MAC/FDB forwarding table"},
	{Name: "get_poe", Kind: OperationKindRead, Summary: "Per-port PoE status and power draw"},
	// get_poe_budget: every gap is a missing capture, not a limit of a switch or
	// protocol, so no backend is ruled out here.
	{Name: "get_poe_budget", Kind: OperationKindRead, Summary: "PoE power the switch can supply and is supplying"},
	{Name: "get_sensors", Kind: OperationKindRead, Summary: "Fan/PSU/temperature sensors"},
	{Name: "get_mgmt_ip", Kind: OperationKindRead, Summary: "Management IP configuration"},
	{Name: "get_hostname", Kind: OperationKindRead, Summary: "The switch's host name"},
	// get_users: CLI and HTTP only. SNMP stays out deliberately -- the S3300's
	// vendor SNMP user table holds ONE account where its own CLI lists two, so
	// the two backends do not report the same set, and claiming SNMP serves
	// this would assert an equivalence the hardware contradicts. Mirrors
	// capabilities.py:127-145.
	{Name: "get_users", Kind: OperationKindRead, Summary: "Local login accounts and their access level",
		Backends: []model.Backend{model.BackendHTTP, model.BackendSSH, model.BackendTelnet, model.BackendConsole}},
	// get_services: CLI and HTTP only; the SNMP/NSDP equivalents remain
	// unlocated rather than absent. Mirrors capabilities.py:146-161.
	{Name: "get_services", Kind: OperationKindRead, Summary: "Which management services (http/https/telnet/ssh) are enabled",
		Backends: []model.Backend{model.BackendHTTP, model.BackendSSH, model.BackendTelnet, model.BackendConsole}},
	// get_ssh_host_key_status: as get_services. NETGEAR's MIB has objects for it, but no
	// capture shows a switch with them. Python has no such operation.
	{Name: "get_ssh_host_key_status", Kind: OperationKindRead, Summary: "Which types of SSH host key the switch has",
		Backends: []model.Backend{model.BackendHTTP, model.BackendSSH, model.BackendTelnet, model.BackendConsole}},
	// get_https_certificate_status: the command line only. NETGEAR's manual shows a web page
	// for it, which was never captured. Python has no such operation.
	{Name: "get_https_certificate_status", Kind: OperationKindRead, Summary: "Whether the switch has an HTTPS certificate",
		Backends: cliBackends},
	// get_syslog: SNMP, HTTP and the CLI all read this and agree field-for-
	// field on live hardware; NSDP genuinely has no logging tag (an
	// exhaustive tag sweep of a live GS110EMX found none). Mirrors
	// capabilities.py:162-179.
	{Name: "get_syslog", Kind: OperationKindRead, Summary: "Remote-logging configuration and collectors",
		Backends: []model.Backend{model.BackendSNMP, model.BackendHTTP, model.BackendSSH, model.BackendTelnet, model.BackendConsole}},
	// get_event_log: SNMP only, and only the two models a capture proves. No
	// CLI command or web page for it has been captured, so those backends
	// refuse by name; that is a missing implementation, not a device limit.
	{Name: "get_event_log", Kind: OperationKindRead, Summary: "The switch's own event log (link up/down, PoE, spanning tree)",
		Backends: []model.Backend{model.BackendSNMP}},
	// get_snmp_access and the three writes: SNMP, with a table from NETGEAR's MIB, and the
	// command line, with that of a manual. Neither was ever read on a switch, which the
	// caveats say.
	{Name: "get_snmp_access", Kind: OperationKindRead, Summary: "Which SNMP communities, without their names, and SNMPv3 users there are",
		Backends: append([]model.Backend{model.BackendSNMP}, cliBackends...)},
	// get_ipv6_config: the gaps are missing captures, and support_*.go says which.
	{Name: "get_ipv6_config", Kind: OperationKindRead, Summary: "IPv6 addresses, gateways and settings of the management interface"},
	{Name: "nsdp_device", Kind: OperationKindRead, Summary: "Full NSDP device record", Backends: []model.Backend{model.BackendNSDP}},
}

// WriteOperations lists the operations that write. Treat it as read-only.
var WriteOperations = []Operation{
	{Name: "set_port_enabled", Kind: OperationKindWrite, Summary: "Bring a port up or down"},
	{Name: "set_poe", Kind: OperationKindWrite, Summary: "Enable or disable PoE on a port"},
	// set_poe_config: the reasons in support_*.go say what each backend lacks.
	{Name: "set_poe_config", Kind: OperationKindWrite, Summary: "Change a port's PoE priority, power mode, limit or detection type"},
	{Name: "cycle_poe", Kind: OperationKindWrite, Summary: "Power-cycle a PoE port"},
	{Name: "clear_poe_fault", Kind: OperationKindWrite, Summary: "Clear a latched PoE fault"},
	// set_port_description: every backend serves this (Backends: nil, "any
	// backend the model has") -- each grounded separately (SNMP ifAlias, NSDP
	// tag 0xB000, CLI `description`, HTTP only the GoAhead dialect's
	// interfaceDescription). Mirrors capabilities.py:193-210.
	{Name: "set_port_description", Kind: OperationKindWrite, Summary: "Set or clear a port's description"},
	// set_port_speed: not NSDP, whose per-port speed byte is a link-state code. Over
	// SNMP the setting is in Netgear's port table, which Python does not use.
	{Name: "set_port_speed", Kind: OperationKindWrite, Summary: "Force a port's speed/duplex, or restore auto-negotiation",
		Backends: []model.Backend{model.BackendSNMP, model.BackendHTTP, model.BackendSSH, model.BackendTelnet, model.BackendConsole}},
	// set_flow_control: NSDP refuses by name, and so do two web UIs. Python has the CLI
	// only.
	{Name: "set_flow_control", Kind: OperationKindWrite, Summary: "Turn IEEE 802.3x flow control on or off for a port",
		Backends: []model.Backend{model.BackendSNMP, model.BackendHTTP, model.BackendSSH, model.BackendTelnet, model.BackendConsole}},
	{Name: "set_pvid", Kind: OperationKindWrite, Summary: "Set a port's PVID"},
	{Name: "set_vlan_membership", Kind: OperationKindWrite, Summary: "Set a port tagged/untagged/excluded on a VLAN"},
	{Name: "create_vlan", Kind: OperationKindWrite, Summary: "Create a VLAN"},
	{Name: "delete_vlan", Kind: OperationKindWrite, Summary: "Delete a VLAN"},
	{Name: "set_mgmt_ip", Kind: OperationKindWrite, Summary: "Set the management IP/mask/gateway"},
	// set_hostname: SNMP (sysName), NSDP (tag 0x0003), the FASTPATH CLI
	// (`hostname`) and the GoAhead/GS110EMX HTTP dialects, each confirmed
	// writable against real hardware. Mirrors capabilities.py:250-299.
	{Name: "set_hostname", Kind: OperationKindWrite, Summary: "Set the switch's host name",
		Backends: []model.Backend{model.BackendSNMP, model.BackendNSDP, model.BackendHTTP, model.BackendSSH, model.BackendTelnet, model.BackendConsole}},
	// save_config: "write memory" on the command line, and SNMP on the GSM7252PS and
	// S3300 only. That is the scope of the implementation, not a finding about the
	// hardware: no web page for it was captured, NSDP was not looked at, and nobody
	// has read the save objects on the other SNMP models. Not verified on hardware;
	// see snmp.SaveConfigOids and fastpath.Writer.SaveConfig.
	{Name: "save_config", Kind: OperationKindWrite, Summary: "Save the running configuration to non-volatile memory",
		Backends: append([]model.Backend{model.BackendSNMP}, cliBackends...)},
	// set_service: the CLI only. The commands come from NETGEAR's manuals and were
	// never recorded on a switch, which the caveat says. Python has no such
	// operation.
	{Name: "set_service", Kind: OperationKindWrite, Summary: "Turn HTTP, HTTPS, SSH or telnet access on or off",
		Backends: cliBackends},
	{Name: "add_snmp_community", Kind: OperationKindWrite, Summary: "Add an SNMP community",
		Backends: append([]model.Backend{model.BackendSNMP}, cliBackends...)},
	{Name: "change_snmp_community", Kind: OperationKindWrite, Summary: "Change what an SNMP community may do, or from where",
		Backends: append([]model.Backend{model.BackendSNMP}, cliBackends...)},
	{Name: "remove_snmp_community", Kind: OperationKindWrite, Summary: "Remove an SNMP community",
		Backends: append([]model.Backend{model.BackendSNMP}, cliBackends...)},
	// The five changes of the IPv6 side of the management interface: support_ipv6.go says
	// what each gap is.
	{Name: "set_ipv6_enabled", Kind: OperationKindWrite, Summary: "Turn IPv6 on the management interface on or off"},
	{Name: "set_ipv6_address", Kind: OperationKindWrite, Summary: "Add an IPv6 address to the management interface"},
	{Name: "delete_ipv6_address", Kind: OperationKindWrite, Summary: "Remove an IPv6 address from the management interface"},
	{Name: "set_ipv6_gateway", Kind: OperationKindWrite, Summary: "Set the management interface's IPv6 gateway"},
	{Name: "delete_ipv6_gateway", Kind: OperationKindWrite, Summary: "Remove the management interface's IPv6 gateway"},
	// generate_ssh_host_key, delete_ssh_host_key, upload_ssh_host_key_scp: from NETGEAR's manuals, like
	// set_service. Not over SSH, because it must be off. Python has none of them.
	{Name: "generate_ssh_host_key", Kind: OperationKindWrite, Summary: "Generate an SSH host key",
		Backends: []model.Backend{model.BackendTelnet, model.BackendConsole}},
	{Name: "delete_ssh_host_key", Kind: OperationKindWrite, Summary: "Delete an SSH host key",
		Backends: []model.Backend{model.BackendTelnet, model.BackendConsole}},
	{Name: "upload_ssh_host_key_scp", Kind: OperationKindWrite, Summary: "Copy an SSH host key of your own from an SCP server",
		Backends: []model.Backend{model.BackendTelnet, model.BackendConsole}},
	// generate_https_certificate, delete_https_certificate: likewise, but also over SSH.
	{Name: "generate_https_certificate", Kind: OperationKindWrite, Summary: "Generate the switch's own HTTPS certificate",
		Backends: cliBackends},
	{Name: "delete_https_certificate", Kind: OperationKindWrite, Summary: "Delete the HTTPS certificate",
		Backends: cliBackends},
	// set_syslog_enabled: SNMP and the CLI only, deliberately narrow -- adding
	// or removing a COLLECTOR is a separate op that needs a row-status write,
	// not offered here on the strength of the toggle alone. Mirrors
	// capabilities.py:300-322.
	{Name: "set_syslog_enabled", Kind: OperationKindWrite, Summary: "Turn remote logging on or off",
		Backends: []model.Backend{model.BackendSNMP, model.BackendSSH, model.BackendTelnet, model.BackendConsole}},
	// add_syslog_collector: CLI only. SNMP refuses (the agent will not create
	// a row -- five mechanisms, all refused with captured SMI errors); HTTP
	// refuses (the M4300 page's body posts but the firmware answers "Failed
	// to Set 'Host Address'"); NSDP has no logging surface at all. Mirrors
	// capabilities.py:323-340.
	{Name: "add_syslog_collector", Kind: OperationKindWrite, Summary: "Add a remote syslog collector",
		Backends: cliBackends},
	// remove_syslog_collector: CLI, SNMP (RowStatus destroy(6) on the
	// collector's own sparse table index) and HTTP (M4300 dialect only, via
	// its row-status "Delete" cell); NSDP refuses (no logging surface).
	// Mirrors capabilities.py:341-359.
	{Name: "remove_syslog_collector", Kind: OperationKindWrite, Summary: "Remove a remote syslog collector",
		Backends: []model.Backend{model.BackendSNMP, model.BackendHTTP, model.BackendSSH, model.BackendTelnet, model.BackendConsole}},
	{Name: "upload_certificate", Kind: OperationKindWrite, Summary: "Upload an HTTPS certificate over the web UI", Backends: []model.Backend{model.BackendHTTP}},
	{Name: "upload_certificate_scp", Kind: OperationKindWrite, Summary: "Deploy an HTTPS certificate via FASTPATH copy scp://", Backends: cliBackends},
}

// Operations lists the reads, then the writes. Treat it as read-only.
var Operations = append(append([]Operation{}, ReadOperations...), WriteOperations...)

var byName = func() map[string]Operation {
	m := make(map[string]Operation, len(Operations))
	for _, op := range Operations {
		m[op.Name] = op
	}
	return m
}()

// ErrUnknownOperation is wrapped by the error for an operation name that does
// not exist.
var ErrUnknownOperation = errors.New("unknown operation")

// OperationByName returns the operation with the given name, such as
// "get_ports". An unknown name returns an error wrapping [ErrUnknownOperation].
func OperationByName(name string) (Operation, error) {
	op, ok := byName[name]
	if !ok {
		return Operation{}, fmt.Errorf("%s: %w", name, ErrUnknownOperation)
	}
	return op, nil
}

// Capability is the verdict on one model, backend and operation, with the
// reason. It cannot be compared with ==.
type Capability struct {
	// ModelKey is the registry key of the model.
	ModelKey string
	// Backend is the backend asked about.
	Backend model.Backend
	// Operation is the operation asked about.
	Operation Operation
	// Support is the verdict.
	Support Support
	// Reason says why the operation is not supported. It is empty when it is.
	Reason string
	// Caveat is what to know about the answer of an operation that is supported,
	// such as a unit that is inferred. It is nearly always empty.
	Caveat string
}

// Supported reports whether the verdict is [SupportSupported].
func (c Capability) Supported() bool {
	return c.Support == SupportSupported
}

// poeOps is the set of operations gated by a model having zero PSE ports,
// mirroring Python's _POE_OPS. For refuses them there over every backend.
var poeOps = map[string]bool{
	"get_poe": true, "set_poe": true, "set_poe_config": true, "cycle_poe": true, "clear_poe_fault": true,
}

// noPSE returns the UNSUPPORTED verdict for a PoE op on a model with zero
// PSE ports, mirroring Python's _no_pse.
func noPSE(m *model.SwitchModel) (Support, string) {
	return SupportUnsupported, fmt.Sprintf("%s has no PSE ports, so it has no PoE to report or set", m.DisplayName)
}
