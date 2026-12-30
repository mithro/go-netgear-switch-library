//go:build crosslang

package crosslang

import (
	"slices"
	"strings"

	"github.com/mithro/go-netgear-switch-library/capabilities"
	"github.com/mithro/go-netgear-switch-library/model"
)

// This file is every disagreement between the libraries that the write, CLI and
// MCP tests expect; pending.go has those of the read tests. When a fix makes one
// go away, or a new one is accepted, this is the only place to change: the
// failing test names the entry, or the case and the parts for a new one.

// pendingWrites are the write operations that only Go has, with the Python pull
// request that adds each. No test here runs them. Once Python has one,
// TestMCPTools fails until the entry is removed, and TestWrites and TestCLI then
// ask for its cases (writeOps, cliWrite, and the calls in libraries.go and
// worker.py).
var pendingWrites = map[string]string{
	"save_config": "#35",
}

// sharedWrites are the write operations that both libraries have.
func sharedWrites() []capabilities.Operation {
	return slices.DeleteFunc(slices.Clone(capabilities.WriteOperations), func(op capabilities.Operation) bool {
		return pendingWrites[op.Name] != ""
	})
}

// writeDifferences are the cases in which the libraries or the fakes disagree.
var writeDifferences = known(
	// The reference fake does not have the write.
	difference{"*/snmp/set_hostname/*", []string{"outcome"},
		"Python's fake answers notWritable for sysName, which every SNMP model accepted (see SysName in the snmp package)"},
	difference{"*/nsdp/set_hostname/set", []string{"outcome"}, noHostnameWrite},
	difference{"*/nsdp/set_hostname/space", []string{"outcome"}, noHostnameWrite},
	difference{"*/nsdp/set_hostname/too-long", []string{"outcome"}, noHostnameWrite},
	difference{"gs110emx/http/set_hostname/set", []string{"outcome"}, noHostnameWrite},
	difference{"gs110emx/http/set_hostname/space", []string{"outcome"}, noHostnameWrite},
	difference{"*/http/set_mgmt_ip/no-gateway", []string{"outcome"},
		"Python's fake drops a form field that is empty, so it keeps the old gateway where Go's fake refuses the empty one"},
	difference{"gs305ep/http/create_vlan/vlan-0", []string{"get_vlans"},
		"neither library checks the ID, and only Go's fake lists a VLAN 0; what the switch does is not known"},

	// Go checks VLAN IDs and ports before it sends anything, and Python sends
	// them. See "SNMP and NSDP writes" in docs/cross-language-divergences.md.
	difference{"*/snmp/create_vlan/vlan-0", writes, checkedFirst},
	difference{"*/snmp/create_vlan/vlan-4095", writes, checkedFirst},
	difference{"*/nsdp/create_vlan/vlan-0", writes, checkedFirst},
	difference{"*/nsdp/create_vlan/vlan-4095", writes, checkedFirst},
	difference{"*/snmp/set_pvid/no-such-port", writes, checkedFirst},
	difference{"*/snmp/set_pvid/port-zero", writes, checkedFirst},
	difference{"*/nsdp/set_pvid/port-zero", writes, checkedFirst},
	difference{"[gmx][^4]*/snmp/set_vlan_membership/no-such-port", writes, checkedFirst},
	difference{"[gmx][^4]*/snmp/set_vlan_membership/port-zero", writes, checkedFirst},
	difference{"gs105pe/nsdp/set_vlan_membership/no-such-port", writes, checkedFirst},
	difference{"gs110emx/nsdp/set_vlan_membership/no-such-port", writes, checkedFirst},
	difference{"gs305ep/nsdp/set_vlan_membership/no-such-port", []string{"outcome"}, checkedFirst},
	difference{"*/nsdp/set_vlan_membership/port-zero", writes, checkedFirst},
	difference{"*/nsdp/set_port_description/port-zero", []string{"outcome"}, checkedFirst},
	difference{"*/snmp/set_port_description/no-such-port", sent, checkedFirst},
	difference{"*/snmp/set_port_description/port-zero", sent, checkedFirst},
	difference{"*/snmp/set_port_enabled/no-such-port", sent, checkedFirst},
	difference{"*/snmp/set_port_enabled/port-zero", sent, checkedFirst},
	difference{"*/snmp/set_poe/no-such-port", sent, checkedFirst},
	difference{"*/snmp/set_poe/port-zero", sent, checkedFirst},
	difference{"*/snmp/cycle_poe/no-such-port", sent, checkedFirst},
	difference{"*/snmp/cycle_poe/port-zero", sent, checkedFirst},
	difference{"*/snmp/clear_poe_fault/no-such-port", sent, checkedFirst},
	difference{"*/snmp/clear_poe_fault/port-zero", sent, checkedFirst},

	// Go refuses a write that it could not verify.
	difference{"m4300-16x/snmp/set_mgmt_ip/forced", writes, mgmtIPUnverifiable},
	difference{"gsm7252ps/snmp/set_mgmt_ip/forced", writes, mgmtIPUnverifiable},
	difference{"gsm7228ps/snmp/set_mgmt_ip/forced", writes, mgmtIPUnverifiable},
	difference{"m7300/snmp/set_mgmt_ip/forced", writes, mgmtIPUnverifiable},
	difference{"xs748t/snmp/set_mgmt_ip/forced", writes, mgmtIPUnverifiable},

	// Python raises something that is not a NetgearSwitchError, or, for text, a
	// plain ValueError. docs/cross-language-divergences.md, slice 05.
	difference{"*/nsdp/set_hostname/not-ascii", []string{"outcome"}, notALibraryError},
	difference{"*/nsdp/set_mgmt_ip/bad-address", []string{"outcome"}, notALibraryError},
	difference{"*/nsdp/set_mgmt_ip/no-gateway", []string{"outcome"}, notALibraryError},
	difference{"*/nsdp/set_pvid/no-such-port", []string{"outcome"}, notALibraryError},
	difference{"*/nsdp/set_port_description/no-such-port", []string{"outcome"}, notALibraryError},

	// Python's snmpwalk parser takes only the first line of a value, and keeps
	// the backslash that snmpwalk puts before a quote. The write arrived.
	difference{"*/snmp/set_port_description/newline", []string{"outcome", "get_ports"}, "Python misreads snmpwalk's output"},
	difference{"*/snmp/set_port_description/quote", []string{"outcome", "get_ports"}, "Python misreads snmpwalk's output"},

	// Python's CLI transports are Latin-1 and Go's are UTF-8. No capture shows
	// what the switches take.
	difference{"*/ssh/create_vlan/name-not-ascii", []string{"state of the Go fake", "get_vlans"}, cliEncoding},
	difference{"*/telnet/create_vlan/name-not-ascii", []string{"state of the Go fake", "get_vlans"}, cliEncoding},
	difference{"*/ssh/set_hostname/not-ascii", []string{"state of the Go fake", "get_hostname"}, cliEncoding},
	difference{"*/telnet/set_hostname/not-ascii", []string{"state of the Go fake", "get_hostname"}, cliEncoding},
	difference{"*/ssh/set_port_description/not-ascii", []string{"state of the Go fake"}, cliEncoding},
	difference{"*/telnet/set_port_description/not-ascii", []string{"state of the Go fake"}, cliEncoding},

	// Both libraries send the newline, so the rest of the text runs as a
	// command of its own. Python's fake is called without a terminal and takes
	// the two lines as one command.
	difference{"*/ssh/set_port_description/newline", []string{"outcome"}, "only Go's fake has lines"},
	difference{"*/telnet/set_port_description/newline", []string{"outcome"}, "only Go's fake has lines"},

	// Both libraries want a hidden "hash" field, as the Plus models have, from a
	// page that has none in the captures from these switches, nor on the fakes.
	difference{"gsm7252ps/http/set_pvid", []string{"success"}, noHashField},
	difference{"gsm7228ps/http/set_pvid", []string{"success"}, noHashField},
	difference{"m4300-16x/http/set_pvid", []string{"success"}, noHashField},
	difference{"m4300-24x/http/set_pvid", []string{"success"}, noHashField},

	// The GS105PE's and GS305EP's web writes, all to be settled by Go pull request
	// #42. Go's fake does not serve the GS105PE's PVID and VLAN forms, and Go
	// starts a membership change from whichever VLAN's page the switch happens to
	// show, so it can overwrite the other ports of the VLAN.
	difference{"gs105pe/http/set_pvid", []string{"success"}, plusWebWrites},
	difference{"gs105pe/http/delete_vlan", []string{"success"}, plusWebWrites},
	difference{"gs105pe/http/set_pvid/existing-vlan", []string{"outcome"}, plusWebWrites},
	difference{"gs105pe/http/set_pvid/vlan-1", []string{"outcome"}, plusWebWrites},
	difference{"gs105pe/http/set_pvid/protected-forced", []string{"outcome"}, plusWebWrites},
	difference{"gs105pe/http/set_pvid/no-such-port", []string{"outcome"}, plusWebWrites},
	difference{"gs105pe/http/set_pvid/port-zero", []string{"outcome"}, plusWebWrites},
	difference{"gs105pe/http/create_vlan/n[eo]*", []string{"outcome"}, plusWebWrites}, // new, no-name
	difference{"gs105pe/http/create_vlan/name-*", []string{"outcome"}, plusWebWrites},
	difference{"gs105pe/http/create_vlan/vlan-*", []string{"outcome"}, plusWebWrites},
	difference{"gs105pe/http/delete_vlan/existing*", []string{"outcome"}, plusWebWrites},
	difference{"gs105pe/http/delete_vlan/vlan-1", []string{"outcome"}, plusWebWrites},
	difference{"gs105pe/http/set_vlan_membership/*tagged", []string{"outcome", "state of the Python fake"}, plusWebWrites},
	difference{"gs105pe/http/set_vlan_membership/protected-forced", []string{"outcome", "state of the Python fake"}, plusWebWrites},
	difference{"gs105pe/http/set_vlan_membership/excluded", []string{"outcome", "get_vlans", "state of the Python fake"}, plusWebWrites},
	difference{"gs105pe/http/set_vlan_membership/member-to-excluded", []string{"outcome", "get_vlans", "state of the Python fake"}, plusWebWrites},
	difference{"gs105pe/http/set_vlan_membership/no-such-port", []string{"state of the Python fake"}, plusWebWrites},
	difference{"gs105pe/http/set_vlan_membership/port-zero", []string{"state of the Python fake"}, plusWebWrites},
	difference{"gs[13]05*/http/set_vlan_membership/no-such-vlan", []string{"outcome"}, plusWebWrites},

	// Python cannot read the page that these start from.
	difference{"gs110emx/http/delete_vlan/existing", []string{"outcome"}, emxPages},
	difference{"gs110emx/http/set_pvid/existing-vlan", []string{"outcome", "get_vlans", "state of the Go fake"}, emxPages},
	difference{"gs110emx/http/set_pvid/protected-forced", []string{"outcome", "get_vlans", "state of the Go fake"}, emxPages},
	difference{"gs110emx/http/set_pvid/vlan-1", []string{"outcome", "get_vlans"}, emxPages},
	difference{"gs110emx/http/set_pvid/no-such-port", []string{"outcome"}, emxPages},
	difference{"gs110emx/http/set_pvid/port-zero", []string{"outcome"}, emxPages},
	difference{"gs110emx/http/set_vlan_membership/tagged", []string{"outcome", "get_vlans", "state of the Go fake"}, emxPages},
	difference{"gs110emx/http/set_vlan_membership/untagged", []string{"outcome", "get_vlans"}, emxPages},
	difference{"gs110emx/http/set_vlan_membership/excluded", []string{"outcome", "get_vlans", "state of the Go fake"}, emxPages},
	difference{"gs110emx/http/set_vlan_membership/excluded-from-vlan-1", []string{"outcome"}, emxPages},
	difference{"gs110emx/http/set_vlan_membership/member-to-tagged", []string{"outcome", "get_vlans", "state of the Go fake"}, emxPages},
	difference{"gs110emx/http/set_vlan_membership/member-to-untagged", []string{"outcome", "get_vlans"}, emxPages},
	difference{"gs110emx/http/set_vlan_membership/member-to-excluded", []string{"outcome", "get_vlans", "state of the Go fake"}, emxPages},
	difference{"gs110emx/http/set_vlan_membership/protected-forced", []string{"outcome", "get_vlans", "state of the Go fake"}, emxPages},
	difference{"gs110emx/http/set_vlan_membership/no-such-port", []string{"outcome"}, emxPages},
	difference{"gs110emx/http/set_vlan_membership/port-zero", []string{"outcome"}, emxPages},
)

// writes are the parts that differ when only one library writes.
var writes = []string{"outcome", "state of the Go fake", "state of the Python fake"}

// sent are the parts that differ when only one library sends a write, but to a
// port that is not there. Go's fake counts what it accepts, as unsaved changes.
var sent = []string{"outcome", "state of the Go fake"}

const (
	checkedFirst       = "Go refuses the number before it sends anything"
	mgmtIPUnverifiable = "Go refuses what the switch's agent would not report back; Python writes, then may fail to verify"

	noHostnameWrite  = "Python's fake ignores a new name, which the switches take (see TagHostname in virtual/state.go)"
	notALibraryError = "Python lets a plain OSError, ValueError or UnicodeEncodeError out where Go returns an NSDP error"
	cliEncoding      = "Latin-1 from Python, UTF-8 from Go"
	noHashField      = "both capability tables say it is supported, but neither library can do it"
	plusWebWrites    = "Go pull request #42"
	emxPages         = "Python pull request #17, see pendingInPython"
)

// mcpDifferences are the cases in which the two MCP servers disagree.
var mcpDifferences = known(append(pythonDialsSSH(func(op string) []string {
	if noBackendArgument[op] || waitTools[op] {
		return nil
	}
	if op == "get_ports" { // needed by snapshot, which has no operation
		return []string{op, "snapshot"}
	}
	return []string{mcpReadTool(op)}
}),
	difference{"m4300-16x/snmp/set_mgmt_ip", []string{"result", "state"}, mgmtIPUnverifiable},
	difference{"gsm7252ps/snmp/set_mgmt_ip", []string{"result", "state"}, mgmtIPUnverifiable},
	difference{"gsm7228ps/snmp/set_mgmt_ip", []string{"result", "state"}, mgmtIPUnverifiable},
	difference{"m7300/snmp/set_mgmt_ip", []string{"result", "state"}, mgmtIPUnverifiable},
	difference{"xs748t/snmp/set_mgmt_ip", []string{"result", "state"}, mgmtIPUnverifiable},
	difference{"gs110emx/http/get_vlans", []string{"result"}, "Python pull request #17, see pendingInPython"},
)...)

var mcpArgumentDifferences = known(
	difference{"number-as-text", []string{"kind", "state"},
		"the schemas agree that it is an integer; the Go SDK holds callers to that and Python's turns \"2\" into 2"},
	difference{"unknown-argument", []string{"kind"},
		"the Go SDK refuses an argument the tool does not have; Python's drops it"},
	difference{"unknown-tool", []string{"kind"},
		"the Go SDK answers with a protocol error and Python's with a tool error"},
)

// cliDifferences are the cases in which the two CLIs disagree.
var cliDifferences = known(append(pythonDialsSSH(func(op string) []string {
	if command, ok := cliReads[op]; ok {
		names := []string{command, command + " --json"}
		if op == "get_ports" { // needed by show, which has no operation
			names = append(names, "show", "show --json")
		}
		return names
	}
	if noBackendArgument[op] || waitTools[op] {
		return nil
	}
	return []string{op}
}),
	difference{"m4300-16x/snmp/set_mgmt_ip", []string{"exit", "state"}, mgmtIPUnverifiable},
	difference{"gsm7252ps/snmp/set_mgmt_ip", []string{"exit", "state"}, mgmtIPUnverifiable},
	difference{"gsm7228ps/snmp/set_mgmt_ip", []string{"exit", "state"}, mgmtIPUnverifiable},
	difference{"m7300/snmp/set_mgmt_ip", []string{"exit", "stdout", "state"}, mgmtIPUnverifiable},
	difference{"xs748t/snmp/set_mgmt_ip", []string{"exit", "stdout", "state"}, mgmtIPUnverifiable},
	difference{"gs110emx/http/vlans", []string{"exit", "stdout"}, "Python pull request #17, see pendingInPython"},
)...)

// cliArgumentDifferences are the command lines the CLIs take differently.
var cliArgumentDifferences = known(
	difference{"backend-upper-case", []string{"exit", "stdout"},
		"deliberate, see backendFlag in cmd/gngsw/root.go: Go takes a backend's name in any case, argparse only in lower case"},
	difference{"port-999", []string{"exit", "state"}, checkedFirst},
	difference{"port-negative", []string{"exit"},
		"cobra takes -2 for an option, and says so; argparse takes it for a port, which Python then sends to the switch"},
	difference{"port-spaces", []string{"exit", "stdout", "state"},
		"Python's int() ignores spaces around a number and Go's does not"},
	difference{"abbreviated-option", []string{"exit", "stdout"},
		"argparse takes the start of an option's name for the whole, and cobra does not"},
	difference{"help", []string{"stdout"}, "help is laid out by cobra and by argparse"},
	difference{"help-command", []string{"stdout"}, "help is laid out by cobra and by argparse"},
)

// pythonDialsSSH are the operations over telnet on the models that also have
// SSH: Python main's _cli_client gets no word of which was asked for, and
// builds an SSH session whenever the model has one. names gives the names a
// test has for its cases of an operation, if any.
func pythonDialsSSH(names func(op string) []string) []difference {
	var out []difference
	for _, m := range model.Models() {
		if !m.HasBackend(model.BackendSSH) || !m.HasBackend(model.BackendTelnet) {
			continue
		}
		for _, op := range slices.Concat(capabilities.ReadOperations, sharedWrites()) {
			if !supports(m, model.BackendTelnet, op.Name) {
				continue
			}
			for _, name := range names(op.Name) {
				out = append(out, difference{
					cases: strings.Join([]string{m.Key, "telnet", name}, "/"),
					parts: []string{"transport"},
					why:   "Python takes telnet for SSH in _cli_client",
				})
			}
		}
	}
	// The waiting operations run on one model for each backend (see waitTools).
	for _, op := range []string{"cycle_poe", "clear_poe_fault"} {
		out = append(out, difference{"m4300-16x/telnet/" + op, []string{"transport"}, "Python takes telnet for SSH in _cli_client"})
	}
	return out
}
