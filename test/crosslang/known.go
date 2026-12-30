//go:build crosslang

package crosslang

import (
	"slices"
	"strings"

	"github.com/mithro/go-netgear-switch-library/capabilities"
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

// plainErrors are the errors that wrap none of the library's own kinds, by some
// of their text. Python raises ValueError for the same arguments. goError calls
// any other such error "unclassified", which agrees with nothing.
var plainErrors = []string{
	"hostname must not be empty",
	"is outside the standard range 0-7",
	"could not parse the private key as an unencrypted PEM",
}

const (
	goFake     = "state of the Go fake"
	pythonFake = "state of the Python fake"
)

// outcomes are what became of a write: Go's library, then Python's, on Go's
// fake; then the same on Python's fake.
func outcomes(goOnGo, pyOnGo, goOnPy, pyOnPy string) parts {
	return parts{"outcome": strings.Join([]string{goOnGo, pyOnGo, goOnPy, pyOnPy}, " | ")}
}

// byLibrary are outcomes that do not depend on the fake.
func byLibrary(goLib, pyLib string) parts { return outcomes(goLib, pyLib, goLib, pyLib) }

// byFake are outcomes that do not depend on the library.
func byFake(goFake, pyFake string) parts { return outcomes(goFake, goFake, pyFake, pyFake) }

// with adds a part to p: the state of a fake, which says who changed it, or a
// reading. A reading that follows a write is given a letter by its value, for
// each write that worked, in the order of outcomes, as read by Go and then by
// Python: "abab" is two writes which Go reads one way and Python another.
func (p parts) with(name, how string) parts {
	p[name] = how
	return p
}

// onlyPython adds that Python's library changed both fakes and Go's neither.
func (p parts) onlyPython() parts { return p.with(goFake, "Python").with(pythonFake, "Python") }

const (
	ok           = "ok"
	unverified   = "WriteVerificationError"
	unsupported  = "UnsupportedCapabilityError"
	unexpected   = "HttpUnexpectedPageError"
	config       = "ConfigError"
	snmpError    = "SnmpError"
	nsdpError    = "NsdpError"
	cliRejected  = "CliCommandError"
	noVendorWalk = "but the vendor fan/PSU/temperature walk returned nothing"
)

// writeDifferences are the cases in which the libraries or the fakes disagree.
var writeDifferences = known(
	// The reference fake does not have the write.
	difference{"*/snmp/set_hostname/*", byFake(ok, snmpError),
		"Python's fake answers notWritable for sysName, which every SNMP model accepted (see SysName in the snmp package)"},
	difference{"*/nsdp/set_hostname/set", byFake(ok, unverified), noHostnameWrite},
	difference{"*/nsdp/set_hostname/space", byFake(ok, unverified), noHostnameWrite},
	difference{"*/nsdp/set_hostname/too-long", byFake(ok, unverified), noHostnameWrite},
	difference{"gs110emx/http/set_hostname/set", byFake(ok, unverified), noHostnameWrite},
	difference{"gs110emx/http/set_hostname/space", byFake(ok, unverified), noHostnameWrite},
	difference{"*/http/set_mgmt_ip/no-gateway", byFake("HttpError", unverified),
		"Python's fake drops a form field that is empty, so it keeps the old gateway where Go's fake refuses the empty one"},
	difference{"gs305ep/http/create_vlan/vlan-0", parts{"get_vlans": "aaaabbbb"},
		"neither library checks the ID; then Go's fake shows a VLAN 0, which neither can read, and Python's hides it; what the switch does is not known"},
	difference{"*/ssh/upload_certificate_scp/*", outcomes(ok, ok, cliRejected, ok).with(pythonFake, "Python"),
		"Go first reads whether HTTPS is on, and Python's fake does not have show ip http"},

	// Go checks VLAN IDs and ports before it sends anything, and Python sends
	// them. See "SNMP and NSDP writes" in docs/cross-language-divergences.md.
	difference{"*/snmp/create_vlan/vlan-0", byLibrary(snmpError, ok).onlyPython(), checkedFirst},
	difference{"*/snmp/create_vlan/vlan-4095", byLibrary(snmpError, ok).onlyPython(), checkedFirst},
	difference{"*/nsdp/create_vlan/vlan-0", byLibrary(nsdpError, ok).onlyPython(), checkedFirst},
	difference{"*/nsdp/create_vlan/vlan-4095", byLibrary(nsdpError, ok).onlyPython(), checkedFirst},
	difference{"*/snmp/set_pvid/no-such-port", byLibrary(snmpError, unverified).onlyPython(), checkedFirst},
	difference{"*/snmp/set_pvid/port-zero", byLibrary(snmpError, unverified).onlyPython(), checkedFirst},
	difference{"*/nsdp/set_pvid/port-zero", byLibrary(nsdpError, ok).onlyPython(), checkedFirst},
	difference{"[gmx][^4]*/snmp/set_vlan_membership/no-such-port", byLibrary(snmpError, ok).onlyPython(), checkedFirst},
	difference{"[gmx][^4]*/snmp/set_vlan_membership/port-zero", byLibrary(snmpError, ok).onlyPython(), checkedFirst},
	difference{"gs1*/nsdp/set_vlan_membership/no-such-port", byLibrary(nsdpError, unverified).onlyPython(), checkedFirst},
	difference{"gs305ep/nsdp/set_vlan_membership/no-such-port", byLibrary(nsdpError, unverified), checkedFirst},
	difference{"*/nsdp/set_vlan_membership/port-zero", byLibrary(nsdpError, unverified).onlyPython(), checkedFirst},
	difference{"*/nsdp/set_port_description/port-zero", byLibrary(nsdpError, unverified), checkedFirst},
	// Go's fake counts even a write to a port it does not have, as unsaved.
	difference{"*/snmp/set_port_description/no-such-port", byLibrary(snmpError, unverified).with(goFake, "Python"), checkedFirst},
	difference{"*/snmp/set_port_description/port-zero", byLibrary(snmpError, unverified).with(goFake, "Python"), checkedFirst},
	difference{"*/snmp/set_port_enabled/no-such-port", byLibrary(snmpError, unverified).with(goFake, "Python"), checkedFirst},
	difference{"*/snmp/set_port_enabled/port-zero", byLibrary(snmpError, unverified).with(goFake, "Python"), checkedFirst},
	difference{"*/snmp/set_poe/no-such-port", byLibrary(snmpError, unverified).with(goFake, "Python"), checkedFirst},
	difference{"*/snmp/set_poe/port-zero", byLibrary(snmpError, unverified).with(goFake, "Python"), checkedFirst},
	difference{"*/snmp/cycle_poe/no-such-port", byLibrary(snmpError, unverified).with(goFake, "Python"), checkedFirst},
	difference{"*/snmp/cycle_poe/port-zero", byLibrary(snmpError, unverified).with(goFake, "Python"), checkedFirst},
	difference{"*/snmp/clear_poe_fault/no-such-port", byLibrary(snmpError, unverified).with(goFake, "Python"), checkedFirst},
	difference{"*/snmp/clear_poe_fault/port-zero", byLibrary(snmpError, unverified).with(goFake, "Python"), checkedFirst},

	// Go refuses a write that it could not verify.
	difference{"gsm72*/snmp/set_mgmt_ip/forced", outcomes(unsupported, unverified, unsupported, ok).onlyPython(), mgmtIPUnverifiable},
	difference{"m4300-16x/snmp/set_mgmt_ip/forced", outcomes(unsupported, unverified, unsupported, ok).onlyPython(), mgmtIPUnverifiable},
	difference{"m7300/snmp/set_mgmt_ip/forced", byLibrary(unsupported, ok).onlyPython(), mgmtIPUnverifiable},
	difference{"xs748t/snmp/set_mgmt_ip/forced", byLibrary(unsupported, ok).onlyPython(), mgmtIPUnverifiable},

	// Python raises something that is not a NetgearSwitchError, or, for text, a
	// plain ValueError. docs/cross-language-divergences.md, slice 05.
	difference{"*/nsdp/set_hostname/not-ascii", byLibrary(nsdpError, "UnicodeEncodeError"), notALibraryError},
	difference{"*/nsdp/set_mgmt_ip/bad-address", byLibrary(nsdpError, "OSError"), notALibraryError},
	difference{"*/nsdp/set_mgmt_ip/no-gateway", byLibrary(nsdpError, "OSError"), notALibraryError},
	difference{"*/nsdp/set_pvid/no-such-port", byLibrary(nsdpError, "ValueError"), notALibraryError},
	difference{"*/nsdp/set_port_description/no-such-port", byLibrary(nsdpError, "ValueError"), notALibraryError},

	// Python's snmpwalk parser takes only the first line of a value, and keeps
	// the backslash that snmpwalk puts before a quote. The write arrived.
	difference{"*/snmp/set_port_description/newline", byLibrary(ok, unverified).with("get_ports", "abab"), "Python misreads snmpwalk's output"},
	difference{"*/snmp/set_port_description/quote", byLibrary(ok, unverified).with("get_ports", "abab"), "Python misreads snmpwalk's output"},

	// Go sends a command line nothing but printable ASCII without quotes, and no
	// space where one word is expected; Python sends what it is given. See
	// "Command-line backend and gngsw" in docs/cross-language-divergences.md.
	// Python sends other text as Latin-1, which both fakes take.
	difference{"*/ssh/create_vlan/name-not-ascii", byLibrary(cliRejected, ok).onlyPython().with("get_vlans", "abbb"), checkedText},
	difference{"*/telnet/create_vlan/name-not-ascii", byLibrary(cliRejected, ok).onlyPython().with("get_vlans", "abbb"), checkedText},
	difference{"*/ssh/set_hostname/not-ascii", byLibrary(cliRejected, ok).onlyPython().with("get_hostname", "abbb"), checkedText},
	difference{"*/telnet/set_hostname/not-ascii", byLibrary(cliRejected, ok).onlyPython().with("get_hostname", "abbb"), checkedText},
	difference{"*/ssh/set_hostname/space", byLibrary(cliRejected, ok).onlyPython(), checkedText},
	difference{"*/telnet/set_hostname/space", byLibrary(cliRejected, ok).onlyPython(), checkedText},
	difference{"*/ssh/set_port_description/not-ascii", byLibrary(cliRejected, ok).onlyPython(), checkedText},
	difference{"*/telnet/set_port_description/not-ascii", byLibrary(cliRejected, ok).onlyPython(), checkedText},
	// Go's fake runs the second line as a command and refuses it; Python's is
	// called without a terminal and takes both lines as one command.
	difference{"*/ssh/set_port_description/newline", outcomes(cliRejected, cliRejected, cliRejected, unverified).with(pythonFake, "Python"), checkedText},
	difference{"*/telnet/set_port_description/newline", outcomes(cliRejected, cliRejected, cliRejected, unverified).with(pythonFake, "Python"), checkedText},
	// Both report a failure, but Python's comes after half the write.
	difference{"*/ssh/create_vlan/name-with-space", parts{}.onlyPython(), halfWritten},
	difference{"*/telnet/create_vlan/name-with-space", parts{}.onlyPython(), halfWritten},
	difference{"*/ssh/create_vlan/no-name", parts{}.onlyPython(), halfWritten},
	difference{"*/telnet/create_vlan/no-name", parts{}.onlyPython(), halfWritten},
	difference{"m4300*/ssh/set_mgmt_ip/no-gateway", parts{}.onlyPython(), halfWritten},
	difference{"m4300*/telnet/set_mgmt_ip/no-gateway", parts{}.onlyPython(), halfWritten},
	difference{"gsm72*/ssh/set_mgmt_ip/no-gateway", byLibrary(cliRejected, unverified).onlyPython(), halfWritten},
	difference{"gsm72*/telnet/set_mgmt_ip/no-gateway", byLibrary(cliRejected, unverified).onlyPython(), halfWritten},

	// Go refuses a web write to a port that the switch does not have. Python
	// sends it, or fails on a page which does not list the port, and on the
	// GS305EP and GS105PE takes some for done. *port* is no-such-port and port-zero.
	difference{"gsm72*/http/set_port_enabled/*port*", byLibrary(config, unsupported), noWebPort},
	difference{"m4300*/http/set_port_enabled/*port*", byLibrary(config, unsupported), noWebPort},
	difference{"gs110emx/http/set_port_enabled/*port*", byLibrary(config, unsupported), noWebPort},
	difference{"gs728tpp/http/set_port_enabled/*port*", byLibrary(config, unverified), noWebPort},
	difference{"gsm72*/http/set_poe/*port*", byLibrary(config, unsupported), noWebPort},
	difference{"m4300*/http/set_poe/*port*", byLibrary(config, unsupported), noWebPort},
	difference{"gs305ep/http/set_poe/*port*", byLibrary(config, ok), noWebPort},
	difference{"gs728tpp/http/set_poe/*port*", byLibrary(config, ok), noWebPort},
	difference{"gsm72*/http/cycle_poe/*port*", byLibrary(config, unsupported), noWebPort},
	difference{"m4300*/http/cycle_poe/*port*", byLibrary(config, unsupported), noWebPort},
	difference{"gs305ep/http/cycle_poe/*port*", byLibrary(config, ok), noWebPort},
	difference{"gs728tpp/http/cycle_poe/*port*", byLibrary(config, unverified), noWebPort},
	difference{"gsm72*/http/clear_poe_fault/*port*", byLibrary(config, unsupported), noWebPort},
	difference{"m4300*/http/clear_poe_fault/*port*", byLibrary(config, unsupported), noWebPort},
	difference{"gs305ep/http/clear_poe_fault/*port*", byLibrary(config, ok), noWebPort},
	difference{"gs728tpp/http/clear_poe_fault/*port*", byLibrary(config, unverified), noWebPort},
	difference{"gs728tpp/http/set_port_description/*port*", byLibrary(config, unverified), noWebPort},
	difference{"gs728tpp/http/set_port_speed/*port*", byLibrary(config, unverified), noWebPort},
	difference{"gsm72*/http/set_vlan_membership/*port*", byLibrary(config, unexpected), noWebPort},
	difference{"m4300*/http/set_vlan_membership/*port*", byLibrary(config, unexpected), noWebPort},
	difference{"gs[13]05*/http/set_vlan_membership/*port*", byLibrary(config, unverified), noWebPort},
	difference{"gs728tpp/http/set_vlan_membership/*port*", byLibrary(config, unverified).onlyPython(), noWebPort},
	difference{"gs728tpp/http/set_pvid/*port*", byLibrary(config, unverified).onlyPython(), noWebPort},
	difference{"gs305ep/http/set_pvid/no-such-port", byLibrary(config, unverified).onlyPython(), noWebPort},
	difference{"gs105pe/http/set_pvid/no-such-port", byLibrary(config, ok).onlyPython(), noWebPort},
	difference{"gs[13]05*/http/set_pvid/port-zero", byLibrary(config, unverified), noWebPort},

	// Go refuses every web PVID on these four before it asks for a page.
	difference{"gsm72*/http/set_pvid/existing-vlan", byLibrary(unsupported, unexpected), noWebPVID},
	difference{"m4300*/http/set_pvid/existing-vlan", byLibrary(unsupported, unexpected), noWebPVID},

	// GS110EMX, web. Python cannot read the page that these start from, and its
	// fake serves pages as it expects them.
	difference{"gs110emx/http/delete_vlan/existing", outcomes(unsupported, unexpected, unexpected, unsupported), emxPages},
	difference{"gs110emx/http/set_pvid/existing-vlan", emxWrite(unverified).with(goFake, "Go"), emxPages},
	difference{"gs110emx/http/set_pvid/protected-forced", emxWrite(unverified).with(goFake, "Go"), emxPages},
	difference{"gs110emx/http/set_pvid/vlan-1", emxWrite(ok).with("get_vlans", "abba"), emxPages},
	difference{"gs110emx/http/set_vlan_membership/tagged", emxWrite(unexpected).with(goFake, "Go"), emxPages},
	difference{"gs110emx/http/set_vlan_membership/member-to-tagged", emxWrite(unexpected).with(goFake, "Go"), emxPages},
	difference{"gs110emx/http/set_vlan_membership/*untagged", emxWrite(unexpected), emxPages}, // as it was
	difference{"gs110emx/http/set_vlan_membership/excluded", emxWrite(unexpected).with(goFake, "Go"), emxPages},
	difference{"gs110emx/http/set_vlan_membership/member-to-excluded", emxWrite(unexpected).with(goFake, "Go"), emxPages},
	difference{"gs110emx/http/set_vlan_membership/protected-forced", emxWrite(unexpected).with(goFake, "Go"), emxPages},
	difference{"gs110emx/http/set_vlan_membership/excluded-from-vlan-1", outcomes("HttpError", unexpected, unverified, unexpected), emxPages},
	// Go refuses the port before it reads any page.
	difference{"gs110emx/http/set_pvid/no-such-port", byLibrary(config, unexpected), emxPages},
	difference{"gs110emx/http/set_pvid/port-zero", byLibrary(config, unexpected), emxPages},
	difference{"gs110emx/http/set_vlan_membership/no-such-port", byLibrary(config, unexpected), emxPages},
	difference{"gs110emx/http/set_vlan_membership/port-zero", byLibrary(config, unexpected), emxPages},
)

// emxWrite is a write that Go can do to its own fake only.
func emxWrite(goOnPython string) parts {
	return outcomes(ok, unexpected, goOnPython, unexpected).with("get_vlans", "ab")
}

const (
	checkedFirst       = "Go refuses the number before it sends anything"
	checkedText        = "Go refuses the text before it sends anything"
	halfWritten        = "Go refuses the text before it sends anything; Python fails after it changed the switch"
	mgmtIPUnverifiable = "Go refuses what the switch's agent would not report back; Python writes, then may fail to verify"

	noHostnameWrite  = "Python's fake ignores a new name, which the switches take (see TagHostname in virtual/state.go)"
	notALibraryError = "Python lets a plain OSError, ValueError or UnicodeEncodeError out where Go returns an NSDP error"
	noWebPort        = "Go refuses the port before it sends the write"
	noWebPVID        = "Go says that the web page is not understood (PVIDWriteRefusal in webui/writer.go); Python fails for want of a hidden field"
	emxPages         = "Python pull request #17, see pendingInPython"

	sdkWrites    = "it is what the SDK writes by itself"
	forceWhen    = "Python says that force is always needed, which it is not in either library"
	moreExact    = "Go says more exactly what both do"
	moreBackends = "Python names only the command line, but SNMP and some web pages have it too"
	noSensors    = "nobody has captured this model's sensors, so its fake has none"
	noWebCapture = "nobody has captured this model's page, so its fake does not have it"
)

// mcpDifferences are the cases in which the two MCP servers disagree, or a
// supported operation fails.
var mcpDifferences = known(
	difference{"gsm72*/snmp/set_mgmt_ip", parts{"result": "unsupported | error", "state": "Python"}, mgmtIPUnverifiable},
	difference{"m4300-16x/snmp/set_mgmt_ip", parts{"result": "unsupported | error", "state": "Python"}, mgmtIPUnverifiable},
	difference{"m7300/snmp/set_mgmt_ip", parts{"result": "unsupported | ok", "state": "Python"}, mgmtIPUnverifiable},
	difference{"xs748t/snmp/set_mgmt_ip", parts{"result": "unsupported | ok", "state": "Python"}, mgmtIPUnverifiable},
	difference{"gsm72*/http/set_pvid", parts{"result": "unsupported | error"}, noWebPVID},
	difference{"m4300*/http/set_pvid", parts{"result": "unsupported | error"}, noWebPVID},
	difference{"gs110emx/http/get_vlans", parts{"result": "value | error"}, emxPages},
	difference{"gs110emx/http/snapshot", parts{"result": "value | error"}, emxPages},
	difference{"gs110emx/http/set_pvid", parts{"result": "ok | error", "state": "Go"}, emxPages},
	difference{"gs110emx/http/set_vlan_membership", parts{"result": "ok | error", "state": "Go"}, emxPages},

	difference{"m7300/snmp/get_sensors", parts{success: noVendorWalk}, noSensors},
	difference{"xs748t/snmp/get_sensors", parts{success: noVendorWalk}, noSensors},
	difference{"m4300-16x/http/get_users", parts{success: "no user rows on page"}, noWebCapture},
	difference{"m4300-16x/http/get_services", parts{success: "returned HTTP 404"}, noWebCapture},
)

// mcpToolDifferences are how the tools themselves differ. A description is
// listed by a hash of Python's words: when they change, read them again, and
// then write the hash that the failure gives.
var mcpToolDifferences = known(
	difference{"*", parts{"unknown arguments": "refused | dropped", "titles": "no | yes"}, sdkWrites},
	// Python's schema for an object allows any object at all.
	difference{"[^gs]*", parts{"output schema": "no | yes"}, sdkWrites},
	difference{"set_*", parts{"output schema": "no | yes"}, sdkWrites},
	difference{"get_device", parts{"output schema": "no | yes"}, sdkWrites},
	difference{"get_event_log", parts{"output schema": "no | yes"}, sdkWrites},

	difference{"clear_poe_fault", parts{"description": "8a0814bb"}, forceWhen},
	difference{"create_vlan", parts{"description": "8e20e229"}, forceWhen},
	difference{"cycle_poe", parts{"description": "81791295"}, forceWhen},
	difference{"delete_vlan", parts{"description": "2d1294be"}, forceWhen},
	difference{"set_poe", parts{"description": "d51fa338"}, forceWhen},
	difference{"set_port_enabled", parts{"description": "2ba18417"}, forceWhen},
	difference{"set_pvid", parts{"description": "b4856127"}, forceWhen},
	difference{"set_vlan_membership", parts{"description": "385ee567"}, forceWhen},
	difference{"remove_syslog_collector", parts{"description": "68cf3feb"}, moreBackends},
	difference{"identify", parts{"description": "8f8fba41"}, moreExact},
	difference{"snapshot", parts{"description": "563c7334"},
		"Python says that several backends are used; in both libraries it is one"},
	difference{"upload_certificate", parts{"description": "733d9fcd"}, moreExact},
	difference{"upload_certificate_scp", parts{"description": "ef233a89"}, moreExact},
)

var mcpArgumentDifferences = known(
	difference{"list-password-in-host", parts{"result": "value | value"},
		"Go shows a host without the password that somebody put in it, and Python shows all of it"},
	difference{"number-as-text", parts{"kind": "tool error | ok", "state": "Python"},
		"the schemas agree that it is an integer; the Go SDK holds callers to that and Python's turns \"2\" into 2"},
	difference{"unknown-argument", parts{"kind": "tool error | value"},
		"the Go SDK refuses an argument the tool does not have; Python's drops it"},
	difference{"unknown-tool", parts{"kind": "protocol error | tool error"},
		"the Go SDK answers with a protocol error and Python's with a tool error"},
)

// cliDifferences are the cases in which the two CLIs disagree, or a supported
// operation fails.
var cliDifferences = known(
	difference{"gsm72*/snmp/set_mgmt_ip", parts{"exit": "1 | 3", "state": "Python"}, mgmtIPUnverifiable},
	difference{"m4300-16x/snmp/set_mgmt_ip", parts{"exit": "1 | 3", "state": "Python"}, mgmtIPUnverifiable},
	difference{"m7300/snmp/set_mgmt_ip", parts{"exit": "1 | 0", "stdout": "nothing | text", "state": "Python"}, mgmtIPUnverifiable},
	difference{"xs748t/snmp/set_mgmt_ip", parts{"exit": "1 | 0", "stdout": "nothing | text", "state": "Python"}, mgmtIPUnverifiable},
	difference{"gs110emx/http/vlans*", parts{"exit": "0 | 1", "stdout": "text | nothing"}, emxPages},
	difference{"gs110emx/http/show*", parts{"exit": "0 | 1", "stdout": "text | nothing"}, emxPages},
	difference{"gs110emx/http/set_pvid", parts{"exit": "0 | 1", "stdout": "text | nothing", "state": "Go"}, emxPages},
	difference{"gs110emx/http/set_vlan_membership", parts{"exit": "0 | 1", "stdout": "text | nothing", "state": "Go"}, emxPages},

	difference{"m7300/snmp/sensors*", parts{success: noVendorWalk}, noSensors},
	difference{"xs748t/snmp/sensors*", parts{success: noVendorWalk}, noSensors},
	difference{"m4300-16x/http/users*", parts{success: "no user rows on page"}, noWebCapture},
	difference{"m4300-16x/http/services*", parts{success: "returned HTTP 404"}, noWebCapture},
)

// cliArgumentDifferences are the command lines the CLIs take differently.
var cliArgumentDifferences = known(
	difference{"backend-upper-case", parts{"exit": "0 | 2", "stdout": "text | nothing"},
		"deliberate, see backendFlag in cmd/gngsw/root.go: Go takes a backend's name in any case, argparse only in lower case"},
	difference{"port-999", parts{"exit": "1 | 3", "state": "Python"}, checkedFirst},
	difference{"port-negative", parts{"exit": "2 | 1"},
		"cobra takes -2 for an option, and says so; argparse takes it for a port, which Python then sends to the switch"},
	difference{"port-spaces", parts{"exit": "2 | 0", "stdout": "nothing | text", "state": "Python"},
		"Python's int() ignores spaces around a number and Go's does not"},
	difference{"abbreviated-option", parts{"exit": "2 | 0", "stdout": "nothing | text"},
		"argparse takes the start of an option's name for the whole, and cobra does not"},
	difference{"help", parts{"stdout": "text | text"}, "help is laid out by cobra and by argparse"},
	difference{"help-command", parts{"stdout": "text | text"}, "help is laid out by cobra and by argparse"},
)
