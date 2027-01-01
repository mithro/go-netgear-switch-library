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
// request that adds each, if there is one. No test here runs them. Once Python has one,
// TestMCPTools fails until the entry is removed, and TestWrites and TestCLI then
// ask for its cases (writeOps, cliWrite, and the calls in libraries.go and
// worker.py).
var pendingWrites = map[string]string{
	"save_config":    "#35, over SNMP only",
	"set_poe_config": "no pull request yet",
	"set_service":    "none: Python deliberately has no service writes",

	"add_snmp_community":    snmpAccess,
	"change_snmp_community": snmpAccess,
	"remove_snmp_community": snmpAccess,

	"set_ipv6_address":    "none yet: Python's issue #28 and its plan, #29",
	"delete_ipv6_address": "none yet: Python's issue #28 and its plan, #29",
	"set_ipv6_gateway":    "none yet: Python's issue #28 and its plan, #29",
	"set_ipv6_enabled":    "none: not even in Python's plan, #29",
	"delete_ipv6_gateway": "none: not even in Python's plan, #29",

	"generate_ssh_host_key":   "none: Python does nothing with host keys",
	"upload_ssh_host_key_scp": "none: Python does nothing with host keys",
	"delete_ssh_host_key":     "none: Python does nothing with host keys",

	"generate_https_certificate": "none: Python only uploads certificates",
	"delete_https_certificate":   "none: Python only uploads certificates",
}

const snmpAccess = "none yet: Python has nothing for SNMP access"

// onlyGoHas reports whether only Go has op, which Python has elsewhere, on m over b. The
// other tests leave it out, and TestWrites checks that Python refuses it still.
func onlyGoHas(m *model.SwitchModel, b model.Backend, op string) bool {
	switch op {
	case "set_port_speed", "set_flow_control":
		return (b == model.BackendHTTP || b == model.BackendSNMP) && m.Key != "gs728tpp" && supports(m, b, op)
	case "set_port_description":
		return b == model.BackendHTTP && m.Key != "gs728tpp" && supports(m, b, op)
	case "set_mgmt_ip":
		return b == model.BackendHTTP && m.Key == "gs110emx"
	case "get_poe_budget":
		return m.Key == "m4300-16x" && (b == model.BackendSSH || b == model.BackendTelnet)
	}
	return false
}

// goOnlyReads are the read tools that only Go has. Those that use a backend are in the
// capability table too, and sharedReads leaves them out. Once Python has one,
// TestMCPTools fails until the entry is removed.
var goOnlyReads = map[string]string{
	"get_https_certificate":        "none: Python does not look at certificates",
	"get_ssh_host_key":             "none: Python does not show host keys",
	"get_ssh_host_key_status":      "none: Python does nothing with host keys",
	"get_https_certificate_status": "none: Python only uploads certificates",
	"get_snmp_access":              snmpAccess,
	"get_ipv6_config":              "none yet: Python's issue #28 and its plan, #29",
	"get_support":                  "none: Python keeps the reasons in its library",
}

// sharedReads are the read operations that both libraries have.
func sharedReads() []capabilities.Operation {
	return slices.DeleteFunc(slices.Clone(capabilities.ReadOperations), func(op capabilities.Operation) bool {
		return goOnlyReads[op.Name] != ""
	})
}

// sharedWrites are the write operations that both libraries have.
func sharedWrites() []capabilities.Operation {
	return slices.DeleteFunc(slices.Clone(capabilities.WriteOperations), func(op capabilities.Operation) bool {
		return pendingWrites[op.Name] != ""
	})
}

// plainErrors are errors that match ErrConfig at most, by some of their text.
// Python raises ValueError for the same arguments. goError calls any other error
// without a kind "unclassified", which agrees with nothing.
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

// onlyGoWritesPVID is the web PVID of the GSM7252PS, which Python's fake has no form for.
var onlyGoWritesPVID = outcomes(ok, unexpected, unexpected, unexpected).with(goFake, "Go")

// byLibrary are outcomes that do not depend on the fake.
func byLibrary(goLib, pyLib string) parts { return outcomes(goLib, pyLib, goLib, pyLib) }

// byFake are outcomes that do not depend on the library.
func byFake(goFake, pyFake string) parts { return outcomes(goFake, goFake, pyFake, pyFake) }

// byFakeRead is a reading that depends on the fake alone, after a write that
// every library made of either fake; see with. It says only that the fakes
// differ, not how: another change to what either fake then shows, in get_vlans
// for one, would go unnoticed in these cases.
func byFakeRead(read string) parts { return parts{read: "aaaabbbb"} }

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

// powerInUse is the consumed_mw of get_poe_budget on Go's fake and on Python's,
// where they differ: two captures show different numbers, and Python's fake has
// both, by protocol, while Go's has one. A PoE write changes neither number, so
// compareWrite takes them for equal and any other number for a difference. When
// Python's fake gets Go's number, remove the entry.
var powerInUse = map[string]map[string]int{
	"gsm7252ps/snmp": {"Go": 37700, "Python": 37600},
	"gsm7228ps/snmp": {"Go": 128200, "Python": 128300},
	"gsm7228ps/http": {"Go": 128200, "Python": 126200},
}

const (
	ok           = "ok"
	unverified   = "WriteVerificationError"
	protected    = "ProtectedPortError"
	unsupported  = "UnsupportedCapabilityError"
	unexpected   = "HttpUnexpectedPageError"
	config       = "ConfigError"
	snmpError    = "SnmpError"
	nsdpError    = "NsdpError"
	cliRejected  = "CliCommandError"
	notRead      = "certificate could not be read"
	noVendorWalk = "but the vendor fan/PSU/temperature walk returned nothing"
)

// gs305epVLANs are the outcomes of a VLAN write on the web page of a GS305EP: each
// library fails on the other's fake, which answers its page with 404.
func gs305epVLANs(goLib, pyLib string) parts { return outcomes(goLib, "HttpError", "HttpError", pyLib) }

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
	difference{"*/ssh/upload_certificate_scp/*", outcomes(ok, ok, cliRejected, ok).with(pythonFake, "Python"),
		"Go first reads whether HTTPS is on, and Python's fake does not have show ip http"},

	difference{"gsm7228ps/http/upload_certificate/forced", outcomes(ok, ok, notRead, ok), looksAfterwards},
	difference{"gs728tpp/http/upload_certificate/forced", outcomes(ok, ok, notRead, ok), looksAfterwards},
	difference{"gsm7228ps/http/upload_certificate/bad-cert", byLibrary(config, ok).onlyPython(), checksFiles},
	difference{"gs728tpp/http/upload_certificate/bad-cert", byLibrary(config, ok).onlyPython(), checksFiles},
	difference{"gsm7228ps/http/upload_certificate/bad-key", byLibrary(config, ok).onlyPython(), checksFiles},
	difference{"gs728tpp/http/upload_certificate/bad-key", byLibrary(config, "ValueError"), checksFiles},

	// Nothing listens for SSH in these.
	difference{"m4300*/snmp/upload_certificate_scp/server", byLibrary("CliTransportError", "CliConnectError"), connectError},
	difference{"m4300*/http/upload_certificate_scp/server", byLibrary("CliTransportError", "CliConnectError"), connectError},
	difference{"gsm7252ps/snmp/upload_certificate_scp/server", byLibrary("CliTransportError", "CliConnectError"), connectError},
	difference{"gsm7252ps/http/upload_certificate_scp/server", byLibrary("CliTransportError", "CliConnectError"), connectError},

	difference{"m4300*/*[ht]/set_flow_control/on", outcomes(ok, ok, cliRejected, ok).with(pythonFake, "Python"), symmetric},
	difference{"m4300*/*[ht]/set_flow_control/protected-forced", outcomes(ok, ok, cliRejected, ok).with(pythonFake, "Python"), symmetric},

	// Go's fake has one state behind every protocol; Python's does not. The
	// libraries agree with each other on each fake. See "One state behind every
	// protocol of the fake" in docs/cross-language-divergences.md. *[ht] is ssh
	// and telnet.
	difference{"gsm7252ps/http/set_port_enabled/off", byFakeRead("get_ports"), offHasNoLink},
	difference{"gsm7252ps/http/set_port_enabled/protected-forced", byFakeRead("get_ports"), offHasNoLink},
	difference{"m4300-24x/http/set_port_enabled/off", byFakeRead("get_ports"), offHasNoLink},
	difference{"m4300-24x/http/set_port_enabled/protected-forced", byFakeRead("get_ports"), offHasNoLink},
	difference{"gsm72*/snmp/delete_vlan/existing*", byFakeRead("get_pvids"), deletedPVID},
	difference{"gs105pe/http/delete_vlan/existing*", byFakeRead("get_pvids"), deletedPVID},
	difference{"gsm7252ps/http/delete_vlan/existing*", byFakeRead("get_pvids"), deletedPVID},
	difference{"gsm7252ps/http/set_vlan_membership/excluded-from-vlan-1", byFakeRead("get_vlans"), configuredOnly},
	difference{"m4300*/snmp/create_vlan/new", byFakeRead("get_vlans"), trunkJoins},
	difference{"m4300*/snmp/create_vlan/no-name", byFakeRead("get_vlans"), trunkJoins},
	difference{"m4300*/snmp/create_vlan/name-*", byFakeRead("get_vlans"), trunkJoins},
	difference{"m4300*/*[ht]/create_vlan/new", byFakeRead("get_vlans"), trunkJoins},
	// Go refuses this text (see checkedText), so only Python's library writes it.
	difference{"m4300*/*[ht]/create_vlan/name-not-ascii", byLibrary(cliRejected, ok).onlyPython().with("get_vlans", "aabb"), checkedText + "; " + trunkJoins},
	difference{"m4300-16x/http/set_vlan_membership/trunk-to-untagged", byFake("HttpError", ok), trunkRefusedOnWeb},
	difference{"m4300-16x/http/set_vlan_membership/trunk-to-excluded", byFake("HttpError", ok), trunkRefusedOnWeb},
	// The write puts the port in general mode first.
	difference{"m4300*/*[ht]/set_vlan_membership/trunk-to-*", outcomes(protected, ok, ok, ok).with(goFake, "Python").with("get_vlans", "aabbbb"), trunkNeedsForce + "; " + generalLists},
	difference{"m4300*/*[ht]/set_pvid/trunk", outcomes(protected, ok, ok, ok).with(goFake, "Python").with("get_vlans", "aabbbb"), trunkNeedsForce + "; " + generalLists},
	difference{"m4300-24x/*[ht]/set_vlan_membership/member-to-*", byFakeRead("get_vlans"), generalLists},

	// Go checks VLAN IDs and ports before it sends anything, and Python sends
	// them. See "SNMP and NSDP writes" in docs/cross-language-divergences.md.
	difference{"*/snmp/create_vlan/vlan-0", byLibrary(snmpError, ok).onlyPython(), checkedFirst},
	difference{"*/snmp/create_vlan/vlan-4095", byLibrary(snmpError, ok).onlyPython(), checkedFirst},
	difference{"*/nsdp/create_vlan/vlan-0", byLibrary(nsdpError, ok).onlyPython(), checkedFirst},
	difference{"*/nsdp/create_vlan/vlan-4095", byLibrary(nsdpError, ok).onlyPython(), checkedFirst},
	difference{"*/ssh/create_vlan/vlan-*", byLibrary(cliRejected, ok).onlyPython(), checkedFirst},
	difference{"*/telnet/create_vlan/vlan-*", byLibrary(cliRejected, ok).onlyPython(), checkedFirst},
	difference{"*/ssh/set_port_speed/1000-full", byLibrary(unsupported, cliRejected), sameKind},
	difference{"*/telnet/set_port_speed/1000-full", byLibrary(unsupported, cliRejected), sameKind},
	difference{"*/ssh/add_syslog_collector/bad-port", byLibrary(cliRejected, ok).onlyPython(), checkedFirst},
	difference{"*/telnet/add_syslog_collector/bad-port", byLibrary(cliRejected, ok).onlyPython(), checkedFirst},
	difference{"gs[17]*/http/create_vlan/vlan-*", byLibrary("HttpError", ok).onlyPython(), checkedFirst},
	difference{"gs[17]*/http/set_pvid/vlan-0", byLibrary("HttpError", unexpected), checkedFirst},
	difference{"gs[17]*/http/set_pvid/vlan-4095", byLibrary("HttpError", unexpected), checkedFirst},
	difference{"gsm7252ps/http/create_vlan/vlan-*", byLibrary("HttpError", "ValueError"), bothRefuseVLAN},
	difference{"gsm7252ps/http/create_vlan/name-not-ascii", byLibrary("HttpError", "ValueError"), bothRefuseVLAN},
	difference{"gsm7252ps/http/create_vlan/name-too-long", byLibrary("HttpError", "ValueError"), bothRefuseVLAN},
	difference{"*/snmp/set_pvid/no-such-port", byLibrary(snmpError, unverified).onlyPython(), checkedFirst},
	difference{"*/snmp/set_pvid/port-zero", byLibrary(snmpError, unverified).onlyPython(), checkedFirst},
	difference{"*/nsdp/set_pvid/port-zero", byLibrary(nsdpError, ok).onlyPython(), checkedFirst},
	difference{"[gmx][^4]*/snmp/set_vlan_membership/no-such-port", byLibrary(snmpError, ok).onlyPython(), checkedFirst},
	difference{"[gmx][^4]*/snmp/set_vlan_membership/port-zero", byLibrary(snmpError, ok).onlyPython(), checkedFirst},
	difference{"gs1*/nsdp/set_vlan_membership/no-such-port", byLibrary(nsdpError, unverified).onlyPython(), checkedFirst},
	difference{"gs305ep/nsdp/set_vlan_membership/no-such-port", byLibrary(nsdpError, unverified), checkedFirst},
	difference{"*/nsdp/set_vlan_membership/port-zero", byLibrary(nsdpError, unverified).onlyPython(), checkedFirst},
	difference{"*/nsdp/set_port_description/port-zero", byLibrary(nsdpError, unverified), checkedFirst},
	difference{"*/snmp/set_port_description/no-such-port", byLibrary(snmpError, unverified), checkedFirst},
	difference{"*/snmp/set_port_description/port-zero", byLibrary(snmpError, unverified), checkedFirst},
	difference{"*/snmp/set_port_enabled/no-such-port", byLibrary(snmpError, unverified), checkedFirst},
	difference{"*/snmp/set_port_enabled/port-zero", byLibrary(snmpError, unverified), checkedFirst},
	difference{"*/snmp/set_poe/no-such-port", byLibrary(snmpError, unverified), checkedFirst},
	difference{"*/snmp/set_poe/port-zero", byLibrary(snmpError, unverified), checkedFirst},
	difference{"*/snmp/cycle_poe/no-such-port", byLibrary(snmpError, unverified), checkedFirst},
	difference{"*/snmp/cycle_poe/port-zero", byLibrary(snmpError, unverified), checkedFirst},
	difference{"*/snmp/clear_poe_fault/no-such-port", byLibrary(snmpError, unverified), checkedFirst},
	difference{"*/snmp/clear_poe_fault/port-zero", byLibrary(snmpError, unverified), checkedFirst},

	// Go refuses a write that it could not verify.
	difference{"gsm72*/snmp/set_mgmt_ip/forced", outcomes(unsupported, unverified, unsupported, ok).onlyPython(), mgmtIPUnverifiable},
	difference{"m4300-24x/snmp/set_mgmt_ip/forced", byFakeRead("get_mgmt_ip"), dhcpStays},
	difference{"m4300-16x/snmp/set_mgmt_ip/forced", outcomes(unsupported, unverified, unsupported, ok).onlyPython(), mgmtIPUnverifiable},
	difference{"m7300/snmp/set_mgmt_ip/forced", byLibrary(unsupported, ok).onlyPython(), mgmtIPUnverifiable},
	difference{"xs748t/snmp/set_mgmt_ip/forced", byLibrary(unsupported, ok).onlyPython(), mgmtIPUnverifiable},

	// Python raises something that is not a NetgearSwitchError, or, for text, a
	// plain ValueError. docs/cross-language-divergences.md, slice 05.
	difference{"*/nsdp/set_hostname/not-ascii", byLibrary(nsdpError, "UnicodeEncodeError"), notALibraryError},
	difference{"*/nsdp/set_mgmt_ip/bad-address", byLibrary(config, "OSError"), checkedAddress},
	difference{"*/nsdp/set_mgmt_ip/no-gateway", byLibrary(config, "OSError"), checkedAddress},
	difference{"m4300-24x/snmp/set_mgmt_ip/bad-address", byLibrary(config, snmpError), checkedAddress},
	difference{"m4300-24x/snmp/set_mgmt_ip/no-gateway", byLibrary(config, snmpError), checkedAddress},
	difference{"*/http/set_mgmt_ip/bad-address", byLibrary(config, "HttpError"), checkedAddress},
	difference{"*/http/set_mgmt_ip/no-gateway", byLibrary(config, "HttpError"), checkedAddress},
	difference{"*/*[ht]/set_mgmt_ip/bad-address", byLibrary(config, cliRejected), checkedAddress},
	difference{"*/nsdp/set_pvid/no-such-port", byLibrary(nsdpError, "ValueError"), notALibraryError},
	difference{"*/nsdp/set_port_description/no-such-port", byLibrary(nsdpError, "ValueError"), notALibraryError},

	// Python's snmpwalk parser takes only the first line of a value, and keeps
	// the backslash that snmpwalk puts before a quote. The write arrived.
	difference{"*/snmp/set_port_description/newline", byLibrary(ok, unverified).with("get_ports", "abab"), "Python misreads snmpwalk's output"},
	difference{"*/snmp/set_port_description/quote", byLibrary(ok, unverified).with("get_ports", "abab"), "Python misreads snmpwalk's output"},

	// Go sends a command line nothing but printable ASCII without quotes, and no
	// space where one word is expected; Python sends what it is given. See
	// "Command-line backend and gngsw" in docs/cross-language-divergences.md.
	// Python sends other text as Latin-1, which both fakes take, and both libraries
	// read it back.
	difference{"gs*/ssh/create_vlan/name-not-ascii", byLibrary(cliRejected, ok).onlyPython(), checkedText},
	difference{"gs*/telnet/create_vlan/name-not-ascii", byLibrary(cliRejected, ok).onlyPython(), checkedText},
	difference{"*/ssh/set_hostname/not-ascii", byLibrary(cliRejected, ok).onlyPython(), checkedText},
	difference{"*/telnet/set_hostname/not-ascii", byLibrary(cliRejected, ok).onlyPython(), checkedText},
	difference{"*/ssh/set_hostname/space", byLibrary(cliRejected, ok).onlyPython(), checkedText},
	difference{"*/telnet/set_hostname/space", byLibrary(cliRejected, ok).onlyPython(), checkedText},
	difference{"*/ssh/set_port_description/not-ascii", byLibrary(cliRejected, ok).onlyPython(), checkedText},
	difference{"*/telnet/set_port_description/not-ascii", byLibrary(cliRejected, ok).onlyPython(), checkedText},
	// Both report a failure, but Python's comes after half the write.
	difference{"*/ssh/create_vlan/name-with-space", parts{}.onlyPython(), halfWritten},
	difference{"*/telnet/create_vlan/name-with-space", parts{}.onlyPython(), halfWritten},
	difference{"*/ssh/create_vlan/no-name", parts{}.onlyPython(), halfWritten},
	difference{"*/telnet/create_vlan/no-name", parts{}.onlyPython(), halfWritten},
	difference{"m4300*/ssh/set_mgmt_ip/no-gateway", byLibrary(config, cliRejected).onlyPython(), halfWritten},
	difference{"m4300*/telnet/set_mgmt_ip/no-gateway", byLibrary(config, cliRejected).onlyPython(), halfWritten},
	difference{"gsm72*/ssh/set_mgmt_ip/no-gateway", byLibrary(config, unverified).onlyPython(), halfWritten},
	difference{"gsm72*/telnet/set_mgmt_ip/no-gateway", byLibrary(config, unverified).onlyPython(), halfWritten},

	difference{"gsm7252ps/snmp/*_poe*/[^np]*", parts{"get_poe": "abababab"}, otherFault},
	difference{"gsm7252ps/snmp/*_poe*/protected-forced", parts{"get_poe": "abababab"}, otherFault},
	difference{"gs110emx/http/set_port_enabled/o*", parts{"get_ports": "ababcdcd"}, notItsName},
	difference{"gs110emx/http/set_port_enabled/protected-forced", parts{"get_ports": "ababcdcd"}, notItsName},

	// Each library knows only its own fake's PoE pages of the GS305EP, except that
	// Python presses the reset button without reading one.
	difference{"gs305ep/http/set_poe/o*", outcomes(ok, unexpected, unexpected, ok).with("get_poe", "abbc"), inventedPage},
	difference{"gs305ep/http/set_poe/off", parts{goFake: "Go", pythonFake: "Python"}, inventedPage},
	difference{"gs305ep/http/set_poe/protected-forced", outcomes(ok, unexpected, unexpected, ok).with("get_poe", "abbc").with(goFake, "Go").with(pythonFake, "Python"), inventedPage},
	difference{"gs305ep/http/set_poe/*port*", outcomes(config, unexpected, config, ok).with("get_poe", "ab"), inventedPage},
	difference{"gs305ep/http/cycle_poe/cycle", outcomes(ok, ok, unexpected, ok).with("get_poe", "ababbc"), inventedPage},
	difference{"gs305ep/http/cycle_poe/protected-forced", outcomes(ok, ok, unexpected, ok).with("get_poe", "ababbc"), inventedPage},
	difference{"gs305ep/http/cycle_poe/*port*", outcomes(config, ok, config, ok).with("get_poe", "abbc"), inventedPage},
	difference{"gs305ep/http/clear_poe_fault/clear", outcomes(ok, ok, unexpected, ok).with("get_poe", "ababbc"), inventedPage},
	difference{"gs305ep/http/clear_poe_fault/protected-forced", outcomes(ok, ok, unexpected, ok).with("get_poe", "ababbc"), inventedPage},
	difference{"gs305ep/http/clear_poe_fault/*port*", outcomes(config, ok, config, ok).with("get_poe", "abbc"), inventedPage},

	// The same for its VLAN pages. Go also refuses what the switch would drop, or
	// what could change another port.
	difference{"gs305ep/http/set_pvid/vlan-1", gs305epVLANs(ok, ok).with(goFake, "Go").with(pythonFake, "Python").with("get_vlans", "abbc").with("get_pvids", "abca"), inventedPage},
	difference{"gs305ep/http/set_vlan_membership/excluded-from-vlan-1", gs305epVLANs(ok, ok).with(goFake, "Go").with(pythonFake, "Python").with("get_vlans", "abbc").with("get_pvids", "abca"), inventedPage},
	difference{"gs305ep/http/set_vlan_membership/member-to-tagged", gs305epVLANs(ok, ok).with(goFake, "Go").with(pythonFake, "Python").with("get_vlans", "abbc").with("get_pvids", "abca"), inventedPage},
	difference{"gs305ep/http/set_vlan_membership/protected-forced", gs305epVLANs(ok, ok).with(goFake, "Go").with(pythonFake, "Python").with("get_vlans", "abbc").with("get_pvids", "abca"), inventedPage},
	difference{"gs305ep/http/set_vlan_membership/tagged", gs305epVLANs(ok, ok).with(goFake, "Go").with(pythonFake, "Python").with("get_vlans", "abbc").with("get_pvids", "abca"), inventedPage},
	difference{"gs305ep/http/set_pvid/existing-vlan", gs305epVLANs(ok, ok).with("get_vlans", "abbc").with("get_pvids", "abca"), inventedPage},
	difference{"gs305ep/http/set_pvid/protected-forced", gs305epVLANs(ok, ok).with("get_vlans", "abbc").with("get_pvids", "abca"), inventedPage},
	difference{"gs305ep/http/set_vlan_membership/member-to-untagged", gs305epVLANs(ok, ok).with("get_vlans", "abbc").with("get_pvids", "abca"), inventedPage},
	difference{"gs305ep/http/set_vlan_membership/untagged", gs305epVLANs(ok, ok).with("get_vlans", "abbc").with("get_pvids", "abca"), inventedPage},
	difference{"gs305ep/http/set_vlan_membership/excluded", gs305epVLANs(config, ok).with("get_vlans", "ab").with(pythonFake, "Python").with("get_pvids", "ab"), inventedPage},
	difference{"gs305ep/http/set_vlan_membership/member-to-excluded", gs305epVLANs(config, ok).with("get_vlans", "ab").with(pythonFake, "Python").with("get_pvids", "ab"), inventedPage},
	difference{"gs305ep/http/delete_vlan/vlan-1", gs305epVLANs(config, ok).with("get_vlans", "ab").with(pythonFake, "Python").with("get_pvids", "ab"), inventedPage},
	difference{"gs305ep/http/delete_vlan/existing*", gs305epVLANs(config, ok).with("get_vlans", "ab").with(pythonFake, "Python").with("get_pvids", "ab"), inventedPage},
	difference{"gs305ep/http/create_vlan/new", gs305epVLANs(ok, ok).with(goFake, "Go").with(pythonFake, "Python").with("get_vlans", "abbc"), inventedPage},
	difference{"gs305ep/http/create_vlan/name-with-space", gs305epVLANs(ok, ok).with(goFake, "Go").with(pythonFake, "Python").with("get_vlans", "abbc"), inventedPage},
	difference{"gs305ep/http/create_vlan/name-not-ascii", gs305epVLANs(config, ok).with("get_vlans", "ab").with(pythonFake, "Python"), inventedPage},
	difference{"gs305ep/http/create_vlan/no-name", gs305epVLANs(config, ok).with("get_vlans", "ab").with(pythonFake, "Python"), inventedPage},
	difference{"gs305ep/http/create_vlan/name-too-long", gs305epVLANs(config, ok).with("get_vlans", "ab").with(pythonFake, "Python"), inventedPage},
	difference{"gs305ep/http/create_vlan/existing", gs305epVLANs(config, ok).with("get_vlans", "ab"), inventedPage},
	difference{"gs305ep/http/create_vlan/vlan-*", gs305epVLANs("HttpError", ok).with("get_vlans", "ab").with(pythonFake, "Python"), inventedPage},
	difference{"gs305ep/http/set_pvid/vlan-0", gs305epVLANs("HttpError", unexpected), inventedPage},
	difference{"gs305ep/http/set_pvid/vlan-4095", gs305epVLANs("HttpError", unexpected), inventedPage},
	difference{"gs305ep/http/*/no-such-vlan", gs305epVLANs(unexpected, unexpected), inventedPage},
	difference{"gs305ep/http/delete_vlan/protected", gs305epVLANs(protected, protected), inventedPage},
	difference{"gs305ep/http/set_pvid/no-such-port", outcomes(config, "HttpError", config, unverified).with(pythonFake, "Python"), inventedPage},
	difference{"gs305ep/http/set_pvid/port-zero", outcomes(config, "HttpError", config, unverified), inventedPage},
	difference{"gs305ep/http/set_vlan_membership/*port*", outcomes(config, "HttpError", config, unverified), inventedPage},
	difference{"gs305ep/http/delete_vlan", parts{success: "set another PVID first"}, everyVLANIsAPVID},

	// Go refuses a web write to a port that the switch does not have. Python
	// sends it, or fails on a page which does not list the port, and on the
	// GS305EP and GS105PE takes some for done. *port* is no-such-port and port-zero.
	difference{"gsm72*/http/set_port_enabled/*port*", byLibrary(config, unsupported), noWebPort},
	difference{"m4300*/http/set_port_enabled/*port*", byLibrary(config, unsupported), noWebPort},
	difference{"gs110emx/http/set_port_enabled/*port*", byLibrary(config, unsupported), noWebPort},
	difference{"gs728tpp/http/set_port_enabled/*port*", byLibrary(config, unverified), noWebPort},
	difference{"gsm72*/http/set_poe/*port*", byLibrary(config, unsupported), noWebPort},
	difference{"m4300*/http/set_poe/*port*", byLibrary(config, unsupported), noWebPort},
	difference{"gs728tpp/http/set_poe/*port*", byLibrary(config, ok), noWebPort},
	difference{"gsm72*/http/cycle_poe/*port*", byLibrary(config, unsupported), noWebPort},
	difference{"m4300*/http/cycle_poe/*port*", byLibrary(config, unsupported), noWebPort},
	difference{"gs728tpp/http/cycle_poe/*port*", byLibrary(config, unverified), noWebPort},
	difference{"gsm72*/http/clear_poe_fault/*port*", byLibrary(config, unsupported), noWebPort},
	difference{"m4300*/http/clear_poe_fault/*port*", byLibrary(config, unsupported), noWebPort},
	difference{"gs728tpp/http/clear_poe_fault/*port*", byLibrary(config, unverified), noWebPort},
	difference{"gs728tpp/http/set_port_description/*port*", byLibrary(config, unverified), noWebPort},
	difference{"gs728tpp/http/set_port_speed/*port*", byLibrary(config, unverified), noWebPort},
	difference{"gsm72*/http/set_vlan_membership/*port*", byLibrary(config, unexpected), noWebPort},
	difference{"m4300*/http/set_vlan_membership/*port*", byLibrary(config, unexpected), noWebPort},
	difference{"gs105pe/http/set_vlan_membership/*port*", byLibrary(config, unverified), noWebPort},
	difference{"gs728tpp/http/set_vlan_membership/*port*", byLibrary(config, unverified).onlyPython(), noWebPort},
	difference{"gs728tpp/http/set_pvid/*port*", byLibrary(config, unverified).onlyPython(), noWebPort},
	difference{"gs105pe/http/set_pvid/no-such-port", byLibrary(config, ok).onlyPython(), noWebPort},
	difference{"gs105pe/http/set_pvid/port-zero", byLibrary(config, unverified), noWebPort},

	difference{"gs110emx/http/set_pvid/*port*", byLibrary(config, "ValueError"), bothRefuse},
	difference{"gs110emx/http/set_vlan_membership/*port*", byLibrary(config, "ValueError"), bothRefuse},

	// PENDING: only Python's #48 writes this page, and has it in its fake.
	difference{"gsm7252ps/http/set_pvid/existing-vlan", onlyGoWritesPVID, pythonPVIDPage},
	difference{"gsm7252ps/http/set_pvid/vlan-1", onlyGoWritesPVID, pythonPVIDPage},
	difference{"gsm7252ps/http/set_pvid/protected-forced", onlyGoWritesPVID, pythonPVIDPage},
	difference{"gsm7252ps/http/set_pvid/*port*", byLibrary(config, unexpected), noWebPort},
	difference{"gsm7252ps/http/set_pvid/vlan-[04]*", byLibrary("HttpError", unexpected), checkedFirst},

	// Go refuses the web PVID on the others before it asks for a page.
	difference{"gsm7228ps/http/set_pvid/existing-vlan", byLibrary(unsupported, unexpected), noWebPVID},
	difference{"m4300*/http/set_pvid/existing-vlan", byLibrary(unsupported, unexpected), noWebPVID},
)

const (
	symmetric          = "Go sends the flowcontrol symmetric of the M4300's manual, which Python's fake does not know"
	offHasNoLink       = "a port that is off has no link; Python's fake drops it over SNMP and the command line, but not on this web page"
	deletedPVID        = "on Go's fake the ports whose PVID was the VLAN return to VLAN 1, which Python's does only over NSDP and the command line; what a switch does is not known"
	configuredOnly     = "ports 50 and 51 are in a LAG, so they are configured but take no part; Python's web page makes them members whenever any port is written. Go is probably right, but that is inferred: nobody has captured an apply on this page"
	trunkJoins         = "a trunk carries the VLANs that exist and that it allows, which was measured; that it joins a new one at once, as on Go's fake, is assumed. On Python's it joins at the port's next SNMP write"
	trunkRefusedOnWeb  = "Go's fake refuses a trunk port on this page, as the switch does one in access mode; that a trunk is refused is assumed"
	accessRefusedOnWeb = "the switch refuses a port in access mode on this page, which was measured on this model; all its ports are in access or trunk mode"
	generalLists       = "in general mode a port has the VLANs of its general-mode lists, which was measured over SNMP; Python's command line leaves it those that it had"
	trunkNeedsForce    = "Go refuses a trunk port without force, because it would leave trunk mode; Python's fake shows ingress filtering off on every port, so Go does not see a trunk there"
	sameKind           = "Go gives the kind that SNMP and the web pages give"
	checkedFirst       = "Go refuses the number before it sends anything"
	checkedText        = "Go refuses the text before it sends anything"
	checkedAddress     = "Go refuses on every backend, before it sends anything, what can never be a switch's address, netmask or gateway"
	halfWritten        = "Go refuses the text before it sends anything; Python fails after it changed the switch"
	dhcpStays          = "Go's seed has DHCP, as recorded, and Python's has a static address. On both fakes a write over SNMP leaves that as it is; what a switch does is not known"
	webTurnsDHCPOff    = "only Go says that the web page's request turns DHCP off too"
	mgmtIPUnverifiable = "Go refuses what the switch's agent would not report back; Python writes, then may fail to verify"

	notOnThisBackend = "deliberate, see docs/cross-language-divergences.md: the backend cannot do it on this model, and only Go says so in a dry run"
	onlyGoRefusesDry = "deliberate, see docs/cross-language-divergences.md: only Go refuses in a dry run what it would refuse without asking the switch"
	checksFiles      = "Go checks a certificate and its key before it sends them"
	looksAfterwards  = "Go looks at the certificate that the switch presents afterwards, and Python's fake has no HTTPS server"
	warnsOfName      = "Go warns that the certificate does not name the switch"
	connectError     = "both fail to connect; Python has a kind of CliTransportError for that"
	noHostnameWrite  = "Python's fake ignores a new name, which the switches take (see TagHostname in virtual/state.go)"
	notALibraryError = "Python lets a plain OSError, ValueError or UnicodeEncodeError out where Go returns an NSDP error"
	inventedPage     = "Go and its fake follow captures of a real GS305EP or GS308EP, and Python and its fake an invented page"
	everyVLANIsAPVID = "Go does not delete the VLAN of a PVID, and on this fake every VLAN is one"
	linkDrops        = "Go's says that the link drops, and when a setting that is there is not sent again"
	noWebPort        = "Go refuses the port before it sends the write"
	bothRefuse       = "both refuse the port, and Python with a plain ValueError"
	bothRefuseVLAN   = "both refuse what the page does not take, and Python with a plain ValueError"
	onlyGoHostname   = "Python says that these pages lack the host name, and they have it; see \"The host name on the web pages\" in docs/cross-language-divergences.md"
	pythonPVIDPage   = "Go writes the page as a real switch took it; Python's library and fake need its #48 for that"
	noWebPVID        = "Go says that the page was never written on a real switch, or not captured (webui/fastpath_pvid.go); Python fails for want of a hidden field"

	sdkWrites         = "it is what the SDK writes by itself"
	forceWhen         = "Python says that force is always needed, which it is not in either library"
	moreExact         = "Go says more exactly what both do"
	moreBackends      = "Python names only the command line, but SNMP and some web pages have it too"
	valueErrorEscapes = "both libraries raise a plain argument error, which only Python's server passes on as a failed call"
	onUnknown         = "Go says that NSDP does not tell whether a port is on; Python says that it is on"
	notItsName        = "Go reports the text that an operator gave a port as its description, as over NSDP; Python, from this page, as its name"
	moreOnPage        = "Go reads the port descriptions from this page; Python leaves them out"
	otherFault        = "port 6 has the detection status otherFault, which Go reports as a fault and Python over SNMP as unknown"
	noSensors         = "nobody has captured this model's sensors, so its fake has none"
)

// mcpDifferences are the cases in which the two MCP servers disagree, or a
// supported operation fails.
var mcpDifferences = known(
	difference{"*/nsdp/set_hostname/empty", parts{"kind": "error | tool error"}, valueErrorEscapes},
	difference{"*/ssh/set_hostname/empty", parts{"kind": "error | tool error"}, valueErrorEscapes},
	difference{"*/ssh/add_syslog_collector/bad-severity", parts{"kind": "error | tool error"}, valueErrorEscapes},

	difference{"m7300/snmp/get_sensors", parts{success: noVendorWalk}, noSensors},
	difference{"xs748t/snmp/get_sensors", parts{success: noVendorWalk}, noSensors},
	difference{"m4300-24x/http/set_vlan_membership/tagged", parts{success: "switch refused VLAN 4 port 7"}, accessRefusedOnWeb},
	difference{"gsm72*/http/get_hostname", parts{"result": "value | unsupported"}, onlyGoHostname},
	difference{"m4300-24x/http/get_hostname", parts{"result": "value | unsupported"}, onlyGoHostname},
	difference{"gs110emx/http/get_ports", parts{"result": "value | value"}, notItsName},
	difference{"gs110emx/http/snapshot", parts{"result": "value | value"}, notItsName},
	difference{"gsm7252ps/snmp/get_poe", parts{"result": "value | value"}, otherFault},
	difference{"gsm7252ps/snmp/snapshot", parts{"result": "value | value"}, otherFault},
	difference{"gs305ep/http/get_ports", parts{"result": "value | error"}, inventedPage},
	difference{"gs305ep/http/get_poe", parts{"result": "value | error"}, inventedPage},
	difference{"gs305ep/http/get_stats", parts{"result": "value | error"}, inventedPage},
	difference{"gs305ep/http/get_vlans", parts{"result": "value | error"}, inventedPage},
	difference{"gs305ep/http/get_pvids", parts{"result": "value | error"}, inventedPage},
	difference{"gs305ep/http/delete_vlan/existing-forced", parts{success: "set another PVID first"}, everyVLANIsAPVID},
	difference{"gs305ep/http/snapshot", parts{"result": "value | error"}, inventedPage},
	difference{"gsm7228ps/http/upload_certificate/forced", parts{"result": "ok | ok"}, warnsOfName},
	difference{"gs728tpp/http/upload_certificate/forced", parts{"result": "ok | ok"}, warnsOfName},
	difference{"gsm7228ps/http/upload_certificate/not-forced", parts{"result": "error | error"}, warnsOfName},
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
	difference{"get_poe_budget", parts{"description": "7e11736c"},
		"only Go reads the command line of the M4300-16X, where the unit is not known"},
	difference{"get_ports", parts{"description": "93b2ab93"}, onUnknown},
	difference{"get_lldp", parts{"description": "3be3c39c"},
		"Go says what each backend tells of a neighbour, and that the neighbour chooses it"},
	difference{"get_stats", parts{"description": "f50d1ec9"},
		"Go says which counter to watch on which model; see the counters in docs/cross-language-divergences.md"},
	difference{"delete_vlan", parts{"description": "2d1294be"}, forceWhen},
	difference{"set_mgmt_ip", parts{"description": "fdab81af"}, webTurnsDHCPOff},
	difference{"set_poe", parts{"description": "d51fa338"}, forceWhen},
	difference{"set_port_enabled", parts{"description": "2ba18417"}, forceWhen},
	difference{"set_flow_control", parts{"description": "ee89b272"}, linkDrops},
	difference{"set_port_speed", parts{"description": "481ecbf6"}, linkDrops},
	difference{"set_port_description", parts{"description": "c511b0ba"},
		"Go sets it over more web UIs, and says what their request carries; see \"Speed, flow control and description of a port\" in docs/cross-language-divergences.md"},
	difference{"set_pvid", parts{"description": "b4856127"}, forceWhen},
	difference{"set_vlan_membership", parts{"description": "385ee567"}, forceWhen},
	difference{"remove_syslog_collector", parts{"description": "68cf3feb"}, moreBackends},
	difference{"identify", parts{"description": "8f8fba41"}, moreExact},
	difference{"snapshot", parts{"description": "563c7334"},
		"Python says that several backends are used; in both libraries it is one"},
	difference{"upload_certificate", parts{"description": "733d9fcd"}, moreExact},
	difference{"upload_certificate_scp", parts{
		"description":       "ef233a89",
		"argument force":    `required false, {default: false, type: "boolean"} | `,
		"argument cert_pem": `required false, {anyOf: [{type: "null"}, {type: "string"}]} | `,
	}, "only Go needs force, and compares the certificate afterwards"},
)

var mcpArgumentDifferences = known(
	difference{"bad-rate", parts{"result": "value | value"}, "only Go takes 2.5G, and names it"},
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
// operation fails. Where the libraries differ in a write, by writeDifferences,
// so must these, and need no entry.
var cliDifferences = known(
	difference{"gsm72*/http/set_mgmt_ip/forced", parts{"stdout": "text | text"}, webTurnsDHCPOff},
	difference{"m4300*/http/set_mgmt_ip/forced", parts{"stdout": "text | text"}, webTurnsDHCPOff},
	difference{"m7300/snmp/sensors*", parts{success: noVendorWalk}, noSensors},
	difference{"xs748t/snmp/sensors*", parts{success: noVendorWalk}, noSensors},
	difference{"m4300-24x/http/set_vlan_membership/tagged", parts{success: "switch refused VLAN 4 port 7"}, accessRefusedOnWeb},
	difference{"gsm72*/http/hostname*", parts{"stderr": "nothing | text", "exit": "0 | 1", "stdout": "text | nothing"}, onlyGoHostname},
	difference{"m4300-24x/http/hostname*", parts{"stderr": "nothing | text", "exit": "0 | 1", "stdout": "text | nothing"}, onlyGoHostname},
	difference{"gs305ep/http/ports*", parts{"stderr": "nothing | text", "exit": "0 | 1", "stdout": "text | nothing"}, inventedPage},
	difference{"gs305ep/http/stats*", parts{"stderr": "nothing | text", "exit": "0 | 1", "stdout": "text | nothing"}, inventedPage},
	difference{"gs305ep/http/vlans*", parts{"stderr": "nothing | text", "exit": "0 | 1", "stdout": "text | nothing"}, inventedPage},
	difference{"gs305ep/http/pvids*", parts{"stderr": "nothing | text", "exit": "0 | 1", "stdout": "text | nothing"}, inventedPage},
	difference{"gs305ep/http/delete_vlan/existing-forced", parts{success: "set another PVID first"}, everyVLANIsAPVID},
	difference{"gs305ep/http/poe", parts{"stderr": "nothing | text", "exit": "0 | 1", "stdout": "text | nothing"}, inventedPage},
	difference{"gs305ep/http/poe --json", parts{"stderr": "nothing | text", "exit": "0 | 1", "stdout": "text | nothing"}, inventedPage},
	difference{"gs*/nsdp/ports", parts{"stdout": "text | text"}, onUnknown},
	difference{"gs*/nsdp/show", parts{"stdout": "text | text"}, onUnknown},
	difference{"gs110emx/http/ports*", parts{"stdout": "text | text"}, notItsName},
	difference{"gs110emx/http/show*", parts{"stdout": "text | text"}, notItsName},
	difference{"gsm7228ps/http/ports", parts{"stdout": "text | text"}, moreOnPage},
	difference{"gsm7228ps/http/show", parts{"stdout": "text | text"}, moreOnPage},
	difference{"gsm7252ps/snmp/poe", parts{"stdout": "text | text"}, otherFault},
	difference{"gsm7252ps/snmp/poe --json", parts{"stdout": "text | text"}, otherFault},
	difference{"gsm7252ps/snmp/show*", parts{"stdout": "text | text"}, otherFault},
	difference{"gs305ep/http/show*", parts{"stderr": "nothing | text", "exit": "0 | 1", "stdout": "text | nothing"}, inventedPage},
	difference{"gsm7228ps/http/upload_certificate/forced", parts{"stderr": "text | nothing"}, warnsOfName},
	difference{"gs728tpp/http/upload_certificate/forced", parts{"stderr": "text | nothing"}, warnsOfName},
)

// refusesDryRun is when Go refuses what Python does, or only says it would do.
var refusesDryRun = parts{"stderr": "text | nothing", "stdout": "nothing | text", "exit": "1 | 0"}

// refusesDryRunUnforced is refusesDryRun for want of --force.
var refusesDryRunUnforced = parts{"stderr": "text | nothing", "stdout": "nothing | text", "exit": "4 | 0"}

// cliArgumentDifferences are the command lines the CLIs take differently.
var cliArgumentDifferences = known(
	difference{"secret-in-file", parts{"stderr": "nothing | text", "exit": "0 | 2", "stdout": "text | nothing"},
		"only Go has --community-file, --write-community-file and --http-password-file"},
	difference{"dry-run/set_mgmt_ip/[^n]*", refusesDryRun, notOnThisBackend},
	difference{"dry-run/set_mgmt_ip/not-forced", refusesDryRunUnforced, onlyGoRefusesDry},
	difference{"dry-run/set_mgmt_ip/no-gateway", refusesDryRun, notOnThisBackend},
	difference{"dry-run/*/no-such-port", refusesDryRun, onlyGoRefusesDry},
	difference{"dry-run/*/port-zero", refusesDryRun, onlyGoRefusesDry},
	difference{"dry-run/*/vlan-0", refusesDryRun, onlyGoRefusesDry},
	difference{"dry-run/*/vlan-4095", refusesDryRun, onlyGoRefusesDry},
	difference{"dry-run/set_port_speed/1000*-full", refusesDryRun, onlyGoRefusesDry},
	difference{"dry-run/set_port_speed/nonsense", refusesDryRun, onlyGoRefusesDry},
	difference{"dry-run/add_syslog_collector/[^b]*", refusesDryRun, notOnThisBackend},
	difference{"dry-run/add_syslog_collector/bad-port", refusesDryRun, notOnThisBackend},
	difference{"dry-run/upload_certificate/*", refusesDryRun, notOnThisBackend},
	difference{"protected-dry-run", refusesDryRunUnforced, onlyGoRefusesDry},
	difference{"inventory-with-a-useless-pin", refusesDryRun,
		"deliberate, see docs/cross-language-divergences.md: Python ignores the pinned key or certificate; Go refuses one that could never be checked"},
	difference{"backend-upper-case", parts{"stderr": "nothing | text", "exit": "0 | 2", "stdout": "text | nothing"},
		"deliberate, see backendFlag in cmd/gngsw/root.go: Go takes a backend's name in any case, argparse only in lower case"},
	difference{"port-999", parts{"exit": "1 | 3"}, checkedFirst},
	difference{"port-negative", parts{"exit": "2 | 1"},
		"cobra takes -2 for an option, and says so; argparse takes it for a port, which Python then sends to the switch"},
	difference{"port-spaces", parts{"stderr": "text | nothing", "exit": "2 | 0", "stdout": "nothing | text", "state": "Python"},
		"Python's int() ignores spaces around a number and Go's does not"},
	difference{"abbreviated-option", parts{"stderr": "text | nothing", "exit": "2 | 0", "stdout": "nothing | text"},
		"argparse takes the start of an option's name for the whole, and cobra does not"},
	difference{"help", parts{"stdout": "text | text"}, "help is laid out by cobra and by argparse"},
	difference{"help-command", parts{"stdout": "text | text"}, "help is laid out by cobra and by argparse"},
)
