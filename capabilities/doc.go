// Package capabilities answers whether a switch model supports an operation
// over a backend, and if not, why. It never contacts a switch.
//
// [For] answers for one combination and [Matrix] for many. [ForKey] takes names
// in place of values:
//
//	c, err := capabilities.ForKey("gs110emx", model.BackendSNMP, "get_ports")
//	if err != nil {
//		return err
//	}
//	fmt.Println(c.Support, c.Reason)
//
// The answers are worked out from the same model, page and command tables that
// the backends use. A test compares every verdict with the Python library's at a
// fixed commit. They differ on purpose in nine: "set_pvid" over the web UI of the
// M4300s, GSM7252PS and S3300, and "set_mgmt_ip" over SNMP on every model that
// has a vendor MIB except the M4300-24X. Python calls these supported, but the
// write cannot work, or cannot be checked. "save_config" and "get_poe_budget" are
// not in that Python version.
//
// # Operations
//
// An [Operation] is named in snake case. The name is that of the Switch method
// in the root package: "get_vlans" is Switch.GetVLANs and "set_poe" is
// Switch.SetPoE. [Operations] lists them all, [ReadOperations] and
// [WriteOperations] list each kind, and [OperationByName] finds one. Identify,
// Snapshot, ResolveBackend and EventLogPortName are not in the table.
//
// # Verdicts
//
// [SupportSupported] means that the library implements the operation for that
// model and backend. It does not mean that it has been run on a real switch.
// The other verdicts come with a reason. They say what this library does, and
// not always what the switch could do: "save_config" over HTTP, for example, is not
// implemented, although NETGEAR's manual for the M4300 has a web page for it.
//
// The tables at the end of this documentation show every verdict.
package capabilities

//go:generate go test -run ^TestSupportTablesAreCurrent$ -update .
