// Package model holds the data types, errors and switch registry shared by
// every other package of this library.
//
// Most callers do not import it. The root package, netgearswitch, re-exports
// the types, enums and errors a caller of a Switch needs, so
// netgearswitch.PortStatus and model.PortStatus are the same type. Import model
// directly when working with one protocol package (snmp, nsdp, webui, fastpath)
// on its own.
//
// # Data types
//
// A read returns one of these:
//
//   - [PortStatus]: admin state, link, speed, duplex, flow control, name,
//     description
//   - [PortStats]: traffic and error counters
//   - [VLANInfo] and [Pvid]: VLAN membership and default VLANs
//   - [LLDPNeighbor] and [MacEntry]: what is attached to each port
//   - [PoEStatus]: Power over Ethernet state, power drawn and configuration
//   - [PoEBudget]: Power over Ethernet power available and in use
//   - [Sensor]: temperature, fan and power-supply readings
//   - [MgmtIPConfig] and [IPv6Config]: the switch's own addresses
//   - [SwitchUser], [ServiceStatus], [SyslogConfig], [EventLog]: accounts,
//     management services, remote logging, and the switch's own log
//   - [NsdpDevice]: everything a Plus-class switch reports over NSDP
//   - [SwitchData]: one of each common read, as returned by Switch.Snapshot
//   - [SNMPAccess]: who may use SNMP
//   - [SSHHostKeyStatus]: which SSH host keys the switch says it has
//   - [HTTPSCertificateStatus]: whether the switch says it has an HTTPS certificate
//   - [PresentedCertificate] and [PresentedHostKey]: what its servers present
//
// Some changes say what they did: [SetServiceResult], [SNMPCommunityResult],
// [SSHHostKeyResult], [HTTPSCertificateResult], [IPv6ChangeResult] and [SaveConfigResult].
// [PoEConfig] and [SNMPCommunitySettings] are what to set.
//
// # Nil means unknown
//
// A field that some backend cannot report is a pointer. Nil means "this backend
// did not report it", never zero, off or empty. For example, PortStats.TxErrors
// is nil over NSDP because the protocol has no such counter. Use [Ptr] to build
// a pointer to a literal.
//
// # JSON
//
// What reads and changes return has snake_case JSON tags, which are the output format of
// the gngsw and gngsw-mcp commands. A [Pvid] encodes as a two-element array [port, vlan].
// Call Canonical on a [SwitchData] or [NsdpDevice] before encoding it to get [] in place
// of null for collections.
//
// # Registry
//
// [Models] lists the switch models this library knows. [GetModel] looks one up
// by key, such as "gsm7252ps". A [SwitchModel] names the backends the model
// speaks and its port counts. SwitchModel.Verified is false for the two models
// that were registered from a data sheet without access to a switch.
//
// What each model supports over each backend, operation by operation, is
// answered by package capabilities.
//
// # Errors
//
// Failures wrap one of the sentinel errors declared here, such as
// [ErrUnsupportedCapability] or [ErrCredential]; test for them with errors.Is.
// A write that was sent but did not read back as requested returns a
// [WriteVerificationError]; get at it with errors.As.
package model
