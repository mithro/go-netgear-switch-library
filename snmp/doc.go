// Package snmp reads and configures NETGEAR switches over SNMP v2c.
//
// Most programs should use the root package,
// github.com/mithro/go-netgear-switch-library, which picks a backend per model.
// Use this package directly to talk SNMP to a switch without the root
// package, to supply your own transport, or to reuse the OIDs and parsers.
//
// # Getting started
//
// A [Reader] needs a [Client] and a [model.SwitchModel]:
//
//	m, err := model.GetModel("gsm7252ps")
//	if err != nil {
//		return err
//	}
//	client := snmp.NewGoSNMPClient("192.0.2.10", "public")
//	reader, err := snmp.NewReader(client, m)
//	if err != nil {
//		return err
//	}
//	ports, err := reader.GetPorts(ctx)
//
// A [Writer] is made the same way with [NewWriter], from a client whose
// community has write access. If the model is not known, [ReadSystemInfo] asks
// the switch.
//
// [GoSNMPClient] is the transport supplied here. Anything with the methods of
// [Client] or [WriteClient] can replace it. The virtual package serves
// simulated switches on a loopback port, for trying this out without hardware.
//
// # Which switches
//
// The Fully Managed and Smart Managed Pro models have an SNMP agent: m4300-24x,
// m4300-16x, gsm7252ps, gsm7228ps (also found as "s3300"), gs728tpp, m7300 and
// xs748t. The last two are registered from specifications, with no capture of a
// real switch behind them (see [model.SwitchModel] field Verified). The Plus
// models gs110emx, gs305ep and gs105pe have none, and [NewReader] and
// [NewWriter] refuse them.
//
// # What is read from where
//
// Most reads use standard MIBs, so they work on every model:
//
//   - ports and counters: IF-MIB, with duplex and flow control from
//     EtherLike-MIB where the agent has those columns, and its FCS and alignment
//     errors and collisions
//   - VLANs and PVIDs: Q-BRIDGE-MIB
//   - MAC table: Q-BRIDGE-MIB, mapped to interfaces through BRIDGE-MIB
//   - LLDP neighbours: LLDP-MIB
//   - PoE and its power budget: POWER-ETHERNET-MIB (RFC 3621); the delivered
//     power of a port is a vendor column
//   - management address: the RFC 1213 address and route tables, with the RFC
//     4293 address table as a fallback for the M4300-16X
//   - host name: sysName
//
// Sensors, remote logging, the event log and the delivered PoE power come from
// the NETGEAR vendor subtree. Its root is 1.3.6.1.4.1.4526.10 on Fully Managed
// models and 1.3.6.1.4.1.4526.11 on Smart Managed Pro ones; see
// [GetVendorOids]. The gs728tpp has no vendor subtree. There GetSensors lists
// the fans and power supplies from ENTITY-MIB without values, the delivered PoE
// power is nil, and GetSyslog, GetEventLog, SetSyslogEnabled,
// RemoveSyslogCollector, SetMgmtIP, SaveConfig and the operations on communities are
// refused.
//
// A model's sysObjectID is a product identifier, not the root of its vendor
// data. The S3300 reports 4526.100.10.19 while its data is under 4526.11.
//
// # What is not available
//
// These return an error wrapping [model.ErrUnsupportedCapability], never an
// empty result:
//
//   - every model: GetUsers, GetServices, GetSSHHostKeyStatus, SetService,
//     GenerateSSHHostKey, DeleteSSHHostKey, UploadSSHHostKeySCP, AddSyslogCollector,
//     GetHTTPSCertificateStatus, GenerateHTTPSCertificate, DeleteHTTPSCertificate
//   - models without PoE ports: GetPoE, GetPoEBudget and the PoE writes
//   - gs728tpp: the vendor operations listed above, and CreateVlan, because its
//     agent refuses to create a VLAN row
//   - every model except gsm7252ps and gsm7228ps: GetEventLog, SaveConfig
//   - m7300 and xs748t: GetSNMPAccess and the writes of communities
//   - gs728tpp, m7300 and xs748t: SetPortSpeed and SetFlowControl
//   - every model except m4300-24x: SetMgmtIP
//   - every model except gsm7252ps, gsm7228ps and m4300-16x: SetPoEConfig; on these it
//     has all settings but the power mode
//
// # Communities
//
// [Reader.GetSNMPAccess] and the Writer's AddSNMPCommunity, ChangeSNMPCommunity and
// RemoveSNMPCommunity follow the text of NETGEAR's MIB; nobody has used that table on a
// real switch. The names of communities are secrets, and no error contains one.
// Package fastpath has the same operations for the command line.
//
// # Writes
//
// Every write reads the switch back afterwards. If the new state is not there,
// it returns a [*model.WriteVerificationError] holding the state before and
// after. If the switch accepted the write and reading back failed, the error wraps
// [model.ErrNotReadBack]. A write that disrupts a port listed in [WithProtectedPorts] is refused
// with [model.ErrProtectedPort] unless force is true. [Writer.SetMgmtIP] always
// needs force, and uses OIDs that have not been confirmed on a real switch.
//
// A VLAN ID outside 1 to 4094, or a port outside 1 to the model's PortCount, gives
// an error wrapping [model.ErrSNMP] and [model.ErrConfig], and nothing is sent.
// PortCount can be higher than the number of ports: it is 28 on the 24-port M4300-24X.
//
// [Writer.CyclePoE] and [Writer.ClearPoEFault] turn PoE off and on in separate
// requests. If they fail or are cancelled in between, they put PoE back as it was
// and say in the error how it was left.
//
// Writes change the running configuration only. [Writer.SaveConfig] saves it on
// gsm7252ps and gsm7228ps. It has not been run on a real switch. On gsm7228ps every login
// to the web UI, by anybody, saves too. Whether an SNMP write does is not known.
//
// VLAN membership is written in one of two ways, chosen by the SnmpVlanWrite
// field of [model.SwitchModel]:
//
//   - [model.SNMPVlanWriteQBridge]: the standard Q-BRIDGE port bitmaps are
//     read, one port is changed, and they are written back. Used by every model
//     except the two M4300s.
//   - [model.SNMPVlanWriteFastpathSwitchport]: the port's switchport mode and
//     VLANs are written in a vendor table. Used by m4300-24x and m4300-16x,
//     where the standard bitmaps cannot be used for this. Such a port holds one
//     untagged VLAN; see [PlanSwitchportMembership].
//
// On the gsm7228ps the two Q-BRIDGE bitmaps go in separate requests, egress
// first, because its firmware makes a port untagged when its egress bit is set.
//
// # Errors
//
// Transport failures, error statuses from the agent and malformed replies wrap
// [model.ErrSNMP]. Use [errors.Is] with the model.Err values and [errors.As]
// for [*model.WriteVerificationError].
//
// An agent normally does not answer a request whose community it does not
// accept, so a wrong community looks the same as an unreachable switch: a
// timeout. If only writes time out, check the write community.
//
// # Concurrency and closing
//
// [GoSNMPClient] opens a socket for each call and closes it before returning,
// so there is nothing to close. It and [Reader] keep no state between calls and
// may be used from several goroutines. A [Writer] does not lock the switch: two
// membership changes to one VLAN at the same time can undo each other.
package snmp
