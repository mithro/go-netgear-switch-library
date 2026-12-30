// Package nsdp reads and configures NETGEAR Plus switches over NSDP, the
// NETGEAR Switch Discovery Protocol.
//
// Most programs should use the root package,
// github.com/mithro/go-netgear-switch-library, which picks a backend per model.
// Use this package directly to talk NSDP to a switch without the root
// package, to supply your own transport, or to encode and decode packets.
//
// NSDP is a request and response protocol over UDP. NETGEAR does not document
// it. Besides the web interface it is the only way to manage a Plus switch.
//
// # Getting started
//
// A [Reader] needs a [Client] and a [model.SwitchModel]:
//
//	m, err := model.GetModel("gs110emx")
//	if err != nil {
//		return err
//	}
//	client, err := nsdp.NewUDPClient("192.0.2.10")
//	if err != nil {
//		return err
//	}
//	reader, err := nsdp.NewReader(client, m)
//	if err != nil {
//		return err
//	}
//	ports, err := reader.GetPorts(ctx)
//
// A [Writer] is made with [NewWriter], from the same client and the switch's
// admin password. Reading needs no password. The virtual package serves
// simulated switches on a loopback port, for trying this out without hardware.
//
// # Which switches
//
// The models gs110emx, gs305ep and gs105pe have NSDP. [NewReader] and
// [NewWriter] refuse every other model.
//
// # What it can do
//
// Reads: port link and speed, traffic counters, VLANs, PVIDs, the management
// address and the host name. [Reader.GetDevice] returns everything the switch
// reports in one record, including the serial number, firmware version, QoS
// mode, port mirroring, IGMP snooping and loop detection.
//
// Writes: PVID, VLAN membership, creating and deleting a VLAN, port
// description, host name and the management address.
//
// The rest returns an error wrapping [model.ErrUnsupportedCapability]. For the
// MAC table, LLDP, sensors and PoE this is a limit of the protocol: a sweep of
// every tag on a GS110EMX (firmware 1.0.2.8, 2026-07-30) found nothing for
// them. Turning a port on or off is refused because no tag has been shown to do
// it. Use the HTTP backend for PoE and for port state. The PoE power budget is
// refused as unverified: that switch has no PoE, so its tags cannot show whether
// there is one for it.
//
// # Limits of the data
//
// NSDP reports less than other backends, and the shared types show this:
//
//   - A port's AdminEnabled is always true, because a port that is turned off
//     looks like one with no link.
//   - The text an operator gave a port is its Description. Name is nil.
//   - The counters have bytes and CRC errors but no packet counts.
//   - VLANs have no names.
//
// # Writes
//
// Every write reads the switch back afterwards. If the new state is not there,
// it returns a [*model.WriteVerificationError] holding the state before and
// after. Changes to a port listed in [WithProtectedPorts] are refused with
// [model.ErrProtectedPort] unless force is true. [Writer.SetMgmtIP] and
// [Writer.DeleteVlan] always need force.
//
// A VLAN ID outside 1 to 4094, or a port outside 1 to the model's PortCount, gives
// an error wrapping [model.ErrNSDP], and nothing is sent.
//
// There are two ways to send the password. A switch says which it wants in
// [TagAuthV2Encpass], and [UDPClient] asks before its first write:
//
//   - v1: the password, XORed with a fixed key; see [EncodePasswordV1].
//   - v2: an 8-byte token made from the password, the switch's MAC address and
//     a salt that changes on every read; see [AuthV2Password]. A GS110EMX with
//     firmware 1.0.2.8 accepts only this.
//
// Neither is strong protection against someone who can see the traffic. The
// Python project confirmed the v2 scheme on a GS110EMX, and with it the writes of
// PVID, VLAN membership and host name. The other writes have not been confirmed
// on a real switch, and none has been run on one by this library.
//
// After several wrong passwords a switch using v2 refuses writes for a while
// and may stop answering them.
//
// # The packet
//
// A packet is a 32-byte header, a list of entries each made of a tag, a length
// and a value, and an end marker:
//
//	offset  size  field
//	0x00    1     version, always 1
//	0x01    1     operation (Op)
//	0x02    2     result; the error code is its high byte
//	0x04    2     tag blamed for the error, or 0
//	0x06    2     zero
//	0x08    6     client MAC address
//	0x0E    6     switch MAC address
//	0x14    4     sequence number
//	0x18    4     "NSDP"
//	0x1C    4     zero
//	0x20    ...   entries, then ff ff 00 00
//
// Numbers are big-endian. [Packet] and [TLVEntry] encode and decode this, the
// Build functions make requests, the Parse functions decode values, and the
// functions ending in TLV make values to write. None of them does any I/O.
//
// # Transport
//
// [UDPClient] sends to one known address; it does not broadcast and cannot
// discover switches. By default it sends from port 63321 to port 63322. On a
// host with several interfaces, name the one to use with [WithInterface].
//
// # Errors
//
// Error results, malformed packets and timeouts wrap [model.ErrNSDP]. Other
// socket errors, such as a refused connection or a port already in use, are
// returned as they are. An error result names the tag the switch blamed; see
// [CheckResult].
//
// # Concurrency and closing
//
// [UDPClient] opens a socket for each request and closes it afterwards, so
// there is nothing to close. Make one request at a time to a switch. The client
// does not match replies to requests, and overlapping requests share the local
// port. A GS110EMX was also seen to lock out requests when read concurrently.
// On Windows a second request from the same local port fails while the first is
// waiting. Cancelling the context ends a request at once.
package nsdp
