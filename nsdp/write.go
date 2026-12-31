package nsdp

// Ported field-for-field from src/netgear_switch/protocols/nsdp/write.py at
// pin b26eb1f in python-netgear-switch-library (frozen snapshot worktree
// go-port-pin-b26eb1f). Any discrepancy
// between this file and that pin is a bug in this file, not a deliberate
// deviation, unless called out in a comment.
//
// UNVERIFIED write path (mirrors the Python module's own house-style
// caveat): this entire NSDP write path -- the WRITE_REQUEST value-TLV
// encodings here plus the v1 XOR auth in auth.go -- is a from-scratch
// addition with ZERO verification against real hardware: the lifted
// gdoc2netcfg/src/nsdp prior art is READ-ONLY, so nothing in it exercises
// writes. The exception is the v2 token (see BuildWriteRequestV2), accepted
// by a real GS110EMX.
// The rest stays UNVERIFIED pending a real capture; verify-after-write at
// the facade layer is the runtime guard against a silently wrong encoding.
// Critically, the reference spec (gdoc2netcfg/docs/nsdp-protocol.md) marks
// PORT_PVID (0x3000) and VLAN_MEMBERS (0x2800) as READ-ONLY (R), unlike
// hostname/ip/netmask/gateway/dhcp_mode/vlan_engine (R/W). Writing
// PVID/VLAN membership via NSDP may therefore be REJECTED by real hardware.
// Do NOT read PvidTLV/VlanMembersTLV's existence here as confirmation those
// tags are writable; their writability is unconfirmed and must be settled
// by a hardware capture.
//
// ResultSuccess/ResultBadPassword (mirroring Python's RESULT_SUCCESS/
// RESULT_BAD_PASSWORD) are already declared in protocol.go.

import (
	"encoding/binary"
	"net"

	"github.com/mithro/go-netgear-switch-library/model"
)

// BuildReadRequest returns a packet asking for the given tags. [UDPClient.Read]
// uses it with a serverMAC of zeros.
func BuildReadRequest(clientMAC, serverMAC []byte, sequence uint32, tags []Tag) Packet {
	pkt := Packet{
		Op:        OpReadRequest,
		ClientMAC: clientMAC,
		ServerMAC: serverMAC,
		Sequence:  sequence,
	}
	for _, tag := range tags {
		pkt.AddTLV(tag, nil)
	}
	return pkt
}

// BuildWriteRequest returns a write packet with v1 authentication: the password
// entry, then tlvs in order. A password that is not ASCII gives an error
// wrapping [model.ErrNSDP].
func BuildWriteRequest(clientMAC, serverMAC []byte, sequence uint32, password string, tlvs []TLVEntry) (Packet, error) {
	passwordTLV, err := PasswordTLV(password)
	if err != nil {
		return Packet{}, err
	}
	pkt := Packet{
		Op:        OpWriteRequest,
		ClientMAC: clientMAC,
		ServerMAC: serverMAC,
		Sequence:  sequence,
	}
	pkt.TLVs = append(pkt.TLVs, passwordTLV)
	pkt.TLVs = append(pkt.TLVs, tlvs...)
	return pkt, nil
}

// BuildWriteRequestV2 returns a write packet with v2 authentication: the token
// entry, then tlvs in order. authToken comes from [AuthV2Password], with a salt
// read just before.
//
// The token has to come first. On a GS110EMX a write starting with the token
// was applied, and one ending with it was rejected with error 13.
func BuildWriteRequestV2(clientMAC, serverMAC []byte, sequence uint32, authToken []byte, tlvs []TLVEntry) Packet {
	pkt := Packet{
		Op:        OpWriteRequest,
		ClientMAC: clientMAC,
		ServerMAC: serverMAC,
		Sequence:  sequence,
	}
	pkt.TLVs = append(pkt.TLVs, TLVEntry{Tag: TagAuthV2Password, Value: authToken})
	pkt.TLVs = append(pkt.TLVs, tlvs...)
	return pkt
}

// PvidTLV returns the entry that sets a port's PVID. A port above 255, a VLAN
// above 65535 or a negative number gives an error wrapping [model.ErrNSDP] and [model.ErrConfig];
// whether they exist is not checked.
func PvidTLV(port, vlan int) (TLVEntry, error) {
	if port < 0 || port > 0xFF {
		return TLVEntry{}, model.ArgumentError(errNSDP("NSDP PORT_PVID port must fit a byte (0-255), got %d", port))
	}
	if vlan < 0 || vlan > 0xFFFF {
		return TLVEntry{}, model.ArgumentError(errNSDP("NSDP PORT_PVID vlan must fit a uint16 (0-65535), got %d", vlan))
	}
	value := make([]byte, 3)
	value[0] = byte(port)
	binary.BigEndian.PutUint16(value[1:3], uint16(vlan))
	return TLVEntry{Tag: TagPortPVID, Value: value}, nil
}

// VlanMembersTLV returns the entry that sets all the ports of a VLAN. members
// lists every member port, tagged or not, and tagged those that are tagged.
// portCount is the number of ports of the switch, which sets the length of the
// two bitmaps. Ports count from 1 and must not exceed portCount: a higher one
// makes its bitmap too long.
//
// A VLAN that is negative or above 65535 gives an error wrapping
// [model.ErrNSDP] and [model.ErrConfig].
func VlanMembersTLV(vlan int, members, tagged []int, portCount int) (TLVEntry, error) {
	if vlan < 0 || vlan > 0xFFFF {
		return TLVEntry{}, model.ArgumentError(errNSDP("NSDP VLAN_MEMBERS vlan must fit a uint16 (0-65535), got %d", vlan))
	}
	width := (portCount + 7) / 8
	value := make([]byte, 2, 2+2*width)
	binary.BigEndian.PutUint16(value, uint16(vlan))
	value = append(value, portsToBitmap(members, width)...)
	value = append(value, portsToBitmap(tagged, width)...)
	return TLVEntry{Tag: TagVLANMembers, Value: value}, nil
}

// IPv4TLV returns an entry holding an address, for [TagIPAddress], [TagNetmask]
// or [TagGateway]. If dotted is not a full IPv4 address the error wraps
// [model.ErrNSDP] and [model.ErrConfig].
func IPv4TLV(tag Tag, dotted string) (TLVEntry, error) {
	ip := net.ParseIP(dotted)
	if ip == nil {
		return TLVEntry{}, model.ArgumentError(errNSDP("NSDP IPv4 TLV: invalid dotted-quad address %q", dotted))
	}
	ip4 := ip.To4()
	if ip4 == nil {
		return TLVEntry{}, model.ArgumentError(errNSDP("NSDP IPv4 TLV: %q is not an IPv4 address", dotted))
	}
	return TLVEntry{Tag: tag, Value: ip4}, nil
}

// DhcpTLV returns the entry that turns DHCP for the management address on or
// off. No [Writer] method uses it.
func DhcpTLV(enabled bool) TLVEntry {
	value := []byte{0x00}
	if enabled {
		value[0] = 0x01
	}
	return TLVEntry{Tag: TagDHCPMode, Value: value}
}

// rebootTLV builds an empty-value REBOOT TLV (tag 0x0013), mirroring Python
// write.reboot_tlv.
//
// DEAD CODE, deliberately preserved: D-NSDP §4.1/§6.8 confirm the pinned
// Python reference itself never wires reboot_tlv into any write-facade
// method or NsdpWriter -- it exists there purely as a unit-tested encoder
// with no caller, because a reboot write op is unverified against real
// hardware. This function is kept unexported (not part of this package's
// write-builder API surface) for the same reason: it must not be wired into
// a future BackendWriter.Reboot without a hardware capture confirming the
// tag is honoured. If BackendWriter ever grows a Reboot method, the NSDP
// writer's implementation should return model.ErrUnsupportedCapability, NOT
// call this.
func rebootTLV() TLVEntry {
	return TLVEntry{Tag: TagReboot, Value: []byte{}}
}
