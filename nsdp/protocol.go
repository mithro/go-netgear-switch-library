// protocol.go implements the NETGEAR Switch Discovery Protocol (NSDP) wire
// codec used by NETGEAR's unmanaged-plus "Plus" switches (e.g. GS110EMX,
// GS305EP): a pure, zero-dependency codec with no sockets, no I/O of its
// own (see client.go's UDPClient for the transport). See package nsdp's
// doc comment (doc.go) for the package overview.
//
// Ported field-for-field from
// src/netgear_switch/protocols/nsdp/{protocol.py,auth.py} at pin b26eb1f in
// python-netgear-switch-library (frozen snapshot worktree
// go-port-pin-b26eb1f). Any discrepancy
// between this package and that pin is a bug in this package, not a
// deliberate deviation, unless called out in a comment.

package nsdp

import (
	"encoding/binary"
	"fmt"

	"github.com/mithro/go-netgear-switch-library/model"
)

// Signature is the text that identifies an NSDP packet, at offset 0x18. Treat
// it as read-only.
var Signature = []byte("NSDP")

// EndMarker is the entry that ends every packet: [TagEndOfMark] with length 0.
// Treat it as read-only.
var EndMarker = []byte{0xFF, 0xFF, 0x00, 0x00}

// HeaderSize is the length of a packet header in bytes.
const HeaderSize = 32

// macSize is the fixed wire width of the ClientMAC/ServerMAC header fields
// (struct format "6s").
const macSize = 6

// Values of the Result field of a [Packet]. See also [ResultBadPasswordV2] and
// the ones after it.
const (
	// ResultSuccess is the only value that means success.
	ResultSuccess = 0x0000
	// ResultBadPassword means a v1 password was denied.
	ResultBadPassword = 0x0700
)

// Op says what a packet is. [DecodePacket] accepts only the four values below.
type Op uint8

// Values of [Op].
const (
	// OpReadRequest asks for the tags listed, each with an empty value.
	OpReadRequest Op = 0x01
	// OpReadResponse is the reply to a read.
	OpReadResponse Op = 0x02
	// OpWriteRequest changes settings. Its first entry carries the
	// authentication.
	OpWriteRequest Op = 0x03
	// OpWriteResponse is the reply to a write.
	OpWriteResponse Op = 0x04
)

// String returns the name of the operation, such as "READ_REQUEST", or its
// number for an unknown one.
func (o Op) String() string {
	switch o {
	case OpReadRequest:
		return "READ_REQUEST"
	case OpReadResponse:
		return "READ_RESPONSE"
	case OpWriteRequest:
		return "WRITE_REQUEST"
	case OpWriteResponse:
		return "WRITE_RESPONSE"
	default:
		return fmt.Sprintf("Op(0x%02X)", uint8(o))
	}
}

func isValidOp(o Op) bool {
	switch o {
	case OpReadRequest, OpReadResponse, OpWriteRequest, OpWriteResponse:
		return true
	default:
		return false
	}
}

// Tag identifies what an entry holds. Any value is valid; tags this package
// does not know are kept as they are when a packet is decoded.
type Tag uint16

// Known tags. The comment on each gives the format of its value where this
// package decodes or writes it. For the others only the name and number are
// known here, and nothing in this package reads or writes them. "Not used"
// marks those.
const (
	// TagStartOfMark is not used.
	TagStartOfMark Tag = 0x0000
	// TagEndOfMark ends a packet; see [EndMarker].
	TagEndOfMark Tag = 0xFFFF

	// TagModel is the model name, such as "GS110EMX", in ASCII.
	TagModel Tag = 0x0001
	// TagHostname is the host name, in ASCII. It can be written.
	TagHostname Tag = 0x0003
	// TagMAC is the switch's MAC address, 6 bytes.
	TagMAC Tag = 0x0004
	// TagLocation is not used.
	TagLocation Tag = 0x0005
	// TagIPAddress is the management address, 4 bytes.
	TagIPAddress Tag = 0x0006
	// TagNetmask is the management netmask, 4 bytes.
	TagNetmask Tag = 0x0007
	// TagGateway is the default gateway, 4 bytes.
	TagGateway Tag = 0x0008
	// TagDHCPMode is one byte: 0 for a static address, anything else for DHCP.
	TagDHCPMode Tag = 0x000B
	// TagFirmwareVer1 is the firmware version, in ASCII.
	TagFirmwareVer1 Tag = 0x000D
	// TagFirmwareVer2 is not used.
	TagFirmwareVer2 Tag = 0x000E
	// TagPortCount is the number of ports, one byte.
	TagPortCount Tag = 0x6000
	// TagSerialNumber is the serial number; see [ParseSerial].
	TagSerialNumber Tag = 0x7800

	// TagPassword is the v1 password at the start of a write; see
	// [PasswordTLV].
	TagPassword Tag = 0x000A
	// TagAuthV2Encpass says how the switch wants the password; see
	// [EncpassIsV2].
	TagAuthV2Encpass Tag = 0x0014
	// TagAuthV2Salt is the 4-byte salt for [AuthV2Password]. It changes on
	// every read.
	TagAuthV2Salt Tag = 0x0017
	// TagAuthV2Password is the 8-byte v2 token at the start of a write; see
	// [AuthV2PasswordTLV]. It cannot be read.
	TagAuthV2Password Tag = 0x001A

	// TagPortStatus is a port's link speed and flow control, one entry per
	// port; see [ParsePortStatus].
	TagPortStatus Tag = 0x0C00
	// TagPortStatistics is a port's traffic counters, one entry per port; see
	// [ParsePortStatistics].
	TagPortStatistics Tag = 0x1000

	// TagVLANEngine is the VLAN mode, one byte; see [model.VLANEngine].
	TagVLANEngine Tag = 0x2000
	// TagVLANPortConf is port-based VLAN membership, as opposed to 802.1Q. Not
	// used.
	TagVLANPortConf Tag = 0x2400
	// TagVLANMembers is the ports of an 802.1Q VLAN, one entry per VLAN; see
	// [ParseVlanMembers] and [VlanMembersTLV].
	TagVLANMembers Tag = 0x2800
	// TagMaxVlan is the most VLANs the switch can have; a GS110EMX answered 64.
	// Not used.
	TagMaxVlan Tag = 0x6400
	// TagPortPVID is a port's PVID, one entry per port; see [ParsePortPvid] and
	// [PvidTLV].
	TagPortPVID Tag = 0x3000

	// TagQOSEngine is the QoS mode, one byte.
	TagQOSEngine Tag = 0x3400
	// TagPortQOSPriority is not used.
	TagPortQOSPriority Tag = 0x3800

	// TagIngressRateLimit is not used.
	TagIngressRateLimit Tag = 0x4C00
	// TagEgressRateLimit is not used.
	TagEgressRateLimit Tag = 0x5000
	// TagBroadcastFiltering is one byte: 0 for off, anything else for on.
	TagBroadcastFiltering Tag = 0x5400
	// TagBroadcastBandwidth is not used.
	TagBroadcastBandwidth Tag = 0x5800
	// TagPortMirroring is the port mirroring setting; see [ParsePortMirroring].
	TagPortMirroring Tag = 0x5C00

	// TagIGMPSnooping is the IGMP snooping setting; see [ParseIgmpSnooping].
	TagIGMPSnooping Tag = 0x6800
	// TagBlockUnknownMulticast is not used.
	TagBlockUnknownMulticast Tag = 0x6C00
	// TagIGMPv3HeaderValidation is not used.
	TagIGMPv3HeaderValidation Tag = 0x7000
	// TagIGMPStaticRouterPorts is not used.
	TagIGMPStaticRouterPorts Tag = 0x8000

	// TagLoopDetection is one byte: 0 for off, anything else for on.
	TagLoopDetection Tag = 0x9000
	// TagActiveFirmware is not used.
	TagActiveFirmware Tag = 0x000C

	// TagReboot restarts the switch when written. No exported function here
	// writes it.
	TagReboot Tag = 0x0013
	// TagFactoryReset resets the switch to its factory settings when written.
	// Nothing here writes it.
	TagFactoryReset Tag = 0x0400
	// TagVLANDestroy deletes a VLAN when written; see [VLANDestroyTLV].
	TagVLANDestroy Tag = 0x2C00
	// TagPortName is the description of a port, one entry per port; see
	// [ParsePortName] and [PortNameTLV].
	TagPortName Tag = 0xB000
)

// Error codes, as returned by [Packet.ErrorCode], and the Result values that
// carry them.
const (
	// ErrorDenied means a v1 password was denied.
	ErrorDenied = 0x07
	// ErrorReadOnly is the answer to reading a tag that cannot be read.
	ErrorReadOnly = 0x03
	// ErrorWriteOnly means a tag cannot be written. A GS110EMX also answers it
	// to a write that starts with a malformed v2 token.
	ErrorWriteOnly = 0x04
	// ErrorAuthRejected means the authentication of a write was refused. See
	// [CheckResult] for the two causes.
	ErrorAuthRejected = 0x0D
	// ErrorLocked means writes are locked after repeated wrong passwords.
	ErrorLocked = 0x0E

	// ResultBadPasswordV2 is the Result for [ErrorAuthRejected].
	ResultBadPasswordV2 = 0x0D00
	// ResultLockedV2 is the Result for [ErrorLocked].
	ResultLockedV2 = 0x0E00
	// ResultReadOnly is the Result for [ErrorReadOnly].
	ResultReadOnly = 0x0300
	// ResultWriteOnly is the Result for [ErrorWriteOnly].
	ResultWriteOnly = 0x0400
)

// errNSDP wraps model.ErrNSDP with a formatted message, mirroring the
// python-side ValueError text as closely as Go's error idiom allows.
func errNSDP(format string, a ...any) error {
	return fmt.Errorf("%s: %w", fmt.Sprintf(format, a...), model.ErrNSDP)
}

// TLVEntry is one entry of a packet: a tag and its value. On the wire the
// length stands between them.
type TLVEntry struct {
	// Tag says what the value is.
	Tag Tag
	// Value is the raw value. It is empty in a read request, and must be
	// shorter than 65536 bytes.
	Value []byte
}

// Encode returns the entry as sent: 2 bytes of tag, 2 bytes of length, and the
// value.
func (t TLVEntry) Encode() []byte {
	out := make([]byte, 4+len(t.Value))
	binary.BigEndian.PutUint16(out[0:2], uint16(t.Tag))
	binary.BigEndian.PutUint16(out[2:4], uint16(len(t.Value)))
	copy(out[4:], t.Value)
	return out
}

// DecodeTLV decodes the entry at the start of data and returns it with the
// number of bytes it takes up. The value is a copy. If data ends before the
// entry does, the error wraps [model.ErrNSDP].
func DecodeTLV(data []byte) (TLVEntry, int, error) {
	if len(data) < 4 {
		return TLVEntry{}, 0, errNSDP("NSDP TLV shorter than its 4-byte header")
	}
	tag := binary.BigEndian.Uint16(data[0:2])
	length := int(binary.BigEndian.Uint16(data[2:4]))
	if len(data) < 4+length {
		return TLVEntry{}, 0, errNSDP(
			"NSDP TLV declares %d value bytes but only %d are present",
			length, len(data)-4)
	}
	value := make([]byte, length)
	copy(value, data[4:4+length])
	return TLVEntry{Tag: Tag(tag), Value: value}, 4 + length, nil
}

// Packet is one NSDP datagram. See the package comment for its layout.
type Packet struct {
	// Op says whether this is a read or a write, and a request or a reply.
	Op Op
	// ClientMAC is the 6-byte address of the program that made the request.
	ClientMAC []byte
	// ServerMAC is the 6-byte address of the switch. A reply carries the
	// address of the switch that sent it. [UDPClient] sends zeros here in
	// requests.
	ServerMAC []byte
	// Sequence is the number the client gave the request.
	Sequence uint32
	// Result is [ResultSuccess] or an error; see [Packet.ErrorCode].
	Result uint16
	// ErrorAttr is the tag the switch blames for the error in Result, or 0.
	ErrorAttr uint16
	// TLVs holds the entries in order, without the end marker.
	TLVs []TLVEntry
}

// ErrorCode returns the error code in Result, one of the Error constants, or 0
// for success.
func (p Packet) ErrorCode() int { return int(p.Result >> 8) }

// AddTLV appends an entry. The value is not copied.
func (p *Packet) AddTLV(tag Tag, value []byte) {
	p.TLVs = append(p.TLVs, TLVEntry{Tag: tag, Value: value})
}

// packMAC returns mac as an exact macSize-byte slice: zero-padded on the
// right if shorter, returned as-is if exactly macSize, or an error wrapping
// model.ErrNSDP if longer.
//
// The short-side zero-padding matches Python's struct.pack "6s" format code
// exactly. The long side does NOT match Python: struct.pack("6s", ...)
// silently truncates a too-long bytes object to macSize bytes (verified
// directly -- struct.pack("6s", b"1234567") == b"123456", no exception).
// This function deliberately diverges there and errors instead: silently
// dropping bytes off a MAC address is exactly the kind of wire-corrupting
// bug this codec should fail fast on rather than reproduce, and no caller
// in this codebase ever legitimately has a >6-byte MAC to encode. See
// docs/cross-language-divergences.md, "Slice 05", for this divergence.
func packMAC(mac []byte, field string) ([]byte, error) {
	if len(mac) > macSize {
		return nil, errNSDP("NSDP %s must be at most %d bytes, got %d", field, macSize, len(mac))
	}
	out := make([]byte, macSize)
	copy(out, mac)
	return out, nil
}

// Encode returns the packet as sent, with the end marker. A MAC address shorter
// than 6 bytes is filled up with zeros. A longer one, and a value of more than
// 65535 bytes, give an error wrapping [model.ErrNSDP].
func (p Packet) Encode() ([]byte, error) {
	clientMAC, err := packMAC(p.ClientMAC, "client_mac")
	if err != nil {
		return nil, err
	}
	serverMAC, err := packMAC(p.ServerMAC, "server_mac")
	if err != nil {
		return nil, err
	}

	header := make([]byte, HeaderSize)
	header[0x00] = 0x01 // version: hardcoded, not a settable field
	header[0x01] = byte(p.Op)
	binary.BigEndian.PutUint16(header[0x02:0x04], p.Result)
	binary.BigEndian.PutUint16(header[0x04:0x06], p.ErrorAttr) // 0 on requests
	// header[0x06:0x08] reserved: left zero
	copy(header[0x08:0x0E], clientMAC)
	copy(header[0x0E:0x14], serverMAC)
	binary.BigEndian.PutUint32(header[0x14:0x18], p.Sequence)
	copy(header[0x18:0x1C], Signature)
	// header[0x1C:0x20] reserved3: left zero

	out := header
	for _, t := range p.TLVs {
		// The length field is 16 bits; a longer value would be sent with a
		// length that does not match it.
		if len(t.Value) > 0xFFFF {
			return nil, errNSDP("NSDP TLV 0x%04x value is %d bytes, more than its 16-bit length field holds", uint16(t.Tag), len(t.Value))
		}
		out = append(out, t.Encode()...)
	}
	out = append(out, EndMarker...)
	return out, nil
}

// DecodePacket decodes a datagram. Anything after the end marker is ignored,
// and a missing end marker is accepted.
//
// It returns an error wrapping [model.ErrNSDP] if data is shorter than the
// header, does not carry the signature, has an unknown operation, or contains
// an incomplete entry. A packet that reports an error is not an error here; see
// [CheckResult].
func DecodePacket(data []byte) (Packet, error) {
	if len(data) < HeaderSize {
		return Packet{}, errNSDP("NSDP packet shorter than %d-byte header", HeaderSize)
	}
	header := data[:HeaderSize]

	signature := header[0x18:0x1C]
	if string(signature) != string(Signature) {
		return Packet{}, errNSDP("bad NSDP signature %q", signature)
	}

	opRaw := Op(header[0x01])
	result := binary.BigEndian.Uint16(header[0x02:0x04])
	errorAttr := binary.BigEndian.Uint16(header[0x04:0x06])
	clientMAC := append([]byte(nil), header[0x08:0x0E]...)
	serverMAC := append([]byte(nil), header[0x0E:0x14]...)
	sequence := binary.BigEndian.Uint32(header[0x14:0x18])

	tlvs := []TLVEntry{}
	offset := HeaderSize
	for offset+4 <= len(data) {
		entry, consumed, err := DecodeTLV(data[offset:])
		if err != nil {
			return Packet{}, err
		}
		if entry.Tag == TagEndOfMark {
			break
		}
		tlvs = append(tlvs, entry)
		offset += consumed
	}

	if !isValidOp(opRaw) {
		return Packet{}, errNSDP("unrecognized NSDP operation code 0x%02X", uint8(opRaw))
	}

	return Packet{
		Op:        opRaw,
		ClientMAC: clientMAC,
		ServerMAC: serverMAC,
		Sequence:  sequence,
		Result:    result,
		ErrorAttr: errorAttr,
		TLVs:      tlvs,
	}, nil
}
