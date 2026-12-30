package nsdp

// Ported field-for-field from
// src/netgear_switch/protocols/nsdp/parsers.py at pin b26eb1f in
// python-netgear-switch-library (frozen snapshot worktree
// go-port-pin-b26eb1f). Any discrepancy
// between this file and that pin is a bug in this file, not a deliberate
// deviation, unless called out in a comment.
//
// Every parser here is total over the bytes it accepts and returns an error
// wrapping model.ErrNSDP on a wrong length or a bad prefix, so a malformed
// TLV surfaces early rather than producing a silently-wrong value.

import (
	"encoding/binary"
	"fmt"
	"strings"

	"github.com/mithro/go-netgear-switch-library/model"
)

// ParseIPv4 decodes a 4-byte address, the value of [TagIPAddress], [TagNetmask]
// and [TagGateway], into dotted form. Any other length gives an error wrapping
// [model.ErrNSDP].
func ParseIPv4(data []byte) (string, error) {
	if len(data) != 4 {
		return "", errNSDP("IPv4 TLV must be 4 bytes, got %d", len(data))
	}
	return fmt.Sprintf("%d.%d.%d.%d", data[0], data[1], data[2], data[3]), nil
}

// ParseMAC decodes a 6-byte MAC address into lower-case "aa:bb:cc:dd:ee:ff".
// Any other length gives an error wrapping [model.ErrNSDP].
func ParseMAC(data []byte) (string, error) {
	if len(data) != 6 {
		return "", errNSDP("MAC TLV must be 6 bytes, got %d", len(data))
	}
	return fmt.Sprintf("%02x:%02x:%02x:%02x:%02x:%02x",
		data[0], data[1], data[2], data[3], data[4], data[5]), nil
}

// ParsePortStatus decodes a [TagPortStatus] value: the port, its link speed and
// whether flow control is on. An unknown speed code is kept, as a link of unknown
// speed. FlowControl is never nil here. A value that is not 3
// bytes gives an error wrapping [model.ErrNSDP].
func ParsePortStatus(data []byte) (model.NsdpPortStatus, error) {
	if len(data) != 3 {
		return model.NsdpPortStatus{}, errNSDP("PORT_STATUS TLV must be 3 bytes, got %d", len(data))
	}
	flowControl := data[2] != 0
	return model.NsdpPortStatus{
		PortID:      int(data[0]),
		Speed:       model.LinkSpeedFromByte(data[1]),
		FlowControl: &flowControl,
	}, nil
}

// ParsePortStatistics decodes a [TagPortStatistics] value: the port, bytes
// received, bytes sent and CRC errors. The last 24 bytes are not decoded. A
// value that is not 49 bytes gives an error wrapping [model.ErrNSDP].
func ParsePortStatistics(data []byte) (model.NsdpPortStatistics, error) {
	if len(data) != 49 {
		return model.NsdpPortStatistics{}, errNSDP("PORT_STATISTICS TLV must be 49 bytes, got %d", len(data))
	}
	return model.NsdpPortStatistics{
		PortID:        int(data[0]),
		BytesReceived: binary.BigEndian.Uint64(data[1:9]),
		BytesSent:     binary.BigEndian.Uint64(data[9:17]),
		CrcErrors:     binary.BigEndian.Uint64(data[17:25]),
	}, nil
}

// ParsePortPvid decodes a [TagPortPVID] value: the port and its VLAN ID. A
// value that is not 3 bytes gives an error wrapping [model.ErrNSDP].
func ParsePortPvid(data []byte) (model.NsdpPortPvid, error) {
	if len(data) != 3 {
		return model.NsdpPortPvid{}, errNSDP("PORT_PVID TLV must be 3 bytes, got %d", len(data))
	}
	return model.NsdpPortPvid{
		PortID: int(data[0]),
		VlanID: int(binary.BigEndian.Uint16(data[1:3])),
	}, nil
}

// ParsePortName decodes a [TagPortName] value: the port and the description an
// operator gave it. Name is nil if there is none. An empty value gives an error
// wrapping [model.ErrNSDP].
func ParsePortName(data []byte) (model.NsdpPortName, error) {
	if len(data) == 0 {
		return model.NsdpPortName{}, errNSDP("PORT_NAME TLV must be at least 1 byte, got 0")
	}
	text := strings.TrimRight(string(data[1:]), "\x00")
	var name *string
	if text != "" {
		name = &text
	}
	return model.NsdpPortName{PortID: int(data[0]), Name: name}, nil
}

// ParseSerial decodes a [TagSerialNumber] value: a byte 0x01 followed by the
// serial number. Bytes that are not ASCII become U+FFFD, and trailing NUL bytes
// are removed. Another first byte, or no bytes, gives an error wrapping
// [model.ErrNSDP].
func ParseSerial(data []byte) (string, error) {
	if len(data) == 0 || data[0] != 0x01 {
		prefix := data
		if len(prefix) > 1 {
			prefix = prefix[:1]
		}
		return "", errNSDP("SERIAL_NUMBER TLV: unexpected prefix byte %q", prefix)
	}
	return decodeASCII(data[1:]), nil
}

// decodeASCII decodes data as ASCII, replacing any byte >= 0x80 with the
// Unicode replacement character, then trims trailing NUL bytes -- mirroring
// Python's `data.decode("ascii", errors="replace").rstrip("\x00")`, used by
// ParseSerial and by ParseDevice for MODEL/HOSTNAME/FIRMWARE_VER_1.
func decodeASCII(data []byte) string {
	var b strings.Builder
	b.Grow(len(data))
	for _, c := range data {
		if c < 0x80 {
			b.WriteByte(c)
		} else {
			b.WriteRune('�')
		}
	}
	return strings.TrimRight(b.String(), "\x00")
}

// bitmapToPorts decodes a port-membership bitmap: MSB-first, 1-based (byte 0
// bit 0x80 = port 1 ... bit 0x01 = port 8, byte 1 bit 0x80 = port 9, etc.),
// mirroring Python parsers.bitmap_to_ports. The result is sorted ascending
// and non-nil by construction (iterating bytes low-to-high and, within a
// byte, MSB-to-LSB visits ports in strictly increasing order).
//
// This is deliberately a separate, NSDP-local copy of the same algorithm as
// snmp.DecodePortBitmap/EncodePortBitmap (identical MSB-first,
// divmod(port-1,8) bit math) rather than a shared import: the pinned Python
// reference (parsers.py) implements this locally too, importing nothing from
// protocols/snmp -- there is no bitmap utility file for it to share. D-NSDP
// §3.7 settles this explicitly: duplicate to match Python exactly, treating
// unification as a legitimate but separate follow-up cleanup, not a
// requirement of this port.
func bitmapToPorts(bitmap []byte) []int {
	ports := make([]int, 0)
	for byteIdx, byteVal := range bitmap {
		for bit := 0; bit < 8; bit++ {
			if byteVal&(0x80>>uint(bit)) != 0 {
				ports = append(ports, byteIdx*8+bit+1)
			}
		}
	}
	return ports
}

// portsToBitmap is the inverse of bitmapToPorts, mirroring Python
// parsers.ports_to_bitmap: same MSB-first, 1-based layout. The returned
// buffer grows past widthBytes if a port number needs it -- callers never
// pre-size for the actual port count, and an out-of-range port still encodes
// rather than silently being dropped.
func portsToBitmap(ports []int, widthBytes int) []byte {
	data := make([]byte, widthBytes)
	for _, p := range ports {
		byteIdx := (p - 1) / 8
		bit := (p - 1) % 8
		for byteIdx >= len(data) {
			data = append(data, 0)
		}
		data[byteIdx] |= 0x80 >> uint(bit)
	}
	return data
}

// ParseVlanMembers decodes a [TagVLANMembers] value: a VLAN ID, its member
// ports and those of them that are tagged. portCount is the number of ports of
// the switch, which sets the length of the two bitmaps. A value too short for
// it gives an error wrapping [model.ErrNSDP].
func ParseVlanMembers(data []byte, portCount int) (model.NsdpVlanMembership, error) {
	bitmapBytes := (portCount + 7) / 8
	expected := 2 + bitmapBytes*2
	if len(data) < expected {
		return model.NsdpVlanMembership{}, errNSDP(
			"VLAN_MEMBERS TLV must be >=%d bytes for %d ports, got %d", expected, portCount, len(data))
	}
	member := data[2 : 2+bitmapBytes]
	tagged := data[2+bitmapBytes : 2+bitmapBytes*2]
	return model.NsdpVlanMembership{
		VlanID:      int(binary.BigEndian.Uint16(data[0:2])),
		MemberPorts: bitmapToPorts(member),
		TaggedPorts: bitmapToPorts(tagged),
	}, nil
}

// ParsePortMirroring decodes a [TagPortMirroring] value: the destination port
// and the source ports. The length differs between switches; a GS105PE sends 3
// bytes and a GS110EMX 4. An empty value gives an error wrapping
// [model.ErrNSDP].
func ParsePortMirroring(data []byte) (model.NsdpPortMirroring, error) {
	if len(data) == 0 {
		return model.NsdpPortMirroring{}, errNSDP("PORT_MIRRORING TLV must be at least 1 byte, got 0")
	}
	return model.NsdpPortMirroring{
		DestinationPort: int(data[0]),
		SourcePorts:     bitmapToPorts(data[1:]),
	}, nil
}

// ParseIgmpSnooping decodes a [TagIGMPSnooping] value: whether snooping is on,
// and its VLAN, which is nil if there is none. A value shorter than 2 bytes
// gives an error wrapping [model.ErrNSDP].
func ParseIgmpSnooping(data []byte) (model.NsdpIgmpSnooping, error) {
	if len(data) < 2 {
		return model.NsdpIgmpSnooping{}, errNSDP("IGMP_SNOOPING TLV must be >= 2 bytes, got %d", len(data))
	}
	out := model.NsdpIgmpSnooping{Enabled: data[1] != 0}
	if len(data) >= 4 && data[3] != 0 {
		out.VlanID = model.Ptr(int(data[3]))
	}
	return out, nil
}

// ParseDevice collects the entries of a reply into one [model.NsdpDevice].
// Fields and lists whose tag is not in the reply are nil. Unknown tags are
// ignored.
//
// The reply must contain [TagModel], so include it in the read. Without it, or
// if a value is malformed, the error wraps [model.ErrNSDP]. Mac falls back to
// the switch address in the packet header. To decode [TagVLANMembers] correctly
// the reply should also contain [TagPortCount]; 8 ports are assumed otherwise.
func ParseDevice(packet Packet) (model.NsdpDevice, error) {
	portCount := 8
	for _, tlv := range packet.TLVs {
		if tlv.Tag == TagPortCount && len(tlv.Value) > 0 {
			portCount = int(tlv.Value[0])
		}
	}

	var (
		modelName          *string
		mac                *string
		hostname           *string
		ip                 *string
		netmask            *string
		gateway            *string
		firmwareVersion    *string
		dhcpEnabled        *bool
		portCountField     *int
		serialNumber       *string
		vlanEngine         *model.VLANEngine
		qosEngine          *int
		portMirroring      *model.NsdpPortMirroring
		igmpSnooping       *model.NsdpIgmpSnooping
		broadcastFiltering *bool
		loopDetection      *bool

		portStatus  []model.NsdpPortStatus
		portNames   []model.NsdpPortName
		portStats   []model.NsdpPortStatistics
		vlanMembers []model.NsdpVlanMembership
		pvids       []model.NsdpPortPvid
	)

	for _, tlv := range packet.TLVs {
		switch tlv.Tag {
		case TagModel:
			s := decodeASCII(tlv.Value)
			modelName = &s
		case TagMAC:
			s, err := ParseMAC(tlv.Value)
			if err != nil {
				return model.NsdpDevice{}, err
			}
			mac = &s
		case TagHostname:
			s := decodeASCII(tlv.Value)
			hostname = &s
		case TagIPAddress:
			s, err := ParseIPv4(tlv.Value)
			if err != nil {
				return model.NsdpDevice{}, err
			}
			ip = &s
		case TagNetmask:
			s, err := ParseIPv4(tlv.Value)
			if err != nil {
				return model.NsdpDevice{}, err
			}
			netmask = &s
		case TagGateway:
			s, err := ParseIPv4(tlv.Value)
			if err != nil {
				return model.NsdpDevice{}, err
			}
			gateway = &s
		case TagFirmwareVer1:
			s := decodeASCII(tlv.Value)
			firmwareVersion = &s
		case TagDHCPMode:
			if len(tlv.Value) > 0 {
				dhcpEnabled = model.Ptr(tlv.Value[0] != 0)
			}
		case TagPortCount:
			if len(tlv.Value) > 0 {
				portCountField = model.Ptr(int(tlv.Value[0]))
			}
		case TagSerialNumber:
			s, err := ParseSerial(tlv.Value)
			if err != nil {
				return model.NsdpDevice{}, err
			}
			serialNumber = &s
		case TagVLANEngine:
			if len(tlv.Value) > 0 {
				v := tlv.Value[0]
				if v > 0x04 {
					return model.NsdpDevice{}, errNSDP("VLAN_ENGINE TLV: invalid value %d, want 0-4", v)
				}
				vlanEngine = model.Ptr(model.VLANEngine(v))
			}
		case TagPortStatus:
			st, err := ParsePortStatus(tlv.Value)
			if err != nil {
				return model.NsdpDevice{}, err
			}
			portStatus = append(portStatus, st)
		case TagPortName:
			pn, err := ParsePortName(tlv.Value)
			if err != nil {
				return model.NsdpDevice{}, err
			}
			portNames = append(portNames, pn)
		case TagPortStatistics:
			st, err := ParsePortStatistics(tlv.Value)
			if err != nil {
				return model.NsdpDevice{}, err
			}
			portStats = append(portStats, st)
		case TagVLANMembers:
			vm, err := ParseVlanMembers(tlv.Value, portCount)
			if err != nil {
				return model.NsdpDevice{}, err
			}
			vlanMembers = append(vlanMembers, vm)
		case TagPortPVID:
			pv, err := ParsePortPvid(tlv.Value)
			if err != nil {
				return model.NsdpDevice{}, err
			}
			pvids = append(pvids, pv)
		case TagQOSEngine:
			if len(tlv.Value) > 0 {
				qosEngine = model.Ptr(int(tlv.Value[0]))
			}
		case TagPortMirroring:
			pm, err := ParsePortMirroring(tlv.Value)
			if err != nil {
				return model.NsdpDevice{}, err
			}
			portMirroring = &pm
		case TagIGMPSnooping:
			igmp, err := ParseIgmpSnooping(tlv.Value)
			if err != nil {
				return model.NsdpDevice{}, err
			}
			igmpSnooping = &igmp
		case TagBroadcastFiltering:
			if len(tlv.Value) > 0 {
				broadcastFiltering = model.Ptr(tlv.Value[0] != 0)
			}
		case TagLoopDetection:
			if len(tlv.Value) > 0 {
				loopDetection = model.Ptr(tlv.Value[0] != 0)
			}
		}
	}

	if modelName == nil {
		return model.NsdpDevice{}, errNSDP("no MODEL tag in NSDP response")
	}
	if mac == nil {
		s, err := ParseMAC(packet.ServerMAC)
		if err != nil {
			return model.NsdpDevice{}, err
		}
		mac = &s
	}

	return model.NsdpDevice{
		Model:              *modelName,
		Mac:                *mac,
		Hostname:           hostname,
		IP:                 ip,
		Netmask:            netmask,
		Gateway:            gateway,
		FirmwareVersion:    firmwareVersion,
		DhcpEnabled:        dhcpEnabled,
		PortCount:          portCountField,
		SerialNumber:       serialNumber,
		VlanEngine:         vlanEngine,
		PortStatus:         portStatus,
		PortNames:          portNames,
		PortStatistics:     portStats,
		VlanMembers:        vlanMembers,
		PortPvids:          pvids,
		QosEngine:          qosEngine,
		PortMirroring:      portMirroring,
		IgmpSnooping:       igmpSnooping,
		BroadcastFiltering: broadcastFiltering,
		LoopDetection:      loopDetection,
	}, nil
}
