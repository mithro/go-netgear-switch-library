package nsdp

// write_tlv.go: standalone value-TLV builders for the write TLVs the
// 1841111->7ebfe5d re-pin added, ported from pin protocols/nsdp/write.py's
// vlan_destroy_tlv / port_name_tlv / hostname_tlv (all pure, no I/O). They
// mirror the pin's own standalone-function structure. VLANDestroyTLV is
// wired into Writer.DeleteVlan, HostnameTLV into Writer.SetHostname, and
// PortNameTLV into Writer.SetPortDescription.

import "encoding/binary"

// VLANDestroyTLV builds the write-only VLAN-destroy action TLV (0x2C00): a
// 2-byte big-endian VLAN id. Ported from pin write.py vlan_destroy_tlv,
// GROUNDED in ngadmin's ngadmin_VLANDestroy (newShortAttr(ATTR_VLAN_DESTROY,
// vlan)). Un-exercised on hardware; verify-after-write is the runtime guard.
// Like PvidTLV, it refuses a VLAN id that does not fit its wire width: cutting
// it to 16 bits would destroy a different VLAN.
func VLANDestroyTLV(vlan int) (TLVEntry, error) {
	if vlan < 0 || vlan > 0xFFFF {
		return TLVEntry{}, errNSDP("NSDP VLAN_DESTROY vlan must fit a uint16 (0-65535), got %d", vlan)
	}
	var v [2]byte
	binary.BigEndian.PutUint16(v[:], uint16(vlan))
	return TLVEntry{Tag: TagVLANDestroy, Value: v[:]}, nil
}

// PortNameTLV builds the per-port description write TLV (0xB000): the 1-based
// port byte followed by the UTF-8 name. Same shape as the read encoding.
// Ported from pin write.py port_name_tlv; un-exercised on hardware. It refuses
// a port that does not fit a byte, which would name a different port.
func PortNameTLV(port int, name string) (TLVEntry, error) {
	if port < 0 || port > 0xFF {
		return TLVEntry{}, errNSDP("NSDP PORT_NAME port must fit a byte (0-255), got %d", port)
	}
	return TLVEntry{Tag: TagPortName, Value: append([]byte{byte(port)}, name...)}, nil
}

// HostnameTLV builds the host-name write TLV (tag 0x0003), the SAME shape
// the read side decodes: the bare name, ASCII, no length prefix and no port
// byte (unlike PortNameTLV above, whose tag is indexed by port). Ported
// from pin write.py hostname_tlv (write.py:160-168, pin b26eb1f), which
// does `name.encode("ascii")` -- raising UnicodeEncodeError on any
// non-ASCII rune BEFORE the switch is ever touched. hostname_tlv is called
// inline as an argument of nsdp_write.py:164's `self.client.write(...)`,
// i.e. after the "before" GetHostname read (nsdp_write.py:163) but before
// any write I/O. Mirrored here: an error wrapping model.ErrNSDP instead of
// silently encoding UTF-8 bytes onto the wire.
func HostnameTLV(name string) (TLVEntry, error) {
	for i := 0; i < len(name); i++ {
		if name[i] >= 0x80 {
			return TLVEntry{}, errNSDP("NSDP hostname must be ASCII, got byte 0x%02X at index %d", name[i], i)
		}
	}
	return TLVEntry{Tag: TagHostname, Value: []byte(name)}, nil
}
