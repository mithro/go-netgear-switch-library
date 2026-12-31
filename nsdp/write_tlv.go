package nsdp

// write_tlv.go: standalone value-TLV builders for the write TLVs the
// 1841111->7ebfe5d re-pin added, ported from pin protocols/nsdp/write.py's
// vlan_destroy_tlv / port_name_tlv / hostname_tlv (all pure, no I/O). They
// mirror the pin's own standalone-function structure. VLANDestroyTLV is
// wired into Writer.DeleteVlan, HostnameTLV into Writer.SetHostname, and
// PortNameTLV into Writer.SetPortDescription.

import (
	"encoding/binary"

	"github.com/mithro/go-netgear-switch-library/model"
)

// VLANDestroyTLV returns the entry that deletes a VLAN. A number outside 0 to
// 65535 gives an error wrapping [model.ErrNSDP] and [model.ErrConfig]; whether the VLAN
// exists is not checked. The tag comes from the ngadmin program. The Python project deleted a VLAN
// with it on a GS110EMX (firmware 1.0.2.8, 14 October 2026); it was not tried on the
// other models.
func VLANDestroyTLV(vlan int) (TLVEntry, error) {
	if vlan < 0 || vlan > 0xFFFF {
		return TLVEntry{}, model.ArgumentError(errNSDP("NSDP VLAN_DESTROY vlan must fit a uint16 (0-65535), got %d", vlan))
	}
	var v [2]byte
	binary.BigEndian.PutUint16(v[:], uint16(vlan))
	return TLVEntry{Tag: TagVLANDestroy, Value: v[:]}, nil
}

// PortNameTLV returns the entry that sets a port's description, in UTF-8. An
// empty name stands for no description. A port outside 0 to 255 gives an error
// wrapping [model.ErrNSDP] and [model.ErrConfig]. The format is the one switches use when read;
// writing it has not been tried on a real switch.
func PortNameTLV(port int, name string) (TLVEntry, error) {
	if port < 0 || port > 0xFF {
		return TLVEntry{}, model.ArgumentError(errNSDP("NSDP PORT_NAME port must fit a byte (0-255), got %d", port))
	}
	return TLVEntry{Tag: TagPortName, Value: append([]byte{byte(port)}, name...)}, nil
}

// HostnameTLV returns the entry that sets the host name. A name that is not ASCII gives
// an error wrapping [model.ErrNSDP] and [model.ErrConfig].
func HostnameTLV(name string) (TLVEntry, error) {
	for i := 0; i < len(name); i++ {
		if name[i] >= 0x80 {
			return TLVEntry{}, model.ArgumentError(errNSDP("NSDP hostname must be ASCII, got byte 0x%02X at index %d", name[i], i))
		}
	}
	return TLVEntry{Tag: TagHostname, Value: []byte(name)}, nil
}
