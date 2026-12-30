package snmp

import (
	"sort"

	"github.com/mithro/go-netgear-switch-library/model"
)

// EncodePortBitmap is the inverse of [DecodePortBitmap]: it returns a bitmap
// with the given ports set, port 1 being the highest bit of the first byte.
// Ports count from 1. The result is widthBytes long, or longer if a port needs
// it.
func EncodePortBitmap(ports []int, widthBytes int) []byte {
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

// SetPortBit returns a copy of bitmap with one port set or cleared and every
// other port unchanged. bitmap itself is not modified.
//
// The result is at least 8 bytes and at least as long as bitmap. widthBytes can
// ask for a longer one; only its first value is used. Switches expect the
// length they reported, which is a property of the device and not of its port
// count: 79 bytes on a GSM7252PS and 131 on an M4300-24X.
func SetPortBit(bitmap []byte, port int, on bool, widthBytes ...int) []byte {
	requested := 0
	if len(widthBytes) > 0 {
		requested = widthBytes[0]
	}

	current := DecodePortBitmap(bitmap)
	next := make([]int, 0, len(current)+1)
	for _, p := range current {
		if p != port {
			next = append(next, p)
		}
	}
	if on {
		next = append(next, port)
		sort.Ints(next)
	}

	target := len(bitmap)
	if requested > target {
		target = requested
	}
	if target < 8 {
		target = 8
	}
	return EncodePortBitmap(next, target)
}

// MembershipBitmaps returns the member (egress) and untagged bitmaps of a VLAN
// after changing one port to mode. Other ports are unchanged and the inputs are
// not modified.
//
//   - [model.VlanUntagged] sets the port in both bitmaps.
//   - [model.VlanTagged] sets it in egress and clears it in untagged.
//   - [model.VlanExcluded] clears it in both.
//
// width is the least length of the results in bytes, 0 for none; see
// [SetPortBit].
func MembershipBitmaps(egress, untagged []byte, port int, mode model.VlanMode, width int) (newEgress, newUntagged []byte) {
	inEgress := mode == model.VlanUntagged || mode == model.VlanTagged
	inUntagged := mode == model.VlanUntagged
	newEgress = SetPortBit(egress, port, inEgress, width)
	newUntagged = SetPortBit(untagged, port, inUntagged, width)
	return newEgress, newUntagged
}

// VlanBitmapWidth returns the least number of bytes for a port bitmap of a
// switch with portCount ports: one bit for each port, and never less than 8
// bytes. A real switch can use a longer one; see [SetPortBit].
func VlanBitmapWidth(portCount int) int {
	w := (portCount + 7) / 8
	if w < 8 {
		return 8
	}
	return w
}
