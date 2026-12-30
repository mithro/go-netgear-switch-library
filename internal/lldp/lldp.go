// Package lldp turns what a neighbour announced over LLDP (IEEE 802.1AB) into text,
// so that every backend says it in the same words.
package lldp

import (
	"fmt"
	"net/netip"
	"strings"
	"unicode"
	"unicode/utf8"
)

const (
	macAddress     = "mac-address"
	networkAddress = "network-address"
)

// The kinds of ID by their number, from 1.
var (
	chassisKinds = []string{"chassis-component", "interface-alias", "port-component", macAddress, networkAddress, "interface-name", "local"}
	portKinds    = []string{"interface-alias", "port-component", macAddress, networkAddress, "interface-name", "agent-circuit-id", "local"}
)

// ChassisKind is the kind of a chassis ID with the given subtype number.
func ChassisKind(subtype int64) string { return kind(chassisKinds, subtype) }

// PortKind is the kind of a port ID with the given subtype number. The numbers are not
// those of a chassis ID.
func PortKind(subtype int64) string { return kind(portKinds, subtype) }

func kind(kinds []string, subtype int64) string {
	if subtype < 1 || subtype > int64(len(kinds)) {
		return fmt.Sprintf("unknown (%d)", subtype)
	}
	return kinds[subtype-1]
}

// KindFromWords is the kind that a web page names, such as "MAC Address". A word that
// is not known stays as it is.
func KindFromWords(words string) string {
	word := strings.ReplaceAll(strings.ToLower(strings.TrimSpace(words)), " ", "-")
	for _, kinds := range [][]string{chassisKinds, portKinds} {
		for _, k := range kinds {
			if k == word {
				return k
			}
		}
	}
	return words
}

// IsMAC reports whether kind is that of a MAC address.
func IsMAC(kind string) bool { return kind == macAddress }

// ID is the text of the octets of an ID. A MAC address, a kind that is not known, and
// anything that is not what its kind promises come as "XX:XX:XX".
func ID(kind string, octets []byte) string {
	switch {
	case len(octets) == 0:
		return ""
	case kind == networkAddress:
		if address, ok := Address(int(octets[0]), octets[1:]); ok {
			return address
		}
	case IsText(kind) && isText(octets):
		return string(octets)
	}
	return Hex(octets)
}

// IsText reports whether an ID of this kind is text.
func IsText(kind string) bool {
	return kind != "" && kind != macAddress && kind != networkAddress && !strings.HasPrefix(kind, "unknown")
}

func isText(octets []byte) bool {
	return utf8.Valid(octets) && !strings.ContainsFunc(string(octets), unicode.IsControl)
}

// Hex writes octets as "XX:XX:XX".
func Hex(octets []byte) string {
	return strings.ReplaceAll(fmt.Sprintf("% X", octets), " ", ":")
}

// Address is the text of an address, by its IANA address family number. An address that
// is not IPv4 or IPv6 comes with its family, as "family 6: XX:XX:XX". It reports false
// for one that is empty or does not fit its family.
func Address(family int, octets []byte) (string, bool) {
	if len(octets) == 0 {
		return "", false
	}
	if family != 1 && family != 2 {
		return fmt.Sprintf("family %d: %s", family, Hex(octets)), true
	}
	address, ok := netip.AddrFromSlice(octets)
	if !ok || address.Is4() != (family == 1) {
		return "", false
	}
	return address.String(), true
}

// The capabilities by their bit, from the first bit of the first octet.
var capabilities = []string{
	"other", "repeater", "bridge", "wlan-access-point", "router", "telephone",
	"docsis-cable-device", "station-only", "c-vlan", "s-vlan", "two-port-mac-relay",
}

// Capabilities names the bits that set reports as set, of n bits.
func Capabilities(n int, set func(bit int) bool) []string {
	names := []string{}
	for bit := range n {
		switch {
		case !set(bit):
		case bit < len(capabilities):
			names = append(names, capabilities[bit])
		default:
			names = append(names, fmt.Sprintf("unknown (%d)", bit))
		}
	}
	return names
}
