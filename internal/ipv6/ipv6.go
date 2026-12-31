// Package ipv6 checks and normalises what switches write as IPv6 addresses.
package ipv6

import (
	"fmt"
	"net/netip"
	"strconv"
	"strings"

	"github.com/mithro/go-netgear-switch-library/model"
)

// Parse returns text as an IPv6 address, which must have no zone and not be an IPv4 one.
func Parse(text string) (netip.Addr, error) {
	a, err := netip.ParseAddr(text)
	if err != nil || !a.Is6() || a.Is4In6() || a.Zone() != "" {
		return netip.Addr{}, fmt.Errorf("%q is not an IPv6 address", text)
	}
	return a, nil
}

// Address returns the unicast address that a switch writes as address and prefixLen.
func Address(address, prefixLen string) (model.IPv6Address, error) {
	a, err := Parse(address)
	if err != nil {
		return model.IPv6Address{}, err
	}
	if a.IsMulticast() || a.IsUnspecified() || a.IsLoopback() {
		return model.IPv6Address{}, fmt.Errorf("%q is not an address of a switch", address)
	}
	n, err := strconv.Atoi(prefixLen)
	if err != nil || n < 0 || n > 128 || strings.TrimLeft(prefixLen, "0123456789") != "" {
		return model.IPv6Address{}, fmt.Errorf("%q is not the length of an IPv6 prefix", prefixLen)
	}
	scope := model.IPv6Global
	if a.IsLinkLocalUnicast() {
		scope = model.IPv6LinkLocal
	}
	return model.IPv6Address{Address: a.String(), PrefixLen: n, Scope: scope}, nil
}

// Gateway returns the default router that a switch writes as text, and false for
// none: no text, or "::".
func Gateway(text string) (string, bool, error) {
	if text == "" {
		return "", false, nil
	}
	a, err := Parse(text)
	if err != nil {
		return "", false, err
	}
	if a.IsUnspecified() {
		return "", false, nil
	}
	if a.IsMulticast() || a.IsLoopback() {
		return "", false, fmt.Errorf("%q is not the address of a router", text)
	}
	return a.String(), true, nil
}
