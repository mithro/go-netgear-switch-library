// Package mgmtip checks a management address before any backend sends it to a switch.
package mgmtip

import (
	"encoding/binary"
	"fmt"
	"net/netip"

	"github.com/mithro/go-netgear-switch-library/model"
)

// Check returns an error wrapping [model.ErrConfig] if the three can never be a switch's
// static address, netmask and gateway. The gateway 0.0.0.0, for none, passes, and so does
// one in another network: that does not stop access from the switch's own network.
func Check(address, netmask, gateway string) error {
	var values [3]netip.Addr
	for i, v := range []struct{ what, text string }{{"address", address}, {"netmask", netmask}, {"gateway", gateway}} {
		ip, err := netip.ParseAddr(v.text)
		if err != nil || !ip.Is4() {
			return refuse("the %s %q is not an IPv4 address in dotted form", v.what, v.text)
		}
		values[i] = ip
	}
	ip, mask, gw := values[0], number(values[1]), values[2]
	host := ^mask
	if mask == 0 || host&(host+1) != 0 {
		return refuse("%s is not a netmask", netmask)
	}
	// isReserved reports whether a is the address of the switch's network itself or its
	// broadcast address. A mask of 31 or 32 bits leaves none for them.
	isReserved := func(a netip.Addr) bool {
		return host > 1 && (number(a)&host == 0 || number(a)&host == host)
	}
	if !isDeviceAddress(ip) || isReserved(ip) {
		return refuse("a switch cannot have the address %s with the netmask %s", address, netmask)
	}
	switch sameNetwork := number(gw)&mask == number(ip)&mask; {
	case gw.IsUnspecified():
		return nil
	case gw == ip:
		return refuse("the gateway %s is the switch's own new address", gateway)
	case !isDeviceAddress(gw) || sameNetwork && isReserved(gw):
		return refuse("%s cannot be the address of a gateway", gateway)
	}
	return nil
}

func refuse(format string, a ...any) error {
	return fmt.Errorf("%s; nothing was sent: %w", fmt.Sprintf(format, a...), model.ErrConfig)
}

func number(ip netip.Addr) uint32 {
	b := ip.As4()
	return binary.BigEndian.Uint32(b[:])
}

// isDeviceAddress reports whether one device of a network can have the address ip.
func isDeviceAddress(ip netip.Addr) bool {
	first := ip.As4()[0]
	return first != 0 && !ip.IsLoopback() && first < 224 // from there on: multicast, reserved, broadcast
}
