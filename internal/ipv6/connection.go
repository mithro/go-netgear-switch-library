package ipv6

import (
	"fmt"
	"net"
	"net/netip"
	"slices"

	"github.com/mithro/go-netgear-switch-library/model"
)

// Connection is what is known of the network connection that a change goes over. The zero
// value is one of which nothing is known.
type Connection struct {
	// Local and Remote are its two ends, without a zone. They are not valid if not known.
	Local, Remote netip.Addr
	// Console is true for a serial console, which is no network connection.
	Console bool
}

// Ends returns the two ends of conn, which are not valid if conn is nil or no TCP
// connection.
func Ends(conn net.Conn) (local, remote netip.Addr) {
	if conn == nil {
		return local, remote
	}
	return end(conn.LocalAddr()), end(conn.RemoteAddr())
}

func end(a net.Addr) netip.Addr {
	tcp, ok := a.(*net.TCPAddr)
	if !ok {
		return netip.Addr{}
	}
	return tcp.AddrPort().Addr().Unmap().WithZone("")
}

// use is what a connection needs of the switch's IPv6.
type use struct {
	address *model.IPv6Address // the one of the switch that it goes to
	ipv6    bool               // it goes over IPv6
	gateway bool               // the other end is in no network of the switch
	unknown string             // why nothing is known, or ""
}

// uses compares the address that the connection goes to, and not the name of the host,
// with what the switch lists.
func (c Connection) uses(cfg model.IPv6Config) use {
	switch {
	case c.Console:
		return use{unknown: "this went over the serial console, so who is connected to the switch over IPv6 is not known"}
	case !c.Remote.IsValid():
		return use{unknown: "which address of the switch this connection goes to is not known"}
	case c.Remote.IsLoopback():
		return use{unknown: fmt.Sprintf("this connection goes to %s, so to something like a tunnel, and how that reaches the switch is not known", c.Remote)}
	case c.Remote.Is4():
		return use{}
	}
	u := use{ipv6: true}
	for _, a := range cfg.Addresses {
		if a.Address == c.Remote.String() {
			u.address = &a
		}
	}
	u.gateway = !c.Remote.IsLinkLocalUnicast() && !slices.ContainsFunc(cfg.Addresses, func(a model.IPv6Address) bool {
		own, err := netip.ParseAddr(a.Address)
		return err == nil && c.Local.IsValid() && netip.PrefixFrom(own, a.PrefixLen).Contains(c.Local)
	})
	return u
}
