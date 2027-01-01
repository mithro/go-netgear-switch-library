package netgearswitch

import (
	"context"
	"fmt"

	"github.com/mithro/go-netgear-switch-library/model"
)

// ipv6Reader and ipv6Writer are what the command line and the web UI have beyond
// [BackendReader] and [BackendWriter].
type ipv6Reader interface {
	GetIPv6Config(ctx context.Context) (model.IPv6Config, error)
}

type ipv6Writer interface {
	SetIPv6Enabled(ctx context.Context, on, force bool) (model.IPv6ChangeResult, error)
	SetIPv6Address(ctx context.Context, address string, prefixLen int, force bool) (model.IPv6ChangeResult, error)
	DeleteIPv6Address(ctx context.Context, address string, prefixLen int, force bool) (model.IPv6ChangeResult, error)
	SetIPv6Gateway(ctx context.Context, gateway string, force bool) (model.IPv6ChangeResult, error)
	DeleteIPv6Gateway(ctx context.Context, force bool) (model.IPv6ChangeResult, error)
}

// GetIPv6Config returns the IPv6 side of the switch's management interface: whether IPv6
// is on, the addresses, the gateways, and whether DHCPv6 and autoconfiguration are on.
// [Switch.GetMgmtIP] has the IPv4 side. A nil field was not shown by the switch.
//
// It is served where a capture shows the values: on the command line ([BackendSSH],
// [BackendTelnet], [BackendConsole]) by the GSM7252PS, M4300-24X and M4300-16X, on telnet
// and the console by the S3300, and over [BackendHTTP] by the GS728TPP. Name one of
// them with [WithReadBackend], because SNMP is the default of all these models and does not
// serve it. Otherwise the error wraps [ErrUnsupportedCapability] and says what is
// missing, and which backends serve it if none was named.
//
// [Switch.SetIPv6Address] and the four methods after it change the settings.
func (s *Switch) GetIPv6Config(ctx context.Context, opts ...ReadOption) (IPv6Config, error) {
	o := resolveReadOptions(opts)
	if err := s.requireServed("get_ipv6_config", o.backend); err != nil {
		return IPv6Config{}, err
	}
	var out IPv6Config
	err := s.readVia(ctx, o.backend, func(r BackendReader) error {
		reader, ok := r.(ipv6Reader)
		if !ok {
			return fmt.Errorf("get_ipv6_config is not served here: %w", ErrUnsupportedCapability)
		}
		var err error
		out, err = reader.GetIPv6Config(ctx)
		return err
	})
	return out, err
}

// SetIPv6Address adds an IPv6 address with the length of its prefix, such as "2001:db8::2"
// and 64, to those of the management interface, and reads them back. The others stay: to
// replace one, add the new one first and then call [Switch.DeleteIPv6Address].
//
// The changes of IPv6 work on the GSM7252PS on the command line, with commands from
// NETGEAR's manual that nobody has recorded on a switch, and, except for
// [Switch.SetIPv6Enabled], on the GS728TPP over the web UI, with the requests of its own
// page. So name [BackendSSH], [BackendTelnet], [BackendConsole] or [BackendHTTP], since SNMP
// is the default of both. Elsewhere the error wraps [ErrUnsupportedCapability] and says
// what would have to be recorded.
//
// The result has the configuration before and after. If the switch is as asked already,
// nothing is sent and Changed is false. Read the Warnings: they say what is not known. On the
// GSM7252PS the change is not saved, so a restart undoes it; [Switch.SaveConfig] saves it. The
// GS728TPP seems to save it at once.
//
// An address or gateway that is there only because the switch learnt it cannot be configured
// with this, not with Force either: nothing is sent, and a warning says that it can go.
//
// A new address is looked for during a few seconds, since a switch may first check whether
// another device has it. A warning says so if the switch has not finished or has found one.
//
// Force is needed only to turn off, remove or replace what the call's own connection
// needs, and to add an address whose prefix covers this computer while the connection
// probably comes over a gateway, as no network that the switch lists has this computer:
// the switch would then look for it on its own network. The error without Force wraps
// [ErrLockOut]. What counts is the address that the connection goes to, not the host that
// this Switch was given. If that is not known, as over a serial console, through a tunnel
// or with a client of your own, or if the switch does not list it, a warning says so and
// Force is not asked for, except to turn IPv6 off over such an address. A relay on another
// computer that is reached over IPv4 is not noticed. Others who are connected to the
// switch are not seen.
//
// The change is sent once. An error that says NOT KNOWN, or wraps [ErrNotReadBack], came
// after that: look with [Switch.GetIPv6Config] before trying again.
func (s *Switch) SetIPv6Address(ctx context.Context, address string, prefixLen int, o Write) (IPv6ChangeResult, error) {
	return s.changeIPv6(ctx, "set_ipv6_address", o, func(w ipv6Writer) (IPv6ChangeResult, error) {
		return w.SetIPv6Address(ctx, address, prefixLen, o.Force)
	})
}

// DeleteIPv6Address removes one IPv6 address, given with the length of its prefix, from the
// management interface. One that the switch made itself, as its link-local address, is
// refused; one that it got from a router or DHCPv6 stays, and the error is then
// a [WriteVerificationError]. It needs Force if the call's own connection goes to
// that address, or needs its prefix. See [Switch.SetIPv6Address] for the rest.
func (s *Switch) DeleteIPv6Address(ctx context.Context, address string, prefixLen int, o Write) (IPv6ChangeResult, error) {
	return s.changeIPv6(ctx, "delete_ipv6_address", o, func(w ipv6Writer) (IPv6ChangeResult, error) {
		return w.DeleteIPv6Address(ctx, address, prefixLen, o.Force)
	})
}

// SetIPv6Gateway sets the default router for IPv6, a global or link-local address, in place
// of the one that was set. That the GSM7252PS replaces it is ASSUMED: if it lists others
// too, a warning names them. The GS728TPP removes the old one first. If it then refuses the new
// one, the error says what it lists. It needs Force if there is one and the call's own connection
// comes from another network over IPv6. See [Switch.SetIPv6Address] for the rest.
func (s *Switch) SetIPv6Gateway(ctx context.Context, gateway string, o Write) (IPv6ChangeResult, error) {
	return s.changeIPv6(ctx, "set_ipv6_gateway", o, func(w ipv6Writer) (IPv6ChangeResult, error) {
		return w.SetIPv6Gateway(ctx, gateway, o.Force)
	})
}

// DeleteIPv6Gateway removes the default router for IPv6 that was set. One that the switch
// learnt stays. It needs Force like [Switch.SetIPv6Gateway]. See [Switch.SetIPv6Address] for
// the rest.
func (s *Switch) DeleteIPv6Gateway(ctx context.Context, o Write) (IPv6ChangeResult, error) {
	return s.changeIPv6(ctx, "delete_ipv6_gateway", o, func(w ipv6Writer) (IPv6ChangeResult, error) {
		return w.DeleteIPv6Gateway(ctx, o.Force)
	})
}

// SetIPv6Enabled turns IPv6 on the management interface on or off. Only the command line
// of the GSM7252PS serves it. Turning it off needs Force if the call's own
// connection goes over IPv6. See [Switch.SetIPv6Address] for the rest.
func (s *Switch) SetIPv6Enabled(ctx context.Context, on bool, o Write) (IPv6ChangeResult, error) {
	return s.changeIPv6(ctx, "set_ipv6_enabled", o, func(w ipv6Writer) (IPv6ChangeResult, error) {
		return w.SetIPv6Enabled(ctx, on, o.Force)
	})
}

func (s *Switch) changeIPv6(ctx context.Context, operation string, o Write, change func(ipv6Writer) (IPv6ChangeResult, error)) (IPv6ChangeResult, error) {
	if err := s.requireServed(operation, o.Backend); err != nil {
		return IPv6ChangeResult{}, err
	}
	var out IPv6ChangeResult
	err := s.writeVia(ctx, o.Backend, func(w BackendWriter) error {
		writer, ok := w.(ipv6Writer)
		if !ok {
			return fmt.Errorf("%s is not served here: %w", operation, ErrUnsupportedCapability)
		}
		var err error
		out, err = change(writer)
		return err
	})
	return out, err
}
