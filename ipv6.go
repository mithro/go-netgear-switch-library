package netgearswitch

import (
	"context"
	"fmt"

	"github.com/mithro/go-netgear-switch-library/capabilities"
	"github.com/mithro/go-netgear-switch-library/model"
)

// ipv6Reader is what the command line and the web UI have beyond [BackendReader].
type ipv6Reader interface {
	GetIPv6Config(ctx context.Context) (model.IPv6Config, error)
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
// missing.
//
// The library cannot change these settings.
func (s *Switch) GetIPv6Config(ctx context.Context, opts ...ReadOption) (IPv6Config, error) {
	o := resolveReadOptions(opts)
	requested := o.backend
	if requested == nil {
		requested = s.backend
	}
	chosen, err := s.resolve(requested)
	if err != nil {
		return IPv6Config{}, err
	}
	// Refuse before a password is asked for.
	c, err := capabilities.ForKey(s.model.Key, chosen, "get_ipv6_config")
	if err != nil {
		return IPv6Config{}, err
	}
	if !c.Supported() {
		return IPv6Config{}, s.cannotServe(chosen, requested, fmt.Errorf("%s: %w", c.Reason, ErrUnsupportedCapability))
	}
	var out IPv6Config
	err = s.readVia(ctx, o.backend, func(r BackendReader) error {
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
