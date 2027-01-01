package webui

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"strconv"
	"strings"

	"github.com/mithro/go-netgear-switch-library/internal/ipv6"
	"github.com/mithro/go-netgear-switch-library/model"
)

// IPv6WriteCaveat is what the changes of the IPv6 configuration rest on.
const IPv6WriteCaveat = "the requests are what the page's own script makes; the Python library's project once added an address and " +
	"set a gateway on a real switch in this way, and removing either was never tried"

// IPv6WriteRefusal returns why the web UI of spec cannot make the change operation, such as
// "set_ipv6_address", or "" if it can.
func IPv6WriteRefusal(spec *HTTPModelSpec, operation string) string {
	switch {
	case spec.IPv6Path == "" || !isGoAheadDialect(spec):
		return "nobody has recorded a page of this web UI that changes IPv6"
	case operation == "set_ipv6_enabled":
		return "nobody has recorded what the page sends to turn IPv6 on or off: only its requests for addresses and the gateway are known. " +
			"To add this, record the page's script, and the request while IPv6 is turned off and on on a switch that is reached over IPv4"
	}
	return ""
}

// ConnectedTo returns the two ends of the last network connection of session, its own and
// the switch's, or addresses that are not valid if they are not known: before the first
// one, with [WithTransport], and for a Session of the caller's own. Such a Session can say
// it with a method ConnectedTo() (local, remote netip.Addr).
func ConnectedTo(session Session) (local, remote netip.Addr) {
	if s, ok := session.(interface {
		ConnectedTo() (local, remote netip.Addr)
	}); ok {
		return s.ConnectedTo()
	}
	return local, remote
}

// ConnectedTo returns the ends of the client's last connection; see the function
// [ConnectedTo].
func (c *HTTPClient) ConnectedTo() (local, remote netip.Addr) {
	if ends := c.ends.Load(); ends != nil {
		return ends[0], ends[1]
	}
	return local, remote
}

// SetIPv6Enabled always returns an error wrapping [model.ErrUnsupportedCapability]: the
// request for it was never recorded.
func (w *Writer) SetIPv6Enabled(context.Context, bool, bool) (model.IPv6ChangeResult, error) {
	return model.IPv6ChangeResult{}, w.refuseIPv6("set_ipv6_enabled")
}

func (w *Writer) refuseIPv6(operation string) error {
	if reason := IPv6WriteRefusal(w.spec, operation); reason != "" {
		return fmt.Errorf("model %q: %s: %w", w.model.Key, reason, model.ErrUnsupportedCapability)
	}
	return nil
}

// SetIPv6Address adds an IPv6 address to those of the management interface. The others
// stay.
//
// This and the three methods after it work on the gs728tpp; elsewhere the error wraps
// [model.ErrUnsupportedCapability]. The requests are those of the page's own script. A person
// has once added an address and set a gateway in this way on a real switch, with
// firmware 6.0.1.30. Nobody has tried to remove one.
//
// Each reads the page, sends one request once, and reads the page again. If the switch is as
// asked already, nothing is sent. Without force, the error wraps [model.ErrLockOut] if the
// connection itself needs what is removed or replaced; see [ConnectedTo]. If that is not
// known, a warning says so. The switch seems to save the change at once: its startup
// configuration had the new address and gateway right after. A restart was not tried.
func (w *Writer) SetIPv6Address(ctx context.Context, address string, prefixLen int, force bool) (model.IPv6ChangeResult, error) {
	return w.changeIPv6(ctx, "set_ipv6_address", ipv6.Change{Kind: ipv6.AddAddress, Address: address, PrefixLen: prefixLen}, force)
}

// DeleteIPv6Address removes one IPv6 address from the management interface. One that the
// switch made itself, as its link-local one, is refused. See [Writer.SetIPv6Address].
func (w *Writer) DeleteIPv6Address(ctx context.Context, address string, prefixLen int, force bool) (model.IPv6ChangeResult, error) {
	return w.changeIPv6(ctx, "delete_ipv6_address", ipv6.Change{Kind: ipv6.DeleteAddress, Address: address, PrefixLen: prefixLen}, force)
}

// SetIPv6Gateway sets the default router for IPv6. Like the page, it removes the one that was
// there in the same request, and first: if the switch refuses only the new one, it has none, and the
// error says what it lists then. If the switch lists several, nothing is sent and the error
// wraps [model.ErrNothingChanged]. See [Writer.SetIPv6Address].
func (w *Writer) SetIPv6Gateway(ctx context.Context, gateway string, force bool) (model.IPv6ChangeResult, error) {
	return w.changeIPv6(ctx, "set_ipv6_gateway", ipv6.Change{Kind: ipv6.SetGateway, Address: gateway}, force)
}

// DeleteIPv6Gateway removes the default router for IPv6. INFERRED: that the switch takes
// the first half of the page's request for another gateway alone. If it lists several,
// nothing is sent, as for [Writer.SetIPv6Gateway]. See [Writer.SetIPv6Address].
func (w *Writer) DeleteIPv6Gateway(ctx context.Context, force bool) (model.IPv6ChangeResult, error) {
	return w.changeIPv6(ctx, "delete_ipv6_gateway", ipv6.Change{Kind: ipv6.DeleteGateway}, force)
}

func (w *Writer) changeIPv6(ctx context.Context, operation string, c ipv6.Change, force bool) (model.IPv6ChangeResult, error) {
	var none model.IPv6ChangeResult
	if err := w.refuseIPv6(operation); err != nil {
		return none, err
	}
	c, err := c.Check()
	if err != nil {
		return none, err
	}
	before, err := getIPv6Config(ctx, w.session, w.model, w.spec)
	if err != nil {
		return none, fmt.Errorf("%w, because the IPv6 configuration could not be read: %w", model.ErrNothingChanged, err)
	}
	var conn ipv6.Connection
	conn.Local, conn.Remote = ConnectedTo(w.session)
	plan, err := c.Plan(before, conn, force)
	if err != nil {
		return none, err
	}
	if plan.Done {
		return model.IPv6ChangeResult{Before: before, After: before, Warnings: plan.Warnings}, nil
	}
	body, err := goaheadIPv6Body(c, before)
	if err != nil {
		return none, fmt.Errorf("%w: %w", model.ErrNothingChanged, err)
	}
	what := "the request " + c.String()
	if err := w.goaheadWrite(ctx, body, what); err != nil {
		var notSent *notSentError
		if errors.As(err, &notSent) {
			return none, fmt.Errorf("%w: %w", model.ErrNothingChanged, err)
		}
		if c.Kind == ipv6.SetGateway && len(before.Gateways) > 0 { // which goes first, in the same request
			err = fmt.Errorf("%w; %s", err, w.gatewaysNow(ctx, before.Gateways[0], plan.Cuts))
		}
		return none, err
	}
	seen, err := c.Await(ctx, before, ipv6.Looks, w.sleep, func(ctx context.Context) (model.IPv6Config, string, error) {
		now, states, err := getIPv6States(ctx, w.session, w.model, w.spec)
		if state := states[c.Address]; state != "1" { // preferred
			return now, state, err
		}
		return now, "", err
	})
	if err != nil {
		return none, errUnverified(what, err)
	}
	warnings, err := c.Verify(before, seen)
	if err != nil {
		return none, err
	}
	if seen.Doubt != "" {
		warnings = append(warnings, ipv6State(c.Address, seen.Doubt))
	}
	return model.IPv6ChangeResult{Before: before, After: seen.After, Changed: true, Warnings: append(append(plan.Warnings, warnings...),
		"the switch seems to save this at once, by one look at its startup configuration, so a restart would not undo it; that was not tried")}, nil
}

// gatewaysNow says what became of the gateway old after an error of the request that
// removes it and sets another. If that could cut the connection, nothing is read.
func (w *Writer) gatewaysNow(ctx context.Context, old string, cuts bool) string {
	gone := fmt.Sprintf("the same request removes the old gateway %s first, so that may be gone", old)
	if cuts {
		return gone + "; look with get_ipv6_config"
	}
	now, err := getIPv6Config(ctx, w.session, w.model, w.spec)
	switch {
	case err != nil:
		return fmt.Sprintf("%s, and the gateways could not be read: %v", gone, err)
	case len(now.Gateways) == 0:
		return fmt.Sprintf("the same request removes the old gateway %s first, and the switch now lists NO IPv6 gateway: set one again", old)
	}
	return fmt.Sprintf("the switch now lists the IPv6 gateway %s", strings.Join(now.Gateways, ", "))
}

// ipv6State is a warning about an address with the status state, by RFC 4293.
func ipv6State(address, state string) string {
	switch state {
	case "6", "8":
		return fmt.Sprintf("the switch lists %s as tentative (status %s): it is still checking whether another device has this address, so look again", address, state)
	case "7":
		return fmt.Sprintf("the switch lists %s as a duplicate (status 7): another device has this address, so the switch does not use it", address)
	}
	return fmt.Sprintf("the switch lists %s with the status %s and not 1, so it may not use it; look again", address, state)
}

// goaheadIPv6Body is the request for c, from the script of the page, as quoted in issue #28
// of the Python library.
func goaheadIPv6Body(c ipv6.Change, before model.IPv6Config) (string, error) {
	name := *before.Interface // ParseGoAheadIPv6 always has it
	id, vlan := strings.CutPrefix(name, "VLAN")
	if _, err := strconv.Atoi(id); !vlan || err != nil {
		return "", errUnexpectedPage("IPConf: the management interface is %q, and requests are only known for a VLAN", name)
	}
	kind := func(address, linkLocal string) string {
		if a, err := ipv6.Parse(address); err == nil && a.IsLinkLocalUnicast() {
			return linkLocal
		}
		return "2"
	}
	gateway := func(address string) string {
		return goaheadWrapped("GatewayEntry", []keyValue{{"interfaceName", name}, {"addrType", kind(address, "3")}, {"IPv6Address", address}})
	}
	length := strconv.Itoa(c.PrefixLen)
	switch c.Kind {
	case ipv6.AddAddress:
		return goaheadWriteBody("IPv6AddressList", "set", goaheadWrapped("IPv6addressEntry", []keyValue{
			{"interfaceName", name}, {"interfaceType", "3"}, {"interfaceID", id}, {"type", kind(c.Address, "1")},
			{"IPv6Address", c.Address}, {"prefixLength", length}, {"EUI64Enable", "2"}, // off
		})), nil
	case ipv6.DeleteAddress:
		return goaheadWriteBody("IPv6AddressList", "delete", goaheadWrapped("IPv6addressEntry", []keyValue{
			{"interfaceName", name}, {"IPv6Address", c.Address}, {"prefixLength", length}, {"type", kind(c.Address, "1")},
		})), nil
	}
	if len(before.Gateways) > 1 {
		return "", fmt.Errorf("the switch lists several IPv6 gateways, %v, and what its page does then is not known", before.Gateways)
	}
	if c.Kind == ipv6.DeleteGateway {
		return goaheadWriteBody("IPv6GatewayList", "delete", gateway(before.Gateways[0])), nil
	}
	set := goaheadList("IPv6GatewayList", "set", gateway(c.Address))
	if len(before.Gateways) == 1 {
		set = goaheadList("IPv6GatewayList", "delete", gateway(before.Gateways[0])) + set
	}
	return goaheadDocument(set), nil
}
