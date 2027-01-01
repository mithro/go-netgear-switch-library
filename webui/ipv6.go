package webui

import (
	"context"
	"strings"

	"github.com/mithro/go-netgear-switch-library/internal/ipv6"
	"github.com/mithro/go-netgear-switch-library/model"
)

// GetIPv6Config reads the IPv6 side of the management interface. Supported by the
// gs728tpp, whose page was captured on a switch with firmware 6.0.1.30. DHCP is nil:
// the page has nothing on it.
func (r *Reader) GetIPv6Config(ctx context.Context) (model.IPv6Config, error) {
	return getIPv6Config(ctx, r.session, r.model, r.spec)
}

func getIPv6Config(ctx context.Context, session Session, m *model.SwitchModel, spec *HTTPModelSpec) (model.IPv6Config, error) {
	out, _, err := getIPv6States(ctx, session, m, spec)
	return out, err
}

func getIPv6States(ctx context.Context, session Session, m *model.SwitchModel, spec *HTTPModelSpec) (model.IPv6Config, map[string]string, error) {
	path, err := requirePath(m.Key, spec.IPv6Path, "IPv6 configuration")
	if err != nil {
		return model.IPv6Config{}, nil, err
	}
	page, err := session.GetPage(ctx, path)
	if err != nil {
		return model.IPv6Config{}, nil, err
	}
	return parseGoAheadIPv6(page)
}

// ParseGoAheadIPv6 parses the IPv6 settings of the gs728tpp. The page lists every
// interface; the management interface is the one that the page's own script takes, with
// the owner 2 or 5 in IPv4InterfaceList. The multicast groups among the addresses are
// left out.
//
// Measured: status 1 is on, statelessAutoconfigEnable 1 is on. INFERRED: origin 5 is
// autoconfigured, as linklayer(5) of RFC 4293 is, and 2 is off, as for EUI64Enable in the page's script. Any other
// state is an error that quotes it.
func ParseGoAheadIPv6(body string) (model.IPv6Config, error) {
	out, _, err := parseGoAheadIPv6(body)
	return out, err
}

// parseGoAheadIPv6 also returns the state of each address, by the address as in the result.
// INFERRED: it is that of ipAddressStatus in RFC 4293, as the origin is ipAddressOrigin.
func parseGoAheadIPv6(body string) (model.IPv6Config, map[string]string, error) {
	none, states := model.IPv6Config{}, map[string]string{}
	root, err := goaheadDataBlock(body)
	if err != nil {
		return none, nil, err
	}
	sections := map[string]*xmlNode{}
	for _, name := range []string{"IPv4InterfaceList", "IPv6InterfaceList", "IPv6AddressList", "IPv6GatewayList"} {
		if sections[name] = root.find(name); sections[name] == nil {
			return none, nil, errUnexpectedPage("wcd response: no <%s> section (wrong page?)", name)
		}
	}
	managed := ""
	for _, e := range sections["IPv4InterfaceList"].findAll("ifEntry") {
		if owner := gtext(e, "owner"); owner == "2" || owner == "5" {
			name := gtext(e, "interfaceName")
			switch managed {
			case "":
				managed = name
			case name:
				return none, nil, errUnexpectedPage("IPConf: the management interface %s is listed twice", name)
			default:
				return none, nil, errUnexpectedPage("IPConf: %q and %q both look like the management interface", managed, name)
			}
		}
	}
	if managed == "" {
		return none, nil, errUnexpectedPage("IPConf: no interface has the owner 2 or 5, so the management interface is not known")
	}
	// is reports whether e is about the management interface.
	is := func(e *xmlNode) (bool, error) {
		name := gtext(e, "interfaceName")
		switch {
		case name == managed:
			return true, nil
		case name == "":
			return false, errUnexpectedPage("IPConf: an entry about IPv6 does not name its interface")
		case strings.EqualFold(name, managed):
			return false, errUnexpectedPage("IPConf: the management interface is both %q and %q", managed, name)
		}
		return false, nil
	}
	out := model.IPv6Config{Interface: &managed, Addresses: []model.IPv6Address{}, Gateways: []string{}}
	listed := false
	for _, e := range sections["IPv6InterfaceList"].findAll("InterfaceEntry") {
		if ok, err := is(e); err != nil {
			return none, nil, err
		} else if !ok {
			continue
		}
		if listed {
			return none, nil, errUnexpectedPage("IPConf: IPv6InterfaceList has the management interface %s twice", managed)
		}
		listed = true
		if out.Enabled, err = ipv6OnOff(e, "status"); err != nil {
			return none, nil, err
		}
		if out.Autoconfig, err = ipv6OnOff(e, "statelessAutoconfigEnable"); err != nil {
			return none, nil, err
		}
	}
	if !listed {
		return none, nil, errUnexpectedPage("IPConf: IPv6InterfaceList lacks the management interface %s", managed)
	}
	for _, e := range sections["IPv6AddressList"].findAll("IPv6addressEntry") {
		if ok, err := is(e); err != nil {
			return none, nil, err
		} else if !ok {
			continue
		}
		text := gtext(e, "IPv6Address")
		if a, err := ipv6.Parse(text); err == nil && a.IsMulticast() {
			continue
		}
		a, err := ipv6.Address(text, gtext(e, "prefixLength"))
		if err != nil {
			return none, nil, errUnexpectedPage("IPConf: %s", err)
		}
		if origin := gtext(e, "origin"); origin != "" {
			a.OriginText = &origin
			if origin == "5" {
				a.Origin = model.Ptr(model.IPv6FromAutoconfigured)
			}
		}
		states[a.Address] = gtext(e, "status")
		out.Addresses = append(out.Addresses, a)
	}
	for _, e := range sections["IPv6GatewayList"].findAll("GatewayEntry") {
		if ok, err := is(e); err != nil {
			return none, nil, err
		} else if !ok {
			continue
		}
		gateway, ok, err := ipv6.Gateway(gtext(e, "IPv6Address"))
		if err != nil {
			return none, nil, errUnexpectedPage("IPConf: %s", err)
		}
		if ok {
			out.Gateways = append(out.Gateways, gateway)
		}
	}
	return out, states, nil
}

// ipv6OnOff returns nil for a cell that is empty or missing.
func ipv6OnOff(e *xmlNode, tag string) (*bool, error) {
	switch v := gtext(e, tag); v {
	case "":
		return nil, nil //nolint:nilnil // not shown
	case "1":
		return model.Ptr(true), nil
	case "2":
		return model.Ptr(false), nil
	default:
		return nil, errUnexpectedPage("IPConf: %s is %q, which is not known", tag, v)
	}
}
