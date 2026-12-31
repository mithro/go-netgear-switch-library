package webui_test

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/mithro/go-netgear-switch-library/model"
	"github.com/mithro/go-netgear-switch-library/webui"
)

func ipv6JSON(t *testing.T, c model.IPv6Config) string {
	t.Helper()
	text, err := json.Marshal(c)
	if err != nil {
		t.Fatal(err)
	}
	return string(text)
}

// The fixture is the answer quoted in issue #28 of the Python library, which has no
// multicast rows. The IPv4InterfaceList was added from gs728tpp_mgmt_ip.xml.
func TestParseGoAheadIPv6(t *testing.T) {
	page := readFixture(t, "gs728tpp_ipv6.xml")
	const linkLocal = `{"address":"fe80::b239:56ff:fe77:5429","prefix_len":64,"scope":"link-local","origin":"autoconfigured","origin_text":"5"}`
	const other = `<InterfaceEntry><interfaceName>VLAN9</interfaceName><status>7</status></InterfaceEntry>`
	entry := func(name, address, origin string) string {
		return "<IPv6addressEntry><interfaceName>" + name + "</interfaceName><IPv6Address>" + address + "</IPv6Address><origin>" + origin +
			"</origin><prefixLength>64</prefixLength></IPv6addressEntry>"
	}
	gateway := func(name, address string) string {
		return "<GatewayEntry><interfaceName>" + name + "</interfaceName><IPv6Address>" + address + "</IPv6Address></GatewayEntry>"
	}
	const all = `{"enabled":true,"interface":"VLAN5","addresses":[` + linkLocal + `],"gateways":[],"dhcp":null,"autoconfig":true}`
	for name, tc := range map[string]struct{ old, new, want string }{
		"as captured":     {"", "", all},
		"off":             {"<status>1</status><MTU>", "<status>2</status><MTU>", strings.Replace(all, `"enabled":true`, `"enabled":false`, 1)},
		"no state":        {"<status>1</status><MTU>", "<MTU>", strings.Replace(all, `"enabled":true`, `"enabled":null`, 1)},
		"autoconfig off":  {"<statelessAutoconfigEnable>1", "<statelessAutoconfigEnable>2", strings.Replace(all, `"autoconfig":true`, `"autoconfig":false`, 1)},
		"other interface": {"</IPv6InterfaceList>", other + "</IPv6InterfaceList>", all},
		"static and more": {"</IPv6AddressList>", entry("VLAN5", "ff02::1", "") + entry("VLAN9", "2001:db8:9::1", "3") + entry("VLAN5", "2001:DB8:0::A", "3") + "</IPv6AddressList>",
			strings.Replace(all, linkLocal, linkLocal+`,{"address":"2001:db8::a","prefix_len":64,"scope":"global","origin":null,"origin_text":"3"}`, 1)},
		"gateways": {"</IPv6GatewayList>", gateway("VLAN9", "fe80::9") + gateway("VLAN5", "FE80::1") + gateway("VLAN5", "::") + "</IPv6GatewayList>",
			strings.Replace(all, `"gateways":[]`, `"gateways":["fe80::1"]`, 1)},
		"owner 5": {"<owner>2<", "<owner>5<", all},
	} {
		if !strings.Contains(page, tc.old) {
			t.Fatalf("%s: the fixture has no %q", name, tc.old)
		}
		got, err := webui.ParseGoAheadIPv6(strings.Replace(page, tc.old, tc.new, 1))
		if err != nil || ipv6JSON(t, got) != tc.want {
			t.Errorf("%s:\n got %s, %v\nwant %s", name, ipv6JSON(t, got), err, tc.want)
		}
	}
	for name, tc := range map[string]struct{ old, new, want string }{
		"unknown state":       {"<status>1</status><MTU>", "<status>7</status><MTU>", `status is "7"`},
		"unknown autoconfig":  {"<statelessAutoconfigEnable>1", "<statelessAutoconfigEnable>on", `"on"`},
		"bad address":         {"fe80::b239", "zz80::b239", `"zz80::b239:56ff:fe77:5429"`},
		"bad prefix":          {"<prefixLength>64", "<prefixLength>129", `"129"`},
		"bad gateway":         {"</IPv6GatewayList>", gateway("VLAN5", "10.2.5.1") + "</IPv6GatewayList>", `"10.2.5.1"`},
		"no owner":            {"<owner>2<", "<owner>1<", "owner 2 or 5"},
		"two owners":          {"</IPv4InterfaceList>", "<ifEntry><interfaceName>VLAN9</interfaceName><owner>5</owner></ifEntry></IPv4InterfaceList>", "\"VLAN5\" and \"VLAN9\""},
		"owner twice":         {"</IPv4InterfaceList>", "<ifEntry><interfaceName>VLAN5</interfaceName><owner>5</owner></ifEntry></IPv4InterfaceList>", "VLAN5 is listed twice"},
		"not listed":          {"<interfaceName>VLAN5</interfaceName>\n    <DADAttemptsNo>", "<interfaceName>VLAN9</interfaceName>\n    <DADAttemptsNo>", "lacks the management interface VLAN5"},
		"other case":          {"<interfaceName>VLAN5</interfaceName>\n    <DADAttemptsNo>", "<interfaceName>vlan5</interfaceName>\n    <DADAttemptsNo>", `"VLAN5" and "vlan5"`},
		"listed twice":        {"</IPv6InterfaceList>", "<InterfaceEntry><interfaceName>VLAN5</interfaceName><status>2</status></InterfaceEntry></IPv6InterfaceList>", "VLAN5 twice"},
		"address, other case": {"</IPv6AddressList>", entry("Vlan5", "2001:db8::1", "") + "</IPv6AddressList>", `"Vlan5"`},
		"address of nobody":   {"</IPv6AddressList>", entry("", "2001:db8::1", "") + "</IPv6AddressList>", "does not name its interface"},
		"gateway of nobody":   {"</IPv6GatewayList>", gateway("", "fe80::1") + "</IPv6GatewayList>", "does not name its interface"},
		"loopback":            {"</IPv6AddressList>", entry("VLAN5", "::1", "") + "</IPv6AddressList>", `"::1"`},
		"no address list":     {"IPv6AddressList type", "Other type", "not valid XML"},
		"no gateway list":     {"<IPv6GatewayList type=\"section\">\n</IPv6GatewayList>", "", "no <IPv6GatewayList>"},
	} {
		if !strings.Contains(page, tc.old) {
			t.Fatalf("%s: the fixture has no %q", name, tc.old)
		}
		got, err := webui.ParseGoAheadIPv6(strings.Replace(page, tc.old, tc.new, 1))
		if !errors.Is(err, model.ErrHTTPUnexpectedPage) || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: %s, %v, want an error with %q", name, ipv6JSON(t, got), err, tc.want)
		}
	}
}
