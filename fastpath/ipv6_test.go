package fastpath

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

func readIPv6(t *testing.T, model, text string) (string, error) {
	t.Helper()
	got, err := mustNewReader(t, oneShotSession(text), mustGetModel(t, model)).GetIPv6Config(t.Context())
	out, jsonErr := json.Marshal(got)
	if jsonErr != nil {
		t.Fatal(jsonErr)
	}
	return string(out), err
}

func TestGetIPv6ConfigCaptures(t *testing.T) {
	address := func(address, prefix, scope, origin string) string {
		return `{"address":"` + address + `","prefix_len":` + prefix + `,"scope":"` + scope + `",` + origin + `}`
	}
	const none = `"origin":null,"origin_text":null`
	for model, tc := range map[string]struct{ file, want string }{
		"gsm7252ps": {"gsm7252ps_show_network.txt", `{"enabled":true,"interface":null,"addresses":[` +
			address("fe80::e291:f5ff:fe0c:d6db", "64", "link-local", none) + `,` + address("2404:e80:a137:105::22", "128", "global", none) +
			`],"gateways":["fe80::aff:fe01:501","fe80::8e3b:adff:fe69:1c3b"],"dhcp":true,"autoconfig":true}`},
		"gsm7228ps": {"gsm7228ps_network.txt", `{"enabled":true,"interface":null,"addresses":[` +
			address("fe80::abd:43ff:fe6b:b8d8", "64", "link-local", none) + `,` + address("2404:e80:a137:105::11", "128", "global", none) +
			`],"gateways":["fe80::aff:fe01:501","fe80::8e3b:adff:fe69:1c3b"],"dhcp":true,"autoconfig":true}`},
		"m4300-16x": {"m4300_16x_show_ip_management.txt", `{"enabled":true,"interface":"vlan 5","addresses":[` +
			address("fe80::8e3b:adff:fe69:1c3b", "64", "link-local", none) + `,` +
			address("2404:e80:a137:105::20", "64", "global", `"origin":"dhcp","origin_text":"DHCP"`) + `],"gateways":[],"dhcp":true,"autoconfig":null}`},
		"m4300-24x": {"m4300_24x_show_ip_management.txt", `{"enabled":false,"interface":null,"addresses":[],"gateways":[],"dhcp":null,"autoconfig":null}`},
	} {
		if got, err := readIPv6(t, model, readCLIFixture(t, tc.file)); err != nil || got != tc.want {
			t.Errorf("%s:\n got %s, %v\nwant %s", model, got, err, tc.want)
		}
	}
}

// What was never captured: other words, the labels of the manuals, and answers that are
// not about IPv6.
func TestGetIPv6ConfigOtherAnswers(t *testing.T) {
	gsm, m43 := readCLIFixture(t, "gsm7252ps_show_network.txt"), readCLIFixture(t, "m4300_16x_show_ip_management.txt")
	m24 := readCLIFixture(t, "m4300_24x_show_ip_management.txt")
	for name, tc := range map[string]struct{ model, old, new, want string }{
		"off":                  {"gsm7252ps", "IPv6 Administrative Mode....................... Enabled", "IPv6 Administrative Mode.... Disabled", `"enabled":false`},
		"no DHCPv6":            {"gsm7252ps", "Configured IPv6 Protocol....................... DHCP", "Configured IPv6 Protocol... None", `"dhcp":false`},
		"DHCPv6 not said":      {"gsm7252ps", "Configured IPv6 Protocol....................... DHCP", "", `"dhcp":null`},
		"no autoconfiguration": {"gsm7252ps", "IPv6 AutoConfig Mode........................... Enabled", "IPv6 Autoconfig Mode... Disabled", `"autoconfig":false`},
		"the manual's address": {"gsm7252ps", "IPv6 Prefix is ................................ FE80::E291:F5FF:FE0C:D6DB/64", "IPv6 Address/Length is ...... 3099::1/64", `"addresses":[{"address":"3099::1"`},
		"the manual's router":  {"gsm7252ps", "IPv6 Default Router............................ FE80::AFF:FE01:501", "IPv6 Default Router is .... FE80::204:76FF:FE73:423A", `"gateways":["fe80::204:76ff:fe73:423a",`},
		"M4300 off":            {"m4300-16x", "IPv6 Enable Mode............................... Enabled", "IPv6 Enable Mode... Disabled", `"enabled":false`},
		"M4300 no DHCPv6":      {"m4300-16x", "Address DHCP Mode.............................. Enabled", "Address DHCP Mode... Disabled", `"dhcp":false`},
		"another word":         {"m4300-16x", "[DHCP]", "[AUTO]", `"origin":null,"origin_text":"AUTO"`},
		"no word":              {"m4300-16x", " [DHCP]", "", `"address":"2404:e80:a137:105::20","prefix_len":64,"scope":"global","origin":null,"origin_text":null`},
		"M4300 gateways":       {"m4300-16x", "IPv6 Default Gateway...........................", "IPv6 Default Gateway........................... FE80::1\n                                                2001:DB8::1", `"gateways":["fe80::1","2001:db8::1"]`},
		"after an empty line":  {"m4300-16x", "IPv6 Default Gateway...........................", "IPv6 Default Gateway... FE80::1\n\n(Switch) #", `"gateways":["fe80::1"]`},
		"no full stop":         {"m4300-24x", "not Configured.", "not Configured", `"enabled":false`},
		"M4300 no gateway":     {"m4300-16x", "IPv6 Default Gateway...........................", "IPv6 Default Gateway... ::", `"gateways":[]`},
	} {
		text := map[string]string{"gsm7252ps": gsm, "m4300-16x": m43, "m4300-24x": m24}[tc.model]
		if !strings.Contains(text, tc.old) {
			t.Fatalf("%s: the capture has no %q", name, tc.old)
		}
		if got, err := readIPv6(t, tc.model, strings.Replace(text, tc.old, tc.new, 1)); err != nil || !strings.Contains(got, tc.want) {
			t.Errorf("%s: %s, %v, want %s", name, got, err, tc.want)
		}
	}
	for name, tc := range map[string]struct{ old, new, want string }{
		"mode":           {"IPv6 Enable Mode............................... Enabled", "IPv6 Enable Mode... Perhaps", "Perhaps"},
		"DHCPv6":         {"Address DHCP Mode.............................. Enabled", "Address DHCP Mode... Relay", "Relay"},
		"address":        {"fe80::8e3b:adff:fe69:1c3b/64", "fe80::8e3b:adff:fe69:1c3g/64", "1c3g"},
		"IPv4":           {"fe80::8e3b:adff:fe69:1c3b/64", "10.1.5.20/24", "10.1.5.20"},
		"prefix":         {"::20/64", "::20/129", "129"},
		"no prefix":      {"::20/64", "::20", "::20 [DHCP]"},
		"label":          {"IPv6 Prefix is ................................", "IPv6 Global Address............................", "unknown label"},
		"router":         {"IPv6 Default Gateway...........................", "IPv6 Router.................................... fe80::1", "unknown label"},
		"DHCPv6 label":   {"Address DHCP Mode..............................", "DHCPv6 Mode....................................", "unknown label"},
		"one dot":        {"IPv6 Default Gateway...........................", "IPv6 Default Router: fe80::1", "IPv6 Default Router: fe80::1"},
		"without label":  {"IPv6 Default Gateway...........................", "\nIPv6 is starting", "IPv6 is starting"},
		"IPv4 label":     {"IP Address..................................... 10.1.5.20", "IP Address..................................... 2001:db8::1", "another label"},
		"no value":       {" fe80::8e3b:adff:fe69:1c3b/64", "", "unknown"},
		"empty line":     {"fe80::8e3b:adff:fe69:1c3b/64\n", "fe80::8e3b:adff:fe69:1c3b/64\n\n", "2404:e80:a137:105::20/64 [DHCP]"},
		"under next hop": {"IPv6 Next Hop Interface........................", "IPv6 Next Hop Interface........................\n   fe80::1", "no label"},
		"empty word":     {"[DHCP]", "[]", "[]"},
		"blank word":     {"[DHCP]", "[ ]", "[ ]"},
		"loopback":       {"::20/64", "::20/64\n    ::1/128", "::1"},
		"off and on":     {"IPv6 Interface Status/Operational Mode......... Up", "IPv6 Management Interface is not Configured.", "all the same"},
		"more words":     {"[DHCP]", "[DHCP] soon", "soon"},
		"gateway":        {"IPv6 Default Gateway...........................", "IPv6 Default Gateway... 10.1.5.1", "10.1.5.1"},
	} {
		if !strings.Contains(m43, tc.old) {
			t.Fatalf("%s: the capture has no %q", name, tc.old)
		}
		if got, err := readIPv6(t, "m4300-16x", strings.Replace(m43, tc.old, tc.new, 1)); !errors.Is(err, ErrCliWrongAnswer) || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: %s, %v, want an error with %q", name, got, err, tc.want)
		}
	}
	for text, want := range map[string]error{
		"% Invalid input detected at '^' marker.":                  ErrCliCommandRejected,
		"IP Address..................................... 10.1.5.1": ErrCliWrongAnswer,
		"": ErrCliWrongAnswer,
	} {
		if got, err := readIPv6(t, "gsm7252ps", text); !errors.Is(err, want) {
			t.Errorf("%q: %s, %v, want %v", text, got, err, want)
		}
	}
}
