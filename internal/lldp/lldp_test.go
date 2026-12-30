package lldp

import (
	"slices"
	"testing"
)

func TestID(t *testing.T) {
	for _, c := range []struct {
		kind, octets, want string
	}{
		{PortKind(3), "\x0c\xc4\x7a\x16\x3b\x4a", "0C:C4:7A:16:3B:4A"},
		{PortKind(3), "abcdef", "61:62:63:64:65:66"}, // six letters are a MAC address too
		{PortKind(3), "abc", "61:62:63"},
		{PortKind(5), "1/xg51", "1/xg51"},
		{PortKind(7), "port\u00e9", "port\u00e9"},
		{PortKind(7), "\x02\x00\x0a\x01\x00\x01", "02:00:0A:01:00:01"},
		{PortKind(5), "\xff\xfe", "FF:FE"},
		{PortKind(4), "\x01\x0a\x01\x05\x16", "10.1.5.22"},
		{ChassisKind(5), "\x02\xfe\x80\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x01", "fe80::1"},
		{ChassisKind(5), "\x02\x0a\x01\x05\x16", "02:0A:01:05:16"},
		{ChassisKind(5), "\x06\x0a\x01\x05\x16", "family 6: 0A:01:05:16"},
		{ChassisKind(9), "abc", "61:62:63"},
		{ChassisKind(4), "", ""},
		{ChassisKind(5), "\x06", "06"}, // a family without an address
	} {
		if got := ID(c.kind, []byte(c.octets)); got != c.want {
			t.Errorf("ID(%q, %q) = %q, want %q", c.kind, c.octets, got, c.want)
		}
	}
}

func TestKinds(t *testing.T) {
	for got, want := range map[string]string{
		ChassisKind(4): "mac-address", PortKind(3): "mac-address", ChassisKind(7): "local", PortKind(7): "local",
		ChassisKind(0): "unknown (0)", PortKind(8): "unknown (8)",
		KindFromWords("MAC Address"): "mac-address", KindFromWords("Agent Circuit ID"): "agent-circuit-id",
		KindFromWords("Odd Word"): "Odd Word",
	} {
		if got != want {
			t.Errorf("got %q, want %q", got, want)
		}
	}
}

func TestCapabilities(t *testing.T) {
	bits := "001110010000001"
	got := Capabilities(len(bits), func(bit int) bool { return bits[bit] == '1' })
	if want := []string{"bridge", "wlan-access-point", "router", "station-only", "unknown (14)"}; !slices.Equal(got, want) {
		t.Errorf("got %q, want %q", got, want)
	}
	if none := Capabilities(16, func(int) bool { return false }); none == nil || len(none) != 0 {
		t.Errorf("got %#v, want an empty list, not nil", none)
	}
}
