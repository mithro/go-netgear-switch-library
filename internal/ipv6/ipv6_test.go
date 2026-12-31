package ipv6

import "testing"

func TestRefused(t *testing.T) {
	for _, text := range []string{"", "fe80::1%vlan5", "10.1.5.1", "::ffff:10.1.5.1", "fe80:::1", "::", "::1", "ff02::1"} {
		if got, err := Address(text, "64"); err == nil {
			t.Errorf("Address(%q) = %+v", text, got)
		}
		if text == "" || text == "::" {
			if got, ok, err := Gateway(text); ok || err != nil {
				t.Errorf("Gateway(%q) = %q, %v, %v, want none", text, got, ok, err)
			}
		} else if got, _, err := Gateway(text); err == nil {
			t.Errorf("Gateway(%q) = %q", text, got)
		}
	}
	for _, length := range []string{"", "-1", "+64", "129", "64x"} {
		if got, err := Address("fe80::1", length); err == nil {
			t.Errorf("prefix length %q: %+v", length, got)
		}
	}
}

func TestAccepted(t *testing.T) {
	for _, tc := range []struct {
		address, length, want, scope string
		prefix                       int
	}{
		{"FE80::1", "0", "fe80::1", "link-local", 0}, {"fe80::1", "128", "fe80::1", "link-local", 128},
		{"FD00:0::1", "64", "fd00::1", "global", 64}, {"2001:DB8::1", "48", "2001:db8::1", "global", 48},
	} {
		got, err := Address(tc.address, tc.length)
		if err != nil || got.Address != tc.want || got.Scope != tc.scope || got.PrefixLen != tc.prefix || got.Origin != nil || got.OriginText != nil {
			t.Errorf("%s/%s: %+v, %v", tc.address, tc.length, got, err)
		}
	}
}
