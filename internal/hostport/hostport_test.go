package hostport

import (
	"errors"
	"testing"

	"github.com/mithro/go-netgear-switch-library/model"
)

func TestSplit(t *testing.T) {
	for _, tc := range []struct{ host, name, port string }{
		{"192.0.2.1", "192.0.2.1", ""},
		{"192.0.2.1:8161", "192.0.2.1", "8161"},
		{"desk:65535", "desk", "65535"},
		{"desk:", "desk", ""},
		{"2001:db8::1", "2001:db8::1", ""},
		{"[2001:db8::1]", "2001:db8::1", ""},
		{"[2001:db8::1]:", "2001:db8::1", ""},
		{"[fe80::1%eth0]:1", "fe80::1%eth0", "1"},
	} {
		if name, port, err := Split(tc.host); name != tc.name || port != tc.port || err != nil {
			t.Errorf("Split(%q) = %q, %q, %v", tc.host, name, port, err)
		}
	}
	for _, host := range []string{"desk:0", "desk:65536", "desk:99999", "desk:snmp", "desk:-1", "desk:+1", "desk: 1", "[2001:db8::1]:x"} {
		if _, _, err := Split(host); !errors.Is(err, model.ErrConfig) {
			t.Errorf("Split(%q): %v", host, err)
		}
	}
}
