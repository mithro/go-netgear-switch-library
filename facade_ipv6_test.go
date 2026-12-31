package netgearswitch_test

import (
	"errors"
	"slices"
	"strings"
	"testing"

	netgearswitch "github.com/mithro/go-netgear-switch-library"
	"github.com/mithro/go-netgear-switch-library/model"
)

// Where the IPv6 settings cannot be read, the refusal says why, before anything asks for
// a password. TestOneStateBehindAllProtocols has the rest.
func TestFacadeIPv6Refusals(t *testing.T) {
	served := map[string]string{"gsm7252ps": "ssh telnet", "m4300-24x": "ssh telnet", "m4300-16x": "ssh telnet", "gsm7228ps": "telnet", "gs728tpp": "http"}
	for _, m := range model.Models() {
		for _, backend := range m.Backends {
			if slices.Contains(strings.Fields(served[m.Key]), string(backend)) {
				continue
			}
			sw, err := netgearswitch.New(mustModel(t, m.Key), "192.0.2.1") // without a password
			if err != nil {
				t.Fatal(err)
			}
			want := "nobody has recorded"
			switch {
			case backend == model.BackendNSDP:
				want = "no NSDP tag for IPv6"
			case !m.HasBackend(model.BackendSNMP):
				want = "knows no web page"
			}
			if _, err := sw.GetIPv6Config(t.Context(), netgearswitch.WithReadBackend(backend)); !errors.Is(err, netgearswitch.ErrUnsupportedCapability) || !strings.Contains(err.Error(), want) {
				t.Errorf("%s over %s: %v, want a refusal with %q", m.Key, backend, err, want)
			}
		}
	}
}

// If no backend was named, the refusal names those that do it, and no other.
func TestFacadeIPv6RefusalNamesWhatWorks(t *testing.T) {
	for key, want := range map[string]string{"gsm7252ps": "(ssh, telnet)", "m4300-24x": "(ssh, telnet)", "m4300-16x": "(ssh, telnet)", "gsm7228ps": "(telnet)", "gs728tpp": "(http)", "gs110emx": ""} {
		sw, err := netgearswitch.New(mustModel(t, key), "192.0.2.1")
		if err != nil {
			t.Fatal(err)
		}
		_, err = sw.GetIPv6Config(t.Context())
		if !errors.Is(err, netgearswitch.ErrUnsupportedCapability) || strings.Contains(err.Error(), "request another backend") != (want != "") || !strings.HasSuffix(err.Error(), want) {
			t.Errorf("%s: %v, want %q", key, err, want)
		}
	}
}
