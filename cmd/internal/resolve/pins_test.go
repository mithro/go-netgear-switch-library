package resolve

import (
	"slices"
	"strings"
	"testing"

	netgearswitch "github.com/mithro/go-netgear-switch-library"
)

// Each pin counts, not only the first.
func TestEveryPinIsPassedOn(t *testing.T) {
	keys := []string{"SHA256:" + strings.Repeat("A", 43), "SHA256:" + strings.Repeat("B", 42) + "A"}
	certificates := []string{strings.TrimSuffix(strings.Repeat("0A:", 32), ":"), strings.TrimSuffix(strings.Repeat("0B:", 32), ":")}
	sw, err := Resolve(Params{Host: "192.0.2.1", Model: "m4300-16x", Community: "public", SSHHostKeySHA256: keys, HTTPSCertificateSHA256: certificates})
	if err != nil {
		t.Fatal(err)
	}
	if got := sw.PinnedIdentities(netgearswitch.BackendSSH); !slices.Equal(got, keys) {
		t.Errorf("host keys %q, want %q", got, keys)
	}
	if got := sw.PinnedIdentities(netgearswitch.BackendHTTP); !slices.Equal(got, certificates) {
		t.Errorf("certificates %q, want %q", got, certificates)
	}
	if got := sw.PinnedIdentities(netgearswitch.BackendTelnet); got != nil {
		t.Errorf("telnet: %q", got)
	}
}
