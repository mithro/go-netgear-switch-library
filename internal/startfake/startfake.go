// Package startfake starts a simulated switch for a test of another package.
package startfake

import (
	"testing"

	"github.com/mithro/go-netgear-switch-library/virtual"
)

// Start returns a running fake, which stops at the end of t.
func Start(t testing.TB, modelKey string, opts ...virtual.Option) *virtual.VirtualSwitch {
	t.Helper()
	vsw, err := virtual.NewVirtualSwitch(modelKey, opts...)
	if err != nil {
		t.Fatal(err)
	}
	if err := vsw.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := vsw.Stop(); err != nil {
			t.Errorf("VirtualSwitch.Stop() error = %v", err)
		}
	})
	CheckLogins(t, vsw.State)
	return vsw
}

// CheckLogins fails t at its end if a client asked the web UI for a page without having
// logged in. The fakes answer such a request, since nobody has recorded what the switch
// does, so nothing else would show it.
func CheckLogins(t testing.TB, state *virtual.State) {
	t.Helper()
	t.Cleanup(func() {
		if n := state.Received().WithoutLogin; n != 0 {
			t.Errorf("%d web requests without a login; what a real switch answers then is not known", n)
		}
	})
}
