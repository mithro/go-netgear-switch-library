// Package startfake starts a simulated switch for a test of another package.
package startfake

import (
	"crypto/rand"
	"crypto/rsa"
	"sync"
	"testing"

	"github.com/mithro/go-netgear-switch-library/virtual"
)

// hostKey is the SSH host key of all fakes in one run of a package's tests, since making
// one takes up to a second under the race detector.
var hostKey = sync.OnceValues(func() (*rsa.PrivateKey, error) { return rsa.GenerateKey(rand.Reader, 2048) })

// New returns a fake that is not running. All of them have the same SSH host key, unless
// opts has another.
func New(t testing.TB, modelKey string, opts ...virtual.Option) *virtual.VirtualSwitch {
	t.Helper()
	key, err := hostKey()
	if err != nil {
		t.Fatal(err)
	}
	vsw, err := virtual.NewVirtualSwitch(modelKey, append([]virtual.Option{virtual.WithSSHHostKey(key)}, opts...)...)
	if err != nil {
		t.Fatal(err)
	}
	return vsw
}

// Start returns a running fake, which stops at the end of t. See [New] for its host key.
func Start(t testing.TB, modelKey string, opts ...virtual.Option) *virtual.VirtualSwitch {
	t.Helper()
	vsw := New(t, modelKey, opts...)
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
