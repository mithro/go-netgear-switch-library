package fastpath

import (
	"crypto/rand"
	"crypto/rsa"
	"errors"
	"strings"
	"testing"

	gossh "golang.org/x/crypto/ssh"

	"github.com/mithro/go-netgear-switch-library/internal/pin"
	"github.com/mithro/go-netgear-switch-library/model"
)

func TestSSHConfigHostKeyMustBeUsable(t *testing.T) {
	for _, keys := range [][]string{{}, {""}, {"SHA256:short"}} {
		// Nothing is dialled, or the error would be another.
		if _, err := NewSSHTransport(SSHConfig{Host: "192.0.2.1", HostKeySHA256: keys}); !errors.Is(err, model.ErrConfig) {
			t.Errorf("%q: %v, want ErrConfig", keys, err)
		}
	}
}

// The key is checked again when the connection changes its encryption keys. That the
// login was not attempted would then be wrong.
func TestPinnedHostKeyWhenItChangesLater(t *testing.T) {
	newKey := func() gossh.PublicKey {
		key, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			t.Fatal(err)
		}
		public, err := gossh.NewPublicKey(key.Public())
		if err != nil {
			t.Fatal(err)
		}
		return public
	}
	first, second := newKey(), newKey()
	want, err := pin.HostKeys([]string{gossh.FingerprintSHA256(first)})
	if err != nil {
		t.Fatal(err)
	}
	if err := pinnedHostKey("192.0.2.1:22", want)("", nil, second); !errors.Is(err, model.ErrIdentityMismatch) || !strings.Contains(err.Error(), "no user name or password was sent") {
		t.Errorf("at the start: %v", err)
	}
	check := pinnedHostKey("192.0.2.1:22", want)
	if err := check("", nil, first); err != nil {
		t.Fatal(err)
	}
	if err := check("", nil, second); !errors.Is(err, model.ErrIdentityMismatch) || strings.Contains(err.Error(), "no user name") || !strings.Contains(err.Error(), "when this connection began") {
		t.Errorf("later: %v", err)
	}
}
