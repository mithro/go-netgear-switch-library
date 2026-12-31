package netgearswitch

import (
	"context"
	"fmt"
	"time"

	"github.com/mithro/go-netgear-switch-library/internal/hostkey"
	"github.com/mithro/go-netgear-switch-library/model"
)

// CheckSSHHostKey makes the checks that [Switch.UploadSSHHostKeySCP] makes of the copy of
// the key in key before it sends anything, and returns the SHA-256 fingerprint, as
// "ssh-keygen -l" and [Switch.GetSSHHostKey] show it. If one fails, the error wraps
// [ErrConfig], and shows none of the key. It contacts no switch.
func CheckSSHHostKey(key SCPHostKey) (sha256 string, err error) {
	sha256, _, err = hostkey.Check(key)
	return sha256, err
}

// hostKeyWait is how long a switch gets to present a new host key, and hostKeyPoll how long
// to wait between looks. Both are assumed.
var hostKeyWait, hostKeyPoll = 15 * time.Second, time.Second

// confirmHostKey waits until the switch's SSH server presents the key with the fingerprint
// want. The key was copied, so this goes on for a while after ctx has ended.
func (s *Switch) confirmHostKey(ctx context.Context, want string) error {
	const copied = "the key was copied and SSH turned on again, so do not copy it again"
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), hostKeyWait)
	defer cancel()
	var wrong error
	for {
		got, err := s.GetSSHHostKey(ctx)
		switch {
		case err == nil && got.SHA256 == want:
			return nil
		case err == nil:
			wrong = &model.WriteVerificationError{
				Msg:    fmt.Sprintf("%s, but %s presents another host key; keep telnet on. If the switch's SSH server is not at that address, this says nothing about it", copied, got.Address),
				Before: "not known", After: got.SHA256,
			}
		case wrong == nil || ctx.Err() == nil: // else the look before says more
			wrong = fmt.Errorf("%s, but whether the switch uses it is NOT KNOWN; keep telnet on, and look with \"ssh-host-key\" for %s: %w", copied, want, err)
		}
		select {
		case <-ctx.Done():
			return wrong
		case <-time.After(hostKeyPoll):
		}
	}
}
