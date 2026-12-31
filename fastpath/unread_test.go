package fastpath

import (
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/mithro/go-netgear-switch-library/model"
)

// That the switch accepted a change is said only of an answer that is known to be its own,
// and what only the read failed with does not say that the change was not sent.
func TestErrNotReadBack(t *testing.T) {
	for _, tt := range []struct {
		err      error
		accepted bool
	}{
		{ErrCliTransport, true},
		{fmt.Errorf("%w: busy", ErrNotSent), true},
		{ErrCliCommandRejected, true},
		{ErrCliWrongAnswer, false},
	} {
		err := errNotReadBack("VLAN 5", tt.err)
		if errors.Is(err, ErrNotSent) || errors.Is(err, model.ErrNotReadBack) != tt.accepted ||
			strings.Contains(err.Error(), "the switch accepted the change, but") != tt.accepted ||
			strings.Contains(err.Error(), "the change was sent") == tt.accepted ||
			errors.Is(err, ErrCliTransport) != errors.Is(tt.err, ErrCliTransport) || errors.Is(err, ErrCliCommandRejected) != errors.Is(tt.err, ErrCliCommandRejected) {
			t.Errorf("%v gives %v", tt.err, err)
		}
	}
}
