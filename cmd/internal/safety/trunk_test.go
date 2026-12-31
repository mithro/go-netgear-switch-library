package safety

import (
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/mithro/go-netgear-switch-library/model"
)

func TestTrunkNotChecked(t *testing.T) {
	for _, tc := range []struct {
		err  error
		want string // "" for nothing at all
	}{
		{nil, "Its untagged traffic now goes to VLAN 99."},
		{fmt.Errorf("http: %w", &model.WriteVerificationError{Msg: "no"}), "If the change was made, its untagged traffic"},
		{model.NotReadBack("PVID", errors.New("no answer")), "If the change was made, its untagged traffic"},
		{errors.New("PVID: the change was sent, but the reply was not recognised"), "If the change was made, its untagged traffic"},
		{errors.New("VLAN 99 does not exist"), ""},
		{model.ErrProtectedPort, ""},
	} {
		if got := TrunkNotChecked(45, 99, tc.err); !strings.Contains(got, tc.want) || (got == "") != (tc.want == "") {
			t.Errorf("%v: %q, want %q", tc.err, got, tc.want)
		}
	}
}
