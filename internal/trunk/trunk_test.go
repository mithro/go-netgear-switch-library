package trunk_test

import (
	"errors"
	"strings"
	"testing"

	"github.com/mithro/go-netgear-switch-library/internal/trunk"
	"github.com/mithro/go-netgear-switch-library/model"
)

func TestRefusal(t *testing.T) {
	for want, err := range map[string]error{
		"port 49 may be a trunk, such as an uplink (tagged in VLANs 4, 10).": trunk.Refusal(49, []int{10, 4}, false),
		"(tagged in VLAN 4).":                  trunk.Refusal(49, []int{4}, false),
		"(tagged in VLAN 4 and maybe others).": trunk.Refusal(49, []int{4}, true),
	} {
		if !errors.Is(err, model.ErrProtectedPort) || !strings.Contains(err.Error(), want) || !strings.Contains(err.Error(), "Nothing was changed; pass force=true") {
			t.Errorf("%v, want %q", err, want)
		}
	}
	if err := trunk.Unknown(49, model.ErrSNMP); !errors.Is(err, model.ErrSNMP) || !strings.Contains(err.Error(), "pass force=true") {
		t.Error(err)
	}
}
