package webui_test

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/mithro/go-netgear-switch-library/model"
	"github.com/mithro/go-netgear-switch-library/webui"
)

// The session has no pages, so a request would give another error.
func TestWriterRefusesVLANIDsOutOfRange(t *testing.T) {
	ctx := context.Background()
	for _, key := range []string{"gs305ep", "gs105pe", "gs110emx", "gs728tpp"} {
		for _, vlan := range []int{-1, 0, 4095, 65537} {
			for name, op := range map[string]func(*webui.Writer) error{
				"CreateVlan":        func(w *webui.Writer) error { return w.CreateVlan(ctx, vlan, "x") },
				"DeleteVlan":        func(w *webui.Writer) error { return w.DeleteVlan(ctx, vlan, true) },
				"SetVlanMembership": func(w *webui.Writer) error { return w.SetVlanMembership(ctx, vlan, 1, model.VlanTagged, true) },
				"SetPVID":           func(w *webui.Writer) error { return w.SetPVID(ctx, 1, vlan, true) },
			} {
				err := op(mustNewWriter(t, newFakeSession(nil), key))
				if !errors.Is(err, model.ErrHTTP) || !strings.Contains(err.Error(), "VLAN id must be 1-4094") {
					t.Errorf("%s: %s(vlan %d) = %v", key, name, vlan, err)
				}
			}
		}
	}
}
