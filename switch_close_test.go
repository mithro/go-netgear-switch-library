package netgearswitch

import (
	"context"
	"fmt"
	"testing"

	"github.com/mithro/go-netgear-switch-library/model"
	"github.com/mithro/go-netgear-switch-library/virtual"
	"github.com/mithro/go-netgear-switch-library/webui"
)

// A closed Switch opens new sessions when used again, whether or not it had
// been used before, and closing it again gives them back.
func TestSwitchIsReusableAfterClose(t *testing.T) {
	st := virtual.SeedGS110EMX()
	st.HTTPMaxSessions = 1
	face := virtual.NewHTTPFace(st, webui.HTTPSpecs["gs110emx"], "password", "127.0.0.1")
	port, err := face.Start()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = face.Stop() })
	m, err := model.GetModel("gs110emx")
	if err != nil {
		t.Fatal(err)
	}
	sw, err := New(m, fmt.Sprintf("127.0.0.1:%d", port), WithHTTPPassword("password"))
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	for i := range 3 {
		if _, err := sw.GetPVIDs(ctx, WithReadBackend(model.BackendHTTP)); err != nil {
			t.Fatalf("read %d: %v", i, err)
		}
		if err := sw.SetPVID(ctx, 2, 1, Write{Backend: model.Ptr(model.BackendHTTP)}); err != nil {
			t.Fatalf("write %d: %v", i, err)
		}
		if err := sw.Close(); err != nil {
			t.Fatal(err)
		}
		if n := face.HeldSessions(); n != 0 {
			t.Fatalf("%d sessions held after Close", n)
		}
	}
}
