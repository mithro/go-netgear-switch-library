package netgearswitch_test

import (
	"context"
	"errors"
	"strings"
	"testing"

	netgearswitch "github.com/mithro/go-netgear-switch-library"
	"github.com/mithro/go-netgear-switch-library/internal/startfake"
	"github.com/mithro/go-netgear-switch-library/model"
	"github.com/mithro/go-netgear-switch-library/webui"
)

// On the S3300 and M4300-24X nobody has tried it on a real switch, so it is refused
// before the login, which on the S3300 would save the configuration.
func TestWebPVIDNeverTried(t *testing.T) {
	ctx := context.Background()
	for _, key := range []string{"gsm7228ps", "m4300-24x"} {
		t.Run(key, func(t *testing.T) {
			m, err := model.GetModel(key)
			if err != nil {
				t.Fatal(err)
			}
			vsw := startfake.Start(t, m.Key)
			session := &countedSession{Session: webui.NewHTTPClient(httpHostOf(vsw), "password", webui.HTTPSpecs[m.Key])}
			sw, err := netgearswitch.New(m, vsw.Host, netgearswitch.WithHTTPClient(session))
			if err != nil {
				t.Fatal(err)
			}
			http := model.Ptr(model.BackendHTTP)
			for _, force := range []bool{false, true} {
				err := sw.SetPVID(ctx, 5, 21, netgearswitch.Write{Backend: http, Force: force})
				if !errors.Is(err, model.ErrUnsupportedCapability) || !strings.Contains(err.Error(), "set_pvid was never run on a real switch. Use SNMP or the CLI") {
					t.Errorf("%v", err)
				}
			}
			if session.requests != 0 {
				t.Errorf("%d requests were sent", session.requests)
			}

			// PvidRowsVerified is all that it needs.
			spec := webui.HTTPSpecs[key]
			spec.PvidRowsVerified = true
			t.Cleanup(func() { spec.PvidRowsVerified = false })
			if err := sw.SetPVID(ctx, 5, vsw.State.Pvids[5], netgearswitch.Write{Backend: http, Force: true}); err != nil {
				t.Errorf("once verified: %v", err)
			}
		})
	}
}
