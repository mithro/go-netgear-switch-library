package webui_test

import (
	"errors"
	"testing"

	"github.com/mithro/go-netgear-switch-library/model"
	"github.com/mithro/go-netgear-switch-library/webui"
)

func TestOverHTTPS(t *testing.T) {
	old := map[string]bool{"gsm7252ps": true, "gsm7228ps": true, "m4300-24x": false, "m4300-16x": false}
	for key, spec := range webui.HTTPSpecs {
		before := *spec
		secure, err := spec.OverHTTPS()
		oldTLS, can := old[key]
		if !can {
			if !errors.Is(err, model.ErrUnsupportedCapability) {
				t.Errorf("%s: %v, want ErrUnsupportedCapability", key, err)
			}
			continue
		}
		if err != nil || !secure.Secure || secure.OldTLS != oldTLS || secure.HTTPSOnRequest == before.Secure {
			t.Errorf("%s: %+v, %v", key, secure, err)
		}
		if spec.Secure != before.Secure || spec.OtherCookieName != "" {
			t.Errorf("%s: the description over HTTP was changed", key)
		}
	}
}
