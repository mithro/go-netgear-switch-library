package capabilities

import (
	"errors"
	"testing"

	"github.com/mithro/go-netgear-switch-library/model"
)

func TestRequireSupported(t *testing.T) {
	m, err := model.GetModel("gsm7252ps")
	if err != nil {
		t.Fatal(err)
	}
	if err := RequireSupported(m, model.BackendSNMP, "get_event_log"); err != nil {
		t.Errorf("a supported operation was refused: %v", err)
	}
	if err := RequireSupported(m, model.BackendHTTP, "get_event_log"); !errors.Is(err, model.ErrUnsupportedCapability) {
		t.Errorf("error = %v, want ErrUnsupportedCapability", err)
	}
	if err := RequireSupported(m, model.BackendSNMP, "no_such_operation"); err == nil {
		t.Error("an unknown operation was accepted")
	}
}
