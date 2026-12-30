package adminmode

import (
	"testing"

	"github.com/mithro/go-netgear-switch-library/model"
)

func TestWord(t *testing.T) {
	for text, want := range map[string]*bool{
		"": nil, " ": nil, "Enable": model.Ptr(true), " enable ": model.Ptr(true), "Disable": model.Ptr(false), "D-Disable": model.Ptr(false),
	} {
		got, err := Word(text)
		if err != nil || (got == nil) != (want == nil) || (got != nil && *got != *want) {
			t.Errorf("Word(%q) = %v, %v", text, got, err)
		}
	}
	for _, text := range []string{"Enabled?", "N/A", "Testing"} {
		if got, err := Word(text); err == nil {
			t.Errorf("Word(%q) = %v, want an error", text, got)
		}
	}
}

func TestSetAndCheck(t *testing.T) {
	ports := make([]model.PortStatus, 2)
	if Check(nil) != nil {
		t.Error("Check of no port fails")
	}
	Set(&ports[0], nil)
	Set(&ports[1], nil)
	if !ports[0].AdminEnabled || !ports[0].AdminUnknown {
		t.Errorf("a port without a value is %+v", ports[0])
	}
	if Check(ports) == nil {
		t.Error("Check passes though no port has a value")
	}
	Set(&ports[1], model.Ptr(false))
	if ports[1].AdminEnabled || ports[1].AdminUnknown || Check(ports) != nil {
		t.Errorf("a port that is off is %+v, Check = %v", ports[1], Check(ports))
	}
}
