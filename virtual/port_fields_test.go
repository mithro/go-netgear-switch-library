package virtual

import (
	"testing"

	"github.com/mithro/go-netgear-switch-library/model"
	"github.com/mithro/go-netgear-switch-library/webui"
)

// TestPortSettingsOnEveryPage sets a port of every model with a web page to a fixed
// speed and turns flow control over, and reads both from the page.
func TestPortSettingsOnEveryPage(t *testing.T) {
	for _, tt := range []struct {
		state *State
		page  func(*State) string
		parse func(string) ([]model.PortStatus, error)
		flow  bool // the page shows flow control
	}{
		{SeedGSM7252PS(), func(s *State) string { return RenderXEPorts(s, "") }, webui.ParseXEPortStatus, false},
		{SeedGSM7228PS(), func(s *State) string { return RenderS3300Ports(s, "") }, webui.ParseXEPortStatus, true},
		{SeedM4300_24X(), func(s *State) string { return RenderM4300Ports(s, "") }, webui.ParseM4300PortStatus, true},
		{SeedGS110EMX(), func(s *State) string { return RenderGS110EMXPortSettings(s, "") }, webui.ParseGS110EMXPortStatus, true},
		{SeedGS105PE(), RenderGS105PEStatus, webui.ParseGS105PEPortStatus, true},
		{SeedGS305EP(), renderGS305EPDashboard, webui.ParsePortStatus, true},
	} {
		sim := tt.state.Ports[1]
		for _, mode := range []struct {
			text string
			want model.PortSpeed
		}{
			{"Auto", model.AutoPortSpeed()},
			{"100 Half", model.ForcedPortSpeed(100, false)},
			{"10 Full", model.ForcedPortSpeed(10, true)},
		} {
			sim.PhysicalMode, sim.FlowControl = mode.text, !sim.FlowControl
			ports, err := tt.parse(tt.page(tt.state))
			if err != nil {
				t.Fatalf("%s: %v", tt.state.ModelKey, err)
			}
			got := ports[0]
			if got.SpeedConfig == nil || !got.SpeedConfig.Equal(mode.want) {
				t.Errorf("%s set to %s reads as %v", tt.state.ModelKey, mode.text, got.SpeedConfig)
			}
			if tt.flow != (got.FlowControl != nil) || tt.flow && *got.FlowControl != sim.FlowControl {
				t.Errorf("%s with flow control %v reads as %v", tt.state.ModelKey, sim.FlowControl, got.FlowControl)
			}
		}
	}
}

// The form that turns a GS110EMX port on carries its speed and flow control too.
func TestGS110EMXPortFormSetsItAll(t *testing.T) {
	state := SeedGS110EMX()
	sim := state.Ports[1]
	sim.PhysicalMode = "100 Full"
	form := map[string]string{"ACTION": "apply", "PORT_NO": "1;", "PORT_CTRL_MODE": "3", "FLOW_CONTROL_MODE": "4"}
	ApplyGS110EMXPortSettings(state, form)
	if sim.Admin || sim.PhysicalMode != "100 Full" || !sim.FlowControl {
		t.Errorf("after Disable: %+v", sim)
	}
	form["PORT_CTRL_MODE"], form["FLOW_CONTROL_MODE"] = "1", "1"
	ApplyGS110EMXPortSettings(state, form)
	if !sim.Admin || sim.PhysicalMode != "Auto" || sim.FlowControl {
		t.Errorf("after Auto without flow control: %+v", sim)
	}
}

// The S3300 has a column for the description beside the name.
func TestS3300PageShowsDescription(t *testing.T) {
	state := SeedGSM7228PS()
	state.Ports[1].Description, state.Ports[2].Description = model.Ptr("uplink"), nil
	ports, err := webui.ParseXEPortStatus(RenderS3300Ports(state, ""))
	if err != nil {
		t.Fatal(err)
	}
	if d := ports[0].Description; d == nil || *d != "uplink" {
		t.Errorf("port 1 has the description %v, want uplink", d)
	}
	if ports[1].Description != nil {
		t.Errorf("port 2 has the description %q, want none", *ports[1].Description)
	}
}
