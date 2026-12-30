package virtual

import (
	"context"
	"slices"
	"testing"

	"github.com/mithro/go-netgear-switch-library/fastpath"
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

// The fakes have the speeds that were set on the captured switches, on the web page and
// on the command line.
func TestForcedSpeedsOfCaptures(t *testing.T) {
	for _, tt := range []struct {
		model  string
		state  *State
		page   func(*State) string
		parse  func(string) ([]model.PortStatus, error)
		forced []int
	}{
		{"gsm7252ps", SeedGSM7252PS(), func(s *State) string { return RenderXEPorts(s, "") }, webui.ParseXEPortStatus, []int{49, 50, 51, 52}},
		{"gsm7228ps", SeedGSM7228PS(), func(s *State) string { return RenderS3300Ports(s, "") }, webui.ParseXEPortStatus, []int{51, 52}},
		{"m4300-24x", SeedM4300_24X(), func(s *State) string { return RenderM4300Ports(s, "") }, webui.ParseM4300PortStatus, []int{21, 22, 23, 24}},
		{"m4300-16x", SeedM4300_16X(), func(s *State) string { return RenderM4300Ports(s, "") }, webui.ParseM4300PortStatus, nil},
	} {
		overWeb, err := tt.parse(tt.page(tt.state))
		if err != nil {
			t.Fatal(err)
		}
		face, m := newTestCliFace(t, tt.model, tt.state)
		reader, err := fastpath.NewReader(face, m)
		if err != nil {
			t.Fatal(err)
		}
		overCLI, err := reader.GetPorts(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		for backend, ports := range map[string][]model.PortStatus{"web": overWeb, "command line": overCLI} {
			var forced []int
			for _, p := range ports {
				switch {
				case p.SpeedConfig == nil:
					t.Errorf("%s, %s: port %d has no set speed", tt.model, backend, p.Port)
				case p.SpeedConfig.Equal(model.ForcedPortSpeed(10000, true)):
					forced = append(forced, p.Port)
				case !p.SpeedConfig.Autonegotiate:
					t.Errorf("%s, %s: port %d is set to %v", tt.model, backend, p.Port, p.SpeedConfig)
				}
			}
			if !slices.Equal(forced, tt.forced) {
				t.Errorf("%s, %s: ports %v are set to 10G, want %v", tt.model, backend, forced, tt.forced)
			}
		}
	}
}

// countingSession counts the forms sent.
type countingSession struct {
	webui.Session
	posts int
}

func (s *countingSession) PostForm(ctx context.Context, path string, data map[string]string) (string, error) {
	s.posts++
	return s.Session.PostForm(ctx, path, data)
}

// Turning on a GS110EMX port that is on already would undo its fixed speed, so nothing
// is sent. One that is off can only be turned on with auto.
func TestGS110EMXPortUpAndForcedSpeed(t *testing.T) {
	for _, tt := range []struct {
		on    bool
		mode  string
		posts int
	}{
		{true, "100 Full", 0},
		{false, "Auto", 1},
	} {
		state := SeedGS110EMX()
		state.Ports[3].Admin, state.Ports[3].PhysicalMode = tt.on, "100 Full"
		m, err := model.GetModel("gs110emx")
		if err != nil {
			t.Fatal(err)
		}
		spec, err := webui.HTTPSpec(m)
		if err != nil {
			t.Fatal(err)
		}
		addr, _ := startHTTPFace(t, state, spec, "password")
		session := &countingSession{Session: webui.NewHTTPClient(addr, "password", spec)}
		writer, err := webui.NewWriter(session, m)
		if err != nil {
			t.Fatal(err)
		}
		if err := writer.SetPortEnabled(t.Context(), 3, true, false); err != nil {
			t.Errorf("port on %v: %v", tt.on, err)
		}
		state.LockState()
		sim := *state.Ports[3]
		state.UnlockState()
		if session.posts != tt.posts || !sim.Admin || sim.PhysicalMode != tt.mode {
			t.Errorf("port on %v: %d forms sent, now on %v with %s, want %d forms and %s",
				tt.on, session.posts, sim.Admin, sim.PhysicalMode, tt.posts, tt.mode)
		}
	}
}
