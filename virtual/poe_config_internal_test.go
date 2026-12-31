package virtual

import (
	"strings"
	"testing"

	"github.com/mithro/go-netgear-switch-library/fastpath"
	"github.com/mithro/go-netgear-switch-library/model"
)

// A value that the page of the model does not offer is refused, and nothing is
// stored, not even the settings before it.
func TestPoEConfigRefusesWhatThePageDoesNotOffer(t *testing.T) {
	const priority, mode, limitType, limit, detection = "v_1_2_5", "v_1_2_6", "v_1_2_7", "v_1_2_8", "v_1_2_9"
	for _, tc := range []struct {
		key  string
		row  map[string]string
		done bool
	}{
		{"gsm7228ps", map[string]string{priority: "Medium", mode: "802.3at", limitType: "User", limit: "7000", detection: "Legacy Only"}, true},
		{"gsm7228ps", map[string]string{priority: "Urgent"}, false},
		{"gsm7228ps", map[string]string{priority: "High", mode: "802.3bz"}, false},
		{"gsm7228ps", map[string]string{priority: "High", limitType: "Class"}, false},
		{"gsm7228ps", map[string]string{priority: "High", detection: "auto"}, false},
		{"gsm7228ps", map[string]string{priority: "High", limit: "2999"}, false},
		{"gsm7228ps", map[string]string{priority: "High", limit: "30001"}, false},
		{"gsm7228ps", map[string]string{priority: "High", limit: "lots"}, false},
		{"gsm7252ps", map[string]string{priority: "Medium"}, false},
		{"m4300-16x", map[string]string{priority: "High", limit: "7.50"}, true},
	} {
		s := BuildState(tc.key)
		before := s.PoeConfig[1]
		refusal := s.setXEPoEConfig(1, func(column string) (string, bool) { v, ok := tc.row[column]; return v, ok })
		if (refusal == "") != tc.done || (s.PoeConfig[1] != before) != tc.done {
			t.Errorf("%s, %v: %q, %+v", tc.key, tc.row, refusal, s.PoeConfig[1])
		}
	}
}

func TestPoEPriorityCodes(t *testing.T) {
	for _, tc := range []struct {
		key  string
		code int
		want string // "" if the switch does not have the code
	}{
		{"gsm7228ps", 1, "Critical"}, {"gsm7228ps", 2, "High"}, {"gsm7228ps", 3, "Medium"}, {"gsm7228ps", 4, "Low"}, {"gsm7228ps", 5, ""},
		{"gsm7252ps", 3, ""},
		{"gs728tpp", 1, "High"}, {"gs728tpp", 2, "Medium"}, {"gs728tpp", 3, "Low"}, {"gs728tpp", 4, ""},
	} {
		s := BuildState(tc.key)
		before := s.PoeConfig[1].Priority
		done := s.setPoEPriorityCode(1, tc.code)
		if got := s.PoeConfig[1].Priority; done != (tc.want != "") || done && got != tc.want || !done && got != before {
			t.Errorf("%s, code %d: %t, %q, want %q", tc.key, tc.code, done, got, tc.want)
		}
	}
}

func TestGoAheadPoEPriorityOfTheRequest(t *testing.T) {
	for code, want := range map[string]string{"": "Low", "1": "High", " 2 ": "Medium", "3": "Low", "4": "", "high": ""} {
		s := BuildState("gs728tpp")
		err := applyGoAheadPoE(s, []goaheadPoEInterface{{InterfaceName: "g1", PowerPriority: code}})
		if got := s.PoeConfig[1].Priority; (err == nil) != (want != "") || err == nil && got != want {
			t.Errorf("powerPriority %q: %q, %v, want %q", code, got, err, want)
		}
	}
}

// The sample of the manual for version 10.0. The fake must print it for the same state.
const manualPoEConfig = `         Admin           Power    Power Limit    High Power         Detection
Intf     Mode  Priority Limit     Type           Mode               Type
                             (W)
------ ------- -------- ------ -------------- ------------- ---------------------
1/0/1 Enable      Low    15.400 User Defined     Disable          Auto
1/0/2 Enable      Low    15.400 User Defined     Disable          Auto`

func poeConfigFace(t *testing.T, key string) (*State, *CliFace) {
	t.Helper()
	m, err := model.GetModel(key)
	if err != nil {
		t.Fatal(err)
	}
	spec, err := fastpath.CLISpec(m)
	if err != nil {
		t.Fatal(err)
	}
	s := BuildState(key)
	return s, NewCliFace(s, spec)
}

func TestShowPoEPortConfigurationIsTheManualsSample(t *testing.T) {
	s, face := poeConfigFace(t, "gsm7252ps")
	for port := range s.Poe {
		if port > 2 {
			delete(s.Poe, port)
			continue
		}
		c := s.PoeConfig[port]
		c.DetectionType = "802.3af 4point and Legacy"
		s.PoeConfig[port] = c
	}
	if got := face.run("show poe port configuration all"); got != manualPoEConfig {
		t.Errorf("got\n%s\nwant\n%s", got, manualPoEConfig)
	}
}

func TestPoEConfigCommands(t *testing.T) {
	for _, tc := range []struct {
		key, command string
		change       func(*PoeConfigSim) // nil if the switch refuses
	}{
		{"gsm7252ps", "poe priority Crit", func(c *PoeConfigSim) { c.Priority = "Critical" }},
		{"gsm7252ps", "poe priority High", func(c *PoeConfigSim) { c.Priority = "High" }},
		{"gsm7252ps", "poe high-power dot3at", func(c *PoeConfigSim) { c.PowerMode = "802.3at" }},
		{"m4300-16x", "no poe high-power", func(c *PoeConfigSim) { c.PowerMode = "Disable" }},
		{"gsm7252ps", "poe power limit class-based", func(c *PoeConfigSim) { c.LimitType = "Dot3AF" }},
		{"m4300-16x", "poe power limit user-defined 7000", func(c *PoeConfigSim) { c.LimitType, c.LimitMw = "User", 7000 }},
		{"m4300-16x", "poe detection pre-ieee", func(c *PoeConfigSim) { c.DetectionType = "Legacy Only" }},
		{"m4300-16x", "poe power limit user-defined", nil},
		{"m4300-16x", "poe power limit user-defined 2999", nil},
		{"m4300-16x", "poe power limit user-defined 30001", nil},
		{"m4300-16x", "poe power limit user-defined much", nil},
		{"m4300-16x", "poe power limit none 7000", nil},
		{"m4300-16x", "poe priority Medium", nil},
		{"m4300-16x", "poe high-power disable", nil},
		{"m4300-16x", "poe high-power 802.3at", nil},
		{"m4300-16x", "poe detection", nil},
		{"gsm7228ps", "poe priority High", nil},
		{"m4300-24x", "poe priority High", nil},
	} {
		s, face := poeConfigFace(t, tc.key)
		want := s.PoeConfig[1]
		if tc.change != nil {
			tc.change(&want)
		}
		if got := face.run(tc.command); got == "" {
			t.Errorf("%s: %q was taken outside the configuration of a port", tc.key, tc.command)
		}
		face.run("configure")
		face.run("interface " + face.iface(1))
		if answer := face.run(tc.command); (answer == "") != (tc.change != nil) || s.PoeConfig[1] != want {
			t.Errorf("%s: %q: %q, %+v, want %+v", tc.key, tc.command, answer, s.PoeConfig[1], want)
		}
	}
	s, face := poeConfigFace(t, "gsm7252ps")
	face.run("configure")
	face.run("interface " + face.iface(49)) // no PoE there
	if answer := face.run("poe priority High"); answer == "" || len(s.PoeConfig) != 48 {
		t.Errorf("port 49: %q", answer)
	}
	if answer := face.run("show poe port configuration all"); strings.Contains(answer, "1/0/49") {
		t.Errorf("port 49 is shown:\n%s", answer)
	}
}
