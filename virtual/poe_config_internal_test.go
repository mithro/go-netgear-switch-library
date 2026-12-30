package virtual

import "testing"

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
