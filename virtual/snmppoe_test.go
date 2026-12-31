package virtual

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/mithro/go-netgear-switch-library/model"
)

// poeTableModels are the models with NETGEAR's PoE table and PoE ports.
var poeTableModels = []string{"gsm7252ps", "gsm7228ps", "m4300-16x"}

func poeChange(limitType model.PoELimitType, limitMw int, detection model.PoEDetectionType, priority model.PoEPriority) (c model.PoEConfig) {
	if limitType != "" {
		c.LimitType = &limitType
	}
	if limitMw != 0 {
		c.PowerLimitMw = &limitMw
	}
	if detection != "" {
		c.DetectionType = &detection
	}
	if priority != "" {
		c.Priority = &priority
	}
	return c
}

func newPoEFake(t *testing.T, key string) *portFake {
	t.Helper()
	return newPortFake(t, key, func(st *State) {
		st.Poe[3] = &PoeSim{Admin: true, Detect: 3, PowerMw: 4000}
		c := st.PoeConfig[3]
		c.Priority, c.LimitType, c.LimitMw, c.DetectionType = "Low", "User", 15400, "802.3af 4point Only"
		st.PoeConfig[3] = c
	})
}

func (f *portFake) poe(port int) PoeConfigSim {
	f.State.LockState()
	defer f.State.UnlockState()
	return f.State.PoeConfig[port]
}

// sentPoE are the requests, each as the column of NETGEAR's table, or std.7, and the value.
func (f *portFake) sentPoE() []string {
	var out []string
	for _, vb := range f.client.vbs {
		name := strings.TrimPrefix(vb.OID, resolveVendorOids(f.modelInfo).Base+".15.1.1.1.")
		name = strings.TrimPrefix(name, "1.3.6.1.2.1.105.1.1.1.")
		if vb.TypeLetter != "i" {
			name = vb.TypeLetter + " " + name
		}
		out = append(out, fmt.Sprintf("%s=%v", name, vb.Value))
	}
	return out
}

// Every value, and the order: the limit goes first, so that at no time less is allowed than
// both before and after.
func TestSNMPPoEConfigOnEveryModel(t *testing.T) {
	for _, key := range poeTableModels {
		t.Run(key, func(t *testing.T) {
			f := newPoEFake(t, key)
			other := f.poe(4)
			for i, s := range []struct {
				change model.PoEConfig
				sent   []string
			}{
				{poeChange("", 7010, "", ""), []string{"u 1.1.3=7010"}},
				{poeChange("class", 0, "", ""), []string{"6.1.3=1"}},
				{poeChange("User", 9000, "", ""), []string{"u 1.1.3=9000", "6.1.3=2"}},
				{poeChange("none", 0, "", ""), []string{"6.1.3=3"}},
				{poeChange("user", 0, "", ""), []string{"6.1.3=2"}},
				{poeChange("user", 9000, "", ""), nil},
				{poeChange("", 0, "legacy only", ""), []string{"8.1.3=1"}},
				{poeChange("", 0, "802.3af 4point and legacy", ""), []string{"8.1.3=3"}},
				{poeChange("class", 0, "802.3af 4point only", "critical"), []string{"6.1.3=1", "8.1.3=2", "7.1.3=1"}},
				{poeChange("user", 12000, "legacy only", "high"), []string{"u 1.1.3=12000", "6.1.3=2", "8.1.3=1", "7.1.3=2"}},
				{poeChange("", 0, "", "low"), []string{"7.1.3=4"}},
			} {
				want := f.poe(3)
				if v := s.change.LimitType; v != nil {
					want.LimitType = map[string]string{"class": "Dot3AF", "user": "User", "none": "None"}[strings.ToLower(string(*v))]
				}
				if v := s.change.PowerLimitMw; v != nil {
					want.LimitMw = *v
				}
				for _, word := range []string{"Legacy Only", "802.3af 4point Only", "802.3af 4point and Legacy"} {
					if v := s.change.DetectionType; v != nil && strings.EqualFold(word, string(*v)) {
						want.DetectionType = word
					}
				}
				for _, word := range []string{"Low", "High", "Critical"} {
					if v := s.change.Priority; v != nil && strings.EqualFold(word, string(*v)) {
						want.Priority = word
					}
				}
				f.client.vbs = nil
				if err := f.writer.SetPoEConfig(t.Context(), 3, s.change, false); err != nil {
					t.Fatalf("step %d: %v", i, err)
				}
				if got := f.sentPoE(); !slices.Equal(got, s.sent) {
					t.Errorf("step %d: sent %q, want %q", i, got, s.sent)
				}
				if got := f.poe(3); got != want {
					t.Errorf("step %d: %+v, want %+v", i, got, want)
				}
			}
			if f.poe(4) != other {
				t.Errorf("port 4 changed: %+v", f.poe(4))
			}
		})
	}
}

func TestSNMPPoEConfigRefused(t *testing.T) {
	f := newPoEFake(t, "m4300-16x")
	f.State.LockState()
	f.State.NoPoETable = true
	f.State.UnlockState()
	if err := f.writer.SetPoEConfig(t.Context(), 3, poeChange("", 7000, "", ""), true); !errors.Is(err, model.ErrUnsupportedCapability) ||
		!strings.Contains(err.Error(), "its firmware does not have them") || len(f.client.vbs) != 0 {
		t.Errorf("no table: %v, sent %v", err, f.client.vbs)
	}
	if err := f.writer.SetPoEConfig(t.Context(), 3, poeChange("", 0, "", "high"), false); err != nil || f.poe(3).Priority != "High" {
		t.Errorf("the priority without the table: %v", err)
	}

	// The table of 2007 has other settings where the limits are.
	f = newPoEFake(t, "gsm7252ps")
	f.State.LockState()
	f.State.OldPoETable = true
	f.State.UnlockState()
	if err := f.writer.SetPoEConfig(t.Context(), 3, poeChange("user", 7000, "", ""), true); !errors.Is(err, model.ErrUnsupportedCapability) ||
		!strings.Contains(err.Error(), "gives 1 as the highest limit") || !strings.Contains(err.Error(), "use the HTTP backend") || len(f.client.vbs) != 0 {
		t.Errorf("a limit in the old table: %v, sent %v", err, f.client.vbs)
	}
	if err := f.writer.SetPoEConfig(t.Context(), 3, poeChange("class", 0, "legacy only", ""), false); err != nil || f.poe(3).LimitType != "Dot3AF" {
		t.Errorf("the types in the old table: %v, %+v", err, f.poe(3))
	}

	// The switch refuses a request: nothing more is sent, and there is no waiting.
	f = newPoEFake(t, "gsm7228ps")
	f.client.before = func(n int) (bool, bool) {
		if n == 2 {
			f.State.LockState()
			defer f.State.UnlockState()
			f.State.NoPoETable = true // and shows no settings any more
		}
		return true, true
	}
	err := f.writer.SetPoEConfig(t.Context(), 3, poeChange("class", 0, "legacy only", "high"), false)
	if !errors.Is(err, model.ErrSNMP) || !strings.Contains(err.Error(), "a request failed") || f.client.pauses != 0 || len(f.client.vbs) != 2 || f.poe(3).Priority != "Low" {
		t.Errorf("refused on the way: %v, %d pauses, sent %v", err, f.client.pauses, f.client.vbs)
	}
}

// Whatever fails, no request is sent twice, and the error says what the port has.
func TestSNMPPoEConfigHalfDone(t *testing.T) {
	lost := func(at int, send bool) func(int) (bool, bool) {
		return func(n int) (bool, bool) { return n != at || send, n != at }
	}
	silent := func(at int) func(int) (bool, bool) { return func(n int) (bool, bool) { return n != at, true } }
	const had = "PoE on, the priority low, the limit type user, a stored power limit of 15400 mW, the detection type 802.3af 4point only"
	const half = "The port now has PoE on, the priority low, the limit type none, a stored power limit of 15400 mW, the detection type 802.3af 4point only"
	for name, tc := range map[string]struct {
		before   func(int) (bool, bool)
		loseRead int
		sets     int
		says     []string // nil if it works
		verify   bool
	}{
		"both answers are lost":       {func(int) (bool, bool) { return true, false }, 0, 2, nil, false},
		"the first is lost":           {lost(1, false), 0, 1, []string{"port 3: a request failed", "The port is as it was: " + had, "no answer"}, false},
		"the second is lost":          {lost(2, false), 0, 2, []string{"did not show the change within 5s", half, "It had " + had}, false},
		"the second does nothing":     {silent(2), 0, 2, []string{"a request was accepted, but", half}, true},
		"the switch comes back":       {nil, 5, 2, nil, false},
		"the switch never comes back": {nil, -1, 1, []string{"the switch accepted the change", "NOT KNOWN", "The port had " + had}, false},
	} {
		t.Run(name, func(t *testing.T) {
			f := newPoEFake(t, "gsm7252ps")
			f.client.before, f.client.loseRead = tc.before, tc.loseRead
			err := f.writer.SetPoEConfig(t.Context(), 3, poeChange("none", 0, "legacy only", ""), false)
			if (err == nil) != (tc.says == nil) || len(f.client.vbs) != tc.sets {
				t.Errorf("%v; sent %v", err, f.client.vbs)
			}
			for _, want := range tc.says {
				if !strings.Contains(fmt.Sprint(err), want) {
					t.Errorf("error %v\nwants %q", err, want)
				}
			}
			if errors.As(err, new(*model.WriteVerificationError)) != tc.verify {
				t.Errorf("error %T, a verification error: %v", err, !tc.verify)
			}
		})
	}

	// The port is missing from the tables when it is read back, for a while or for good.
	for name, change := range map[string]func(*portFake) error{
		"PoE": func(f *portFake) error {
			return f.writer.SetPoEConfig(t.Context(), 3, poeChange("none", 0, "", ""), false)
		},
		"speed": func(f *portFake) error {
			return f.writer.SetPortSpeed(t.Context(), 3, model.ForcedPortSpeed(100, true), true)
		},
	} {
		for hidden, says := range map[int]string{40: "", -1: "NOT KNOWN"} {
			f := newPoEFake(t, "gsm7252ps")
			f.client.hidePort3 = hidden
			if err := change(f); (err == nil) != (says == "") || err != nil && (!strings.Contains(err.Error(), says) || !strings.Contains(err.Error(), "port 3 any more")) || f.client.pauses == 0 {
				t.Errorf("%s, missing for %d reads: %v after %d pauses", name, hidden, err, f.client.pauses)
			}
		}
	}

	// The caller gives up after the first step: the second is made all the same.
	f := newPoEFake(t, "gsm7252ps")
	ctx, cancel := context.WithCancel(t.Context())
	f.client.before = func(int) (bool, bool) { cancel(); return true, true }
	if err := f.writer.SetPoEConfig(ctx, 3, poeChange("none", 0, "legacy only", ""), false); err != nil || f.poe(3).DetectionType != "Legacy Only" {
		t.Errorf("cancelled on the way: %v, %+v", err, f.poe(3))
	}
}

// The switch may change more than it was asked to.
func TestSNMPPoEConfigWithSideEffects(t *testing.T) {
	for name, tc := range map[string]struct {
		change model.PoEConfig
		effect func(*State, *PoeConfigSim)
		says   string // "" if it does not matter
	}{
		"PoE goes off":            {poeChange("", 0, "legacy only", ""), func(st *State, _ *PoeConfigSim) { st.Poe[3].Admin = false }, "has PoE off"},
		"the limit":               {poeChange("", 0, "legacy only", ""), func(_ *State, c *PoeConfigSim) { c.LimitMw = 5000 }, "a stored power limit of 5000 mW"},
		"high power":              {poeChange("", 0, "legacy only", ""), func(_ *State, c *PoeConfigSim) { c.PowerMode = "Disable" }, "high power not allowed"},
		"the priority":            {poeChange("", 7000, "", ""), func(_ *State, c *PoeConfigSim) { c.Priority = "High" }, "and has PoE on, the priority high"},
		"a limit without meaning": {poeChange("class", 0, "", ""), func(_ *State, c *PoeConfigSim) { c.LimitMw = 30000 }, ""},
		"the limit resets":        {poeChange("user", 0, "", "high"), func(_ *State, c *PoeConfigSim) { c.LimitMw = 3000 }, "a stored power limit of 3000 mW"},
	} {
		f := newPoEFake(t, "m4300-16x")
		f.State.LockState()
		c := f.State.PoeConfig[3]
		if name == "the limit resets" {
			c.LimitType = "Dot3AF"
		}
		f.State.PoeConfig[3] = c
		f.State.UnlockState()
		f.client.before = func(int) (bool, bool) {
			f.State.LockState()
			defer f.State.UnlockState()
			c := f.State.PoeConfig[3]
			tc.effect(f.State, &c)
			f.State.PoeConfig[3] = c
			f.State.generation++
			return true, true
		}
		err := f.writer.SetPoEConfig(t.Context(), 3, tc.change, false)
		if tc.says == "" && err != nil || tc.says != "" && (!errors.As(err, new(*model.WriteVerificationError)) || !strings.Contains(err.Error(), tc.says)) {
			t.Errorf("%s: %v, want %q", name, err, tc.says)
		}
		if len(f.client.vbs) != 1 { // so the priority does not follow a limit that is wrong
			t.Errorf("%s: sent %v", name, f.client.vbs)
		}
	}
}

// What the fake does not take, it refuses, and it stores nothing.
func TestSNMPPoETableOfTheFake(t *testing.T) {
	v := resolveVendorOids(BuildState("m4300-16x").mustModel())
	for _, tc := range []struct {
		column string
		value  int
		takes  bool
	}{
		{v.PoELimit, 3000, true}, {v.PoELimit, 2999, false}, {v.PoELimit, 30000, true}, {v.PoELimit, 30001, false},
		{v.PoELimitType, 3, true}, {v.PoELimitType, 4, false}, {v.PoELimitType, 0, false},
		{v.PoEDetection, 3, true}, {v.PoEDetection, 0, false}, {v.PoEDetection, 4, false},
	} {
		s := BuildState("m4300-16x")
		before, oid := s.PoeConfig[3], tc.column+".1.3"
		refused := func() (refused bool) {
			defer func() { refused = recover() != nil }()
			s.ApplyWrite(oid, tc.value)
			return false
		}()
		if !s.IsWritableOID(oid) || refused == tc.takes || refused && s.PoeConfig[3] != before || !refused && s.OIDMap()[oid].Value != fmt.Sprint(tc.value) {
			t.Errorf("%s = %d: refused %v, %+v", oid, tc.value, refused, s.PoeConfig[3])
		}
	}
	s := BuildState("m4300-16x")
	for _, oid := range []string{v.PoELimitMax + ".1.3", v.PoEHighPower + ".1.3", v.PoELimit + ".1.99"} {
		if s.IsWritableOID(oid) {
			t.Errorf("%s can be written", oid)
		}
	}
}
