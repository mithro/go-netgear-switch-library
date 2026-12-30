package webui_test

// HTTP writes against the virtual switches: a write changes only what it was
// asked to, and an error says whether the switch had already accepted it.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/mithro/go-netgear-switch-library/model"
	"github.com/mithro/go-netgear-switch-library/virtual"
	"github.com/mithro/go-netgear-switch-library/webui"
)

// newState is key's seeded state, with a syslog collector to remove.
func newState(t *testing.T, key string) *virtual.State {
	t.Helper()
	seed, ok := map[string]func() *virtual.State{
		"gs105pe":   virtual.SeedGS105PE,
		"gs110emx":  virtual.SeedGS110EMX,
		"gs305ep":   virtual.SeedGS305EP,
		"gs728tpp":  virtual.SeedGS728TPP,
		"gsm7252ps": virtual.SeedGSM7252PS,
		"m4300-24x": virtual.SeedM4300_24X,
	}[key]
	if !ok {
		t.Fatalf("no seed for %q", key)
	}
	st := seed()
	st.Syslog.Collectors = []virtual.SyslogCollectorSim{{Host: "192.0.2.7", Port: 514, Severity: 6, Status: 1, Index: 1}}
	return st
}

// settings is everything a write could change, for comparing.
func settings(t *testing.T, st *virtual.State) string {
	t.Helper()
	st.LockState()
	defer st.UnlockState()
	vlans := map[int]map[int]string{}
	for vid, v := range st.Vlans {
		vlans[vid] = map[int]string{}
		for p, on := range v.Member {
			if on {
				vlans[vid][p] = "T"
			}
		}
		for p, on := range v.Untagged {
			if on {
				vlans[vid][p] = "U"
			}
		}
	}
	out, err := json.Marshal([]any{st.Ports, vlans, st.Pvids, st.Poe, st.Mgmt, st.Syslog, st.Hostname})
	if err != nil {
		t.Fatal(err)
	}
	return string(out)
}

func faceWriter(t *testing.T, key string, st *virtual.State) *webui.Writer {
	t.Helper()
	_, addr := startFace(t, key, st)
	return mustNewWriter(t, webui.NewHTTPClient(addr, "password", webui.HTTPSpecs[key]), key)
}

// VLAN 1 is the page a GET shows; VLAN 90 has to be selected.
func TestPlusMembershipWriteChangesOnePortOfOneVlan(t *testing.T) {
	for _, key := range []string{"gs105pe", "gs305ep"} {
		for _, vlan := range []int{1, 90} {
			for _, mode := range []model.VlanMode{model.VlanTagged, model.VlanUntagged, model.VlanExcluded} {
				for port := 1; port <= 5; port++ {
					st, want := newState(t, key), newState(t, key)
					sim := want.Vlans[vlan]
					delete(sim.Member, port)
					delete(sim.Untagged, port)
					if mode != model.VlanExcluded {
						sim.Member[port] = true
					}
					if mode == model.VlanUntagged {
						sim.Untagged[port] = true
					}
					err := faceWriter(t, key, st).SetVlanMembership(context.Background(), vlan, port, mode, false)
					if err != nil {
						t.Fatalf("%s VLAN %d port %d %s: %v", key, vlan, port, mode, err)
					}
					if got, want := settings(t, st), settings(t, want); got != want {
						t.Errorf("%s VLAN %d port %d %s:\n got %s\nwant %s", key, vlan, port, mode, got, want)
					}
				}
			}
		}
	}
}

func TestPlusMembershipWriteToAMissingVlanChangesNothing(t *testing.T) {
	for _, key := range []string{"gs105pe", "gs305ep"} {
		st := newState(t, key)
		before := settings(t, st)
		err := faceWriter(t, key, st).SetVlanMembership(context.Background(), 4001, 2, model.VlanTagged, false)
		if !errors.Is(err, model.ErrHTTPUnexpectedPage) {
			t.Errorf("%s: err = %v, want ErrHTTPUnexpectedPage", key, err)
		}
		if settings(t, st) != before {
			t.Errorf("%s: the switch was changed", key)
		}
	}
}

// oneMembershipPage answers every membership request with the same page.
type oneMembershipPage struct {
	*writerFakeSession
	page    string
	applied int
}

func (s *oneMembershipPage) GetPage(context.Context, string) (string, error) { return s.page, nil }

func (s *oneMembershipPage) PostForm(_ context.Context, _ string, data map[string]string) (string, error) {
	if _, ok := data["hiddenMem"]; ok {
		s.applied++
	}
	return s.page, nil
}

func TestPlusMembershipWriteRefusesAPageForAnotherVlan(t *testing.T) {
	shows1 := readFixture(t, "gs105pe_membership.html")
	names0 := strings.Replace(shows1, `<option value="1" selected>`, `<option value="1">`, 1)
	if names0 == shows1 {
		t.Fatal("the capture no longer selects VLAN 1")
	}
	for _, key := range []string{"gs105pe", "gs305ep"} {
		for name, page := range map[string]string{"VLAN 1": shows1, "no VLAN": names0} {
			sess := &oneMembershipPage{writerFakeSession: newWriterFakeSession(true), page: page}
			err := mustNewWriter(t, sess, key).SetVlanMembership(context.Background(), 90, 4, model.VlanTagged, false)
			if !errors.Is(err, model.ErrHTTPUnexpectedPage) {
				t.Errorf("%s, page shows %s: err = %v, want ErrHTTPUnexpectedPage", key, name, err)
			}
			if sess.applied != 0 {
				t.Errorf("%s, page shows %s: a port list was sent", key, name)
			}
		}
	}
}

func TestPlusMembershipFailureReportsTheOldMode(t *testing.T) {
	w := mustNewWriter(t, newWriterFakeSession(false), "gs305ep")
	err := w.SetVlanMembership(context.Background(), 1, 3, model.VlanExcluded, false)
	var failed *model.WriteVerificationError
	if !errors.As(err, &failed) {
		t.Fatalf("err = %v, want a WriteVerificationError", err)
	}
	if failed.Before != model.VlanUntagged || failed.After != model.VlanUntagged {
		t.Errorf("before = %v, after = %v, want both untagged", failed.Before, failed.After)
	}
}

func TestSetPoERefusesAPortWithoutPoE(t *testing.T) {
	for key, port := range map[string]int{"gs305ep": 5, "gs728tpp": 99, "gsm7252ps": 99} {
		for _, on := range []bool{false, true} {
			st := newState(t, key)
			before := settings(t, st)
			err := faceWriter(t, key, st).SetPoE(context.Background(), port, on, false)
			if err == nil || !strings.Contains(err.Error(), fmt.Sprint(port)) {
				t.Errorf("%s port %d on=%v: err = %v, want a refusal naming the port", key, port, on, err)
			}
			if key != "gsm7252ps" && !errors.Is(err, model.ErrConfig) {
				t.Errorf("%s port %d on=%v: err = %v, want ErrConfig", key, port, on, err)
			}
			if settings(t, st) != before {
				t.Errorf("%s port %d on=%v: the switch was changed", key, port, on)
			}
		}
	}
}

func TestSetPVIDIsRefusedOnTheFastpathModels(t *testing.T) {
	for _, key := range []string{"m4300-24x", "m4300-16x", "gsm7252ps", "gsm7228ps"} {
		sess := newXUIFakeSession(nil) // any request is an error
		w := mustNewWriter(t, sess, key, webui.WithProtectedPorts(1))
		err := w.SetPVID(context.Background(), 1, 1, false)
		wantUnsupported(t, err, key)
		if !strings.Contains(err.Error(), "still needed: ") {
			t.Errorf("%s: %q does not say what is missing", key, err)
		}
	}
	for _, key := range []string{"gs105pe", "gs110emx", "gs305ep", "gs728tpp"} {
		if reason := webui.PVIDWriteRefusal(webui.HTTPSpecs[key]); reason != "" {
			t.Errorf("%s: refused: %s", key, reason)
		}
	}
}

func TestRebootIsRefusedOnTheGS110EMX(t *testing.T) {
	for _, force := range []bool{false, true} {
		sess := newXUIFakeSession(nil) // any request is an error
		err := mustNewWriter(t, sess, "gs110emx").Reboot(context.Background(), force)
		wantUnsupported(t, err, "Reboot")
	}
}
