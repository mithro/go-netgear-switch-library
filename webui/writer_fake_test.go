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
			if !errors.Is(err, model.ErrConfig) {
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

// failNth passes requests on, except that the nth is not sent and fails (or,
// with garbage, is answered by a page that means nothing).
type failNth struct {
	webui.Session
	n, count int
	garbage  bool
}

var errInjected = errors.New("injected failure")

func (s *failNth) fail() (page string, hit bool, err error) {
	s.count++
	if s.count != s.n {
		return "", false, nil
	}
	if s.garbage {
		return "<html></html>", true, nil
	}
	return "", true, errInjected
}

func (s *failNth) GetPage(ctx context.Context, path string) (string, error) {
	if page, hit, err := s.fail(); hit {
		return page, err
	}
	return s.Session.GetPage(ctx, path)
}

func (s *failNth) PostForm(ctx context.Context, path string, data map[string]string) (string, error) {
	if page, hit, err := s.fail(); hit {
		return page, err
	}
	return s.Session.PostForm(ctx, path, data)
}

func (s *failNth) PostXML(ctx context.Context, path, body string) (string, error) {
	if page, hit, err := s.fail(); hit {
		return page, err
	}
	return s.Session.PostXML(ctx, path, body)
}

// refusing answers every form with the GS110EMX's error field filled in.
type refusing struct{ webui.Session }

func (refusing) PostForm(context.Context, string, map[string]string) (string, error) {
	return `<input type="hidden" name="errMsg" id="errMsg" value="Not today">`, nil
}

func TestGS110EMXRefusalsAreReported(t *testing.T) {
	st := newState(t, "gs110emx")
	_, addr := startFace(t, "gs110emx", st)
	w := mustNewWriter(t, refusing{webui.NewHTTPClient(addr, "password", webui.HTTPSpecs["gs110emx"])}, "gs110emx")
	for name, err := range map[string]error{
		"SetPortEnabled": w.SetPortEnabled(context.Background(), 3, false, false),
		"SetHostname":    w.SetHostname(context.Background(), "renamed", false),
	} {
		if !errors.Is(err, model.ErrHTTP) || !strings.Contains(err.Error(), "Not today") {
			t.Errorf("%s: err = %v, want the switch's refusal", name, err)
		}
	}
}

type writeOp struct {
	name string
	run  func(context.Context, *webui.Writer) error
}

// Every request of every write is made to fail in turn. The error must say the
// change was accepted exactly when the switch has changed.
func TestWriteErrorsSayWhetherTheSwitchChanged(t *testing.T) {
	const unverified = "the switch accepted the change, but it could not be verified"
	poe := writeOp{"SetPoE", func(ctx context.Context, w *webui.Writer) error { return w.SetPoE(ctx, 1, false, false) }}
	pvid := writeOp{"SetPVID", func(ctx context.Context, w *webui.Writer) error { return w.SetPVID(ctx, 4, 90, false) }}
	create := writeOp{"CreateVlan", func(ctx context.Context, w *webui.Writer) error { return w.CreateVlan(ctx, 4001, "") }}
	del := writeOp{"DeleteVlan", func(ctx context.Context, w *webui.Writer) error { return w.DeleteVlan(ctx, 90, true) }}
	member := func(vlan, port int, mode model.VlanMode) writeOp {
		return writeOp{"SetVlanMembership", func(ctx context.Context, w *webui.Writer) error {
			return w.SetVlanMembership(ctx, vlan, port, mode, false)
		}}
	}
	admin := writeOp{"SetPortEnabled", func(ctx context.Context, w *webui.Writer) error { return w.SetPortEnabled(ctx, 3, false, false) }}
	hostname := writeOp{"SetHostname", func(ctx context.Context, w *webui.Writer) error { return w.SetHostname(ctx, "renamed", false) }}
	mgmt := writeOp{"SetMgmtIP", func(ctx context.Context, w *webui.Writer) error {
		return w.SetMgmtIP(ctx, "192.0.2.9", "255.255.255.0", "192.0.2.1", true)
	}}

	for key, ops := range map[string][]writeOp{
		"gs305ep":   {poe, pvid, create, del, member(90, 4, model.VlanTagged)},
		"gs105pe":   {pvid, create, del, member(90, 4, model.VlanTagged)},
		"gs110emx":  {admin, hostname},
		"gsm7252ps": {poe, admin, mgmt},
		"m4300-24x": {admin, mgmt,
			{"RemoveSyslogCollector", func(ctx context.Context, w *webui.Writer) error {
				return w.RemoveSyslogCollector(ctx, "192.0.2.7", false)
			}}},
		"gs728tpp": {poe, pvid, create, del, admin, hostname, member(90, 4, model.VlanExcluded),
			{"SetPortDescription", func(ctx context.Context, w *webui.Writer) error {
				return w.SetPortDescription(ctx, 3, "renamed", false)
			}},
			{"SetPortSpeed", func(ctx context.Context, w *webui.Writer) error {
				return w.SetPortSpeed(ctx, 3, model.AutoPortSpeed(), false)
			}}},
	} {
		for _, op := range ops {
			for _, garbage := range []bool{false, true} {
				t.Run(fmt.Sprintf("%s/%s/garbage=%v", key, op.name, garbage), func(t *testing.T) {
					sawAccepted := false
					for n := 1; ; n++ {
						st := newState(t, key)
						before := settings(t, st)
						_, addr := startFace(t, key, st)
						sess := &failNth{Session: webui.NewHTTPClient(addr, "password", webui.HTTPSpecs[key]), n: n, garbage: garbage}
						err := op.run(context.Background(), mustNewWriter(t, sess, key))
						if sess.count < n {
							if err != nil {
								t.Fatalf("with no failure injected: %v", err)
							}
							break
						}
						changed := settings(t, st) != before
						sawAccepted = sawAccepted || changed
						if garbage {
							// A page can also parse to "not what was written".
							var mismatch *model.WriteVerificationError
							if err == nil || changed && !errors.As(err, &mismatch) && !strings.Contains(err.Error(), unverified) {
								t.Errorf("request %d: changed=%v but err = %v", n, changed, err)
							}
							continue
						}
						if !errors.Is(err, errInjected) || changed != strings.Contains(err.Error(), unverified) {
							t.Errorf("request %d: changed=%v but err = %v", n, changed, err)
						}
					}
					if !sawAccepted {
						t.Error("no failure was injected after the change")
					}
				})
			}
		}
	}
}

// A port the switch does not have is refused by every write, before anything is
// sent. What is written here is what a missing port reads as anyway, so
// verification would not catch it.
func TestWritesRefuseAPortTheSwitchLacks(t *testing.T) {
	type write struct {
		name string
		run  func(ctx context.Context, w *webui.Writer, port int) error
	}
	poeOff := write{"SetPoE", func(ctx context.Context, w *webui.Writer, p int) error { return w.SetPoE(ctx, p, false, false) }}
	cycle := write{"CyclePoE", func(ctx context.Context, w *webui.Writer, p int) error { return w.CyclePoE(ctx, p, false) }}
	clearFault := write{"ClearPoEFault", func(ctx context.Context, w *webui.Writer, p int) error { return w.ClearPoEFault(ctx, p, false) }}
	pvid := write{"SetPVID", func(ctx context.Context, w *webui.Writer, p int) error { return w.SetPVID(ctx, p, 1, false) }}
	exclude := write{"SetVlanMembership", func(ctx context.Context, w *webui.Writer, p int) error {
		return w.SetVlanMembership(ctx, 90, p, model.VlanExcluded, false)
	}}
	disable := write{"SetPortEnabled", func(ctx context.Context, w *webui.Writer, p int) error { return w.SetPortEnabled(ctx, p, false, false) }}
	describe := write{"SetPortDescription", func(ctx context.Context, w *webui.Writer, p int) error {
		return w.SetPortDescription(ctx, p, "", false)
	}}
	speed := write{"SetPortSpeed", func(ctx context.Context, w *webui.Writer, p int) error {
		return w.SetPortSpeed(ctx, p, model.AutoPortSpeed(), false)
	}}
	for key, writes := range map[string][]write{
		"gs305ep":   {poeOff, cycle, clearFault, pvid, exclude},
		"gs105pe":   {pvid, exclude},
		"gs110emx":  {pvid, exclude, disable},
		"gsm7252ps": {poeOff, cycle, clearFault, exclude, disable},
		"m4300-24x": {exclude, disable},
		"gs728tpp":  {poeOff, cycle, clearFault, pvid, exclude, disable, describe, speed},
	} {
		for _, op := range writes {
			for _, port := range noSuchPorts(key, op.name) {
				st := newState(t, key)
				before := settings(t, st)
				_, addr := startFace(t, key, st)
				sess := &applyCounter{Session: webui.NewHTTPClient(addr, "password", webui.HTTPSpecs[key])}
				err := op.run(context.Background(), mustNewWriter(t, sess, key), port)
				if !errors.Is(err, model.ErrConfig) || !strings.Contains(err.Error(), fmt.Sprintf("port %d is not", port)) {
					t.Errorf("%s %s port %d: err = %v, want ErrConfig naming the port", key, op.name, port, err)
				}
				if sess.applies != 0 || settings(t, st) != before {
					t.Errorf("%s %s port %d: %d writes were sent", key, op.name, port, sess.applies)
				}
			}
		}
	}
}

// noSuchPorts are ports key lacks for op; the GS305EP has PoE on four of five.
func noSuchPorts(key, op string) []int {
	ports := []int{-1, 0, 99}
	if key == "gs305ep" && strings.Contains(op, "PoE") {
		ports = append(ports, 5)
	}
	return ports
}

// applyCounter counts the writes; choosing the VLAN to show is not one.
type applyCounter struct {
	webui.Session
	applies int
}

func (s *applyCounter) PostForm(ctx context.Context, path string, data map[string]string) (string, error) {
	_, vlanPage := data["VLAN_ID"]
	_, apply := data["hiddenMem"]
	reply, err := s.Session.PostForm(ctx, path, data)
	if !strings.Contains(path, "vlan_port_cfg") && !strings.Contains(path, "vlanMembership") && (!vlanPage || apply) {
		s.applies++
	}
	return reply, err
}

func (s *applyCounter) PostXML(ctx context.Context, path, body string) (string, error) {
	s.applies++
	return s.Session.PostXML(ctx, path, body)
}
