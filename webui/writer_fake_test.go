package webui_test

// HTTP writes against the virtual switches: a write changes only what it was
// asked to, and an error says whether the switch had already accepted it.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/mithro/go-netgear-switch-library/model"
	"github.com/mithro/go-netgear-switch-library/virtual"
	"github.com/mithro/go-netgear-switch-library/webui"
)

// newState is key's seeded state, with a syslog collector and a VLAN to remove.
func newState(t *testing.T, key string) *virtual.State {
	t.Helper()
	seed, ok := map[string]func() *virtual.State{
		"gs105pe":   virtual.SeedGS105PE,
		"gs110emx":  virtual.SeedGS110EMX,
		"gs305ep":   virtual.SeedGS305EP,
		"gs728tpp":  virtual.SeedGS728TPP,
		"gsm7252ps": virtual.SeedGSM7252PS,
		"gsm7228ps": virtual.SeedGSM7228PS,
		"m4300-24x": virtual.SeedM4300_24X,
	}[key]
	if !ok {
		t.Fatalf("no seed for %q", key)
	}
	st := seed()
	st.Syslog.Collectors = []virtual.SyslogCollectorSim{{Host: "192.0.2.7", Port: 514, Severity: 6, Status: 1, Index: 1}}
	if key == "gs305ep" { // whose VLAN 90 cannot be deleted, being a PVID
		st.Vlans[91] = &virtual.VlanSim{Name: "spare", Member: map[int]bool{4: true}, Untagged: map[int]bool{}}
	}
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
					if key == "gs305ep" && mode == model.VlanExcluded && st.Pvids[port] == vlan {
						if !errors.Is(err, model.ErrConfig) || settings(t, st) != settings(t, newState(t, key)) {
							t.Errorf("port %d out of its PVID's VLAN %d: err = %v, want a refusal", port, vlan, err)
						}
						continue
					}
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
	for _, key := range []string{"gs105pe"} {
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
	w := mustNewWriter(t, newWriterFakeSession(false), "gs105pe")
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

func TestSetPVIDIsRefusedOnTheM4300_16X(t *testing.T) {
	const key = "m4300-16x"
	sess := newXUIFakeSession(nil) // any request is an error
	w := mustNewWriter(t, sess, key, webui.WithProtectedPorts(1))
	err := w.SetPVID(context.Background(), 1, 1, false)
	wantUnsupported(t, err, key)
	if !strings.Contains(err.Error(), "still needed: ") {
		t.Errorf("%q does not say what is missing", err)
	}
	for key, unverified := range map[string]bool{"gsm7252ps": false, "gsm7228ps": true, "m4300-24x": true, "m4300-16x": false, "gs105pe": false} {
		if reason := webui.PVIDWriteUnverified(webui.HTTPSpecs[key]); (reason != "") != unverified {
			t.Errorf("%s: unverified: %q", key, reason)
		}
	}
	for _, key := range []string{"gs105pe", "gs110emx", "gs305ep", "gs728tpp", "gsm7252ps", "gsm7228ps", "m4300-24x"} {
		if reason := webui.PVIDWriteRefusal(webui.HTTPSpecs[key]); reason != "" {
			t.Errorf("%s: refused: %s", key, reason)
		}
	}
}

// Whatever comes back, and if nothing does, the error says that the switch may be
// rebooting. The request is sent once.
func TestRebootNeverReportsSuccess(t *testing.T) {
	for _, key := range []string{"gs305ep", "gs105pe"} {
		for name, tt := range map[string]struct {
			reply string // "" for the fake's own
			err   error  // instead of a reply
			want  error
		}{
			"a reply":           {"", nil, model.ErrHTTPUnexpectedPage},
			"login page":        {loginPage(t, key), nil, model.ErrHTTPAuth},
			"connection closed": {"", io.EOF, model.ErrHTTP},
		} {
			st := newState(t, key)
			_, addr := startFace(t, key, st)
			spec, posts := webui.HTTPSpecs[key], 0
			c := webui.NewHTTPClient(addr, "password", spec, webui.WithTransport(roundTripFunc(func(r *http.Request) (*http.Response, error) {
				resp, err := http.DefaultTransport.RoundTrip(r)
				if err != nil || r.URL.Path != spec.RebootPath {
					return resp, err
				}
				posts++
				if tt.err != nil {
					_ = resp.Body.Close()
					return nil, tt.err
				}
				if tt.reply != "" {
					_ = resp.Body.Close()
					resp.Body, resp.ContentLength = io.NopCloser(strings.NewReader(tt.reply)), int64(len(tt.reply))
				}
				return resp, nil
			})))
			err := mustNewWriter(t, c, key).Reboot(context.Background(), true)
			if !errors.Is(err, tt.want) || strings.Count(err.Error(), "it is not known whether") != 1 || !strings.Contains(err.Error(), "may be rebooting") {
				t.Errorf("%s, %s: Reboot = %v, want %v and an unknown outcome", key, name, err, tt.want)
			}
			st.LockState()
			reboots := st.Reboots
			st.UnlockState()
			if posts != 1 || reboots != 1 {
				t.Errorf("%s, %s: %d requests, %d reboots, want one", key, name, posts, reboots)
			}
		}
	}
}

// The same with a Session that passes the login page on.
func TestRebootAnsweredByTheLoginPage(t *testing.T) {
	_, addr := startFace(t, "gs305ep", newState(t, "gs305ep"))
	sess := &failNth{Session: webui.NewHTTPClient(addr, "password", webui.HTTPSpecs["gs305ep"]), n: 2, page: loginPage(t, "gs305ep")}
	err := mustNewWriter(t, sess, "gs305ep").Reboot(context.Background(), true)
	if !errors.Is(err, model.ErrHTTPAuth) || !strings.Contains(err.Error(), "may be rebooting") {
		t.Errorf("Reboot = %v, want ErrHTTPAuth and an unknown outcome", err)
	}
}

// Without a connection nothing was sent, so the switch is not rebooting.
func TestRebootWithoutAConnection(t *testing.T) {
	spec := webui.HTTPSpecs["gs105pe"]
	_, addr := startFace(t, "gs105pe", newState(t, "gs105pe"))
	c := webui.NewHTTPClient(addr, "password", spec, webui.WithTransport(roundTripFunc(func(r *http.Request) (*http.Response, error) {
		if r.URL.Path == spec.RebootPath {
			return nil, &net.OpError{Op: "dial", Net: "tcp", Err: syscall.ECONNREFUSED}
		}
		return http.DefaultTransport.RoundTrip(r)
	})))
	err := mustNewWriter(t, c, "gs105pe").Reboot(context.Background(), true)
	if !errors.Is(err, model.ErrHTTP) || !strings.Contains(err.Error(), "was not rebooted") || !strings.Contains(err.Error(), "this request was not sent") || strings.Contains(err.Error(), "not known") {
		t.Errorf("Reboot = %v", err)
	}
}

// Some pages show a VLAN only after a POST. If its connection breaks, the error must
// not sound as if something may have been changed.
func TestReadingAVLANThatNeedsAPostChangesNothing(t *testing.T) {
	ctx := context.Background()
	getVLANs := func(t *testing.T, c *webui.HTTPClient, key string) error {
		_, err := mustNewReader(t, c, key).GetVLANs(ctx)
		return err
	}
	readOne := func(t *testing.T, c *webui.HTTPClient, key string) error {
		_, err := mustNewReader(t, c, key).ReadFastpathMembership(ctx, 90)
		return err
	}
	// A write reads the VLAN first.
	setMembership := func(t *testing.T, c *webui.HTTPClient, key string) error {
		return mustNewWriter(t, c, key).SetVlanMembership(ctx, 90, 3, model.VlanTagged, false)
	}
	for _, tt := range []struct {
		op, key string
		call    func(*testing.T, *webui.HTTPClient, string) error
	}{
		{"GetVLANs", "gsm7252ps", getVLANs},
		{"GetVLANs", "m4300-24x", getVLANs},
		{"GetVLANs", "gs110emx", getVLANs},
		{"GetVLANs", "gs105pe", getVLANs},
		{"ReadFastpathMembership", "gsm7252ps", readOne},
		{"SetVlanMembership", "gs105pe", setMembership},
		{"SetVlanMembership", "gsm7252ps", setMembership},
	} {
		key := tt.key
		spec := webui.HTTPSpecs[key]
		login := spec.LoginPostPath
		if login == "" {
			login = spec.LoginPath
		}
		_, addr := startFace(t, key, newState(t, key))
		posts := 0
		c := webui.NewHTTPClient(addr, "password", spec, webui.WithTransport(roundTripFunc(func(r *http.Request) (*http.Response, error) {
			if r.Method == http.MethodPost && r.URL.Path != login {
				posts++
				return nil, io.EOF
			}
			return http.DefaultTransport.RoundTrip(r)
		})))
		err := tt.call(t, c, key)
		if posts != 1 || !errors.Is(err, model.ErrHTTP) || !strings.Contains(err.Error(), "to read it, which changes nothing") {
			t.Errorf("%s, %s: %v after %d requests", key, tt.op, err, posts)
		}
	}
}

// If the page before the request fails, nothing was sent.
func TestRebootThatWasNotRequestedSaysSo(t *testing.T) {
	st := newState(t, "gs305ep")
	_, addr := startFace(t, "gs305ep", st)
	for _, page := range []string{loginPage(t, "gs305ep"), "<html></html>", ""} { // "" fails
		sess := &failNth{Session: webui.NewHTTPClient(addr, "password", webui.HTTPSpecs["gs305ep"]), n: 1, page: page}
		err := mustNewWriter(t, sess, "gs305ep").Reboot(context.Background(), true)
		if err == nil || !strings.Contains(err.Error(), "the switch was not rebooted") || strings.Contains(err.Error(), "may be") || st.Reboots != 0 {
			t.Errorf("Reboot = %v with %d reboots, want it to say that nothing was sent", err, st.Reboots)
		}
	}
}

// No other model has a web reboot, and those say so before they ask for force.
func TestRebootIsUnsupportedElsewhere(t *testing.T) {
	for key := range webui.HTTPSpecs {
		if key == "gs305ep" || key == "gs105pe" {
			continue
		}
		sess := newWriterFakeSession(true)
		wantUnsupported(t, mustNewWriter(t, sess, key).Reboot(context.Background(), false), key+" Reboot")
		if len(sess.posts) != 0 {
			t.Errorf("%s: posted %v", key, sess.posts)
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

// failNth passes requests on, except that the nth is not sent and fails or, with
// a page, is answered by that.
type failNth struct {
	webui.Session
	n, count int
	page     string
	hitApply bool // the nth request was the change itself
}

var errInjected = errors.New("injected failure")

func (s *failNth) fail() (page string, hit bool, err error) {
	s.count++
	if s.count != s.n {
		return "", false, nil
	}
	if s.page != "" {
		return s.page, true, nil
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
		_, vlanPage := data["VLAN_ID"]
		_, apply := data["hiddenMem"]
		s.hitApply = !vlanPage || apply || data["ACTION"] != ""
		return page, err
	}
	return s.Session.PostForm(ctx, path, data)
}

func (s *failNth) PostXML(ctx context.Context, path, body string) (string, error) {
	if page, hit, err := s.fail(); hit {
		s.hitApply = true
		return page, err
	}
	return s.Session.PostXML(ctx, path, body)
}

// refusing answers every form with the GS110EMX's error field filled in. That is
// measured for the VLAN and PVID pages only. For the port and name pages it is
// assumed: their captures have the same field, but no refusal was recorded.
type refusing struct{ webui.Session }

func (refusing) PostForm(context.Context, string, map[string]string) (string, error) {
	return `<input type="hidden" name="errMsg" id="errMsg" value="Not today, password">`, nil
}

func (refusing) HideSecrets(text string, _ ...string) string {
	return strings.ReplaceAll(text, "password", "[hidden]")
}

func TestGS110EMXRefusalsAreReported(t *testing.T) {
	st := newState(t, "gs110emx")
	_, addr := startFace(t, "gs110emx", st)
	w := mustNewWriter(t, refusing{webui.NewHTTPClient(addr, "password", webui.HTTPSpecs["gs110emx"])}, "gs110emx")
	for name, err := range map[string]error{
		"SetPortEnabled": w.SetPortEnabled(context.Background(), 3, false, false),
		"SetHostname":    w.SetHostname(context.Background(), "renamed", false),
	} {
		if !errors.Is(err, model.ErrHTTP) || !strings.Contains(err.Error(), "Not today, [hidden]") {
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
	const (
		accepted = "the switch accepted the change, but it could not be read back"
		sent     = "the change was sent, but it is not known whether it was applied"
		garbage  = "<html></html>"
	)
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
		"gs305ep": {poe, member(90, 4, model.VlanTagged),
			{"SetPVID", func(ctx context.Context, w *webui.Writer) error { return w.SetPVID(ctx, 1, 1, false) }},
			{"CreateVlan", func(ctx context.Context, w *webui.Writer) error { return w.CreateVlan(ctx, 4001, "new") }},
			{"DeleteVlan", func(ctx context.Context, w *webui.Writer) error { return w.DeleteVlan(ctx, 91, true) }}},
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
				return w.SetPortSpeed(ctx, 3, model.ForcedPortSpeed(100, true), false)
			}}},
	} {
		for _, op := range ops {
			// What a good reply looks like was never captured for these, so the
			// error must not claim that the switch accepted anything. For PoE on
			// the gs305ep it is known from other projects.
			unmeasured := key == "gs305ep" && op.name != "SetPoE" || key == "gs105pe" || op.name == "SetHostname" && key == "gs110emx"
			for how, page := range map[string]string{"error": "", "garbage": garbage, "login page": loginPage(t, key)} {
				t.Run(fmt.Sprintf("%s/%s/%s", key, op.name, how), func(t *testing.T) {
					t.Parallel()
					sawChange, sawApply := false, false
					for n := 1; ; n++ {
						st := newState(t, key)
						before := settings(t, st)
						_, addr := startFace(t, key, st)
						sess := &failNth{Session: webui.NewHTTPClient(addr, "password", webui.HTTPSpecs[key]), n: n, page: page}
						err := op.run(context.Background(), mustNewWriter(t, sess, key))
						if sess.count < n {
							if err != nil {
								t.Fatalf("with no failure injected: %v", err)
							}
							break
						}
						changed := settings(t, st) != before
						sawChange, sawApply = sawChange || changed, sawApply || sess.hitApply
						if err == nil || page == "" && !errors.Is(err, errInjected) {
							t.Errorf("request %d: changed=%v but err = %v", n, changed, err)
							continue
						}
						want := ""
						if changed {
							want = accepted
							if unmeasured {
								want = sent
							}
						}
						// A page can also parse to "not what was written".
						var mismatch *model.WriteVerificationError
						if page != "" && errors.As(err, &mismatch) {
							want = ""
						}
						if sess.hitApply && page != "" && (!unmeasured || page != garbage) {
							want = "it is not known whether"
							if key == "gs728tpp" && page != garbage {
								want = "Request Is not authenticated" // the switch says so itself
							}
						}
						if !strings.Contains(err.Error(), want) {
							t.Errorf("request %d: changed=%v, want %q in err = %v", n, changed, want, err)
						}
						if want != accepted && strings.Contains(err.Error(), "accepted") {
							t.Errorf("request %d: changed=%v but err = %v", n, changed, err)
						}
						if want == "" && strings.Contains(err.Error(), "was sent") {
							t.Errorf("request %d: nothing was sent but err = %v", n, err)
						}
					}
					if !sawChange || !sawApply {
						t.Error("no failure was injected at or after the change")
					}
				})
			}
		}
	}
}

// loginPage is what key's switch would show for a session that died. The gs305ep
// is given the redirect of its sister GS308EP. The gs105pe and the M4300 were never
// captured, and are given the login pages of the GS305EP and the GSM7252PS.
func loginPage(t *testing.T, key string) string {
	t.Helper()
	switch key {
	case "gs305ep":
		return readFixture(t, "py-netgear-plus/gs308ep_unauthenticated.html")
	case "gs105pe":
		return readFixture(t, "ntgrrc/gs305ep_login.html")
	case "gs110emx":
		return readFixture(t, "gs110emx_login.html")
	case "gs728tpp":
		return virtual.UnauthenticatedResponse()
	}
	return readFixture(t, "gsm7252ps_login.html")
}

// resets are the writes that leave nothing to read back, so the reply is all
// there is. Reboot trusts no reply, see TestRebootNeverReportsSuccess.
func resets(key string) []writeOp {
	cycle := writeOp{"CyclePoE", func(ctx context.Context, w *webui.Writer) error { return w.CyclePoE(ctx, 1, false) }}
	clearFault := writeOp{"ClearPoEFault", func(ctx context.Context, w *webui.Writer) error { return w.ClearPoEFault(ctx, 1, false) }}
	return map[string][]writeOp{
		"gs305ep":   {cycle, clearFault},
		"gsm7252ps": {cycle, clearFault},
	}[key]
}

func TestAResetAnsweredByTheLoginPageIsNotASuccess(t *testing.T) {
	t.Parallel()
	for _, key := range []string{"gs305ep", "gsm7252ps"} {
		for _, op := range resets(key) {
			pages := []string{loginPage(t, key)}
			if key == "gsm7252ps" {
				pages = append(pages, "<html></html>") // its pages are known, so this is not one
			}
			for _, page := range pages {
				for n := 1; ; n++ {
					_, addr := startFace(t, key, newState(t, key))
					sess := &failNth{Session: webui.NewHTTPClient(addr, "password", webui.HTTPSpecs[key]), n: n, page: page}
					err := op.run(context.Background(), mustNewWriter(t, sess, key))
					if sess.count < n {
						if err != nil || n == 1 {
							t.Errorf("%s %s, unbroken: err = %v after %d requests", key, op.name, err, sess.count)
						}
						break
					}
					if sess.hitApply && (err == nil || !strings.Contains(err.Error(), "it is not known whether")) {
						t.Errorf("%s %s, reply %.40q: err = %v, want it to say that the outcome is not known", key, op.name, page, err)
					}
				}
			}
		}
	}
}

// The same through the real client: it reports the login page, sends nothing
// twice, and logs in again for the next call.
func TestClientNoticesALoginPage(t *testing.T) {
	for _, key := range []string{"gs305ep", "gs105pe", "gsm7252ps", "m4300-24x"} {
		for _, method := range []string{http.MethodGet, http.MethodPost} {
			spec := webui.HTTPSpecs[key]
			_, addr := startFace(t, key, newState(t, key))
			dead, hits, logins := false, 0, 0
			page := loginPage(t, key)
			c := webui.NewHTTPClient(addr, "password", spec, webui.WithTransport(roundTripFunc(func(r *http.Request) (*http.Response, error) {
				resp, err := http.DefaultTransport.RoundTrip(r)
				if err == nil && r.Method == http.MethodPost && (r.URL.Path == spec.LoginPath || r.URL.Path == spec.LoginPostPath) {
					logins++
				} else if err == nil && dead && r.Method == method {
					hits, dead = hits+1, false
					_ = resp.Body.Close()
					resp.Body = io.NopCloser(strings.NewReader(page))
					resp.ContentLength = int64(len(page))
				}
				return resp, err
			})))
			if _, err := c.GetPage(context.Background(), spec.DashboardPath); err != nil {
				t.Fatal(err)
			}
			dead = true
			var err error
			if method == http.MethodGet {
				_, err = c.GetPage(context.Background(), spec.DashboardPath)
			} else {
				_, err = c.PostForm(context.Background(), spec.DashboardPath, nil)
			}
			if !errors.Is(err, model.ErrHTTPAuth) || hits != 1 {
				t.Errorf("%s %s: err = %v after %d tries, want one lost session", key, method, err, hits)
			}
			if method == http.MethodPost && err != nil && !strings.Contains(err.Error(), "it is not known whether the request was applied, and it was NOT re-sent") {
				t.Errorf("%s: err = %v", key, err)
			}
			if _, err := c.GetPage(context.Background(), spec.DashboardPath); err != nil || logins != 2 {
				t.Errorf("%s %s: next call: err = %v after %d logins, want a second login", key, method, err, logins)
			}
		}
	}
}

// If the switch accepts the login and still shows its login page, each further
// login would only leave another session on it.
func TestClientStopsLoggingInWhenThatDoesNotHelp(t *testing.T) {
	for _, key := range []string{"gs305ep", "gs105pe", "gs110emx", "gsm7252ps", "m4300-24x", "gs728tpp"} {
		for _, method := range []string{http.MethodGet, http.MethodPost} {
			if key == "gs728tpp" && method == http.MethodPost {
				continue // its writes are PostXML, which leaves the session to the next read
			}
			spec := webui.HTTPSpecs[key]
			face, addr := startFace(t, key, newState(t, key))
			stuck, logins := true, 0
			now := time.Unix(0, 0)
			page := loginPage(t, key)
			if key == "gs110emx" {
				page = readFixture(t, "gs110emx_fw1028_session_lost.html")
			}
			c := webui.NewHTTPClient(addr, "password", spec, webui.WithLoginClock(func() time.Time { return now }), webui.WithTransport(roundTripFunc(func(r *http.Request) (*http.Response, error) {
				resp, err := http.DefaultTransport.RoundTrip(r)
				if err != nil {
					return nil, err
				}
				login := r.Method == http.MethodPost && (r.URL.Path == spec.LoginPath || r.URL.Path == spec.LoginPostPath) ||
					strings.Contains(r.URL.RawQuery, "action=login")
				if login {
					logins++
				} else if stuck && r.URL.Path != spec.LoginPath {
					_ = resp.Body.Close()
					resp.Body = io.NopCloser(strings.NewReader(page))
					resp.ContentLength = int64(len(page))
				}
				return resp, nil
			})))
			request := func() error {
				var err error
				if method == http.MethodGet {
					_, err = c.GetPage(context.Background(), spec.DashboardPath)
				} else {
					_, err = c.PostForm(context.Background(), spec.DashboardPath, nil)
				}
				return err
			}
			// Ten requests make three logins, and ten more a minute later one.
			for i, want := range []int{3, 4} {
				for n := range 10 {
					err := request()
					stopped := err != nil && strings.Contains(err.Error(), "this client has stopped logging in for another 1m0s (wait that long and try again")
					if !errors.Is(err, model.ErrHTTPAuth) || (n >= 2 || i > 0) && !stopped {
						t.Errorf("%s %s %d/%d: err = %v, want it to say that the client stopped logging in", key, method, i, n, err)
					}
				}
				if logins != want {
					t.Errorf("%s %s: %d logins, want %d", key, method, logins, want)
				}
				now = now.Add(time.Minute)
			}
			// The client recovers by itself, but not before the minute is over.
			stuck = false
			now = now.Add(-time.Second)
			if err := request(); err == nil || !strings.Contains(err.Error(), "for another 1s") || logins != 4 {
				t.Errorf("%s %s: a second early: err = %v after %d logins", key, method, err, logins)
			}
			now = now.Add(time.Second)
			if _, err := c.GetPage(context.Background(), spec.DashboardPath); err != nil || logins != 5 {
				t.Errorf("%s: after the wait: err = %v after %d logins, want a working session after 5", key, err, logins)
			}
			// That success starts the count again, and so does Login. (The switch
			// drops the old sessions first: a GS110EMX holds only about five.)
			face.SimulateSessionExpiry()
			stuck = true
			for range 10 {
				_ = request()
			}
			if logins != 8 {
				t.Errorf("%s %s: %d logins after a working session was lost, want 8", key, method, logins)
			}
			stuck = false
			if err := c.Login(context.Background()); err != nil {
				t.Errorf("%s: Login: %v", key, err)
			}
			if _, err := c.GetPage(context.Background(), spec.DashboardPath); err != nil || logins != 9 {
				t.Errorf("%s: after Login: err = %v after %d logins, want a working session after 9", key, err, logins)
			}
		}
	}
}

// A session that expired between an explicit Login and the first request is
// replaced, once.
func TestClientRecoversASessionThatExpiredUnused(t *testing.T) {
	face, addr := startFace(t, "gs110emx", newState(t, "gs110emx"))
	c := webui.NewHTTPClient(addr, "password", webui.HTTPSpecs["gs110emx"])
	if err := c.Login(context.Background()); err != nil {
		t.Fatal(err)
	}
	face.SimulateSessionExpiry()
	if _, err := c.GetPage(context.Background(), emxSysinfo); !errors.Is(err, model.ErrHTTPAuth) || strings.Contains(err.Error(), "stopped") {
		t.Errorf("err = %v, want a lost session", err)
	}
	if _, err := c.GetPage(context.Background(), emxSysinfo); err != nil {
		t.Errorf("next call: %v", err)
	}
}

// A session may expire any number of times if it worked in between.
func TestClientRecoversEverySessionThatExpires(t *testing.T) {
	face, addr := startFace(t, "gs728tpp", newState(t, "gs728tpp"))
	spec := webui.HTTPSpecs["gs728tpp"]
	c := webui.NewHTTPClient(addr, "password", spec)
	for n := range 5 {
		if _, err := c.GetPage(context.Background(), spec.VlanConfigPath); err != nil {
			t.Errorf("read %d: %v", n, err)
		}
		face.SimulateGoAheadSessionExpiry(1)
	}
	// Twice in a row: that read fails, and the next one works.
	face.SimulateGoAheadSessionExpiry(2)
	if _, err := c.GetPage(context.Background(), spec.VlanConfigPath); !errors.Is(err, model.ErrHTTPAuth) || strings.Contains(err.Error(), "stopped") {
		t.Errorf("err = %v, want a lost session", err)
	}
	if _, err := c.GetPage(context.Background(), spec.VlanConfigPath); err != nil {
		t.Errorf("next read: %v", err)
	}
}

// A refused GS728TPP write must not count as a request that worked, or writes
// between the reads would keep the logins going.
func TestRefusedXMLWritesDoNotKeepTheLoginsGoing(t *testing.T) {
	face, addr := startFace(t, "gs728tpp", newState(t, "gs728tpp"))
	face.SimulateGoAheadSessionExpiry(1000)
	spec := webui.HTTPSpecs["gs728tpp"]
	logins := 0
	c := webui.NewHTTPClient(addr, "password", spec, webui.WithTransport(roundTripFunc(func(r *http.Request) (*http.Response, error) {
		if strings.Contains(r.URL.RawQuery, "action=login") {
			logins++
		}
		return http.DefaultTransport.RoundTrip(r)
	})))
	for range 10 {
		_, readErr := c.GetPage(context.Background(), spec.VlanConfigPath)
		_, writeErr := c.PostXML(context.Background(), spec.VlanConfigPath, "<x/>")
		if !errors.Is(readErr, model.ErrHTTPAuth) || !errors.Is(writeErr, model.ErrHTTPAuth) {
			t.Errorf("read: %v; write: %v; want both refused", readErr, writeErr)
		}
	}
	if logins != 4 { // three for the reads, one for a write
		t.Errorf("%d logins, want 4", logins)
	}
}

// textReply answers every form with one text and changes nothing.
type textReply struct {
	webui.Session
	text string
}

func (s textReply) PostForm(context.Context, string, map[string]string) (string, error) {
	return s.text, nil
}

// The page's own script takes anything but SUCCESS for an error. No refusal was
// ever captured, so these replies are assumed.
func TestGS110EMXPortWriteRequiresSuccess(t *testing.T) {
	for _, reply := range []string{"", "FAIL", "<html></html>"} {
		_, addr := startFace(t, "gs110emx", newState(t, "gs110emx"))
		w := mustNewWriter(t, textReply{webui.NewHTTPClient(addr, "password", webui.HTTPSpecs["gs110emx"]), reply}, "gs110emx")
		err := w.SetPortEnabled(context.Background(), 3, false, false)
		if !errors.Is(err, model.ErrHTTPUnexpectedPage) || !strings.Contains(err.Error(), "it is not known whether it was applied") {
			t.Errorf("reply %q: err = %v, want an unrecognised reply", reply, err)
		}
	}
}

// A port the switch does not have is refused by every write, before anything is
// sent. What is written here is what a missing port reads as anyway, so
// verification would not catch it.
func TestWritesRefuseAPortTheSwitchLacks(t *testing.T) {
	t.Parallel()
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
		"gs305ep":   {poeOff, cycle, clearFault, pvid, exclude, describe},
		"gs105pe":   {pvid, exclude},
		"gs110emx":  {pvid, exclude, disable, describe},
		"gsm7252ps": {poeOff, cycle, clearFault, exclude, disable},
		"m4300-24x": {exclude, disable},
		"gs728tpp":  {poeOff, cycle, clearFault, pvid, exclude, disable, describe, speed},
	} {
		m, err := model.GetModel(key)
		if err != nil {
			t.Fatal(err)
		}
		for _, op := range writes {
			for _, port := range noSuchPorts(key, op.name) {
				st := newState(t, key)
				before := settings(t, st)
				_, addr := startFace(t, key, st)
				sess := &applyCounter{Session: webui.NewHTTPClient(addr, "password", webui.HTTPSpecs[key])}
				err := op.run(context.Background(), mustNewWriter(t, sess, key), port)
				says := fmt.Sprintf("port %d is not", port) // on the page
				if port < 1 || port > m.PortCount {
					says = fmt.Sprintf("port %d is outside 1-", port)
				}
				if !errors.Is(err, model.ErrConfig) || !strings.Contains(err.Error(), says) {
					t.Errorf("%s %s port %d: err = %v, want ErrConfig naming the port", key, op.name, port, err)
				}
				if sess.applies != 0 || settings(t, st) != before {
					t.Errorf("%s %s port %d: %d writes were sent", key, op.name, port, sess.applies)
				}
			}
		}
	}
}

// noSuchPorts are ports key lacks for op; the GS305EP has PoE on four of five, and the
// M4300-24X has 24 of the 28 ports of its family.
func noSuchPorts(key, op string) []int {
	ports := []int{-1, 0, 99}
	if key == "gs305ep" && strings.Contains(op, "PoE") {
		ports = append(ports, 5)
	}
	if key == "m4300-24x" {
		ports = append(ports, 27)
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
