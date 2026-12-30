package webui_test

// A setting's value that is neither "on" nor "off" must not be taken for one of
// them: a write would then look verified, and a port look safely restored.

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/mithro/go-netgear-switch-library/model"
	"github.com/mithro/go-netgear-switch-library/webui"
)

func TestParsersRefuseAnUnknownSetting(t *testing.T) {
	discard := func(_ any, err error) error { return err }
	for _, tt := range []struct {
		name, fixture, old string
		news               []string
		parse              func(string) error
	}{
		{"GS728TPP PoE", "gs728tpp_poe.xml", "<adminEnable>1</adminEnable>",
			[]string{"<adminEnable></adminEnable>", "<adminEnable>3</adminEnable>", ""},
			func(s string) error { return discard(webui.ParseGoAheadPoE(s)) }},
		{"GS728TPP ports", "gs728tpp_ports.xml", "<adminState>1</adminState>",
			[]string{"<adminState></adminState>", "<adminState>3</adminState>", ""},
			func(s string) error { return discard(webui.ParseGoAheadPorts(s)) }},
		{"GS728TPP membership", "gs728tpp_pvids_membership.xml", "<taggingMode>1</taggingMode>",
			[]string{"<taggingMode></taggingMode>", "<taggingMode>3</taggingMode>", ""},
			func(s string) error { return discard(webui.ParseGoAheadPortVlanMembership(s)) }},
		{"FASTPATH PoE", "gsm7252ps_poeInterfaceConfiguration.html", `NAME=1.0.48.v_1_2_2 VALUE="Enable"`,
			[]string{`NAME=1.0.48.v_1_2_2 VALUE=""`, `NAME=1.0.48.v_1_2_2 VALUE="Auto"`},
			func(s string) error { return discard(webui.ParseXEPoE(mustSpec(t, "gsm7252ps"), s)) }},
		{"GS110EMX ports", "gs110emx_port_settings.html", `sel="select">Auto`,
			[]string{`sel="select">`, `sel="select">Suspended`},
			func(s string) error { return discard(webui.ParseGS110EMXPortStatus(s)) }},
		{"GS110EMX DHCP", "gs110emx_sysinfo.html", `<tr data-select-value="0">`,
			[]string{`<tr data-select-value="3">`},
			func(s string) error { return discard(webui.ParseSysInfo(s)) }},
	} {
		page := readFixture(t, tt.fixture)
		if err := tt.parse(page); err != nil {
			t.Errorf("%s: the capture itself: %v", tt.name, err)
		}
		if !strings.Contains(page, tt.old) {
			t.Fatalf("%s: the capture has no %q", tt.name, tt.old)
		}
		for _, value := range tt.news {
			err := tt.parse(strings.Replace(page, tt.old, value, 1))
			if !errors.Is(err, model.ErrHTTPUnexpectedPage) {
				t.Errorf("%s with %q: err = %v, want ErrHTTPUnexpectedPage", tt.name, value, err)
			}
		}
	}
}

// changedPage rewrites every page from the nth read on.
type changedPage struct {
	webui.Session
	from, reads, posts int
	old, new           string
}

func (s *changedPage) GetPage(ctx context.Context, path string) (string, error) {
	page, err := s.Session.GetPage(ctx, path)
	if s.reads++; s.reads >= s.from {
		page = strings.ReplaceAll(page, s.old, s.new)
	}
	return page, err
}

func (s *changedPage) PostXML(ctx context.Context, path, body string) (string, error) {
	s.posts++
	return s.Session.PostXML(ctx, path, body)
}

func (s *changedPage) PostForm(ctx context.Context, path string, data map[string]string) (string, error) {
	s.posts++
	return s.Session.PostForm(ctx, path, data)
}

func TestPoEWritesNeedAKnownAdminState(t *testing.T) {
	for _, value := range []string{"<adminEnable></adminEnable>", "<adminEnable>3</adminEnable>", ""} {
		for _, from := range []int{1, 2} {
			// The page says 2 (off) once PoE is off, and 1 before.
			for name, run := range map[string]func(*webui.Writer) error{
				"SetPoE":   func(w *webui.Writer) error { return w.SetPoE(context.Background(), 17, false, false) },
				"CyclePoE": func(w *webui.Writer) error { return w.CyclePoE(context.Background(), 17, false) },
			} {
				state := newGoAheadPoEState(17, true, "2", true)
				old := "<adminEnable>1</adminEnable>"
				if from == 2 {
					old = "<adminEnable>2</adminEnable>"
				}
				sess := &changedPage{Session: &goAheadPoESession{state}, from: from, old: old, new: value}
				err := run(newGoAheadWriter(t, sess))
				if !errors.Is(err, model.ErrHTTPUnexpectedPage) {
					t.Errorf("%s, %q from read %d: err = %v, want ErrHTTPUnexpectedPage", name, value, from, err)
					continue
				}
				if from == 1 && (sess.posts != 0 || strings.Contains(err.Error(), "as before this call")) {
					t.Errorf("%s, %q at once: %d writes were sent; err = %v", name, value, sess.posts, err)
				}
				if from == 2 && !strings.Contains(err.Error(), "could not be verified") {
					t.Errorf("%s, %q later: err = %v, want it to be unverified", name, value, err)
				}
			}
		}
	}
}

// If the state is unreadable from the OFF request on, nothing says how the port
// was left.
func TestPoECycleDoesNotGuessTheStateItLeft(t *testing.T) {
	state := newGoAheadPoEState(17, true, "2", true)
	sess := &changedPage{Session: &goAheadPoESession{state}, from: 2, old: "adminEnable", new: "other"}
	err := newGoAheadWriter(t, sess).CyclePoE(context.Background(), 17, false)
	if err == nil || !strings.Contains(err.Error(), "PoE ON PORT 17 MAY HAVE BEEN LEFT OFF") {
		t.Errorf("err = %v, want it to say that the port may be off", err)
	}
}

// The GS305EP shows a state text and no admin setting, so an unknown text says
// nothing about PoE being on.
func TestGS305EPPoEWritesNeedAKnownState(t *testing.T) {
	for _, from := range []int{1, 2} {
		sess := &changedPage{Session: newWriterFakeSession(true), from: from, old: "<td>Disabled</td>", new: "<td>Thinking</td>"}
		if from == 2 { // by then it reads as on
			sess.old = "<td>Delivering</td>"
		}
		err := mustNewWriter(t, sess, "gs305ep").SetPoE(context.Background(), 2, true, false)
		if !errors.Is(err, model.ErrHTTPUnexpectedPage) || from == 1 && sess.posts != 0 {
			t.Errorf("from read %d: err = %v after %d writes, want ErrHTTPUnexpectedPage", from, err, sess.posts)
		}
	}
}

// A port missing from the page read back is not "in no VLAN".
func TestGoAheadMembershipReadBackMustListThePort(t *testing.T) {
	st := newState(t, "gs728tpp")
	_, addr := startFace(t, "gs728tpp", st)
	sess := &changedPage{Session: webui.NewHTTPClient(addr, "password", webui.HTTPSpecs["gs728tpp"]), from: 2,
		old: "<interfaceName>g4</interfaceName>", new: "<interfaceName>x4</interfaceName>"}
	err := mustNewWriter(t, sess, "gs728tpp").SetVlanMembership(context.Background(), 90, 4, model.VlanExcluded, false)
	if err == nil || !strings.Contains(err.Error(), "could not be verified") {
		t.Errorf("err = %v, want the change to be unverified", err)
	}
}

func TestGS105PEGetVLANsRefusesAPageNamingNoVlan(t *testing.T) {
	_, addr := startFace(t, "gs105pe", newState(t, "gs105pe"))
	sess := &changedPage{Session: webui.NewHTTPClient(addr, "password", webui.HTTPSpecs["gs105pe"]), from: 99}
	r, err := webui.NewReader(noSelection{sess}, mustGetModel(t, "gs105pe"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := r.GetVLANs(context.Background()); !errors.Is(err, model.ErrHTTPUnexpectedPage) || !strings.Contains(err.Error(), "does not say which VLAN") {
		t.Errorf("err = %v, want the page refused", err)
	}
}

// noSelection takes the selection off the pages a POST answers.
type noSelection struct{ *changedPage }

func (s noSelection) PostForm(ctx context.Context, path string, data map[string]string) (string, error) {
	page, err := s.changedPage.PostForm(ctx, path, data)
	return strings.ReplaceAll(page, " selected", ""), err
}
