package webui_test

// The GS110EMX over HTTP, against a fake that follows the rules measured on
// 14 October 2026 on firmware 1.0.2.8.

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"reflect"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/mithro/go-netgear-switch-library/internal/startfake"
	"github.com/mithro/go-netgear-switch-library/model"
	"github.com/mithro/go-netgear-switch-library/virtual"
	"github.com/mithro/go-netgear-switch-library/webui"
)

const (
	emxSysinfo    = "/iss/specific/sysInfo.html"
	emxPVID       = "/iss/specific/vlan_pvidsetting.html"
	emxMembership = "/iss/specific/vlanMembership.html"
)

var emxVIDs = []int{1, 4, 5, 6, 7, 10, 20, 21, 41, 90, 99, 121}

// emxState is a switch holding exactly what the captures show.
func emxState(t *testing.T) *virtual.State {
	t.Helper()
	st := virtual.SeedGS110EMX()
	st.Vlans = map[int]*virtual.VlanSim{}
	for _, vid := range emxVIDs {
		modes, err := webui.ParseMembership(readFixture(t, fmt.Sprintf("gs110emx_fw1028_vlanmembership_vlan%d.html", vid)), 10)
		if err != nil {
			t.Fatal(err)
		}
		vlan := &virtual.VlanSim{Member: map[int]bool{}, Untagged: map[int]bool{}}
		for port, mode := range modes {
			if mode != model.VlanExcluded {
				vlan.Member[port] = true
			}
			if mode == model.VlanUntagged {
				vlan.Untagged[port] = true
			}
		}
		st.Vlans[vid] = vlan
	}
	pvids, err := webui.ParseGS110EMXPVIDs(readFixture(t, "gs110emx_fw1028_pvid.html"))
	if err != nil {
		t.Fatal(err)
	}
	st.Pvids = map[int]int{}
	for _, p := range pvids {
		st.Pvids[p.Port] = p.Vlan
	}
	return st
}

func portSet(ports []int) map[int]bool {
	out := map[int]bool{}
	for _, p := range ports {
		out[p] = true
	}
	return out
}

func slots(n int) *virtual.State {
	st := virtual.SeedGS110EMX()
	st.HTTPMaxSessions = n
	return st
}

func startFace(t *testing.T, modelKey string, st *virtual.State) (*virtual.HTTPFace, string) {
	t.Helper()
	face := virtual.NewHTTPFace(st, webui.HTTPSpecs[modelKey], "password", "127.0.0.1")
	port, err := face.Start()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = face.Stop() })
	startfake.CheckLogins(t, st)
	return face, net.JoinHostPort("127.0.0.1", strconv.Itoa(port))
}

func emxFace(t *testing.T, st *virtual.State) (*virtual.HTTPFace, func(...webui.ClientOption) *webui.HTTPClient) {
	t.Helper()
	face, addr := startFace(t, "gs110emx", st)
	return face, func(opts ...webui.ClientOption) *webui.HTTPClient {
		return webui.NewHTTPClient(addr, "password", webui.HTTPSpecs["gs110emx"], opts...)
	}
}

func emxOver(t *testing.T, client *webui.HTTPClient) (*webui.Reader, *webui.Writer) {
	t.Helper()
	m, err := model.GetModel("gs110emx")
	if err != nil {
		t.Fatal(err)
	}
	r, err := webui.NewReader(client, m)
	if err != nil {
		t.Fatal(err)
	}
	w, err := webui.NewWriter(client, m)
	if err != nil {
		t.Fatal(err)
	}
	return r, w
}

func emxClients(t *testing.T, st *virtual.State) (*webui.Reader, *webui.Writer) {
	t.Helper()
	_, client := emxFace(t, st)
	return emxOver(t, client())
}

func TestGS110EMXReadsEveryVLAN(t *testing.T) {
	st := emxState(t)
	r, _ := emxClients(t, st)
	vlans, err := r.GetVLANs(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(vlans) != len(emxVIDs) {
		t.Fatalf("got %d VLANs, want %d", len(vlans), len(emxVIDs))
	}
	for _, v := range vlans {
		sim := st.Vlans[v.VlanID]
		if !reflect.DeepEqual(portSet(v.MemberPorts), sim.Member) || !reflect.DeepEqual(portSet(v.UntaggedPorts), sim.Untagged) {
			t.Errorf("VLAN %d = %+v, want members %v, untagged %v", v.VlanID, v, sim.Member, sim.Untagged)
		}
	}
}

func TestGS110EMXWritesMembership(t *testing.T) {
	st := emxState(t)
	before := st.Snapshot()
	_, w := emxClients(t, st)
	ctx := context.Background()
	for _, mode := range []model.VlanMode{model.VlanExcluded, model.VlanTagged, model.VlanUntagged} {
		// VLAN 1 is the page a GET shows; VLAN 90 has to be selected.
		for vid, port := range map[int]int{1: 6, 90: 2} {
			if err := w.SetVlanMembership(ctx, vid, port, mode, false); err != nil {
				t.Fatalf("VLAN %d port %d -> %s: %v", vid, port, mode, err)
			}
			if st.Vlans[vid].Member[port] != (mode != model.VlanExcluded) || st.Vlans[vid].Untagged[port] != (mode == model.VlanUntagged) {
				t.Errorf("VLAN %d port %d is not %s on the switch", vid, port, mode)
			}
		}
	}
	for _, vid := range emxVIDs {
		if vid != 1 && vid != 90 && !reflect.DeepEqual(st.Vlans[vid], before.Vlans[vid]) {
			t.Errorf("VLAN %d changed too", vid)
		}
	}
	if !reflect.DeepEqual(st.Pvids, before.Pvids) {
		t.Error("a PVID changed")
	}
}

func TestGS110EMXWritesPVID(t *testing.T) {
	st := emxState(t)
	_, w := emxClients(t, st)
	if err := w.SetPVID(context.Background(), 2, 90, false); err != nil {
		t.Fatal(err)
	}
	if st.Pvids[2] != 90 {
		t.Errorf("port 2 PVID = %d, want 90", st.Pvids[2])
	}
}

func TestGS110EMXWriteRefusals(t *testing.T) {
	st := emxState(t)
	delete(st.Vlans[90].Member, 3)
	before := st.Snapshot()
	_, w := emxClients(t, st)
	ctx := context.Background()
	pvidVLAN := st.Pvids[6]
	for _, tt := range []struct {
		name string
		do   func() error
		want string
		is   error
	}{
		{"exclude from its PVID's VLAN", func() error { return w.SetVlanMembership(ctx, pvidVLAN, 6, model.VlanExcluded, false) },
			"Change its PVID first!", model.ErrHTTP},
		{"membership in no such VLAN", func() error { return w.SetVlanMembership(ctx, 4000, 2, model.VlanTagged, false) },
			"VLAN 4000 does not exist", model.ErrHTTPUnexpectedPage},
		{"membership of no such port", func() error { return w.SetVlanMembership(ctx, 90, 11, model.VlanTagged, false) },
			"not one of this switch's 10 ports", model.ErrConfig},
		{"PVID the port is not in", func() error { return w.SetPVID(ctx, 3, 90, false) },
			"Port 3 is not a member of VLAN 90!", model.ErrHTTP},
		{"PVID of no such VLAN", func() error { return w.SetPVID(ctx, 3, 4000, false) },
			"VLAN 4000 does not exist", model.ErrHTTPUnexpectedPage},
		{"PVID of no such port", func() error { return w.SetPVID(ctx, 11, 1, false) },
			"not one of this switch's ports", model.ErrConfig},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if err := tt.do(); !errors.Is(err, tt.is) || !strings.Contains(err.Error(), tt.want) {
				t.Errorf("error = %v, want %v containing %q", err, tt.is, tt.want)
			}
		})
	}
	if !reflect.DeepEqual(st.Vlans, before.Vlans) || !reflect.DeepEqual(st.Pvids, before.Pvids) {
		t.Error("a refused write changed the switch")
	}
}

// The switch encodes names in its pages: this one was read as
// "Nicole&#39;s Room" on 14 October 2026.
func TestGS110EMXNamesAreDecoded(t *testing.T) {
	const name = `Nicole's "A&B" <Room> &lt;`
	st := emxState(t)
	st.Ports[6].Description = model.Ptr(name)
	st.Hostname = name
	r, _ := emxClients(t, st)
	ports, err := r.GetPorts(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if got := ports[5].Description; got == nil || *got != name {
		t.Errorf("port 6 description = %v, want %q", got, name)
	}
	host, err := r.GetHostname(context.Background())
	if err != nil || host != name {
		t.Errorf("hostname = %q, %v, want %q", host, err, name)
	}
}

func TestGS110EMXFullSessionTableRefusesLogin(t *testing.T) {
	_, client := emxFace(t, slots(1))
	ctx := context.Background()
	first, second := client(), client()
	if err := first.Login(ctx); err != nil {
		t.Fatal(err)
	}
	err := second.Login(ctx)
	if !errors.Is(err, model.ErrHTTPAuth) || !strings.Contains(err.Error(), virtual.GS110EMXSessionsFull) || strings.Contains(err.Error(), "check password") {
		t.Errorf("error = %v, want the switch's own words", err)
	}
	if err := first.Close(); err != nil {
		t.Fatal(err)
	}
	if err := second.Login(ctx); err != nil {
		t.Errorf("login after a slot was freed: %v", err)
	}
}

func TestGS110EMXCloseFreesTheSlot(t *testing.T) {
	face, client := emxFace(t, slots(1))
	for range 4 {
		c := client()
		if _, err := c.GetPage(context.Background(), emxSysinfo); err != nil {
			t.Fatal(err)
		}
		if err := c.Close(); err != nil {
			t.Fatal(err)
		}
	}
	if n := face.HeldSessions(); n != 0 {
		t.Errorf("%d sessions still held", n)
	}
	// Closing a client that never logged in asks the switch nothing.
	if err := client().Close(); err != nil {
		t.Error(err)
	}
}

func TestGS110EMXDeadSessionIsReported(t *testing.T) {
	st := slots(2)
	face, client := emxFace(t, st)
	ctx := context.Background()
	c := client()
	drop := func() {
		t.Helper()
		if err := c.Login(ctx); err != nil {
			t.Fatal(err)
		}
		face.SimulateSessionExpiry()
	}
	drop()
	if _, err := c.GetPage(ctx, emxSysinfo); !errors.Is(err, model.ErrHTTPAuth) || !strings.Contains(err.Error(), "session lost") {
		t.Errorf("read error = %v, want a lost session", err)
	}
	if _, err := c.GetPage(ctx, emxSysinfo); err != nil {
		t.Errorf("the next read should log in again: %v", err)
	}
	drop()
	before := st.Pvids[2]
	_, err := c.PostForm(ctx, emxPVID, map[string]string{"PORT_NO": "2;", "PORT_PVID": "90", "ACTION": "Apply"})
	if !errors.Is(err, model.ErrHTTPAuth) || !strings.Contains(err.Error(), "NOT applied and NOT re-sent") {
		t.Errorf("write error = %v, want a lost session", err)
	}
	if got := st.Pvids[2]; got != before {
		t.Errorf("port 2 PVID = %d, want it unchanged at %d", got, before)
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// TestGS110EMXAppliedButUnverified: the session dies after the switch accepted
// a change. The error must say the change was made, not that it was not.
func TestGS110EMXAppliedButUnverified(t *testing.T) {
	for _, tt := range []struct {
		name string
		path string
		set  func(*webui.Writer) error
		got  func(*virtual.State) bool
	}{
		{"membership", emxMembership,
			func(w *webui.Writer) error {
				return w.SetVlanMembership(context.Background(), 90, 2, model.VlanUntagged, false)
			},
			func(st *virtual.State) bool { return st.Vlans[90].Untagged[2] }},
		{"PVID", emxPVID,
			func(w *webui.Writer) error { return w.SetPVID(context.Background(), 2, 90, false) },
			func(st *virtual.State) bool { return st.Pvids[2] == 90 }},
	} {
		// Lose the session right after the apply, or (for membership, whose
		// read-back is a GET and then a POST) after the GET that follows it.
		for later := range 2 {
			if tt.path == emxPVID && later > 0 {
				continue
			}
			t.Run(fmt.Sprintf("%s %d", tt.name, later), func(t *testing.T) {
				st := emxState(t)
				face, client := emxFace(t, st)
				left := -1
				_, w := emxOver(t, client(webui.WithTransport(roundTripFunc(func(r *http.Request) (*http.Response, error) {
					var body string
					if r.Body != nil {
						raw, err := io.ReadAll(r.Body)
						if err != nil {
							return nil, err
						}
						body = string(raw)
						r.Body = io.NopCloser(strings.NewReader(body))
					}
					resp, err := http.DefaultTransport.RoundTrip(r)
					if strings.Contains(body, "hiddenMem=") || strings.Contains(body, "PORT_PVID=") {
						left = later
					}
					if left == 0 {
						face.SimulateSessionExpiry()
					}
					left--
					return resp, err
				}))))
				err := tt.set(w)
				if !errors.Is(err, model.ErrHTTPAuth) || !strings.Contains(err.Error(), "accepted the change, but it could not be verified") || strings.Contains(err.Error(), "NOT applied") {
					t.Errorf("error = %v", err)
				}
				if !tt.got(st) {
					t.Error("the fake did not apply the change, so this test proves nothing")
				}
			})
		}
	}
}

// Goroutines that start together must share one of the switch's few sessions.
func TestGS110EMXConcurrentUseTakesOneSession(t *testing.T) {
	face, client := emxFace(t, slots(5))
	c := client()
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			if _, err := c.GetPage(context.Background(), emxSysinfo); err != nil {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	if n := face.HeldSessions(); n != 1 {
		t.Errorf("%d sessions held, want 1", n)
	}
	if err := c.Close(); err != nil {
		t.Error(err)
	}
	if n := face.HeldSessions(); n != 0 {
		t.Errorf("%d sessions held after Close", n)
	}
	if _, err := c.GetPage(context.Background(), emxSysinfo); err == nil || face.HeldSessions() != 0 {
		t.Errorf("a closed client logged in again (error %v)", err)
	}
}

// Close while other calls run: they end, none logs in again, and no session is left. A
// missing lock only shows if a call and Close meet, so it takes several rounds.
func TestCloseWhileOtherCallsRun(t *testing.T) {
	for range 20 {
		face, client := emxFace(t, slots(5))
		c := client()
		if _, err := c.GetPage(context.Background(), emxSysinfo); err != nil {
			t.Fatal(err)
		}
		start := make(chan struct{})
		var wg sync.WaitGroup
		for range 4 {
			wg.Go(func() {
				<-start
				for {
					if _, err := c.GetPage(context.Background(), emxSysinfo); err != nil {
						if !errors.Is(err, model.ErrHTTP) {
							t.Error(err)
						}
						return
					}
				}
			})
		}
		close(start)
		if err := c.Close(); err != nil {
			t.Error(err)
		}
		wg.Wait()
		if n := face.HeldSessions(); n != 0 {
			t.Errorf("%d sessions held after Close", n)
		}
	}
}

// Every HTTP model must be able to log out of its own fake.
func TestCloseIsCleanOnEveryModel(t *testing.T) {
	for key := range webui.HTTPSpecs {
		t.Run(key, func(t *testing.T) {
			vsw, err := virtual.NewVirtualSwitch(key)
			if err != nil {
				t.Skipf("no fake for this model: %v", err)
			}
			_, addr := startFace(t, key, vsw.State)
			spec := *webui.HTTPSpecs[key]
			spec.Secure = false // the fake serves plain HTTP
			c := webui.NewHTTPClient(addr, "password", &spec)
			if err := c.Login(context.Background()); err != nil {
				t.Fatal(err)
			}
			if err := c.Close(); err != nil {
				t.Errorf("Close() = %v", err)
			}
			if _, err := c.GetPage(context.Background(), spec.DashboardPath); err == nil || !strings.Contains(err.Error(), "has been closed") {
				t.Errorf("a read after Close: error = %v", err)
			}
			if _, err := c.PostForm(context.Background(), spec.DashboardPath, nil); err == nil || !strings.Contains(err.Error(), "has been closed") {
				t.Errorf("a write after Close: error = %v", err)
			}
		})
	}
}

// Errors reach logs, so they must carry neither the session token nor the
// password that some models put in a URL.
func TestTransportErrorsHideSecrets(t *testing.T) {
	const token = "virtual-gambit-session-token"
	broken := false
	_, client := emxFace(t, slots(5))
	c := client(webui.WithTransport(roundTripFunc(func(r *http.Request) (*http.Response, error) {
		if broken {
			return nil, errors.New("connection refused")
		}
		return http.DefaultTransport.RoundTrip(r)
	})))
	if err := c.Login(context.Background()); err != nil {
		t.Fatal(err)
	}
	broken = true
	_, readErr := c.GetPage(context.Background(), emxSysinfo)
	closeErr := c.Close()

	seen := ""
	goahead := webui.NewHTTPClient("switch.invalid", "hunter2", webui.HTTPSpecs["gs728tpp"], webui.WithTransport(roundTripFunc(func(r *http.Request) (*http.Response, error) {
		seen = r.URL.String()
		if strings.Contains(seen, "hunter2") {
			return nil, errors.New("connection refused")
		}
		return &http.Response{StatusCode: http.StatusFound, Header: http.Header{"Location": {"/csb99ef9ad/"}}, Body: http.NoBody, Request: r}, nil
	})))
	loginErr := goahead.Login(context.Background())
	if !strings.Contains(seen, "hunter2") {
		t.Fatalf("the login request was never sent (last URL %s, error %v)", seen, loginErr)
	}
	for name, err := range map[string]error{"read": readErr, "close": closeErr, "login": loginErr} {
		if err == nil || !strings.Contains(err.Error(), "connection refused") {
			t.Errorf("%s error = %v, want the reason", name, err)
		} else if strings.Contains(err.Error(), token) || strings.Contains(err.Error(), "hunter2") {
			t.Errorf("%s error reveals a secret: %v", name, err)
		}
	}
}

// A cookie from the last session must not make a refused login look accepted.
func TestRefusedLoginAfterLogout(t *testing.T) {
	vsw, err := virtual.NewVirtualSwitch("gs305ep")
	if err != nil {
		t.Fatal(err)
	}
	_, addr := startFace(t, "gs305ep", vsw.State)
	refuse := false
	c := webui.NewHTTPClient(addr, "password", webui.HTTPSpecs["gs305ep"], webui.WithTransport(roundTripFunc(func(r *http.Request) (*http.Response, error) {
		resp, err := http.DefaultTransport.RoundTrip(r)
		if refuse && err == nil {
			resp.Header.Del("Set-Cookie")
		}
		return resp, err
	})))
	ctx := context.Background()
	if err := c.Login(ctx); err != nil {
		t.Fatal(err)
	}
	if err := c.Logout(ctx); err != nil {
		t.Fatal(err)
	}
	refuse = true
	if err := c.Login(ctx); !errors.Is(err, model.ErrHTTPAuth) {
		t.Errorf("a refused login returned %v", err)
	}
}

// A caller waiting for another's slow login must still return at its deadline.
func TestLoginWaitHonoursDeadline(t *testing.T) {
	_, client := emxFace(t, slots(5))
	started, finish := make(chan struct{}), make(chan struct{})
	var once sync.Once
	c := client(webui.WithTransport(roundTripFunc(func(r *http.Request) (*http.Response, error) {
		once.Do(func() { close(started); <-finish })
		return http.DefaultTransport.RoundTrip(r)
	})))
	slow := make(chan error, 1)
	go func() { slow <- c.Login(context.Background()) }()
	<-started
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	waited := make(chan error, 1)
	go func() {
		_, err := c.GetPage(ctx, emxSysinfo)
		waited <- err
	}()
	select {
	case err := <-waited:
		if !errors.Is(err, context.DeadlineExceeded) || !errors.Is(err, model.ErrHTTP) {
			t.Errorf("error = %v, want the deadline", err)
		}
	case <-time.After(5 * time.Second):
		t.Error("the caller was still waiting long after its deadline")
	}
	close(finish)
	if err := <-slow; err != nil {
		t.Error(err)
	}
}

func TestSecondLoginGivesBackTheFirstSession(t *testing.T) {
	face, client := emxFace(t, slots(5))
	c := client()
	for range 3 {
		if err := c.Login(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
	if n := face.HeldSessions(); n != 1 {
		t.Errorf("%d sessions held after three logins, want 1", n)
	}
}

func TestGS110EMXEmptyPVIDReplyIsAFailure(t *testing.T) {
	_, client := emxFace(t, emxState(t))
	_, w := emxOver(t, client(webui.WithTransport(roundTripFunc(func(r *http.Request) (*http.Response, error) {
		if r.Method == http.MethodPost && r.URL.Path == emxPVID {
			return &http.Response{StatusCode: http.StatusOK, Header: http.Header{}, Body: http.NoBody, Request: r}, nil
		}
		return http.DefaultTransport.RoundTrip(r)
	}))))
	if err := w.SetPVID(context.Background(), 2, 90, false); !errors.Is(err, model.ErrHTTP) || !strings.Contains(err.Error(), "not known whether") {
		t.Errorf("error = %v", err)
	}
}

// The VLAN and PVID pages answer an apply with themselves. A page without their
// errMsg field says nothing about the change, even if it then reads back right.
func TestGS110EMXVlanWritesRequireThePageAsReply(t *testing.T) {
	for name, page := range map[string]string{"login page": readFixture(t, "gs110emx_login.html"), "garbage": "<html></html>"} {
		_, addr := startFace(t, "gs110emx", newState(t, "gs110emx"))
		w := mustNewWriter(t, applyReply{webui.NewHTTPClient(addr, "password", webui.HTTPSpecs["gs110emx"]), page}, "gs110emx")
		for op, err := range map[string]error{
			"SetPVID":           w.SetPVID(context.Background(), 1, 1, false),
			"SetVlanMembership": w.SetVlanMembership(context.Background(), 1, 1, model.VlanUntagged, false),
		} {
			if err == nil || !strings.Contains(err.Error(), "it is not known whether") {
				t.Errorf("%s, %s: err = %v, want it to say that the outcome is not known", op, name, err)
			}
		}
	}
}

// applyReply answers every change, but not the choice of a VLAN, with one page.
type applyReply struct {
	webui.Session
	page string
}

func (s applyReply) PostForm(ctx context.Context, path string, data map[string]string) (string, error) {
	if data["hiddenMem"] != "" || data["PORT_PVID"] != "" {
		return s.page, nil
	}
	return s.Session.PostForm(ctx, path, data)
}

func TestGS110EMXVlanRefusalsHideSecrets(t *testing.T) {
	_, addr := startFace(t, "gs110emx", newState(t, "gs110emx"))
	const page = `<input type="hidden" name="errMsg" id="errMsg" value="Not today, password">`
	w := mustNewWriter(t, hidingReply{applyReply{webui.NewHTTPClient(addr, "password", webui.HTTPSpecs["gs110emx"]), page}}, "gs110emx")
	for op, err := range map[string]error{
		"SetPVID":           w.SetPVID(context.Background(), 1, 1, false),
		"SetVlanMembership": w.SetVlanMembership(context.Background(), 1, 1, model.VlanUntagged, false),
	} {
		if err == nil || !strings.Contains(err.Error(), "Not today, [hidden]") {
			t.Errorf("%s: err = %v, want the refusal without the password", op, err)
		}
	}
}

type hidingReply struct{ applyReply }

func (s hidingReply) HideSecrets(text string, more ...string) string {
	return s.Session.(*webui.HTTPClient).HideSecrets(text, more...)
}
