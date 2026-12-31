package webui_test

import (
	"context"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/mithro/go-netgear-switch-library/model"
	"github.com/mithro/go-netgear-switch-library/virtual"
	"github.com/mithro/go-netgear-switch-library/webui"
)

// emxPort is the captured GS110EMX page with another speed for port.
func emxPort(t *testing.T, port int, word, code string) string {
	mark := fmt.Sprintf(`name="PORT_NO" value="%d"`, port)
	head, row, _ := strings.Cut(readFixture(t, "gs110emx_port_settings.html"), mark)
	row = strings.Replace(row, "sel=\"select\">Auto", `sel="select">`+word, 1)
	return head + mark + strings.Replace(row, `name="PHYSICAL_MODE" value="1"`, `name="PHYSICAL_MODE" value="`+code+`"`, 1)
}

// On the captured pages the request has the port's own settings, and the new text.
func TestPortDescriptionRequests(t *testing.T) {
	s3300 := readFixture(t, "gsm7228ps_portsConfiguration.html")
	list, err := webui.ParseXUIListPage(s3300, "/x")
	if err != nil {
		t.Fatal(err)
	}
	row := slices.IndexFunc(list.Rows, func(r webui.XuiRow) bool { return r.Prefix == "1.1.52." })
	if row < 0 {
		t.Fatal("no row for port 2")
	}
	xui := func(text string) map[string]string {
		form, err := webui.XuiRowApplyForm(list, list.Rows[row], map[string]string{"v_1_2_2": text}, "v_2_1_2", nil)
		if err != nil {
			t.Fatal(err)
		}
		return form
	}
	emx := func(port, text, mode string) map[string]string {
		return map[string]string{"PORT_NO": port + ";", "PORT_DESCRIPTION": text, "PORT_CTRL_MODE": mode, "PORT_CTRL_DUPLEX": "0",
			"PORT_CTRL_SPEED": "0", "FLOW_CONTROL_MODE": "4", "ACTION": "apply"}
	}
	for _, tc := range []struct {
		name, key, page string
		port            int
		text            string
		want            map[string]string
	}{
		{"set", "gsm7228ps", s3300, 2, "north wall/2", xui("north wall/2")},
		{"set", "gs110emx", emxPort(t, 3, "Auto", "1"), 3, "S. SHOP Uplink", emx("3", "S. SHOP Uplink", "1")},
		{"clear", "gs110emx", emxPort(t, 3, "Auto", "1"), 8, "", emx("8", "", "1")},
		{"a port that is off", "gs110emx", emxPort(t, 3, "Disable", "6"), 3, "x", emx("3", "x", "3")},
		{"set", "gs305ep", limitedGS305EP(t, "5", "3"), 2, "north wall", map[string]string{"port2": "checked", "SPEED": "1", "FLOW_CONTROL": "2",
			"DESCRIPTION": "north wall", "IngressRate": "5", "EgressRate": "3", "priority": "0", "hash": strings.Repeat("0", 32)}},
	} {
		t.Run(tc.key+" "+tc.name, func(t *testing.T) {
			s := gs305epSession(t, tc.page, tc.page)
			if tc.key == "gsm7228ps" {
				s.reply = tc.page
			}
			err := portSettingsWriter(t, tc.key, s).SetPortDescription(context.Background(), tc.port, tc.text, false)
			var unread *model.WriteVerificationError
			if !errors.As(err, &unread) || !strings.Contains(err.Error(), "did not read back") {
				t.Errorf("error = %v, want that it did not read back", err)
			}
			if len(s.forms) != 1 || !maps.Equal(s.forms[0], tc.want) {
				t.Errorf("sent %v\nwant %v", s.forms, tc.want)
			}
		})
	}
}

// noSession fails the test when it is used, since a use can be a login.
type noSession struct {
	webui.Session
	t *testing.T
}

func (s noSession) GetPage(context.Context, string) (string, error) {
	s.t.Error("a page was read")
	return "", io.EOF
}

// What the web UI cannot take is refused before the login, which on an S3300 saves.
func TestPortDescriptionRefusedBeforeTheLogin(t *testing.T) {
	longest := map[string]int{"gsm7228ps": 64, "gs110emx": 20, "gs305ep": 16}
	for key, n := range longest {
		w := portSettingsWriter(t, key, noSession{t: t}, webui.WithProtectedPorts(4))
		texts := []string{strings.Repeat("x", n+1), " x", "x ", "a  b", " ", "B\u00fcro", "a\nb", "a\x7f"}
		for _, c := range `&<>"'\%` {
			texts = append(texts, "a"+string(c)+"b")
		}
		for _, text := range texts {
			if err := w.SetPortDescription(context.Background(), 2, text, true); !errors.Is(err, model.ErrConfig) || !strings.Contains(err.Error(), "nothing was sent") {
				t.Errorf("%s: %q: %v", key, text, err)
			}
		}
		if err := w.SetPortDescription(context.Background(), 4, "x", false); !errors.Is(err, model.ErrProtectedPort) {
			t.Errorf("%s: a protected port: %v", key, err)
		}
	}
	for _, key := range []string{"m4300-24x", "m4300-16x", "gsm7252ps", "gs105pe"} {
		if err := portSettingsWriter(t, key, noSession{t: t}).SetPortDescription(context.Background(), 2, "x", true); !errors.Is(err, model.ErrUnsupportedCapability) {
			t.Errorf("%s: %v", key, err)
		}
	}
}

// Where the request would change something else, nothing is sent.
func TestPortDescriptionThatWouldChangeMore(t *testing.T) {
	forced := emxPort(t, 3, "100M Full", "5")
	critical := strings.Replace(strings.Replace(readFixture(t, gs305epConfig), `portPrioShow">Low`, `portPrioShow">Critical`, 1), `id="hidPortPrio" value="0"`, `id="hidPortPrio" value="3"`, 1)
	for _, tc := range []struct {
		name, key string
		s         *changeSession
		port      int
		kind      error
	}{
		{"a fixed speed", "gs110emx", &changeSession{page: forced}, 3, model.ErrUnsupportedCapability},
		{"a port that is not there", "gsm7228ps", &changeSession{page: readFixture(t, "gsm7228ps_portsConfiguration.html")}, 53, model.ErrConfig},
		{"a PoE priority", "gs305ep", &changeSession{page: gs308epPage(t), poe: critical}, 1, model.ErrConfig},
		{"a port that is not there", "gs110emx", &changeSession{page: forced}, 11, model.ErrConfig},
		{"a column with another title", "gsm7228ps", &changeSession{page: strings.Replace(readFixture(t, "gsm7228ps_portsConfiguration.html"), "> Description <", "> Media Type <", 1)}, 2, model.ErrHTTPUnexpectedPage},
		{"a column without a title", "gsm7228ps", &changeSession{page: strings.Replace(readFixture(t, "gsm7228ps_portsConfiguration.html"), "> Description <", "> <", 1)}, 2, model.ErrHTTPUnexpectedPage},
		{"another speed code", "gs305ep", gs305epSession(t, strings.Replace(gs308epPage(t), `class="Speed" value="1"`, `class="Speed" value="7"`, 1), ""), 1, model.ErrHTTPUnexpectedPage},
		{"another flow control code", "gs305ep", gs305epSession(t, strings.Replace(gs308epPage(t), `class="flowCtr" value="2"`, `class="flowCtr" value="1"`, 1), ""), 1, model.ErrHTTPUnexpectedPage},
		{"a page without the column", "gsm7228ps", &changeSession{page: strings.ReplaceAll(readFixture(t, "gsm7228ps_portsConfiguration.html"), "v_1_2_2 ", "v_1_2_99 ")}, 2, model.ErrHTTP},
	} {
		err := portSettingsWriter(t, tc.key, tc.s).SetPortDescription(context.Background(), tc.port, "x", false)
		if !errors.Is(err, tc.kind) || len(tc.s.forms) != 0 {
			t.Errorf("%s: %v after %d requests, want %v", tc.name, err, len(tc.s.forms), tc.kind)
		}
	}
}

// Another setting that changed with the description is no success.
func TestPortDescriptionNoticesOtherChanges(t *testing.T) {
	page := readFixture(t, "gsm7228ps_portsConfiguration.html")
	set := func(page, column, value string) string {
		mark := "NAME=1.1.52.v_" + column + ` VALUE="`
		head, rest, ok := strings.Cut(page, mark)
		if !ok {
			t.Fatalf("no %s", mark)
		}
		_, rest, _ = strings.Cut(rest, `"`)
		return head + mark + value + `"` + rest
	}
	done := set(page, "1_2_2", "north&#x2F;wall") // as the page writes the names of ports
	for _, tc := range []struct{ after, want string }{
		{done, ""},
		{set(done, "1_2_10", "Link Up"), ""},
		{set(done, "1_2_12", "9198"), "Frame Size (column 1_2_12) changed too"},
		{set(done, "1_2_20", "Enable"), "flow control changed too"},
		{set(done, "1_2_6", "Disable"), "changed too"},
		{set(page, "1_2_2", "north+wall"), "did not read back"},
	} {
		s := &changeSession{page: page, after: tc.after, reply: page}
		err := portSettingsWriter(t, "gsm7228ps", s).SetPortDescription(context.Background(), 2, "north/wall", false)
		if tc.want == "" && err != nil || tc.want != "" && !strings.Contains(fmt.Sprint(err), tc.want) || len(s.forms) != 1 {
			t.Errorf("%v after %d requests, want %q", err, len(s.forms), tc.want)
		}
	}
}

// The speed and the admin mode are each compared. On the GS110EMX one word has both, so
// here only one of the two changes.
func TestPortDescriptionComparesSpeedAndAdminMode(t *testing.T) {
	described := func(page string) string {
		head, row, _ := strings.Cut(page, `name="PORT_NO" value="3"`)
		return head + `name="PORT_NO" value="3"` + strings.Replace(row, `sel="input"></td>`, `sel="input">x</td>`, 1)
	}
	for _, tc := range []struct{ page, after, want string }{
		{emxPort(t, 3, "Auto", "1"), emxPort(t, 3, "Auto", "1"), ""},
		{emxPort(t, 3, "Auto", "1"), emxPort(t, 3, "100M Full", "5"), "speed setting changed too"},
		{emxPort(t, 3, "Disable", "6"), emxPort(t, 3, "Maybe", "9"), "admin mode changed too"},
	} {
		s := &changeSession{page: tc.page, after: described(tc.after), reply: "SUCCESS"}
		err := portSettingsWriter(t, "gs110emx", s).SetPortDescription(context.Background(), 3, "x", false)
		if tc.want == "" && err != nil || tc.want != "" && !strings.Contains(fmt.Sprint(err), tc.want) || len(s.forms) != 1 {
			t.Errorf("%v after %d requests, want %q", err, len(s.forms), tc.want)
		}
	}
}

// A description does not take a port out of its LAG, so none is refused for that.
func TestPortDescriptionOfALAGMember(t *testing.T) {
	page := strings.Replace(readFixture(t, "gsm7228ps_portsConfiguration.html"), `NAME=1.1.52.v_1_2_4 VALUE="Normal"`, `NAME=1.1.52.v_1_2_4 VALUE="Trunk Member"`, 1)
	s := &changeSession{page: page, after: page, reply: page}
	w := portSettingsWriter(t, "gsm7228ps", s)
	if err := w.SetPortDescription(context.Background(), 2, "x", false); errors.Is(err, model.ErrProtectedPort) || len(s.forms) != 1 {
		t.Errorf("%v after %d requests", err, len(s.forms))
	}
	if err := w.SetFlowControl(context.Background(), 2, true, false); !errors.Is(err, model.ErrProtectedPort) {
		t.Errorf("flow control: %v", err)
	}
}

// Over the fakes: set, not sent again, cleared, and nothing else changes.
func TestPortDescriptionOnTheFakes(t *testing.T) {
	for _, key := range []string{"gsm7228ps", "gs110emx", "gs305ep"} {
		st := virtual.BuildState(key)
		const port = 2
		st.Ports[port].FlowControl = true
		_, addr := startFace(t, key, st)
		s := &countingSession{Session: webui.NewHTTPClient(addr, "password", webui.HTTPSpecs[key])}
		w := portSettingsWriter(t, key, s)
		all := func() string {
			var out strings.Builder
			for _, n := range slices.Sorted(maps.Keys(st.Ports)) {
				p := *st.Ports[n]
				text := ""
				if p.Description != nil && n != port {
					text = *p.Description
				}
				p.Description = nil
				fmt.Fprintf(&out, "%d %q %+v\n", n, text, p)
			}
			return out.String()
		}
		before := all()
		for _, text := range []string{"a + b/c. 2", "x", ""} {
			s.posts = 0
			for range 2 {
				if err := w.SetPortDescription(context.Background(), port, text, false); err != nil {
					t.Fatalf("%s: %q: %v", key, text, err)
				}
			}
			got := st.Ports[port].Description
			if got == nil && text != "" || got != nil && *got != text || s.posts != 1 {
				t.Errorf("%s: %v after %d requests, want %q after 1", key, got, s.posts, text)
			}
			if now := all(); now != before {
				t.Errorf("%s: %q changed more:\n%s\nbefore\n%s", key, text, now, before)
			}
		}
	}
}

// recorder keeps the bodies that go over the wire.
type recorder struct{ bodies []string }

func (r *recorder) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.Body != nil {
		body, err := io.ReadAll(req.Body)
		if err != nil {
			return nil, err
		}
		r.bodies = append(r.bodies, string(body))
		req.Body = io.NopCloser(strings.NewReader(string(body)))
	}
	return http.DefaultTransport.RoundTrip(req)
}

// Every form for a GS110EMX has %20 for a space, which a switch should understand; it is
// untried, see PORT-3 in docs/hardware-findings.md.
func TestGS110EMXSendsASpaceAsPercent20(t *testing.T) {
	_, addr := startFace(t, "gs110emx", virtual.BuildState("gs110emx"))
	r := &recorder{}
	c := webui.NewHTTPClient(addr, "password", webui.HTTPSpecs["gs110emx"], webui.WithTransport(r))
	if err := portSettingsWriter(t, "gs110emx", c).SetPortDescription(context.Background(), 2, "a + b", false); err != nil {
		t.Fatal(err)
	}
	if last := r.bodies[len(r.bodies)-1]; !strings.Contains(last, "PORT_DESCRIPTION=a%20%2B%20b&") {
		t.Errorf("sent %q", last)
	}
	m, err := model.GetModel("gs110emx")
	if err != nil {
		t.Fatal(err)
	}
	w, err := webui.NewWriter(c, m)
	if err != nil {
		t.Fatal(err)
	}
	if err := w.SetHostname(context.Background(), "a b", false); err != nil {
		t.Fatal(err)
	}
	if last := r.bodies[len(r.bodies)-1]; !strings.Contains(last, "switch_name=a%20b") {
		t.Errorf("sent %q", last)
	}
}
