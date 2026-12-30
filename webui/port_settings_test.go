package webui_test

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/mithro/go-netgear-switch-library/model"
	"github.com/mithro/go-netgear-switch-library/virtual"
	"github.com/mithro/go-netgear-switch-library/webui"
)

func portSettingsWriter(t *testing.T, key string, s webui.Session, opts ...webui.WriterOption) *webui.Writer {
	t.Helper()
	m, err := model.GetModel(key)
	if err != nil {
		t.Fatal(err)
	}
	w, err := webui.NewWriter(s, m, opts...)
	if err != nil {
		t.Fatal(err)
	}
	return w
}

// setPort asks for the setting that word names.
func setPort(w *webui.Writer, port int, word string) error {
	ctx := context.Background()
	switch word {
	case "flow on", "flow off":
		return w.SetFlowControl(ctx, port, word == "flow on", false)
	case "auto":
		return w.SetPortSpeed(ctx, port, model.AutoPortSpeed(), false)
	}
	var mbps int
	var duplex string
	if _, err := fmt.Sscanf(word, "%d %s", &mbps, &duplex); err != nil {
		panic(err)
	}
	return w.SetPortSpeed(ctx, port, model.ForcedPortSpeed(mbps, duplex == "full"), false)
}

// On the captured pages of the managed switches, a change is the request that would
// apply the row as it is, but for the columns that are to change.
func TestManagedPortSettingRequests(t *testing.T) {
	for _, tc := range []struct {
		key, page, prefix string
		port              int
		change            string
		want              map[string]string
	}{
		{"m4300-24x", "m4300_ports.html", "1.0.24.", 1, "100 full", map[string]string{"v_1_2_8": "Disable", "v_1_2_14": "100", "v_1_2_15": "Full"}},
		{"m4300-24x", "m4300_ports.html", "1.0.24.", 1, "10000 full", map[string]string{"v_1_2_8": "Disable", "v_1_2_14": "10G", "v_1_2_15": "Full"}},
		{"m4300-24x", "m4300_ports.html", "1.0.24.", 1, "flow on", map[string]string{"v_1_2_20": "Symmetric"}},
		{"m4300-16x", "m4300_16x_portsConfiguration.html", "1.0.16.", 1, "100 half", map[string]string{"v_1_2_8": "Disable", "v_1_2_14": "100", "v_1_2_15": "Half"}},
		{"gsm7228ps", "gsm7228ps_portsConfiguration.html", "1.1.52.", 2, "10 half", map[string]string{"v_1_2_7": "Disable", "v_1_2_17": "10", "v_1_2_18": "Half"}},
		{"gsm7228ps", "gsm7228ps_portsConfiguration.html", "1.1.52.", 2, "flow on", map[string]string{"v_1_2_20": "Enable"}},
		{"gsm7252ps", "gsm7252ps_portsConfiguration.html", "1.0.52.", 1, "10000 full", map[string]string{"v_1_2_8": "10G Full "}},
		{"gsm7252ps", "gsm7252ps_portsConfiguration.html", "1.48.52.", 49, "auto", map[string]string{"v_1_2_8": "Auto"}},
	} {
		t.Run(tc.key+" "+tc.change, func(t *testing.T) {
			html := readFixture(t, tc.page)
			s := &changeSession{page: html, after: html, reply: html}
			err := setPort(portSettingsWriter(t, tc.key, s), tc.port, tc.change)
			var unread *model.WriteVerificationError
			if !errors.As(err, &unread) {
				t.Errorf("error = %v, want that it did not read back", err)
			}
			if len(s.forms) != 1 {
				t.Fatalf("%d requests, want 1", len(s.forms))
			}
			page, err := webui.ParseXUIListPage(html, "/x")
			if err != nil {
				t.Fatal(err)
			}
			at := slices.IndexFunc(page.Rows, func(r webui.XuiRow) bool { return r.Prefix == tc.prefix })
			if at < 0 {
				t.Fatal("no such row")
			}
			want, err := webui.XuiRowApplyForm(page, page.Rows[at], tc.want, "v_2_1_2", nil)
			if err != nil {
				t.Fatal(err)
			}
			if !maps.Equal(s.forms[0], want) {
				t.Errorf("sent %v\nwant %v", s.forms[0], want)
			}
		})
	}
}

func gs308epPage(t *testing.T) string {
	return readFixture(t, "py-netgear-plus/gs308ep_dashboard.html")
}

// describedGS105PE is the page as firmware V1.6.0.17 has it, with a description.
func describedGS105PE(t *testing.T) string {
	page := strings.Replace(readFixture(t, "gs105pe_status.html"), "Port</td>", "Port</td>\n<td class=\"def_TH\">Port Description</td>", 1)
	head, rows, _ := strings.Cut(page, `<tr class="portID">`)
	parts := strings.Split(rows, `<tr class="portID">`)
	for i, row := range parts {
		first, rest, _ := strings.Cut(row, "</td>") // the checkbox
		number, rest, _ := strings.Cut(rest, "</td>")
		parts[i] = first + "</td>" + number + "</td>\n<td class=\"def\" sel=\"input\">a &amp; b</td>" + rest
	}
	return head + `<tr class="portID">` + strings.Join(parts, `<tr class="portID">`)
}

func TestPlusPortSettingRequests(t *testing.T) {
	const hash = "00000000000000000000000000000000"
	gs305ep := func(speed, flow string) map[string]string {
		return map[string]string{"port2": "checked", "SPEED": speed, "FLOW_CONTROL": flow, "DESCRIPTION": "a name",
			"IngressRate": "1", "EgressRate": "1", "priority": "0", "hash": hash}
	}
	emx := func(mode, flow string) map[string]string {
		return map[string]string{"PORT_NO": "3;", "PORT_DESCRIPTION": "", "PORT_CTRL_MODE": mode, "PORT_CTRL_DUPLEX": "0",
			"PORT_CTRL_SPEED": "0", "FLOW_CONTROL_MODE": flow, "ACTION": "apply"}
	}
	emxPage := readFixture(t, "gs110emx_port_settings.html")
	// port3 changes the speed word and code of port 3.
	port3 := func(word, code string) string {
		head, row, _ := strings.Cut(emxPage, `name="PORT_NO" value="3"`)
		row = strings.Replace(row, "sel=\"select\">Auto", `sel="select">`+word, 1)
		return head + `name="PORT_NO" value="3"` + strings.Replace(row, `name="PHYSICAL_MODE" value="1"`, `name="PHYSICAL_MODE" value="`+code+`"`, 1)
	}
	for _, tc := range []struct {
		name, key, page string
		port            int
		change          string
		want            map[string]string
	}{
		{"speed", "gs305ep", gs308epPage(t), 2, "100 half", gs305ep("5", "2")},
		{"flow", "gs305ep", gs308epPage(t), 2, "flow on", gs305ep("1", "1")},
		{"speed", "gs105pe", readFixture(t, "gs105pe_status.html"), 3, "10 full",
			map[string]string{"port3": "checked", "SPEED": "4", "FLOW_CONTROL": "2", "hash": "18007"}},
		{"with a description", "gs105pe", describedGS105PE(t), 3, "flow on",
			map[string]string{"port3": "checked", "SPEED": "1", "FLOW_CONTROL": "1", "hash": "18007", "DESCRIPTION": "a & b"}},
		{"flow", "gs110emx", emxPage, 3, "flow off", emx("1", "1")},
		{"auto", "gs110emx", port3("100M Full", "5"), 3, "auto", emx("1", "4")},
		{"flow of a port that is off", "gs110emx", port3("Disable", "6"), 3, "flow off", emx("3", "1")},
	} {
		t.Run(tc.key+" "+tc.name, func(t *testing.T) {
			s := &changeSession{page: tc.page, after: tc.page, reply: "SUCCESS"}
			err := setPort(portSettingsWriter(t, tc.key, s), tc.port, tc.change)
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

// What cannot be sent for certain is refused, and nothing is sent.
func TestPortSettingsRefused(t *testing.T) {
	emx := readFixture(t, "gs110emx_port_settings.html")
	forced := strings.Replace(emx, "sel=\"select\">Auto", `sel="select">100M Full`, 1)
	gs105pe := readFixture(t, "gs105pe_status.html")
	off := strings.Replace(gs105pe, "sel=\"select\">Auto", `sel="select">Disable`, 1)
	for _, tc := range []struct {
		name, key, page, change string
		kind                    error
		want                    string
	}{
		{"no codes", "gs110emx", emx, "100 full", model.ErrUnsupportedCapability, "can only set auto"},
		{"a fixed speed that would be lost", "gs110emx", forced, "flow off", model.ErrUnsupportedCapability, "100M full-duplex, is not known"},
		{"an unknown flow code", "gs110emx", strings.Replace(emx, `name="FLOW_CONTROL_MODE" value="4"`, `name="FLOW_CONTROL_MODE" value="2"`, 1), "flow off", model.ErrHTTPUnexpectedPage, `code "2"`},
		{"a port that is off", "gs105pe", off, "100 full", model.ErrConfig, "Turn it on first"},
		{"1000", "gs105pe", gs105pe, "1000 full", model.ErrUnsupportedCapability, "can set auto, 10M half-duplex, 10M full-duplex, 100M half-duplex, 100M full-duplex, not 1000M"},
		{"an unknown flow control", "gs105pe", strings.Replace(gs105pe, `sel="select">Disable`, `sel="select">Maybe`, 1), "100 full", model.ErrHTTPUnexpectedPage, "not known"},
		{"a priority", "gs305ep", gs308epPage(t) + `<input class="priority" value="2">`, "100 full", model.ErrHTTPUnexpectedPage, "priority"},
		{"another code", "gs305ep", strings.Replace(gs308epPage(t), `class="Speed" value="1"`, `class="Speed" value="7"`, 1), "100 full", model.ErrHTTPUnexpectedPage, `codes "7"`},
		{"no rate limit", "gs305ep", strings.Replace(gs308epPage(t), `class="ingressRate"`, `class="other"`, 1), "100 full", model.ErrHTTPUnexpectedPage, "ingressRate"},
		{"no 10 on an M4300", "m4300-24x", readFixture(t, "m4300_ports.html"), "10 full", model.ErrUnsupportedCapability, "not 10M"},
		{"no 100 on the page", "gsm7252ps", readFixture(t, "gsm7252ps_portsConfiguration.html"), "100 full", model.ErrUnsupportedCapability, "can set auto, 10000M full-duplex, not"},
		{"no flow control", "gsm7252ps", readFixture(t, "gsm7252ps_portsConfiguration.html"), "flow on", model.ErrUnsupportedCapability, "no flow control"},
		{"no column", "m4300-24x", strings.ReplaceAll(readFixture(t, "m4300_ports.html"), "v_1_2_20 ", "v_1_2_99 "), "flow on", model.ErrHTTP, "v_1_2_20"},
	} {
		t.Run(tc.key+" "+tc.name, func(t *testing.T) {
			s := &changeSession{page: tc.page, after: tc.page, reply: "SUCCESS"}
			err := setPort(portSettingsWriter(t, tc.key, s), 1, tc.change)
			if !errors.Is(err, tc.kind) || !strings.Contains(fmt.Sprint(err), tc.want) || len(s.forms) != 0 {
				t.Errorf("error = %v, %d requests; want %v with %q and none", err, len(s.forms), tc.kind, tc.want)
			}
		})
	}
	w := portSettingsWriter(t, "gs105pe", &changeSession{page: gs105pe})
	if err := w.SetPortSpeed(context.Background(), 1, model.PortSpeed{SpeedMbps: model.Ptr(100)}, false); err == nil || !strings.Contains(err.Error(), "a rate and a duplex") {
		t.Errorf("without a duplex: %v", err)
	}
	if err := setPort(w, 9, "100 full"); !errors.Is(err, model.ErrConfig) {
		t.Errorf("port 9: %v", err)
	}
}

// Over the fakes (the m4300-16x has the m4300-24x's page): each setting that is offered, that nothing is sent for
// one that is there, and that no other port changes.
func TestPortSettingsOnTheFakes(t *testing.T) {
	managed := []string{"100 half", "100 full", "10000 full", "auto", "flow on", "flow off"}
	plus := []string{"10 half", "10 full", "100 half", "100 full", "auto", "flow on", "flow off"}
	for key, changes := range map[string][]string{
		"m4300-24x": managed, "gsm7228ps": append([]string{"10 full", "10 half"}, managed...),
		"gsm7252ps": {"10000 full", "auto"}, "gs110emx": {"flow off", "flow on"}, "gs305ep": plus, "gs105pe": plus,
	} {
		t.Run(key, func(t *testing.T) {
			st := virtual.BuildState(key)
			const port = 2
			st.Ports[port].Description = model.Ptr("keep")
			st.Ports[port].FlowControl = changes[0] == "flow off"
			_, addr := startFace(t, key, st)
			s := &countingSession{Session: webui.NewHTTPClient(addr, "password", webui.HTTPSpecs[key])}
			w := portSettingsWriter(t, key, s)
			for _, change := range changes {
				s.posts = 0
				others := portsBut(st, port)
				for range 2 {
					if err := setPort(w, port, change); err != nil {
						t.Fatalf("%s: %v", change, err)
					}
				}
				p := st.Ports[port]
				got := strings.ToLower(strings.Replace(p.PhysicalMode, "10G", "10000", 1))
				if strings.HasPrefix(change, "flow") {
					got = "flow " + map[bool]string{true: "on", false: "off"}[p.FlowControl]
				}
				requests := 1
				if change == "auto" {
					requests = 2 // it may hide a limited list, so it is always sent
				}
				if got != change || s.posts != requests {
					t.Errorf("%s: the fake has %q after %d requests, want %d", change, got, s.posts, requests)
				}
				if p.Description == nil || *p.Description != "keep" || !p.Admin {
					t.Errorf("%s: description %v, on %v", change, p.Description, p.Admin)
				}
				if now := portsBut(st, port); now != others {
					t.Errorf("%s changed another port:\n%s\nbefore\n%s", change, now, others)
				}
			}
		})
	}
}

func portsBut(st *virtual.State, port int) string {
	var out strings.Builder
	for _, n := range slices.Sorted(maps.Keys(st.Ports)) {
		if p := st.Ports[n]; n != port {
			fmt.Fprintln(&out, n, p.Admin, p.PhysicalMode, p.FlowControl, p.Link)
		}
	}
	return out.String()
}

type countingSession struct {
	webui.Session
	posts int
}

func (s *countingSession) PostForm(ctx context.Context, path string, form map[string]string) (string, error) {
	s.posts++
	return s.Session.PostForm(ctx, path, form)
}

// The switch may answer with a page that says to wait.
func TestGS105PEWaitsAsTheSwitchSays(t *testing.T) {
	page := readFixture(t, "gs105pe_status.html")
	done := strings.Replace(page, "sel=\"select\">Auto", `sel="select">100M Full`, 1)
	for reply, want := range map[string]time.Duration{
		"SUCCESS": 0,
		`<meta http-equiv="refresh" content = 4></head><body>Please wait...`:   4 * time.Second,
		`<meta http-equiv="refresh" content="900"></head><body>Please wait...`: 30 * time.Second,
	} {
		s := &changeSession{page: page, after: done, reply: reply}
		var waited time.Duration
		sleep := func(_ context.Context, d time.Duration) error { waited += d; return nil }
		err := setPort(portSettingsWriter(t, "gs105pe", s, webui.WithClock(time.Now, sleep)), 1, "100 full")
		if err != nil || waited != want {
			t.Errorf("%q: waited %v, want %v: %v", reply, waited, want, err)
		}
	}
	ended := func(context.Context, time.Duration) error { return context.Canceled }
	s := &changeSession{page: page, after: done, reply: `<meta http-equiv="refresh" content = 4>Please wait...`}
	if err := setPort(portSettingsWriter(t, "gs105pe", s, webui.WithClock(time.Now, ended)), 1, "100 full"); !errors.Is(err, context.Canceled) {
		t.Errorf("error = %v, want context.Canceled", err)
	}
	s = &changeSession{page: page, after: done, reply: readFixture(t, "py-netgear-plus/gs308ep_unauthenticated.html")}
	if err := setPort(portSettingsWriter(t, "gs105pe", s), 1, "100 full"); !errors.Is(err, model.ErrHTTPAuth) {
		t.Errorf("after a login page: %v", err)
	}
}

// A change that brought another with it is not a success.
func TestPortSettingsNoticeOtherChanges(t *testing.T) {
	page := describedGS105PE(t)
	done := strings.Replace(page, "sel=\"select\">Auto", `sel="select">100M Full`, 1)
	flowOn := strings.Replace(page, `sel="select">Disable`, `sel="select">Enable`, 1)
	for _, tc := range []struct{ change, after, want string }{
		{"100 full", strings.Replace(done, `sel="select">Disable`, `sel="select">Enable`, 1), "flow control changed too"},
		{"100 full", strings.Replace(done, "a &amp; b", "", 1), "description changed too"},
		{"flow on", strings.Replace(flowOn, `sel="select">Auto`, `sel="select">10M Half`, 1), "speed setting changed too"},
		{"flow on", flowOn, ""},
	} {
		s := &changeSession{page: page, after: tc.after, reply: "SUCCESS"}
		err := setPort(portSettingsWriter(t, "gs105pe", s), 1, tc.change)
		if tc.want == "" && err != nil || tc.want != "" && (err == nil || !strings.Contains(err.Error(), tc.want)) {
			t.Errorf("%s: %v, want %q", tc.change, err, tc.want)
		}
	}
}

// An M4300 with a limited list, or with flow control one way.
func TestM4300PortSettingsThatAreNotWhole(t *testing.T) {
	page := readFixture(t, "m4300_ports.html")
	oneWay := strings.Replace(page, `v_1_2_20 VALUE="Disable"`, `v_1_2_20 VALUE="Asymmetric"`, 1)
	s := &changeSession{page: oneWay}
	if err := setPort(portSettingsWriter(t, "m4300-24x", s), 1, "flow on"); err != nil || len(s.forms) != 0 {
		t.Errorf("asymmetric: %v after %d requests", err, len(s.forms))
	}
	s = &changeSession{page: strings.Replace(page, `v_1_2_14 VALUE="Auto"`, `v_1_2_14 VALUE="100,10G"`, 1), after: page, reply: page}
	if err := setPort(portSettingsWriter(t, "m4300-24x", s), 1, "auto"); err != nil || len(s.forms) != 1 {
		t.Errorf("limited list: %v after %d requests", err, len(s.forms))
	}
}
