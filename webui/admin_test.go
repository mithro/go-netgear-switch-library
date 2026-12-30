package webui_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strings"
	"testing"

	"github.com/mithro/go-netgear-switch-library/model"
	"github.com/mithro/go-netgear-switch-library/virtual"
	"github.com/mithro/go-netgear-switch-library/webui"
)

// The rule for whether a port is on is in package adminmode.
func TestPortsOnOrOff(t *testing.T) {
	for _, tt := range []struct {
		name, fixture string
		parse         func(string) ([]model.PortStatus, error)
		// cell is where the first port says whether it is on, with %s for the word.
		cell, on, off string
		// link is the same for whether it has link.
		link, linkWord string
	}{
		{"GSM7252PS", "gsm7252ps_portsConfiguration.html", webui.ParseXEPortStatus,
			`NAME=1.0.52.v_1_2_6 VALUE="%s"`, "Enable", "Disable", `NAME=1.0.52.v_1_2_10 VALUE="%s"`, "Link Up"},
		{"S3300", "gsm7228ps_portsConfiguration.html", webui.ParseXEPortStatus,
			`NAME=1.0.52.v_1_2_6 VALUE="%s"`, "Enable", "D-Disable", `NAME=1.0.52.v_1_2_10 VALUE="%s"`, "Link Down"},
		{"M4300-24X", "m4300_ports.html", webui.ParseM4300PortStatus,
			`NAME=1.0.24.v_1_2_6 VALUE="%s"`, "Enable", "Disable", `NAME=1.0.24.v_1_2_10 VALUE="%s"`, "Link Up"},
		{"GS728TPP", "gs728tpp_ports.xml", webui.ParseGoAheadPorts,
			"<adminState>%s</adminState>", "1", "2", "<linkState>%s</linkState>", "2"},
		{"GS110EMX", "gs110emx_port_settings.html", webui.ParseGS110EMXPortStatus,
			`id="an" sel="select">%s`, "Auto", "Disable", `sel="plain">%s</td>`, "Down"},
		{"GS105PE", "gs105pe_status.html", webui.ParseGS105PEPortStatus,
			`sel="select">%s`, "Auto", "Disable", "", ""},
		{"GS305EP", "py-netgear-plus/gs308ep_dashboard.html", webui.ParsePortStatus,
			"ml510</span></div>\n<div>\n<span>%s</span>", "Auto", "Disable", "", ""},
	} {
		page := readFixture(t, tt.fixture)
		write := func(page, cell, old, word string, n int) string {
			was := strings.Replace(cell, "%s", old, 1)
			if !strings.Contains(page, was) {
				t.Fatalf("%s: the capture has no %q", tt.name, was)
			}
			return strings.Replace(page, was, strings.Replace(cell, "%s", word, 1), n)
		}
		all, err := tt.parse(page)
		if err != nil {
			t.Fatalf("%s: %v", tt.name, err)
		}
		for word, want := range map[string]struct {
			on, unknown bool
			text        string
		}{tt.on: {true, false, ""}, tt.off: {false, false, ""}, "": {true, true, ""}, "NA": {true, true, "NA"}} {
			if word == "D-Disable" {
				want.text = word
			}
			ports, err := tt.parse(write(page, tt.cell, tt.on, word, 1))
			if err != nil || len(ports) != len(all) {
				t.Errorf("%s with %q: %d ports, %v", tt.name, word, len(ports), err)
				continue
			}
			if p := ports[0]; p.AdminEnabled != want.on || p.AdminUnknown != want.unknown || p.AdminText != want.text || ports[1].AdminUnknown {
				t.Errorf("%s with %q: port 1 = %+v", tt.name, word, p)
			}
		}
		bad := map[string]string{}
		none := write(page, tt.cell, tt.on, "", -1)
		if strings.Contains(tt.cell, "_1_2_6") {
			none = regexp.MustCompile(`(v_1_2_6 VALUE=)"Enable"`).ReplaceAllString(page, `$1""`)
		}
		bad["no port has it"] = none
		if tt.link != "" {
			bad["an unknown link"] = write(page, tt.link, tt.linkWord, "9", 1)
		}
		for name, changed := range bad {
			_, err := tt.parse(changed)
			if err == nil {
				t.Errorf("%s: %s: no error", tt.name, name)
				continue
			}
			wantErrUnexpectedPage(t, err)
		}
	}
}

// Only the plain word confirms the write, and an odd link of another port does not
// matter.
func TestSetPortEnabledNeedsAnAnswer(t *testing.T) {
	emx, tpp := regexp.MustCompile(`(id="an" sel="select">)\w+`), regexp.MustCompile(`(<adminState>)\d`)
	m4300 := regexp.MustCompile(`(v_1_2_6 VALUE=")\w+`)
	for _, c := range []struct {
		key string
		// cell is where the page says it, and word what the switch answers after the
		// write for the nth such cell.
		cell *regexp.Regexp
		nth  int
		word string
		on   bool
		// after is what the error reports, and "ok" is no error.
		after any
	}{
		{"gs110emx", emx, 0, "", true, nil},
		{"gs110emx", emx, 0, "NA", true, "NA"},
		{"gs110emx", emx, 0, "Disable", true, false},
		{"gs110emx", regexp.MustCompile(`(sel="text">)(?:Up|Down)`), 1, "Odd", true, "ok"},
		{"gs110emx", regexp.MustCompile(`(sel="text">)(?:Up|Down)`), 0, "Odd", true, "unread"},
		{"gs728tpp", tpp, 0, "", true, nil},
		{"gs728tpp", tpp, 0, "7", false, "7"},
		{"gs728tpp", regexp.MustCompile(`(<linkState>)\d`), 1, "9", true, "ok"},
		{"gs728tpp", regexp.MustCompile(`(<linkState>)\d`), 0, "9", true, "unread"},
		{"m4300-24x", m4300, 0, "D-Disable", false, "D-Disable"},
		{"m4300-24x", m4300, 0, "a\x1b[31mred", false, "a?[31mred"},
		{"m4300-24x", m4300, 0, "Enable", false, true},
		{"m4300-24x", m4300, 1, "NA", false, "ok"},
	} {
		st := map[string]func() *virtual.State{
			"gs110emx": virtual.SeedGS110EMX, "gs728tpp": virtual.SeedGS728TPP, "m4300-24x": virtual.SeedM4300_24X,
		}[c.key]()
		if c.key == "gs110emx" {
			st.Ports[1].Admin = false // nothing is sent for a port that is on
		}
		_, addr := startFace(t, c.key, st)
		written := false
		answer := webui.WithTransport(roundTripFunc(func(r *http.Request) (*http.Response, error) {
			resp, err := http.DefaultTransport.RoundTrip(r)
			if err != nil || r.Method == http.MethodPost {
				written = written || r.Method == http.MethodPost && !strings.Contains(r.URL.Path, "redirect")
				return resp, err
			}
			page, err := io.ReadAll(resp.Body)
			_ = resp.Body.Close()
			if at := c.cell.FindAllSubmatchIndex(page, -1); written && len(at) > c.nth {
				page = append(append(page[:at[c.nth][3]:at[c.nth][3]], c.word...), page[at[c.nth][1]:]...)
			}
			resp.Body, resp.ContentLength = io.NopCloser(bytes.NewReader(page)), int64(len(page))
			return resp, err
		}))
		m, err := model.GetModel(c.key)
		if err != nil {
			t.Fatal(err)
		}
		w, err := webui.NewWriter(webui.NewHTTPClient(addr, "password", webui.HTTPSpecs[c.key], answer), m)
		if err != nil {
			t.Fatal(err)
		}
		err = w.SetPortEnabled(context.Background(), 1, c.on, true)
		var mismatch *model.WriteVerificationError
		what := any("ok")
		if errors.As(err, &mismatch) {
			what = mismatch.After
			if word, odd := what.(string); odd && !strings.Contains(err.Error(), fmt.Sprintf("the switch says %q, and may have stored the setting", word)) {
				t.Errorf("%s: %v, want what the switch says", c.key, err)
			}
		} else if err != nil {
			what = "unread"
		}
		if what != c.after {
			t.Errorf("%s says %q for port %d after port 1 was turned on = %v: %v, want %v", c.key, c.word, c.nth+1, c.on, err, c.after)
		}
	}
}

// Only a port that is plainly on is left alone: the request would undo a fixed speed.
func TestGS110EMXPortUpSendsUnlessPlainlyOn(t *testing.T) {
	word := regexp.MustCompile(`(id="an" sel="select">)\w+`)
	for says, want := range map[string]int{"Auto": 0, "Disable": 1, "": 1, "Weird": 1} {
		st := virtual.SeedGS110EMX()
		st.Ports[1].Link, st.Ports[1].Speed = true, 1000 // link is no sign of the setting
		_, addr := startFace(t, "gs110emx", st)
		forms := 0
		m, err := model.GetModel("gs110emx")
		if err != nil {
			t.Fatal(err)
		}
		w, err := webui.NewWriter(webui.NewHTTPClient(addr, "password", webui.HTTPSpecs["gs110emx"], webui.WithTransport(roundTripFunc(func(r *http.Request) (*http.Response, error) {
			if r.Method == http.MethodPost && !strings.Contains(r.URL.Path, "redirect") {
				forms++
			}
			resp, err := http.DefaultTransport.RoundTrip(r)
			if err != nil || r.Method == http.MethodPost {
				return resp, err
			}
			page, err := io.ReadAll(resp.Body)
			_ = resp.Body.Close()
			if at := word.FindSubmatchIndex(page); at != nil && forms == 0 {
				page = append(append(page[:at[3]:at[3]], says...), page[at[1]:]...)
			}
			resp.Body, resp.ContentLength = io.NopCloser(bytes.NewReader(page)), int64(len(page))
			return resp, err
		}))), m)
		if err != nil {
			t.Fatal(err)
		}
		if err := w.SetPortEnabled(t.Context(), 1, true, false); err != nil || forms != want {
			t.Errorf("the port says %q: %v, %d forms sent, want %d", says, err, forms, want)
		}
	}
}
