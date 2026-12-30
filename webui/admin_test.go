package webui_test

import (
	"bytes"
	"context"
	"errors"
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
		for word, want := range map[string]struct{ on, unknown bool }{tt.on: {true, false}, tt.off: {false, false}, "": {true, true}} {
			ports, err := tt.parse(write(page, tt.cell, tt.on, word, 1))
			if err != nil || len(ports) != len(all) {
				t.Errorf("%s with %q: %d ports, %v", tt.name, word, len(ports), err)
				continue
			}
			if p := ports[0]; p.AdminEnabled != want.on || p.AdminUnknown != want.unknown || ports[1].AdminUnknown {
				t.Errorf("%s with %q: port 1 = %+v", tt.name, word, p)
			}
		}
		bad := map[string]string{"an unknown word": write(page, tt.cell, tt.on, "9", 1)}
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

// A port that says nothing after the write has not been seen to be on.
func TestSetPortEnabledNeedsAnAnswer(t *testing.T) {
	for _, c := range []struct {
		key  string
		st   *virtual.State
		cell *regexp.Regexp
	}{
		{"gs110emx", emxState(t), regexp.MustCompile(`(id="an" sel="select">)\w+`)},
		{"gs728tpp", virtual.SeedGS728TPP(), regexp.MustCompile(`(<adminState>)\d`)},
	} {
		c.st.LockState()
		c.st.Ports[1].Admin = false
		c.st.UnlockState()
		_, addr := startFace(t, c.key, c.st)
		written := false
		silent := webui.WithTransport(roundTripFunc(func(r *http.Request) (*http.Response, error) {
			resp, err := http.DefaultTransport.RoundTrip(r)
			if err != nil || r.Method == http.MethodPost {
				written = written || r.Method == http.MethodPost && !strings.Contains(r.URL.Path, "redirect")
				return resp, err
			}
			page, err := io.ReadAll(resp.Body)
			_ = resp.Body.Close()
			if at := c.cell.FindSubmatchIndex(page); written && at != nil { // of port 1
				page = append(page[:at[3]:at[3]], page[at[1]:]...)
			}
			resp.Body, resp.ContentLength = io.NopCloser(bytes.NewReader(page)), int64(len(page))
			return resp, err
		}))
		m, err := model.GetModel(c.key)
		if err != nil {
			t.Fatal(err)
		}
		w, err := webui.NewWriter(webui.NewHTTPClient(addr, "password", webui.HTTPSpecs[c.key], silent), m)
		if err != nil {
			t.Fatal(err)
		}
		if err := w.SetPortEnabled(context.Background(), 1, true, false); !notVerified(err) {
			t.Errorf("%s: err = %v, want a WriteVerificationError", c.key, err)
		}
	}
}

func notVerified(err error) bool {
	var mismatch *model.WriteVerificationError
	return errors.As(err, &mismatch)
}
