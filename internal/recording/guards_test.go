package recording

import (
	"context"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/mithro/go-netgear-switch-library/model"
	"github.com/mithro/go-netgear-switch-library/nsdp"
	"github.com/mithro/go-netgear-switch-library/snmp"
	"github.com/mithro/go-netgear-switch-library/webui"
)

// countingSNMP has rows endless rows below each table.
type countingSNMP struct {
	asked []string
	rows  int
	err   error
}

func (c *countingSNMP) Get(_ context.Context, oids []string) ([]snmp.Row, error) {
	c.asked = append(c.asked, oids...)
	return []snmp.Row{{OID: oids[0], SnmpType: "Integer", Value: 1}}, c.err
}

func (c *countingSNMP) WalkNext(_ context.Context, base string, each func(snmp.Row) error) error {
	c.asked = append(c.asked, base)
	for range c.rows {
		if err := each(snmp.Row{OID: base + ".1", SnmpType: "Integer", Value: 1}); err != nil {
			return err
		}
	}
	return c.err
}

func TestSNMPGuardRefuses(t *testing.T) {
	const vendor = "1.3.6.1.4.1.4526.10"
	for _, oid := range []string{
		"1.3.6.1", "1.3.6.1.2.1", "1.3.6.1.2.1.10", "1.3.6.1.2.1.16.10", "1.3.6.1.2.1.1055", "1.3.6.1.6.3", vendor, vendor + ".1.3", vendor + ".1.3.1", vendor + ".1.20", "",
	} {
		for _, plan := range []Plan{{Tables: []string{oid}}, {Values: []string{oid}}} {
			client := &countingSNMP{}
			if _, err := SNMP(context.Background(), client, plan, quick); !errors.Is(err, ErrTrouble) || len(client.asked) != 0 {
				t.Errorf("%q: asked for %q, %v", oid, client.asked, err)
			}
		}
	}
}

func TestSNMPLimitAndTrouble(t *testing.T) {
	client := &countingSNMP{rows: maxRows + 5}
	timing := quick
	timing.Row = 0
	tables, err := SNMP(context.Background(), client, Plan{Tables: tables[:2]}, timing)
	if err != nil || len(tables) != 2 || len(tables[0].Rows) != maxRows || !tables[0].Cut {
		t.Errorf("%d tables, %v", len(tables), err)
	}
	client = &countingSNMP{rows: 1, err: errors.New("time ran out")}
	tables, err = SNMP(context.Background(), client, Plan{Tables: []string{"1.3.6.1.2.1.1", "1.3.6.1.2.1.26"}}, quick)
	if !errors.Is(err, ErrTrouble) || Harmless(err) || len(client.asked) != 1 || len(tables) != 1 {
		t.Errorf("after an error: %d tables, asked for %q, %v", len(tables), client.asked, err)
	}
}

type countingNSDP struct{ reads int }

func (c *countingNSDP) Read(context.Context, []nsdp.Tag) (*nsdp.Packet, error) {
	c.reads++
	return &nsdp.Packet{}, nil
}

func TestNSDPGuardRefuses(t *testing.T) {
	for _, tag := range []nsdp.Tag{nsdp.TagPassword, nsdp.TagReboot, nsdp.TagFactoryReset} {
		client := &countingNSDP{}
		if _, err := NSDP(context.Background(), client, Plan{Tags: []nsdp.Tag{nsdp.TagModel, tag}}); !errors.Is(err, ErrTrouble) || client.reads != 0 {
			t.Errorf("tag %04x: %d reads, %v", uint16(tag), client.reads, err)
		}
	}
}

type webServer struct {
	sent   []string
	header http.Header
	body   string
}

func (w *webServer) RoundTrip(req *http.Request) (*http.Response, error) {
	w.sent = append(w.sent, req.Method+" "+req.URL.RequestURI())
	header := w.header
	if header == nil {
		header = http.Header{}
	}
	return &http.Response{StatusCode: 200, Header: header, Body: io.NopCloser(strings.NewReader("<html>" + w.body))}, nil
}

// The guard lets nothing through but what the plan has, and each page once.
func TestWebGuardRefuses(t *testing.T) {
	m, err := model.GetModel("gsm7252ps")
	if err != nil {
		t.Fatal(err)
	}
	spec, err := webui.HTTPSpec(m)
	if err != nil {
		t.Fatal(err)
	}
	for _, request := range []struct {
		method, address string
		listed          bool // in the plan by mistake
	}{
		{"POST", "/page.html", true}, {"PUT", "/page.html", true}, {"DELETE", "/page.html", true}, {"HEAD", "/page.html", true},
		{"GET", "/other.html", false}, {"GET", "/page.html?x=1", false},
		{"GET", "/reboot.cgi", true}, {"GET", "/page.html?action=save", true}, {"GET", "/ports_rw.html", true}, {"GET", "/factory_default.html", true},
	} {
		inner := &webServer{}
		pages := []Page{{Path: "/page.html"}}
		if request.listed {
			pages = append(pages, Page{Path: request.address})
		}
		guard := NewWeb(spec, pages, &Secrets{})
		around := guard.Around(inner)
		guard.enter(webPages)
		send := func(method, address string) error {
			req, err := http.NewRequestWithContext(context.Background(), method, "http://192.0.2.1"+address, http.NoBody)
			if err != nil {
				t.Fatal(err)
			}
			resp, err := around.RoundTrip(req)
			if err == nil {
				_ = resp.Body.Close()
			}
			return err
		}
		if err := send(request.method, request.address); !errors.Is(err, ErrTrouble) || len(inner.sent) != 0 {
			t.Errorf("%s %s: sent %q, %v", request.method, request.address, inner.sent, err)
		}
		if err := send("GET", "/page.html"); err == nil {
			t.Errorf("%s %s: the guard goes on", request.method, request.address)
		}
	}

	inner := &webServer{}
	guard := NewWeb(spec, []Page{{Path: "/page.html"}}, &Secrets{})
	guard.Around(inner)
	guard.enter(webPages)
	for i := range 2 {
		req, err := http.NewRequestWithContext(context.Background(), "GET", "http://192.0.2.1/page.html", http.NoBody)
		if err != nil {
			t.Fatal(err)
		}
		resp, err := guard.RoundTrip(req)
		if err == nil {
			_ = resp.Body.Close()
		}
		if (err == nil) != (i == 0) || len(inner.sent) != 1 {
			t.Errorf("page read %d times: sent %q, %v", i+1, inner.sent, err)
		}
	}

	inner = &webServer{}
	guard = NewWeb(spec, []Page{{Path: "/page.html"}}, &Secrets{})
	around := guard.Around(inner)
	post := func() error {
		to := spec.LoginPostPath
		if to == "" {
			to = spec.LoginPath
		}
		req, err := http.NewRequestWithContext(context.Background(), "POST", "http://192.0.2.1"+to, strings.NewReader("pwd="+testSecret))
		if err != nil {
			t.Fatal(err)
		}
		resp, err := around.RoundTrip(req)
		if err == nil {
			_ = resp.Body.Close()
		}
		return err
	}
	if err := post(); err != nil {
		t.Fatal(err)
	}
	if err := post(); err == nil || len(inner.sent) != 1 {
		t.Errorf("a second login: sent %q, %v", inner.sent, err)
	}
	if exchanges := guard.Exchanges(); len(exchanges) != 1 || len(exchanges[0].Fields) != 1 || exchanges[0].Fields[0] != "pwd" {
		t.Errorf("recorded %+v", exchanges)
	}
}

// sendAll sends requests of the form "GET /address" and returns what the guard let through.
func sendAll(t *testing.T, key string, phase webPhase, inner *webServer, requests ...string) (*Web, *Secrets) {
	t.Helper()
	m, err := model.GetModel(key)
	if err != nil {
		t.Fatal(err)
	}
	spec, err := webui.HTTPSpec(m)
	if err != nil {
		t.Fatal(err)
	}
	secrets := &Secrets{}
	guard := NewWeb(spec, []Page{{Path: "/page.html"}}, secrets)
	around := guard.Around(inner)
	guard.enter(phase)
	for _, request := range requests {
		method, address, _ := strings.Cut(request, " ")
		req, err := http.NewRequestWithContext(context.Background(), method, "http://192.0.2.1"+address, http.NoBody)
		if err != nil {
			t.Fatal(err)
		}
		if resp, err := around.RoundTrip(req); err == nil {
			_ = resp.Body.Close()
		}
	}
	return guard, secrets
}

// The login and the logout have their own short lists.
func TestWebGuardAroundThePages(t *testing.T) {
	const login = "GET /cs1/System.xml?action=login&user=a&password=b"
	for _, tt := range []struct {
		name, key string
		phase     webPhase
		requests  []string
		passed    int
	}{
		{"login page", "gsm7252ps", webLogin, []string{"GET /base/cheetah_login.html"}, 1},
		{"a page of the plan at the login", "gsm7252ps", webLogin, []string{"GET /page.html"}, 0},
		{"any page at the login", "gsm7252ps", webLogin, []string{"GET /sysInfo.html"}, 0},
		{"login page with a query", "gsm7252ps", webLogin, []string{"GET /base/cheetah_login.html?x=1"}, 0},
		{"login with a query", "gsm7252ps", webLogin, []string{"POST /base/cheetah_login.html?x=1"}, 0},
		{"login", "gsm7252ps", webLogin, []string{"POST /base/cheetah_login.html"}, 1},
		{"GS728TPP", "gs728tpp", webLogin, []string{"GET /", login}, 2},
		{"GS728TPP twice", "gs728tpp", webLogin, []string{"GET /", login, login}, 2},
		{"GS728TPP, another action", "gs728tpp", webLogin, []string{"GET /cs1/System.xml?action=reboot"}, 0},
		{"logout", "gs110emx", webLogout, []string{"GET /iss/specific/logout.html?Gambit=abc"}, 1},
		{"logout twice", "gs110emx", webLogout, []string{"GET /iss/specific/logout.html", "GET /iss/specific/logout.html"}, 1},
		{"logout by POST", "gs110emx", webLogout, []string{"POST /iss/specific/logout.html"}, 0},
		{"a page at the logout", "gs110emx", webLogout, []string{"GET /page.html"}, 0},
		{"no logout is known", "gsm7252ps", webLogout, []string{"GET /logout.html", "GET /page.html", "GET /"}, 0},
	} {
		inner := &webServer{}
		sendAll(t, tt.key, tt.phase, inner, tt.requests...)
		if len(inner.sent) != tt.passed {
			t.Errorf("%s: sent %q", tt.name, inner.sent)
		}
	}
}

// What the switch hands out as a session is a secret from then on.
func TestWebSessionsBecomeSecrets(t *testing.T) {
	const session = "Zq7session"
	for name, tt := range map[string]struct {
		key, request string
		header       http.Header
		body         string
	}{
		"cookie":            {"gsm7252ps", "GET /base/cheetah_login.html", http.Header{"Set-Cookie": {"OTHER=" + session + "; path=/"}}, ""},
		"Gambit":            {"gs110emx", "GET /", nil, `<input type="hidden" name="Gambit" value="` + session + `">`},
		"GS728TPP, address": {"gs728tpp", "GET /", http.Header{"Location": {"/" + session + "/config/log_off_page.htm"}}, ""},
		"GS728TPP, header":  {"gs728tpp", "GET /", http.Header{"Sessionid": {session}}, ""},
	} {
		_, secrets := sendAll(t, tt.key, webLogin, &webServer{header: tt.header, body: tt.body}, tt.request)
		if got := cleanText(t, secrets, "a "+session+" b", knownOnly); got != "a [REMOVED] b" {
			t.Errorf("%s: %q", name, got)
		}
	}
}

// A short cookie counts if it is the one of the login.
func TestShortSessionCookie(t *testing.T) {
	m, err := model.GetModel("gsm7252ps")
	if err != nil {
		t.Fatal(err)
	}
	spec, err := webui.HTTPSpec(m)
	if err != nil {
		t.Fatal(err)
	}
	_, secrets := sendAll(t, "gsm7252ps", webLogin, &webServer{header: http.Header{"Set-Cookie": {spec.CookieName + "=q7z"}}}, "GET "+spec.LoginPath)
	if got := cleanText(t, secrets, "a q7z b", knownOnly); got != "a [REMOVED] b" {
		t.Errorf("%q", got)
	}
}

// Over HTTPS the session cookie can have a second name, and a short value is a secret too.
func TestSecondCookieNameIsLearnt(t *testing.T) {
	m, err := model.GetModel("m4300-24x")
	if err != nil {
		t.Fatal(err)
	}
	plain, err := webui.HTTPSpec(m)
	if err != nil {
		t.Fatal(err)
	}
	spec, err := plain.OverHTTPS()
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{spec.CookieName, spec.OtherCookieName} {
		secrets := &Secrets{}
		NewWeb(spec, nil, secrets).learn(&http.Response{Header: http.Header{"Set-Cookie": {name + "=q7z"}}}, nil)
		if got := cleanText(t, secrets, "a q7z b", knownOnly); got != "a [REMOVED] b" {
			t.Errorf("%s: %q", name, got)
		}
	}
}
