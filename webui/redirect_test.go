package webui_test

import (
	"context"
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"net/http"
	"slices"
	"strings"
	"syscall"
	"testing"
	"testing/iotest"

	"github.com/mithro/go-netgear-switch-library/model"
	"github.com/mithro/go-netgear-switch-library/virtual"
	"github.com/mithro/go-netgear-switch-library/webui"
)

// redirecting answers every POST, but the login's, with a redirect. sent has all
// requests from the first of those on.
type redirecting struct {
	status int
	to     string
	login  string
	sent   []string
}

func (r *redirecting) RoundTrip(req *http.Request) (*http.Response, error) {
	if len(r.sent) == 0 && (req.Method != http.MethodPost || req.URL.Path == r.login) {
		return http.DefaultTransport.RoundTrip(req)
	}
	r.sent = append(r.sent, req.Method+" "+req.URL.Path)
	header := http.Header{}
	if r.to != "" {
		header.Set("Location", r.to)
	}
	return &http.Response{StatusCode: r.status, Header: header, Request: req, Body: io.NopCloser(strings.NewReader(""))}, nil
}

// net/http sends a POST again after a 307 or 308, up to ten times. That would be the
// same write, ten times.
func TestPostIsNeverRedirected(t *testing.T) {
	ctx := context.Background()
	posts := map[string]func(*webui.HTTPClient) (string, error){
		"form": func(c *webui.HTTPClient) (string, error) { return c.PostForm(ctx, "/x.html", nil) },
		"file": func(c *webui.HTTPClient) (string, error) {
			return c.PostMultipart(ctx, "/x.html", nil, webui.MultipartFile{Field: "f", Filename: "f"})
		},
		"xml": func(c *webui.HTTPClient) (string, error) { return c.PostXML(ctx, "/x.html", "<x/>") },
	}
	seeds := map[string]func() *virtual.State{
		"gsm7252ps": virtual.SeedGSM7252PS, "gsm7228ps": virtual.SeedGSM7228PS, "m4300-24x": virtual.SeedM4300_24X, "m4300-16x": virtual.SeedM4300_16X,
		"gs728tpp": virtual.SeedGS728TPP, "gs110emx": virtual.SeedGS110EMX, "gs305ep": virtual.SeedGS305EP, "gs105pe": virtual.SeedGS105PE,
	}
	for _, key := range slices.Sorted(maps.Keys(webui.HTTPSpecs)) {
		spec := webui.HTTPSpecs[key]
		if spec.Secure {
			plain := *spec
			plain.Secure = false
			spec = &plain
		}
		login := spec.LoginPostPath
		if login == "" {
			login = spec.LoginPath
		}
		for _, status := range []int{301, 302, 303, 307, 308} {
			for to, want := range map[string]error{"/x.html?again=1": model.ErrHTTP, spec.LoginPath: model.ErrHTTPAuth, "/a/LOGIN.html": model.ErrHTTPAuth, "": model.ErrHTTP} {
				for name, post := range posts {
					// A new one each time, as a switch has only a few sessions.
					face := virtual.NewHTTPFace(seeds[key](), spec, "password", "127.0.0.1")
					port, err := face.Start()
					if err != nil {
						t.Fatal(err)
					}
					wire := &redirecting{status: status, to: to, login: login}
					c := webui.NewHTTPClient(fmt.Sprintf("127.0.0.1:%d", port), "password", spec, webui.WithTransport(wire))
					if err := c.Login(ctx); err != nil {
						t.Fatalf("%s: %v", key, err)
					}
					_, err = post(c)
					lost := errors.Is(err, model.ErrHTTPAuth)
					if !errors.Is(err, want) || lost != errors.Is(want, model.ErrHTTPAuth) ||
						!strings.Contains(err.Error(), "it is not known whether the request was applied") || strings.Contains(err.Error(), "again=1") {
						t.Errorf("%s, %s, %d to %q: %v", key, name, status, to, err)
					}
					if len(wire.sent) != 1 {
						t.Errorf("%s, %s, %d to %q: sent %v", key, name, status, to, wire.sent)
					}
					_ = face.Stop()
				}
			}
		}
	}
}

// What M4300 and Plus switches answer to a login was never recorded. Their cookie may
// come from a page behind a redirect, but the password goes out once, to the switch.
func TestLoginRedirects(t *testing.T) {
	const self, far = "http://switch.invalid", "http://other.invalid"
	type answer struct {
		status   int
		to       string
		atOnce   bool // the redirect itself has the cookie
		requests int  // those that follow the login
		ok       bool
	}
	mustAsk := []answer{ // for HTTPS
		{302, "https://switch.invalid/next", false, 0, false},
		{302, "/up", false, 1, false}, // which goes to https
	}
	cannotAsk := []answer{
		{302, "https://switch.invalid/next", false, 1, true},
		{302, "/up", false, 2, true},
		{302, "https://other.invalid/next", false, 0, false},
		{302, "https://switch.invalid/down", false, 1, false}, // which goes back to http
		{307, "https://switch.invalid/next", false, 0, false},
	}
	for key, toHTTPS := range map[string][]answer{
		"gsm7252ps": mustAsk, "m4300-24x": mustAsk, "gs305ep": cannotAsk,
	} {
		for _, c := range append([]answer{
			{301, "/next", false, 1, true},
			{302, "/next", false, 1, true},
			{303, "/next", false, 1, true},
			{302, self + ":80/next", false, 1, true},
			{307, "/next", false, 0, false},
			{308, "/next", false, 0, false},
			{302, far + "/next", false, 0, false},
			{302, self + ":81/next", false, 0, false},
			{302, "/far", false, 1, false}, // which goes to another host
			{302, "/loop", false, 9, false},
			{302, "/port", false, 1, false}, // which goes to another port
			{307, "/next?Gambit=SECRET", false, 0, false},
			{302, far + "/next", true, 0, true},
			{307, "/next", true, 0, true},
		}, toHTTPS...) {
			name := fmt.Sprintf("%s, %d to %q", key, c.status, c.to)
			cookie := webui.HTTPSpecs[key].CookieName + "=abc; Path=/"
			passwords, after := 0, []string{}
			client := webui.NewHTTPClient("switch.invalid", "password", webui.HTTPSpecs[key], webui.WithTransport(roundTripFunc(func(r *http.Request) (*http.Response, error) {
				resp := &http.Response{StatusCode: http.StatusOK, Header: http.Header{}, Request: r, Body: io.NopCloser(strings.NewReader(`<input id="rand" value="1">`))}
				redirect := func(status int, to string) {
					resp.StatusCode = status
					resp.Header.Set("Location", to)
				}
				if r.Method == http.MethodPost {
					passwords++
					redirect(c.status, c.to)
					if c.atOnce {
						resp.Header.Set("Set-Cookie", cookie)
					}
					return resp, nil
				}
				if passwords == 0 {
					return resp, nil // the login page
				}
				after = append(after, r.URL.String())
				if r.Body != nil && r.Body != http.NoBody {
					t.Errorf("%s: %s has a body", name, r.URL)
				}
				switch r.URL.Path {
				case "/next":
					resp.Header.Set("Set-Cookie", cookie)
				case "/loop":
					redirect(302, "/loop")
				case "/far":
					redirect(302, far+"/next")
				case "/port":
					redirect(302, self+":444/next")
				case "/down":
					redirect(302, self+"/next")
				case "/up":
					redirect(302, "https://switch.invalid/next")
				}
				return resp, nil
			})))
			err := client.Login(context.Background())
			if passwords != 1 || len(after) != c.requests {
				t.Errorf("%s: the password was sent %d times, then %v", name, passwords, after)
			}
			if (err == nil) != c.ok || err != nil && !errors.Is(err, model.ErrHTTP) {
				t.Errorf("%s: %v", name, err)
			}
			if !c.ok && c.to != "/loop" && !strings.Contains(err.Error(), "not followed") {
				t.Errorf("%s: %v does not name the redirect", name, err)
			}
			if says := err != nil && strings.Contains(err.Error(), "HTTPS, that has to be asked for"); says != (key != "gs305ep" && (strings.HasPrefix(c.to, "https:") || c.to == "/up")) {
				t.Errorf("%s: %v, and says how to ask for HTTPS: %v", name, err, says)
			}
			if err != nil && strings.Contains(err.Error(), "SECRET") {
				t.Errorf("%s: the error shows the query: %v", name, err)
			}
		}
	}
}

// After a redirect to the login page the next call logs in again.
func TestPostRedirectedToTheLoginPageEndsTheSession(t *testing.T) {
	ctx, logins := context.Background(), 0
	c := webui.NewHTTPClient("switch.invalid", "password", webui.HTTPSpecs["gsm7252ps"], webui.WithTransport(roundTripFunc(func(r *http.Request) (*http.Response, error) {
		resp := &http.Response{StatusCode: http.StatusOK, Header: http.Header{}, Body: http.NoBody, Request: r}
		if r.URL.Path == "/x.html" && r.Method == http.MethodPost {
			resp.StatusCode = http.StatusFound
			resp.Header.Set("Location", "/base/cheetah_login.html")
		} else if r.Method == http.MethodPost {
			logins++
			resp.Header.Set("Set-Cookie", "SID=abc; Path=/")
		}
		return resp, nil
	})))
	if _, err := c.PostForm(ctx, "/x.html", nil); !errors.Is(err, model.ErrHTTPAuth) || logins != 1 {
		t.Fatalf("%v after %d logins", err, logins)
	}
	if _, err := c.GetPage(ctx, "/x.html"); err != nil || logins != 2 {
		t.Errorf("then %v after %d logins, want a second login", err, logins)
	}
}

// The GS728TPP's login has the password in the URL of a GET.
func TestXMLLoginIsNotRedirected(t *testing.T) {
	for _, to := range []string{"/next?t=SECRET", "http://other.invalid/next?t=SECRET", "http://other.invalid/%zz?t=SECRET"} {
		var sent []string
		c := webui.NewHTTPClient("switch.invalid", "SECRET", webui.HTTPSpecs["gs728tpp"], webui.WithTransport(roundTripFunc(func(r *http.Request) (*http.Response, error) {
			sent = append(sent, r.URL.Path)
			at := "/cs5f72b8e1/"
			if strings.Contains(r.URL.RawQuery, "action=login") {
				at = to
			}
			return &http.Response{StatusCode: http.StatusFound, Header: http.Header{"Location": {at}}, Body: http.NoBody, Request: r}, nil
		})))
		err := c.Login(context.Background())
		if !errors.Is(err, model.ErrHTTP) || !strings.Contains(err.Error(), "redirect") || strings.Contains(err.Error(), "SECRET") || len(sent) != 2 {
			t.Errorf("to %q: %v, sent %v", to, err, sent)
		}
	}
}

// A read follows a redirect on the same switch only, and tells no page where it came
// from: the GS110EMX's session token is in that URL.
func TestReadIsRedirectedOnTheSwitchOnly(t *testing.T) {
	const token = "SECRET"
	for _, c := range []struct {
		to string
		ok bool
	}{
		{"/next", true},
		{"https://switch.invalid/next", true}, // HTTPS cannot be asked for on this model
		{"https://other.invalid/next", false},
		{"http://other.invalid/next", false},
		{"http://switch.invalid:81/next", false},
		{"/loop", false},
		{"http://switch.invalid/%zz?Gambit=" + token, false},
	} {
		var after []string
		client := webui.NewHTTPClient("switch.invalid", "password", webui.HTTPSpecs["gs110emx"], webui.WithTransport(roundTripFunc(func(r *http.Request) (*http.Response, error) {
			resp := &http.Response{StatusCode: http.StatusOK, Header: http.Header{}, Request: r}
			body := `<input id="rand" value="1">`
			switch {
			case r.Method == http.MethodPost:
				body = `<input type="hidden" name="Gambit" value="` + token + `">`
			case r.URL.Path == "/x.html", r.URL.Path == "/loop":
				body = "" // or it would pass for the login page
				resp.StatusCode = http.StatusFound
				resp.Header.Set("Location", c.to)
			}
			if r.URL.Path == "/next" || r.URL.Path == "/loop" {
				after = append(after, r.URL.Host)
				body = "<html></html>"
				if from := r.Header.Get("Referer"); strings.Contains(from, token) {
					t.Errorf("to %q: Referer is %q", c.to, from)
				}
			}
			resp.Body = io.NopCloser(strings.NewReader(body))
			return resp, nil
		})))
		_, err := client.GetPage(context.Background(), "/x.html")
		if strings.Contains(c.to, "invalid/next") && !c.ok || strings.Contains(c.to, ":81") {
			if err == nil || !strings.Contains(err.Error(), fmt.Sprintf("a redirect to %q", c.to)) {
				t.Errorf("to %q: %v does not name the address", c.to, err)
			}
		}
		if (err == nil) != c.ok || c.ok != (len(after) == 1) || err != nil && (!errors.Is(err, model.ErrHTTP) || strings.Contains(err.Error(), token)) {
			t.Errorf("to %q: %v, then asked %v", c.to, err, after)
		}
	}
}

// net/http itself refuses an address that it cannot parse, and quotes it.
func TestPostRedirectedToAnUnreadableAddress(t *testing.T) {
	posts := 0
	c := webui.NewHTTPClient("switch.invalid", "password", webui.HTTPSpecs["gsm7252ps"], webui.WithTransport(roundTripFunc(func(r *http.Request) (*http.Response, error) {
		resp := &http.Response{StatusCode: http.StatusOK, Header: http.Header{}, Body: http.NoBody, Request: r}
		if r.URL.Path == "/x.html" {
			posts++
			resp.StatusCode = http.StatusFound
			resp.Header.Set("Location", "http://h/%zz?t=SECRET")
		} else if r.Method == http.MethodPost {
			resp.Header.Set("Set-Cookie", "SID=abc; Path=/")
		}
		return resp, nil
	})))
	_, err := c.PostForm(context.Background(), "/x.html", nil)
	if !errors.Is(err, model.ErrHTTP) || posts != 1 || strings.Contains(err.Error(), "SECRET") || !strings.Contains(err.Error(), "it is not known whether the request was applied") {
		t.Errorf("%v after %d posts", err, posts)
	}
}

// A switch reached by another name or a forwarded port may redirect a read to the login
// page under its own address. That is not followed, but the session is gone.
func TestReadRedirectedToTheLoginPageElsewhere(t *testing.T) {
	ctx := context.Background()
	for _, key := range []string{"gsm7252ps", "m4300-24x", "m4300-16x"} {
		spec := *webui.HTTPSpecs[key]
		logins, expired := 0, false
		c := webui.NewHTTPClient("switch.invalid", "password", &spec, webui.WithTransport(roundTripFunc(func(r *http.Request) (*http.Response, error) {
			resp := &http.Response{StatusCode: http.StatusOK, Header: http.Header{}, Body: http.NoBody, Request: r}
			switch {
			case r.URL.Hostname() != "switch.invalid":
				t.Errorf("%s: asked %s", key, r.URL)
			case r.Method == http.MethodPost:
				logins++
				expired = false
				resp.Header.Set("Set-Cookie", spec.CookieName+"=abc; Path=/")
			case r.URL.Path == "/x.html" && expired:
				resp.StatusCode = http.StatusFound
				resp.Header.Set("Location", "http://192.0.2.7"+spec.LoginPath+"?t=SECRET")
			}
			return resp, nil
		})))
		if _, err := c.GetPage(ctx, "/x.html"); err != nil {
			t.Fatal(err)
		}
		expired = true
		_, err := c.GetPage(ctx, "/x.html")
		if !errors.Is(err, model.ErrHTTPAuth) || !strings.Contains(err.Error(), "192.0.2.7") || strings.Contains(err.Error(), "SECRET") {
			t.Errorf("%s: %v", key, err)
		}
		if _, err := c.GetPage(ctx, "/x.html"); err != nil || logins != 2 {
			t.Errorf("%s: then %v after %d logins, want a second login", key, err, logins)
		}
	}
}

// The M4300s refuse a request without their own Referer, so a redirected read keeps it.
func TestRedirectedReadKeepsTheModelsReferer(t *testing.T) {
	spec := webui.HTTPSpecs["m4300-24x"]
	if !spec.NeedsReferer {
		t.Fatal("the m4300-24x needs no Referer")
	}
	var direct, redirected string
	c := webui.NewHTTPClient("switch.invalid", "password", spec, webui.WithTransport(roundTripFunc(func(r *http.Request) (*http.Response, error) {
		resp := &http.Response{StatusCode: http.StatusOK, Header: http.Header{}, Body: http.NoBody, Request: r}
		switch {
		case r.Method == http.MethodPost:
			resp.Header.Set("Set-Cookie", spec.CookieName+"=abc; Path=/")
		case r.URL.Path == "/x.html":
			direct = r.Header.Get("Referer")
			resp.StatusCode = http.StatusFound
			resp.Header.Set("Location", "/next")
		case r.URL.Path == "/next":
			redirected = r.Header.Get("Referer")
		}
		return resp, nil
	})))
	if _, err := c.GetPage(context.Background(), "/x.html"); err != nil || direct == "" || redirected != direct {
		t.Errorf("%v: Referer %q, then %q", err, direct, redirected)
	}
}

// Only a redirect to the login page ends the session. After three logins in a row that
// lasted for no request, the error of the third says that the client has stopped.
func TestReadRedirectedElsewhereAndTheSession(t *testing.T) {
	ctx := context.Background()
	for _, tc := range []struct {
		to     string
		logins int // after three reads
	}{
		{"http://192.0.2.7/other.html", 1},
		{"http://192.0.2.7" + webui.HTTPSpecs["m4300-24x"].LoginPath, 3},
	} {
		logins := 0
		c := webui.NewHTTPClient("switch.invalid", "password", webui.HTTPSpecs["m4300-24x"], webui.WithTransport(roundTripFunc(func(r *http.Request) (*http.Response, error) {
			resp := &http.Response{StatusCode: http.StatusOK, Header: http.Header{}, Body: http.NoBody, Request: r}
			switch {
			case r.Method == http.MethodPost:
				logins++
				resp.Header.Set("Set-Cookie", "SID=abc; Path=/")
			case r.URL.Path == "/x.html":
				resp.StatusCode = http.StatusFound
				resp.Header.Set("Location", tc.to)
			}
			return resp, nil
		})))
		var err error
		for range 3 {
			if _, err = c.GetPage(ctx, "/x.html"); err == nil {
				t.Fatalf("to %q: no error", tc.to)
			}
		}
		stopped := strings.Contains(err.Error(), "stopped logging in")
		if logins != tc.logins || stopped != (tc.logins == 3) || errors.Is(err, model.ErrHTTPAuth) != stopped {
			t.Errorf("to %q: %d logins, want %d, and %v", tc.to, logins, tc.logins, err)
		}
	}
}

// A logout that leads to the login page under another address has worked.
func TestLogoutRedirectedToTheLoginPageElsewhere(t *testing.T) {
	for to, ok := range map[string]bool{"http://192.0.2.7/login.cgi": true, "http://192.0.2.7/other.html": false} {
		logouts := 0
		c := webui.NewHTTPClient("switch.invalid", "password", webui.HTTPSpecs["gs305ep"], webui.WithTransport(roundTripFunc(func(r *http.Request) (*http.Response, error) {
			resp := &http.Response{StatusCode: http.StatusOK, Header: http.Header{}, Request: r, Body: io.NopCloser(strings.NewReader(`<input id="rand" value="1">`))}
			switch r.URL.Path {
			case webui.HTTPSpecs["gs305ep"].LogoutPath:
				logouts++
				resp.StatusCode = http.StatusFound
				resp.Header.Set("Location", to)
			default:
				resp.Header.Set("Set-Cookie", "SID=abc; Path=/")
			}
			return resp, nil
		})))
		if err := c.Login(context.Background()); err != nil {
			t.Fatal(err)
		}
		if err := c.Close(); (err == nil) != ok || logouts != 1 {
			t.Errorf("to %q: %v after %d logouts", to, err, logouts)
		}
	}
}

// A write whose connection breaks may have been made. One that never had a connection
// was not. Each is said once, whichever write it is.
func TestWriteWhoseConnectionFails(t *testing.T) {
	const unknown, unsent = "it is not known whether", "this request was not sent"
	page := readFixture(t, "py-netgear-plus/gs308ep_vlan.html")
	for _, tc := range []struct {
		op, want, not string
	}{{"read", unknown, unsent}, {"dial", unsent, unknown}} {
		cause := &net.OpError{Op: tc.op, Net: "tcp", Err: syscall.ECONNRESET}
		posts, broken := 0, false
		c := webui.NewHTTPClient("switch.invalid", "password", webui.HTTPSpecs["gs305ep"], webui.WithTransport(roundTripFunc(func(r *http.Request) (*http.Response, error) {
			body := `<input id="rand" value="1">`
			if broken && r.Method == http.MethodPost {
				posts++
				return nil, cause
			}
			if r.URL.Path == "/vlan.cgi" {
				broken = true
				body = page
			}
			return &http.Response{StatusCode: http.StatusOK, Header: http.Header{"Set-Cookie": {"SID=abc; Path=/"}}, Request: r, Body: io.NopCloser(strings.NewReader(body))}, nil
		})))
		err := mustNewWriter(t, c, "gs305ep").SetPVID(context.Background(), 2, 100, false)
		if !errors.Is(err, model.ErrHTTP) || !errors.Is(err, syscall.ECONNRESET) || posts != 1 ||
			strings.Count(err.Error(), tc.want) != 1 || strings.Contains(err.Error(), tc.not) || !strings.Contains(err.Error(), "PVID for port 2") {
			t.Errorf("%s: %v after %d requests", tc.op, err, posts)
		}
		for name, post := range map[string]func() (string, error){
			"form": func() (string, error) { return c.PostForm(context.Background(), "/x.cgi", nil) },
			"file": func() (string, error) {
				return c.PostMultipart(context.Background(), "/x.cgi", nil, webui.MultipartFile{Field: "f", Filename: "f"})
			},
			"xml": func() (string, error) { return c.PostXML(context.Background(), "/x.cgi", "<x/>") },
		} {
			if _, err := post(); err == nil || strings.Count(err.Error(), tc.want) != 1 || strings.Contains(err.Error(), tc.not) {
				t.Errorf("%s, %s: %v", tc.op, name, err)
			}
		}
	}
}

// If the connection breaks in the middle of the answer, the request did arrive.
func TestPostWhoseAnswerIsCutShort(t *testing.T) {
	c := webui.NewHTTPClient("switch.invalid", "password", webui.HTTPSpecs["gsm7252ps"], webui.WithTransport(roundTripFunc(func(r *http.Request) (*http.Response, error) {
		resp := &http.Response{StatusCode: http.StatusOK, Header: http.Header{"Set-Cookie": {"SID=abc; Path=/"}}, Body: http.NoBody, Request: r}
		if r.URL.Path == "/x.html" {
			resp.Body = io.NopCloser(io.MultiReader(strings.NewReader("<html>"), iotest.ErrReader(io.ErrUnexpectedEOF)))
		}
		return resp, nil
	})))
	_, err := c.PostForm(context.Background(), "/x.html", nil)
	if !errors.Is(err, io.ErrUnexpectedEOF) || !strings.Contains(err.Error(), "it is not known whether the request was applied") {
		t.Errorf("err = %v", err)
	}
}

// Whether a read follows a redirect to HTTPS on the same host depends on whether HTTPS can
// be asked for on the model.
func TestReadIsRedirectedToHTTPSOnlyWhereItCannotBeAskedFor(t *testing.T) {
	for key, follows := range map[string]bool{
		"gsm7252ps": false, "gsm7228ps": false, "m4300-24x": false,
		"gs110emx": true, "gs305ep": true, "gs105pe": true,
	} {
		followed := false
		client := webui.NewHTTPClient("switch.invalid", "password", webui.HTTPSpecs[key], webui.WithTransport(roundTripFunc(func(r *http.Request) (*http.Response, error) {
			resp := &http.Response{StatusCode: http.StatusFound, Header: http.Header{"Location": {"https://switch.invalid/next"}}, Request: r, Body: http.NoBody}
			if r.URL.Scheme == "https" {
				followed = true
				resp.StatusCode = http.StatusNotFound
			}
			return resp, nil
		})))
		err := client.Login(context.Background()) // the first GET is redirected already
		if followed != follows || err == nil || !follows && !strings.Contains(err.Error(), "HTTPS, that has to be asked for") {
			t.Errorf("%s: followed %v, want %v: %v", key, followed, follows, err)
		}
	}
}

// The GS728TPP's login follows no redirect, but its reads do.
func TestXMLReadIsRedirectedToHTTPS(t *testing.T) {
	client := webui.NewHTTPClient("switch.invalid", "password", webui.HTTPSpecs["gs728tpp"], webui.WithTransport(roundTripFunc(func(r *http.Request) (*http.Response, error) {
		resp := &http.Response{StatusCode: http.StatusOK, Header: http.Header{}, Request: r}
		body := "<page>"
		switch {
		case strings.Contains(r.URL.RawQuery, "action=login"):
			resp.Header.Set("sessionID", "UserId=192.0.2.9&abc&")
			body = "<statusCode>0</statusCode>"
		case r.URL.Path == "/":
			resp.StatusCode = http.StatusFound
			resp.Header.Set("Location", "/cs5f72b8e1/")
		case r.URL.Scheme == "http":
			resp.StatusCode = http.StatusFound
			resp.Header.Set("Location", "https://switch.invalid/next")
		}
		resp.Body = io.NopCloser(strings.NewReader(body))
		return resp, nil
	})))
	if page, err := client.GetPage(context.Background(), "/x.html"); err != nil || page != "<page>" {
		t.Errorf("%q, %v", page, err)
	}
}

// A redirect to another address may be to the switch's new one, so the error names it. It
// does not call it the switch's login page, whose path may be "/".
func TestPostRedirectedToAnotherAddress(t *testing.T) {
	var to string
	client := func() *webui.HTTPClient {
		return webui.NewHTTPClient("switch.invalid", "password", webui.HTTPSpecs["gs110emx"], webui.WithTransport(roundTripFunc(func(r *http.Request) (*http.Response, error) {
			resp := &http.Response{StatusCode: http.StatusOK, Header: http.Header{}, Request: r}
			body := `<input id="rand" value="1">`
			switch {
			case r.URL.Path == "/x.html":
				resp.StatusCode = http.StatusFound
				resp.Header.Set("Location", to)
			case r.Method == http.MethodPost:
				body = `<input type="hidden" name="Gambit" value="SECRET">`
			}
			resp.Body = io.NopCloser(strings.NewReader(body))
			return resp, nil
		})))
	}
	for location, want := range map[string]string{
		"http://10.1.5.99/?Gambit=SECRET":   `"http://10.1.5.99/", another address`,
		"http://10.1.5.99/s/SECRET/x.html":  `"http://10.1.5.99/s/[hidden]/x.html", another address`,
		"http://10.1.5.99/%53ECRET/x.html":  `"http://10.1.5.99/[hidden]/x.html", another address`,
		"/s/SECRET/x.html":                  `"/s/[hidden]/x.html"`,
		"/SECRET/login.html":                `"/[hidden]/login.html"`,
		"http://10.1.5.99/SECRET/login.asp": `"http://10.1.5.99/[hidden]/login.asp", another address`,
	} {
		to = location
		_, post := client().PostForm(context.Background(), "/x.html", nil)
		_, get := client().GetPage(context.Background(), "/x.html")
		if text := fmt.Sprint(post); !strings.Contains(text, want) || strings.Contains(want, "another") && strings.Contains(text, "login page") {
			t.Errorf("POST to %s: %v", to, post)
		}
		if strings.Contains(want, "another") && !strings.Contains(fmt.Sprint(get), want) {
			t.Errorf("GET to %s: %v", to, get)
		}
		if strings.Contains(fmt.Sprint(post, get), "SECRET") {
			t.Errorf("to %s: %v; %v", to, post, get)
		}
	}
}
