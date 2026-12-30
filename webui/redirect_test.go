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

// A login is not sent twice either. Its cookie counts, whatever the status.
func TestLoginIsNeverRedirected(t *testing.T) {
	for _, cookie := range []string{"", "SID=abc; Path=/"} {
		sent := 0
		c := webui.NewHTTPClient("switch.invalid", "password", webui.HTTPSpecs["gsm7252ps"], webui.WithTransport(roundTripFunc(func(r *http.Request) (*http.Response, error) {
			resp := &http.Response{StatusCode: http.StatusOK, Header: http.Header{}, Body: http.NoBody, Request: r}
			if r.Method == http.MethodPost {
				sent++
				resp.StatusCode = http.StatusTemporaryRedirect
				resp.Header.Set("Location", r.URL.Path)
				if cookie != "" {
					resp.Header.Set("Set-Cookie", cookie)
				}
			}
			return resp, nil
		})))
		err := c.Login(context.Background())
		if sent != 1 {
			t.Errorf("the login was sent %d times", sent)
		}
		if cookie == "" && (!errors.Is(err, model.ErrHTTPAuth) || !strings.Contains(err.Error(), "HTTP 307")) || cookie != "" && err != nil {
			t.Errorf("cookie %q: %v", cookie, err)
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
