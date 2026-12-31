package webui_test

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/mithro/go-netgear-switch-library/model"
	"github.com/mithro/go-netgear-switch-library/virtual"
	"github.com/mithro/go-netgear-switch-library/webui"
)

// losingSession passes requests on to a switch, whose session ends just before
// request number end, not counting logins. Until the next login each request is
// then answered with page, and does not reach the switch.
type losingSession struct {
	page     string
	end      int
	lost     bool
	requests int
	logins   int
	posts    int // that a client sent, besides logins
}

func (l *losingSession) RoundTrip(r *http.Request) (*http.Response, error) {
	if r.URL.Path == "/login.cgi" {
		if r.Method == http.MethodPost {
			l.logins++
			l.lost = false
		}
		return http.DefaultTransport.RoundTrip(r)
	}
	if r.Method == http.MethodPost {
		l.posts++
	}
	if l.requests++; l.requests == l.end {
		l.lost = true
	}
	if !l.lost {
		return http.DefaultTransport.RoundTrip(r)
	}
	return &http.Response{
		StatusCode: http.StatusOK, Header: http.Header{"Content-Type": {"text/html"}},
		Body: io.NopCloser(strings.NewReader(l.page)), Request: r,
	}, nil
}

// Whichever request finds the session ended, the call fails and says so, a change
// is sent at most once, and the next call logs in again.
func TestSessionLostAtEachRequest(t *testing.T) {
	ctx := context.Background()
	type call func(*webui.Reader, *webui.Writer) error
	ops := map[string]call{
		"GetPoE":   func(r *webui.Reader, _ *webui.Writer) error { _, err := r.GetPoE(ctx); return err },
		"GetPVIDs": func(r *webui.Reader, _ *webui.Writer) error { _, err := r.GetPVIDs(ctx); return err },
		"SetPoE":   func(_ *webui.Reader, w *webui.Writer) error { return w.SetPoE(ctx, 2, false, false) },
		"SetPoEConfig": func(_ *webui.Reader, w *webui.Writer) error {
			return w.SetPoEConfig(ctx, 2, model.PoEConfig{Priority: model.Ptr(model.PoEPriorityHigh)}, false)
		},
		"CyclePoE":      func(_ *webui.Reader, w *webui.Writer) error { return w.CyclePoE(ctx, 2, false) },
		"ClearPoEFault": func(_ *webui.Reader, w *webui.Writer) error { return w.ClearPoEFault(ctx, 2, false) },
		"SetPVID":       func(_ *webui.Reader, w *webui.Writer) error { return w.SetPVID(ctx, 2, 1, false) },
		"Reboot":        func(_ *webui.Reader, w *webui.Writer) error { return w.Reboot(ctx, true) },
	}
	page := readFixture(t, "py-netgear-plus/gs308ep_unauthenticated.html")
	for name, op := range ops {
		reached := false
		for end := 1; !reached; end++ {
			t.Run(fmt.Sprintf("%s/%d", name, end), func(t *testing.T) {
				vsw, err := virtual.NewVirtualSwitch("gs305ep")
				if err != nil {
					t.Fatal(err)
				}
				_, addr := startFace(t, "gs305ep", vsw.State)
				proxy := &losingSession{page: page, end: end}
				client := webui.NewHTTPClient(addr, "password", webui.HTTPSpecs["gs305ep"], webui.WithTransport(proxy))
				r, w := mustNewReader(t, client, "gs305ep"), mustNewWriter(t, client, "gs305ep")

				err = op(r, w)
				if proxy.requests < end { // every request of op has had its turn
					reached = true
					return
				}
				if !errors.Is(err, model.ErrHTTPAuth) {
					t.Errorf("err = %v, want ErrHTTPAuth", err)
				}
				if proxy.posts > 1 {
					t.Errorf("%d changes were sent, want at most one", proxy.posts)
				}
				sent := err != nil && (strings.Contains(err.Error(), "was sent") || strings.Contains(err.Error(), "could not be read back"))
				if sent != (proxy.posts == 1) {
					t.Errorf("err = %v after %d changes", err, proxy.posts)
				}
				if proxy.logins != 1 {
					t.Errorf("%d logins before the next call, want 1", proxy.logins)
				}
				if _, err := r.GetPoE(ctx); err != nil || proxy.logins != 2 {
					t.Errorf("the next call: %v after %d logins, want none and 2", err, proxy.logins)
				}
			})
			if end > 20 {
				t.Fatalf("%s makes more than 20 requests", name)
			}
		}
	}
}

// Whatever a read reports as a lost session is one that the client gives up, on
// every model: the next call logs in again.
func TestReadThatReportsALostSessionEndsIt(t *testing.T) {
	ctx := context.Background()
	captured := readFixture(t, "py-netgear-plus/gs308ep_unauthenticated.html")
	pages := map[string]string{
		"captured":      captured,
		"single quotes": strings.ReplaceAll(captured, `"`, "'"),
		"words only":    "<html>Please Redirect To Login page</html>",
		"bounce":        `<html><body onLoad="RedirectToLoginPage()"></body></html>`,
	}
	for key, spec := range webui.HTTPSpecs {
		for name, page := range pages {
			vsw, err := virtual.NewVirtualSwitch(key)
			if err != nil {
				t.Fatal(err)
			}
			_, addr := startFace(t, key, vsw.State)
			lost, logins := false, 0
			client := webui.NewHTTPClient(addr, "password", spec, webui.WithTransport(roundTripFunc(func(r *http.Request) (*http.Response, error) {
				if r.URL.Path == spec.LoginPath || r.URL.Path == spec.LoginPostPath || r.URL.Query().Get("action") == "login" {
					lost = false
					logins++
				}
				if !lost {
					r = r.Clone(ctx)
					r.URL.Scheme = "http" // the m4300-16x has HTTPS, and its fake here has not
					return http.DefaultTransport.RoundTrip(r)
				}
				return &http.Response{StatusCode: http.StatusOK, Header: http.Header{}, Body: io.NopCloser(strings.NewReader(page)), Request: r}, nil
			})))
			path := spec.DashboardPath
			if _, err := client.GetPage(ctx, path); err != nil {
				t.Errorf("%s: %v", key, err)
				continue
			}
			lost = true
			before := logins
			if _, err := client.GetPage(ctx, path); !errors.Is(err, model.ErrHTTPAuth) || logins != before {
				t.Errorf("%s, %s: err = %v after %d requests to log in, want ErrHTTPAuth and none", key, name, err, logins-before)
			}
			if _, err := client.GetPage(ctx, path); err != nil {
				t.Errorf("%s, %s: the next call: %v", key, name, err)
			}
		}
	}
}
