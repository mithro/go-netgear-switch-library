package webui_test

import (
	"context"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/mithro/go-netgear-switch-library/model"
	"github.com/mithro/go-netgear-switch-library/webui"
)

func TestOverHTTPS(t *testing.T) {
	old := map[string]bool{"gsm7252ps": true, "gsm7228ps": true, "m4300-24x": false, "m4300-16x": false}
	for key, spec := range webui.HTTPSpecs {
		before := *spec
		secure, err := spec.OverHTTPS()
		oldTLS, can := old[key]
		if !can {
			if !errors.Is(err, model.ErrUnsupportedCapability) {
				t.Errorf("%s: %v, want ErrUnsupportedCapability", key, err)
			}
			continue
		}
		if err != nil || !secure.Secure || secure.OldTLS != oldTLS || secure.HTTPSOnRequest == before.Secure {
			t.Errorf("%s: %+v, %v", key, secure, err)
		}
		if spec.Secure != before.Secure || spec.OtherCookieName != "" {
			t.Errorf("%s: the description over HTTP was changed", key)
		}
	}
}

func overHTTPS(t *testing.T, key string) *webui.HTTPModelSpec {
	t.Helper()
	spec, err := webui.HTTPSpecs[key].OverHTTPS()
	if err != nil {
		t.Fatal(err)
	}
	return spec
}

// Over HTTPS neither a login nor a read follows a redirect to plain HTTP or to another
// address, and the error does not say to ask for what is used already.
func TestHTTPSIsNotRedirectedAway(t *testing.T) {
	for _, key := range []string{"gsm7252ps", "gsm7228ps", "m4300-24x"} {
		for _, to := range []string{"http://switch.invalid/next", "https://switch.invalid:444/next", "https://other.invalid/next"} {
			for _, atLogin := range []bool{true, false} {
				c := webui.NewHTTPClient("switch.invalid", "password", overHTTPS(t, key), webui.WithTransport(roundTripFunc(func(r *http.Request) (*http.Response, error) {
					if r.URL.Scheme != "https" || r.Host != "switch.invalid" {
						t.Errorf("%s: asked %s", key, r.URL)
					}
					resp := &http.Response{StatusCode: http.StatusOK, Header: http.Header{}, Request: r, Body: http.NoBody}
					if r.Method == http.MethodPost && !atLogin {
						resp.Header.Set("Set-Cookie", "SIDSSL=abc; Path=/")
					} else if r.Method == http.MethodPost || r.URL.Path == "/x.html" {
						resp.StatusCode = http.StatusFound
						resp.Header.Set("Location", to)
					}
					return resp, nil
				})))
				_, err := c.GetPage(context.Background(), "/x.html")
				if !errors.Is(err, model.ErrHTTP) || !strings.Contains(err.Error(), "not followed") || strings.Contains(err.Error(), "asked for;") || strings.Contains(err.Error(), "has to be asked for") {
					t.Errorf("%s to %s, at the login %v: %v", key, to, atLogin, err)
				}
			}
		}
	}
}

// The switch may call its cookie by either name. Both count for a login only if they are
// new, and neither is shown.
func TestBothCookiesOverHTTPS(t *testing.T) {
	for _, name := range []string{"SID", "SIDSSL"} {
		logins := 0
		c := webui.NewHTTPClient("switch.invalid", "password", overHTTPS(t, "gsm7252ps"), webui.WithTransport(roundTripFunc(func(r *http.Request) (*http.Response, error) {
			resp := &http.Response{StatusCode: http.StatusOK, Header: http.Header{}, Request: r, Body: io.NopCloser(strings.NewReader(""))}
			if r.Method == http.MethodPost {
				if logins++; logins == 1 {
					resp.Header.Set("Set-Cookie", name+"=0123456789abcdef; Path=/")
				}
			}
			return resp, nil
		})))
		if err := c.Login(context.Background()); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if got := c.HideSecrets("you sent 0123456789abcdef"); got != "you sent [hidden]" {
			t.Errorf("%s: shown as %q", name, got)
		}
		if err := c.Login(context.Background()); !errors.Is(err, model.ErrHTTPAuth) || logins != 2 {
			t.Errorf("%s: a refused second login: %v after %d logins", name, err, logins)
		}
	}
}

// The error of a login says what gngsw https-certificate can and cannot show.
func TestLoginErrorNamesTheLimitsOfTLS(t *testing.T) {
	for key, want := range map[string]string{"gsm7252ps": "SSL 3", "gsm7228ps": "SSL 3", "m4300-24x": "accepts older versions"} {
		c := webui.NewHTTPClient("switch.invalid", "password", overHTTPS(t, key), webui.WithTransport(roundTripFunc(func(*http.Request) (*http.Response, error) {
			return nil, errors.New("handshake failure")
		})))
		if err := c.Login(context.Background()); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v, want %q", key, err, want)
		}
	}
}
