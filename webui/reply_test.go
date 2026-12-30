package webui_test

import (
	"context"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/mithro/go-netgear-switch-library/webui"
)

// The errors that quote what a switch answered hide the client's own password,
// its session and the hash of the page, in whatever form they come back.
func TestQuotedAnswerHidesSecrets(t *testing.T) {
	const (
		password = `hunter2&<x> y`
		cookie   = `ab^cd]ef-gh_ij.k`
		hash     = "77f1a2b3"
	)
	page := strings.Replace(readFixture(t, gs305epConfig), strings.Repeat("0", 32), hash, 1)
	for name, answer := range map[string]string{
		"password":            "you sent " + password,
		"password in HTML":    "you sent hunter2&amp;&lt;x&gt; y",
		"password in address": "you sent hunter2%26%3Cx%3E+y",
		"cookie":              "session " + cookie,
		"hash":                "check " + hash,
		"hash with spaces":    "check 77f1 a2b3",
		"hash with tags":      "check <b>77f1</b><i>A2B3</i>",
		"another password":    "password=hunter3&x",
		"another session":     `SID = "zz^cd]ef-gh_ij.k"`,
		"long word":           "0123456789abcdef",
	} {
		transport := roundTripFunc(func(r *http.Request) (*http.Response, error) {
			resp := &http.Response{StatusCode: http.StatusOK, Header: http.Header{}, Request: r}
			body := page
			switch {
			case r.URL.Path == "/login.cgi":
				body = `<input id="rand" value="1">`
				if r.Method == http.MethodPost {
					resp.Header.Set("Set-Cookie", "SID="+cookie)
				}
			case r.Method == http.MethodPost:
				body = "<p>Busy, " + answer + "</p>"
			case r.URL.Path != "/PoEPortConfig.cgi":
				body = `<input name="hash" value="` + hash + `">`
			}
			resp.Body = io.NopCloser(strings.NewReader(body))
			return resp, nil
		})
		w := mustNewWriter(t, webui.NewHTTPClient("192.0.2.1", password, webui.HTTPSpecs["gs305ep"], webui.WithTransport(transport)), "gs305ep")
		for op, err := range map[string]error{
			"cycle":  w.CyclePoE(context.Background(), 2, false),
			"reboot": w.Reboot(context.Background(), true),
		} {
			if err == nil || !strings.Contains(err.Error(), `answered "Busy, `) || !strings.Contains(err.Error(), "[hidden]") {
				t.Errorf("%s, %s: err = %v, want the answer with something hidden", name, op, err)
				continue
			}
			for _, secret := range []string{"hunter", "cd]ef", "77f1", "a2b3", "A2B3", "0123"} {
				if strings.Contains(err.Error(), secret) {
					t.Errorf("%s, %s: the error shows %s: %v", name, op, secret, err)
				}
			}
		}
	}
}
