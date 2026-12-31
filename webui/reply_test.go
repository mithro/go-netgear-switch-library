package webui_test

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"runtime"
	"strings"
	"testing"
	"time"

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
		"JSON":                `{"sent": "hunter2\u0026\u003cx\u003e y"}`,
		"encodeURIComponent":  "you sent hunter2%26%3Cx%3E%20y",
		"all as %xx":          "you sent %68%75%6E%74%65%72%32%26%3C%78%3E%20%79",
		"all as \\u":          `you sent \u0068\u0075\u006E\u0074\u0065\u0072\u0032\u0026\u003C\u0078\u003E\u0020\u0079`,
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
			for _, secret := range []string{"hunter", "u0068", "%68", "cd]ef", "77f1", "a2b3", "A2B3", "0123"} {
				if strings.Contains(err.Error(), secret) {
					t.Errorf("%s, %s: the error shows %s: %v", name, op, secret, err)
				}
			}
		}
	}
}

// What the GS110EMX says to its user is quoted whole, but for the password, the
// session, and the hash of the password that the login sends.
// The GS728TPP has its session in the path of every address.
func TestErrorsHideTheSessionInThePath(t *testing.T) {
	const session = "cs5f72b8e1"
	answer := func(status int, header ...string) *http.Response {
		h := http.Header{}
		for i := 0; i < len(header); i += 2 {
			h.Set(header[i], header[i+1])
		}
		return &http.Response{StatusCode: status, Header: h, Body: io.NopCloser(strings.NewReader("<statusCode>0</statusCode>"))}
	}
	for name, test := range map[string]struct {
		first, login, wcd func() (*http.Response, error)
		want              string
	}{
		"redirect": {wcd: func() (*http.Response, error) {
			return answer(http.StatusFound, "Location", "/"+session+"/x"), nil
		}, want: "[hidden]/x"},
		"redirect elsewhere": {wcd: func() (*http.Response, error) {
			return answer(http.StatusFound, "Location", "http://192.0.2.2/"+session+"/x"), nil
		}, want: "192.0.2.2/[hidden]/x"},
		"unreadable redirect": {wcd: func() (*http.Response, error) {
			return answer(http.StatusFound, "Location", "http://[/"+session), nil
		}, want: "cannot be read"},
		"no connection": {wcd: func() (*http.Response, error) { return nil, errors.New("broken") }, want: "broken"},
		"no slash after the session": {first: func() (*http.Response, error) {
			return answer(http.StatusFound, "Location", "/"+session), nil
		}, want: `Location="/x"`},
		"no address": {first: func() (*http.Response, error) { return answer(http.StatusOK), nil }, want: `Location=""`},
		"redirect at login": {login: func() (*http.Response, error) {
			return answer(http.StatusFound, "Location", "/"+session+"/x"), nil
		}, want: "[hidden]/x"},
	} {
		t.Run(name, func(t *testing.T) {
			c := webui.NewHTTPClient("192.0.2.1", "p", webui.HTTPSpecs["gs728tpp"], webui.WithTransport(roundTripFunc(
				func(r *http.Request) (*http.Response, error) {
					resp, err := answer(http.StatusFound, "Location", "/"+session+"/"), error(nil)
					switch {
					case !strings.Contains(r.URL.Path, session) && test.first != nil:
						resp, err = test.first()
					case strings.HasSuffix(r.URL.Path, "/wcd"):
						resp, err = test.wcd()
					case strings.HasSuffix(r.URL.Path, "/System.xml") && test.login != nil:
						resp, err = test.login()
					case strings.HasSuffix(r.URL.Path, "/System.xml"):
						resp = answer(http.StatusOK, "sessionID", "sid-999")
					}
					if resp != nil {
						resp.Request = r
					}
					return resp, err
				})))
			_, err := c.PostXML(t.Context(), "wcd", "<x/>")
			if err == nil || strings.Contains(err.Error(), session) || !strings.Contains(err.Error(), test.want) {
				t.Errorf("PostXML = %v, want %q and not the session", err, test.want)
			}
			if name == "redirect elsewhere" {
				if _, err := c.GetPage(t.Context(), "wcd"); err == nil || strings.Contains(err.Error(), session) || !strings.Contains(err.Error(), test.want) {
					t.Errorf("GetPage = %v, want %q and not the session", err, test.want)
				}
			}
		})
	}
}

func TestRefusalsHideSecretsOnly(t *testing.T) {
	const password, session = "hunter2<#>", "abcd1234"
	said := "Wrong password: 2 tries left, 0123456789abcdef0 (hunter2<#> " + session + ")"
	refusal := `<input name="errMsg" id="errMsg" value="` + said + `">`
	client := func(login func(sent string) string) *webui.HTTPClient {
		return webui.NewHTTPClient("192.0.2.1", password, webui.HTTPSpecs["gs110emx"], webui.WithTransport(roundTripFunc(
			func(r *http.Request) (*http.Response, error) {
				body := `<input id="rand" value="1">`
				if r.Method == http.MethodPost {
					sent, err := io.ReadAll(r.Body)
					if err != nil {
						return nil, err
					}
					body = refusal
					if r.URL.Path == webui.HTTPSpecs["gs110emx"].LoginPostPath {
						body = login(string(sent))
					}
				}
				return &http.Response{StatusCode: http.StatusOK, Header: http.Header{}, Body: io.NopCloser(strings.NewReader(body)), Request: r}, nil
			})))
	}
	loggedIn := client(func(string) string { return `<input name="Gambit" value="` + session + `">` })
	if _, err := loggedIn.PostForm(context.Background(), "/x.html", map[string]string{}); err != nil {
		t.Fatal(err)
	}
	if got, want := loggedIn.HideSecrets(said), "Wrong password: 2 tries left, 0123456789abcdef0 ([hidden] [hidden])"; got != want {
		t.Errorf("HideSecrets = %q, want %q", got, want)
	}

	// The refused login repeats what it was sent.
	var hash string
	refused := client(func(sent string) string {
		form, _ := url.ParseQuery(sent)
		hash = form.Get(webui.HTTPSpecs["gs110emx"].PasswordField)
		return `<p id="login_err_msg">Wrong password: 2 tries left (` + hash + ` hunter2&lt;#&gt;)</p>`
	})
	_, err := refused.GetPage(context.Background(), "/x.html")
	if err == nil || hash == "" || !strings.Contains(err.Error(), `"Wrong password: 2 tries left ([hidden] [hidden])"`) {
		t.Errorf("login: err = %v after sending %q", err, hash)
	}
}

func quoted(password, answer string) string {
	client := webui.NewHTTPClient("192.0.2.1", password, webui.HTTPSpecs["gs305ep"])
	return webui.QuoteReply(client, answer, map[string]string{"hash": "77f1a2b3"})
}

func TestQuotedAnswerHidesEverySpelling(t *testing.T) {
	for _, tc := range []struct{ password, answer, want string }{
		{`a"b\c&d`, `{"x": "a\"b\\c&d"}`, `{"x": "[hidden]"}`},
		{`a"b\c&d`, `{"x": "a\"b\\c\u0026d"}`, `{"x": "[hidden]"}`},
		{`a"b\c&d`, `x='a\x22b\x5cc\x26d'`, `x='[hidden]'`},
		{`a"b\c&d`, `<i title='q'>a&quot;b&#92;c&amp;d</i>`, `[hidden]`},
		{`it's(1)!*~`, `x=it's(1)!*~&y`, `x=[hidden]&y`}, // as encodeURIComponent leaves it
		{`it's(1)!*~`, `x=it%27s%281%29%21%2A%7E&y`, `x=[hidden]&y`},
		{"pass wörd😀", `x=pass%20w%C3%B6rd%F0%9F%98%80&y`, `x=[hidden]&y`},
		{"pass wörd😀", `"pass w\u00f6rd\ud83d\ude00"`, `"[hidden]"`},
		{"77f1", "check 77f1a2b3 and 77f1", "check [hidden] and [hidden]"}, // one secret in another
		{"x", `Busy <input title="q`, "Busy"},                              // a tag that the cut divided
		{"hidden", "a hidden word", "a [hidden] word"},
		{"i", "it is", "[hidden]t [hidden]s"},
		{"d", "add", "a[hidden]"},
	} {
		if got, want := quoted(tc.password, tc.answer), fmt.Sprintf("%q", tc.want); got != want {
			t.Errorf("password %s in %s: got %s, want %s", tc.password, tc.answer, got, want)
		}
	}
}

// Whatever the password is, and however long the answer, little memory is used: 2 MB
// at most when this was written, and about 100 MB with the race detector. The time
// limit only finds a search that does not end; a busy machine takes seconds.
func TestQuotedAnswerStaysSmall(t *testing.T) {
	for _, password := range []string{"d", "i", "e", "hidden", "[", "[hidden]", "x"} {
		for _, answer := range []string{strings.Repeat("d", 2<<20), strings.Repeat("a hidden word, ", 2<<16), strings.Repeat("<i>x</i>", 2<<17)} {
			var before, after runtime.MemStats
			runtime.ReadMemStats(&before)
			start := time.Now()
			got := quoted(password, answer)
			took := time.Since(start)
			runtime.ReadMemStats(&after)
			if used := after.TotalAlloc - before.TotalAlloc; len(got) > 1000 || used > 256<<20 || took > 2*time.Minute {
				t.Errorf("password %s: %d bytes, using %d bytes of memory in %v", password, len(got), used, took)
			}
		}
	}
}

// An answer is cut before it is searched. A secret that the cut divides must not show.
func TestQuotedAnswerIsNotCutInASecret(t *testing.T) {
	const password = "correcthorse"
	for before := webui.MaxQuoted - 40; before < webui.MaxQuoted+5; before += 3 {
		for _, form := range []string{password, `c<b>orrecth</b>orse`, `\u0063\u006f\u0072recthorse`} {
			answer := "<p title='" + strings.Repeat(" ", before) + "'>" + form
			got := quoted(password, answer+strings.Repeat(".", 100))
			if strings.Contains(got, "corr") || strings.Contains(got, "orrec") || strings.Contains(got, "u0063") {
				t.Fatalf("%d bytes before %s: %s", before, form, got)
			}
		}
	}
	if got := quoted("x", "<p title='"+strings.Repeat(" ", webui.MaxQuoted)+"'>word"); strings.Contains(got, "word") {
		t.Errorf("more than the start was looked at: %s", got)
	}
	if got := quoted("x", strings.Repeat("word ", 1<<20)); !strings.HasPrefix(got, `"word word`) || !strings.HasSuffix(got, "(shortened)") {
		t.Errorf("a long text gives %s", got)
	}
}
