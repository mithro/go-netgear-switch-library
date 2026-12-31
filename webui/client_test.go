package webui_test

// Real-loopback tests for webui.HTTPClient (client.go), mirroring the
// Python reference's tests/transport/test_http*.py: httptest.Server fakes
// emulate each of the 5 login schemes' actual wire handshake -- real TCP
// over the loopback interface, not an injected fake -- so Login/GetPage/
// PostForm/PostMultipart/PostXML are exercised end to end without a real
// switch. The GET-retry/POST-never-retry tests use webui.WithTransport as
// a lower-level unit-test seam (dossier D-HTTP-P §6.1's "transport=" test
// seam, mirroring httpx.MockTransport) since a dropped-mid-request
// connection is otherwise hard to trigger deterministically over a real
// socket.

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"mime"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"net/http/httptrace"
	"net/url"
	"reflect"
	"strings"
	"sync"
	"testing"

	"github.com/mithro/go-netgear-switch-library/model"
	"github.com/mithro/go-netgear-switch-library/webui"
)

// trimScheme strips "http://"/"https://" off a httptest.Server URL, giving
// the scheme-less "ip:port" host string webui.NewHTTPClient expects.
func trimScheme(rawURL string) string {
	return strings.TrimPrefix(strings.TrimPrefix(rawURL, "https://"), "http://")
}

// gs305epLoginHandler fakes the MERGE_HASH_CGI login.cgi handshake shared
// by gs305ep/gs105pe: GET returns the rand nonce, POST checks
// MergeHashMD5(password, rand) and sets cookieName=cookieValue on success
// (silently on failure -- callers construct a dedicated failure handler
// when they need to assert the no-cookie path).
func gs305epLoginHandler(password, rand, cookieName, cookieValue string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodGet:
			_, _ = fmt.Fprintf(w, `<input id="rand" value="%s">`, rand)
		case http.MethodPost:
			if err := r.ParseForm(); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			if r.FormValue("password") != webui.MergeHashMD5(password, rand) {
				_, _ = fmt.Fprint(w, "bad login")
				return
			}
			http.SetCookie(w, &http.Cookie{Name: cookieName, Value: cookieValue, Path: "/"})
			_, _ = fmt.Fprint(w, "OK")
		default:
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		}
	}
}

// ---------------------------------------------------------------------
// MERGE_HASH_CGI (gs305ep/gs105pe): GET login.cgi -> scrape rand -> POST
// MergeHashMD5(password, rand) -> SID cookie -> every later request rides
// the cookie jar.
// ---------------------------------------------------------------------

func TestMergeHashCGILoginAndGetPage(t *testing.T) {
	const password, rand = "secret", "abc123def"
	mux := http.NewServeMux()
	mux.HandleFunc("/login.cgi", gs305epLoginHandler(password, rand, "SID", "sesh1"))
	mux.HandleFunc("/dashboard.cgi", func(w http.ResponseWriter, r *http.Request) {
		if ck, err := r.Cookie("SID"); err != nil || ck.Value != "sesh1" {
			http.Error(w, "no session", http.StatusForbidden)
			return
		}
		_, _ = fmt.Fprint(w, "DASHBOARD-OK")
	})
	server := httptest.NewServer(mux)
	defer server.Close()

	client := webui.NewHTTPClient(trimScheme(server.URL), password, webui.HTTPSpecs["gs305ep"])
	text, err := client.GetPage(context.Background(), "/dashboard.cgi")
	if err != nil {
		t.Fatalf("GetPage() = %v, want nil", err)
	}
	if text != "DASHBOARD-OK" {
		t.Errorf("GetPage() = %q, want %q", text, "DASHBOARD-OK")
	}
}

func TestMergeHashCGILoginNoCookieIsAuthError(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/login.cgi", func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			_, _ = fmt.Fprint(w, `<input id="rand" value="abc">`)
			return
		}
		_, _ = fmt.Fprint(w, "wrong password") // 200 OK, no Set-Cookie
	})
	server := httptest.NewServer(mux)
	defer server.Close()

	client := webui.NewHTTPClient(trimScheme(server.URL), "wrong", webui.HTTPSpecs["gs305ep"])
	err := client.Login(context.Background())
	if err == nil {
		t.Fatal("Login() = nil, want an error (no SID cookie set)")
	}
	if !errors.Is(err, model.ErrHTTPAuth) {
		t.Errorf("error = %v, want wrapping model.ErrHTTPAuth", err)
	}
}

func TestMergeHashCGILoginMissingRandIsUnexpectedPage(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/login.cgi", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = fmt.Fprint(w, "<html>no rand field on this page</html>")
	})
	server := httptest.NewServer(mux)
	defer server.Close()

	client := webui.NewHTTPClient(trimScheme(server.URL), "secret", webui.HTTPSpecs["gs305ep"])
	err := client.Login(context.Background())
	if err == nil {
		t.Fatal("Login() = nil, want an error (no rand nonce)")
	}
	if !errors.Is(err, model.ErrHTTPUnexpectedPage) {
		t.Errorf("error = %v, want wrapping model.ErrHTTPUnexpectedPage", err)
	}
}

// ---------------------------------------------------------------------
// GAMBIT (gs110emx): GET / for rand -> POST /redirect.html
// MergeHashMD5(password, rand) -> a Gambit TOKEN in the body (no cookie) ->
// every later GET carries ?Gambit=tok, every POST carries a Gambit field.
// ---------------------------------------------------------------------

func TestGambitLoginTokenThreadedOnGetAndPost(t *testing.T) {
	const password, rand, token = "secret", "xyz789", "tok-42"
	var gotGetQuery, gotPostForm url.Values
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = fmt.Fprintf(w, `<input id="rand" value="%s">`, rand)
	})
	mux.HandleFunc("/redirect.html", func(w http.ResponseWriter, r *http.Request) {
		if err := r.ParseForm(); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		if r.FormValue("LoginPassword") != webui.MergeHashMD5(password, rand) {
			_, _ = fmt.Fprint(w, `<input type="hidden" name="Gambit" value="">`)
			return
		}
		_, _ = fmt.Fprintf(w, `<input type="hidden" name="Gambit" value="%s">`, token)
	})
	mux.HandleFunc("/iss/specific/port_settings.html", func(w http.ResponseWriter, r *http.Request) {
		gotGetQuery = r.URL.Query()
		_, _ = fmt.Fprint(w, "PORTS-OK")
	})
	mux.HandleFunc("/iss/specific/vlan_pvidsetting.html", func(w http.ResponseWriter, r *http.Request) {
		if err := r.ParseForm(); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		gotPostForm = r.Form
		_, _ = fmt.Fprint(w, "WRITE-OK")
	})
	server := httptest.NewServer(mux)
	defer server.Close()

	client := webui.NewHTTPClient(trimScheme(server.URL), password, webui.HTTPSpecs["gs110emx"])
	ctx := context.Background()

	text, err := client.GetPage(ctx, "/iss/specific/port_settings.html")
	if err != nil {
		t.Fatalf("GetPage() = %v, want nil", err)
	}
	if text != "PORTS-OK" {
		t.Errorf("GetPage() = %q, want %q", text, "PORTS-OK")
	}
	if got := gotGetQuery.Get("Gambit"); got != token {
		t.Errorf("GET ?Gambit= %q, want %q", got, token)
	}

	if _, err := client.PostForm(ctx, "/iss/specific/vlan_pvidsetting.html", map[string]string{"PVID": "5"}); err != nil {
		t.Fatalf("PostForm() = %v, want nil", err)
	}
	if got := gotPostForm.Get("Gambit"); got != token {
		t.Errorf("POST Gambit field = %q, want %q", got, token)
	}
	if got := gotPostForm.Get("PVID"); got != "5" {
		t.Errorf("POST PVID field = %q, want %q", got, "5")
	}
}

func TestGambitLoginRejectedIsAuthError(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = fmt.Fprint(w, `<input id="rand" value="xyz">`)
	})
	mux.HandleFunc("/redirect.html", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = fmt.Fprint(w, `<input type="hidden" name="Gambit" value="">`) // rejected: empty token
	})
	server := httptest.NewServer(mux)
	defer server.Close()

	client := webui.NewHTTPClient(trimScheme(server.URL), "wrong", webui.HTTPSpecs["gs110emx"])
	err := client.Login(context.Background())
	if err == nil {
		t.Fatal("Login() = nil, want an error (empty Gambit token)")
	}
	if !errors.Is(err, model.ErrHTTPAuth) {
		t.Errorf("error = %v, want wrapping model.ErrHTTPAuth", err)
	}
}

// ---------------------------------------------------------------------
// CHEETAH_FORM (gsm7228ps/gsm7252ps): POST cheetah_login.html directly
// (password-only, or +username when the spec names a username_field) ->
// SID cookie. Both real specs in the registry set UsernameField="uname"
// (pinned by TestGSM7228PSSpec/TestGSM7252PSSpec in endpoints_test.go --
// this is the actual grounded HTTPModelSpec data this client.go must
// consume, not the dossier's own summary prose, which says gsm7228ps is
// password-only; the registry wins), so both are exercised here with a
// username. The password-only branch of loginBody (UsernameField=="") has
// no real spec today, so TestCheetahFormLoginPasswordOnlyBranch exercises
// it directly against a synthetic copy of a real spec.
// ---------------------------------------------------------------------

func TestCheetahFormLoginGsm7228ps(t *testing.T) {
	const password = "secret"
	mux := http.NewServeMux()
	mux.HandleFunc("/base/cheetah_login.html", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			_, _ = fmt.Fprint(w, "<html></html>")
			return
		}
		if err := r.ParseForm(); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		if r.FormValue("uname") != "admin" || r.FormValue("pwd") != password {
			http.Error(w, "bad", http.StatusForbidden)
			return
		}
		http.SetCookie(w, &http.Cookie{Name: "SID", Value: "sesh", Path: "/"})
	})
	mux.HandleFunc("/portsConfiguration.html", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = fmt.Fprint(w, "PORTS-OK")
	})
	server := httptest.NewServer(mux)
	defer server.Close()

	client := webui.NewHTTPClient(trimScheme(server.URL), password, webui.HTTPSpecs["gsm7228ps"])
	text, err := client.GetPage(context.Background(), "/portsConfiguration.html")
	if err != nil {
		t.Fatalf("GetPage() = %v, want nil", err)
	}
	if text != "PORTS-OK" {
		t.Errorf("GetPage() = %q, want %q", text, "PORTS-OK")
	}
}

func TestCheetahFormLoginGsm7252ps(t *testing.T) {
	const password = "secret"
	mux := http.NewServeMux()
	mux.HandleFunc("/base/cheetah_login.html", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			_, _ = fmt.Fprint(w, "<html></html>")
			return
		}
		if err := r.ParseForm(); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		if r.FormValue("uname") != "admin" || r.FormValue("pwd") != password {
			http.Error(w, "bad", http.StatusForbidden)
			return
		}
		http.SetCookie(w, &http.Cookie{Name: "SID", Value: "sesh", Path: "/"})
	})
	mux.HandleFunc("/portsConfiguration.html", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = fmt.Fprint(w, "PORTS-OK")
	})
	server := httptest.NewServer(mux)
	defer server.Close()

	client := webui.NewHTTPClient(trimScheme(server.URL), password, webui.HTTPSpecs["gsm7252ps"])
	text, err := client.GetPage(context.Background(), "/portsConfiguration.html")
	if err != nil {
		t.Fatalf("GetPage() = %v, want nil", err)
	}
	if text != "PORTS-OK" {
		t.Errorf("GetPage() = %q, want %q", text, "PORTS-OK")
	}
}

// TestCheetahFormLoginPasswordOnlyBranch exercises loginBody's
// UsernameField=="" branch directly: no CHEETAH_FORM model in the registry
// exercises it today (both gsm7228ps and gsm7252ps validate a username),
// but the branch is real code (mirrors Python _login_body's `if
// spec.username_field is not None`) and deserves direct coverage. Uses a
// local copy of gsm7228ps's spec with UsernameField cleared.
func TestCheetahFormLoginPasswordOnlyBranch(t *testing.T) {
	const password = "secret"
	spec := *webui.HTTPSpecs["gsm7228ps"]
	spec.UsernameField = ""

	mux := http.NewServeMux()
	mux.HandleFunc("/base/cheetah_login.html", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			_, _ = fmt.Fprint(w, "<html></html>")
			return
		}
		if err := r.ParseForm(); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		if _, hasUname := r.Form["uname"]; hasUname {
			t.Errorf("UsernameField==\"\" POST unexpectedly carried a uname field: %v", r.Form)
		}
		if r.FormValue("pwd") != password {
			http.Error(w, "bad", http.StatusForbidden)
			return
		}
		http.SetCookie(w, &http.Cookie{Name: "SID", Value: "sesh", Path: "/"})
	})
	mux.HandleFunc("/portsConfiguration.html", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = fmt.Fprint(w, "PORTS-OK")
	})
	server := httptest.NewServer(mux)
	defer server.Close()

	client := webui.NewHTTPClient(trimScheme(server.URL), password, &spec)
	text, err := client.GetPage(context.Background(), "/portsConfiguration.html")
	if err != nil {
		t.Fatalf("GetPage() = %v, want nil", err)
	}
	if text != "PORTS-OK" {
		t.Errorf("GetPage() = %q, want %q", text, "PORTS-OK")
	}
}

func TestCheetahFormLoginNoCookieIsAuthError(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/base/cheetah_login.html", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = fmt.Fprint(w, "bad password page") // 200 OK, never sets SID
	})
	server := httptest.NewServer(mux)
	defer server.Close()

	client := webui.NewHTTPClient(trimScheme(server.URL), "wrong", webui.HTTPSpecs["gsm7228ps"])
	err := client.Login(context.Background())
	if err == nil {
		t.Fatal("Login() = nil, want an error (no SID cookie set)")
	}
	if !errors.Is(err, model.ErrHTTPAuth) {
		t.Errorf("error = %v, want wrapping model.ErrHTTPAuth", err)
	}
}

// ---------------------------------------------------------------------
// CHEETAH_V1 (m4300-24x/-16x): GET / (scrape optional CSRFToken) -> POST
// /v1/base/cheetah_login.html uname+pwd(+CSRFToken) -> SID/SIDSSL cookie;
// EVERY request carries Referer (+Origin) or 403.
// ---------------------------------------------------------------------

func TestCheetahV1LoginRefererOriginAndCSRFToken(t *testing.T) {
	const password = "secret"
	var mu sync.Mutex
	var gotReferers, gotOrigins []string
	record := func(r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		gotReferers = append(gotReferers, r.Header.Get("Referer"))
		gotOrigins = append(gotOrigins, r.Header.Get("Origin"))
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		record(r)
		_, _ = fmt.Fprint(w, `<input name="CSRFToken" value="csrf-xyz">`)
	})
	mux.HandleFunc("/v1/base/cheetah_login.html", func(w http.ResponseWriter, r *http.Request) {
		record(r)
		if err := r.ParseForm(); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		if r.FormValue("uname") != "admin" || r.FormValue("pwd") != password || r.FormValue("CSRFToken") != "csrf-xyz" {
			http.Error(w, "bad login", http.StatusForbidden)
			return
		}
		http.SetCookie(w, &http.Cookie{Name: "SID", Value: "sesh", Path: "/"})
	})
	mux.HandleFunc("/v1/portsConfiguration.html", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Referer") == "" {
			http.Error(w, "403 Forbidden", http.StatusForbidden)
			return
		}
		_, _ = fmt.Fprint(w, "PORTS-OK")
	})
	server := httptest.NewServer(mux)
	defer server.Close()
	host := trimScheme(server.URL)

	client := webui.NewHTTPClient(host, password, webui.HTTPSpecs["m4300-24x"])
	text, err := client.GetPage(context.Background(), "/v1/portsConfiguration.html")
	if err != nil {
		t.Fatalf("GetPage() = %v, want nil", err)
	}
	if text != "PORTS-OK" {
		t.Errorf("GetPage() = %q, want %q", text, "PORTS-OK")
	}

	wantReferer := "http://" + host + "/"
	wantOrigin := "http://" + host
	mu.Lock()
	defer mu.Unlock()
	if len(gotReferers) != 2 {
		t.Fatalf("recorded %d requests during login, want 2 (GET / + POST cheetah_login.html)", len(gotReferers))
	}
	for i, got := range gotReferers {
		if got != wantReferer {
			t.Errorf("request %d Referer = %q, want %q", i, got, wantReferer)
		}
	}
	for i, got := range gotOrigins {
		if got != wantOrigin {
			t.Errorf("request %d Origin = %q, want %q", i, got, wantOrigin)
		}
	}
}

func TestCheetahV1SecureSIDSSLCookieAndOptionalCSRFToken(t *testing.T) {
	const password = "secret"
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = fmt.Fprint(w, "<html>older firmware, no CSRFToken field</html>")
	})
	mux.HandleFunc("/v1/base/cheetah_login.html", func(w http.ResponseWriter, r *http.Request) {
		if err := r.ParseForm(); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		if r.FormValue("uname") != "admin" || r.FormValue("pwd") != password {
			http.Error(w, "bad login", http.StatusForbidden)
			return
		}
		if _, ok := r.Form["CSRFToken"]; ok {
			t.Errorf("POST carried a CSRFToken field even though the login page had none: %v", r.Form)
		}
		http.SetCookie(w, &http.Cookie{Name: "SIDSSL", Value: "sesh16x", Path: "/"})
	})
	mux.HandleFunc("/v1/poeInterfaceConfiguration.html", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = fmt.Fprint(w, "POE-OK")
	})
	server := httptest.NewTLSServer(mux)
	defer server.Close()

	// spec.Secure=true (https) + TLS verify off by default (self-signed
	// cert) + CookieName="SIDSSL" (not "SID") -- all from the real
	// m4300-16x spec, unmodified.
	client := webui.NewHTTPClient(trimScheme(server.URL), password, webui.HTTPSpecs["m4300-16x"])
	text, err := client.GetPage(context.Background(), "/v1/poeInterfaceConfiguration.html")
	if err != nil {
		t.Fatalf("GetPage() = %v, want nil", err)
	}
	if text != "POE-OK" {
		t.Errorf("GetPage() = %q, want %q", text, "POE-OK")
	}
}

// ---------------------------------------------------------------------
// XML_API (gs728tpp): GET / (no redirects followed) -> session-path from
// Location -> GET <sess>/System.xml?action=login -> statusCode 0 body +
// sessionID response header -> client sets userStatus/usernme/sessionID
// cookies itself; every later read/write is under /<sess>/.
// ---------------------------------------------------------------------

func TestXMLAPILoginGetPageAndPostXML(t *testing.T) {
	const password, sessionPath = "secret", "cs5f72b8e1"
	var gotContentType, gotBody string

	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Location", "/"+sessionPath+"/")
		w.WriteHeader(http.StatusFound)
	})
	mux.HandleFunc("/"+sessionPath+"/System.xml", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("action") != "login" {
			http.NotFound(w, r)
			return
		}
		if r.URL.Query().Get("user") != "admin" || r.URL.Query().Get("password") != password {
			_, _ = fmt.Fprint(w, "<statusCode>1</statusCode>")
			return
		}
		w.Header().Set("sessionID", "sid-999")
		_, _ = fmt.Fprint(w, "<statusCode>0</statusCode>")
	})
	mux.HandleFunc("/"+sessionPath+"/wcd", func(w http.ResponseWriter, r *http.Request) {
		userStatus, _ := r.Cookie("userStatus")
		usernme, _ := r.Cookie("usernme")
		sessionID, _ := r.Cookie("sessionID")
		if userStatus == nil || userStatus.Value != "ok" ||
			usernme == nil || usernme.Value != "admin" ||
			sessionID == nil || sessionID.Value != "sid-999" {
			http.Error(w, "missing session cookies", http.StatusForbidden)
			return
		}
		switch r.Method {
		case http.MethodGet:
			_, _ = fmt.Fprint(w, "WCD-OK")
		case http.MethodPost:
			gotContentType = r.Header.Get("Content-Type")
			body, err := io.ReadAll(r.Body)
			if err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			gotBody = string(body)
			_, _ = fmt.Fprint(w, "WCD-POST-OK")
		}
	})
	server := httptest.NewServer(mux)
	defer server.Close()

	client := webui.NewHTTPClient(trimScheme(server.URL), password, webui.HTTPSpecs["gs728tpp"])
	ctx := context.Background()

	text, err := client.GetPage(ctx, "wcd")
	if err != nil {
		t.Fatalf("GetPage() = %v, want nil", err)
	}
	if text != "WCD-OK" {
		t.Errorf("GetPage() = %q, want %q", text, "WCD-OK")
	}

	text2, err := client.PostXML(ctx, "wcd", "<SSLCryptoCertificateImportList/>")
	if err != nil {
		t.Fatalf("PostXML() = %v, want nil", err)
	}
	if text2 != "WCD-POST-OK" {
		t.Errorf("PostXML() = %q, want %q", text2, "WCD-POST-OK")
	}
	if gotContentType != "application/xml; charset=utf-8" {
		t.Errorf("Content-Type = %q, want %q", gotContentType, "application/xml; charset=utf-8")
	}
	if gotBody != "<SSLCryptoCertificateImportList/>" {
		t.Errorf("POST body = %q, want the literal XML", gotBody)
	}
}

func TestXMLAPILoginMissingLocationIsAuthError(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = fmt.Fprint(w, "no redirect here")
	})
	server := httptest.NewServer(mux)
	defer server.Close()

	client := webui.NewHTTPClient(trimScheme(server.URL), "secret", webui.HTTPSpecs["gs728tpp"])
	err := client.Login(context.Background())
	if err == nil {
		t.Fatal("Login() = nil, want an error (no session-path redirect)")
	}
	if !errors.Is(err, model.ErrHTTPAuth) {
		t.Errorf("error = %v, want wrapping model.ErrHTTPAuth", err)
	}
}

func TestXMLAPILoginWrongPasswordIsAuthError(t *testing.T) {
	const sessionPath = "cs1"
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Location", "/"+sessionPath+"/")
		w.WriteHeader(http.StatusFound)
	})
	mux.HandleFunc("/"+sessionPath+"/System.xml", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = fmt.Fprint(w, "<statusCode>1</statusCode>")
	})
	server := httptest.NewServer(mux)
	defer server.Close()

	client := webui.NewHTTPClient(trimScheme(server.URL), "wrong", webui.HTTPSpecs["gs728tpp"])
	err := client.Login(context.Background())
	if err == nil {
		t.Fatal("Login() = nil, want an error (statusCode != 0)")
	}
	if !errors.Is(err, model.ErrHTTPAuth) {
		t.Errorf("error = %v, want wrapping model.ErrHTTPAuth", err)
	}
}

func TestXMLAPILoginMissingSessionIDHeaderIsAuthError(t *testing.T) {
	const sessionPath = "cs2"
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Location", "/"+sessionPath+"/")
		w.WriteHeader(http.StatusFound)
	})
	mux.HandleFunc("/"+sessionPath+"/System.xml", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = fmt.Fprint(w, "<statusCode>0</statusCode>") // success body, but no sessionID header
	})
	server := httptest.NewServer(mux)
	defer server.Close()

	client := webui.NewHTTPClient(trimScheme(server.URL), "secret", webui.HTTPSpecs["gs728tpp"])
	err := client.Login(context.Background())
	if err == nil {
		t.Fatal("Login() = nil, want an error (no sessionID header)")
	}
	if !errors.Is(err, model.ErrHTTPAuth) {
		t.Errorf("error = %v, want wrapping model.ErrHTTPAuth", err)
	}
}

// ---------------------------------------------------------------------
// XML_API session-expiry survival (parity commit 64ac7c7): a "wcd" response
// can answer HTTP 200 with statusCode 4 ("Request Is not authenticated")
// mid-session -- GROUNDED on the live GS728TPP capture quoted in client.go's
// xmlAPIUnauthenticatedStatus doc comment. A GET transparently re-logs-in
// and retries ONCE; a POST (a write) never retries and raises a distinct
// model.ErrHTTPAuth naming the write as NOT re-sent.
// ---------------------------------------------------------------------

// xmlAPIExpiringWcdServer builds an XML_API mux (login always succeeds)
// whose "wcd" endpoint answers unauthenticated -- the same statusCode-4
// shape virtual/web_gs728tpp.go's UnauthenticatedResponse renders -- for the
// next armed count of requests it sees (GET or POST), then normal service.
// Returns hooks to arm the expiry count and read how many times System.xml
// (a login) and wcd were each hit.
func xmlAPIExpiringWcdServer(t *testing.T, password, sessionPath string) (server *httptest.Server, arm func(n int), loginCount, wcdCount func() int) {
	t.Helper()
	var mu sync.Mutex
	var remaining, logins, wcds int

	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Location", "/"+sessionPath+"/")
		w.WriteHeader(http.StatusFound)
	})
	mux.HandleFunc("/"+sessionPath+"/System.xml", func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		logins++
		mu.Unlock()
		if r.URL.Query().Get("action") != "login" {
			http.NotFound(w, r)
			return
		}
		if r.URL.Query().Get("user") != "admin" || r.URL.Query().Get("password") != password {
			_, _ = fmt.Fprint(w, "<statusCode>1</statusCode>")
			return
		}
		w.Header().Set("sessionID", "sid-999")
		_, _ = fmt.Fprint(w, "<statusCode>0</statusCode>")
	})
	mux.HandleFunc("/"+sessionPath+"/wcd", func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		wcds++
		expired := remaining > 0
		if expired {
			remaining--
		}
		mu.Unlock()
		if expired {
			_, _ = fmt.Fprint(w, "<?xml version='1.0' encoding='UTF-8'?>\n<ResponseData>\n<ActionStatus>\n"+
				"<version>1.0</version>\n<requestURL>wcd</requestURL>\n"+
				"<statusCode>4</statusCode>\n<deviceStatusCode>0</deviceStatusCode>\n"+
				"<statusString>Request Is not authenticated</statusString>\n"+
				"</ActionStatus>\n</ResponseData>\n")
			return
		}
		switch r.Method {
		case http.MethodGet:
			_, _ = fmt.Fprint(w, "WCD-OK")
		case http.MethodPost:
			_, _ = fmt.Fprint(w, "WCD-POST-OK")
		}
	})
	server = httptest.NewServer(mux)
	t.Cleanup(server.Close)

	arm = func(n int) {
		mu.Lock()
		remaining = n
		mu.Unlock()
	}
	loginCount = func() int { mu.Lock(); defer mu.Unlock(); return logins }
	wcdCount = func() int { mu.Lock(); defer mu.Unlock(); return wcds }
	return server, arm, loginCount, wcdCount
}

func TestGetPageSurvivesOneExpiredSessionByReLoggingIn(t *testing.T) {
	const password, sessionPath = "secret", "cs1"
	server, arm, logins, wcds := xmlAPIExpiringWcdServer(t, password, sessionPath)

	client := webui.NewHTTPClient(trimScheme(server.URL), password, webui.HTTPSpecs["gs728tpp"])
	ctx := context.Background()
	if err := client.Login(ctx); err != nil {
		t.Fatalf("Login() = %v, want nil", err)
	}
	if got := logins(); got != 1 {
		t.Fatalf("logins after initial Login() = %d, want 1", got)
	}

	arm(1) // the NEXT wcd hit (this GET's first attempt) answers expired.
	text, err := client.GetPage(ctx, "wcd")
	if err != nil {
		t.Fatalf("GetPage() = %v, want nil (transparent re-login+retry)", err)
	}
	if text != "WCD-OK" {
		t.Errorf("GetPage() = %q, want %q", text, "WCD-OK")
	}
	if got := logins(); got != 2 {
		t.Errorf("logins after one expired GET = %d, want 2 (one re-login)", got)
	}
	if got := wcds(); got != 2 {
		t.Errorf("wcd hits after one expired GET = %d, want 2 (the expired attempt + the retry)", got)
	}
}

func TestGetPageFailsAfterOneRetryIfStillUnauthenticated(t *testing.T) {
	const password, sessionPath = "secret", "cs2"
	server, arm, _, wcds := xmlAPIExpiringWcdServer(t, password, sessionPath)

	client := webui.NewHTTPClient(trimScheme(server.URL), password, webui.HTTPSpecs["gs728tpp"])
	ctx := context.Background()
	if err := client.Login(ctx); err != nil {
		t.Fatalf("Login() = %v, want nil", err)
	}

	arm(2) // both the initial attempt AND the one retry see the expired body.
	_, err := client.GetPage(ctx, "wcd")
	if err == nil {
		t.Fatal("GetPage() = nil, want an error (still unauthenticated after the one retry)")
	}
	if !errors.Is(err, model.ErrHTTPAuth) {
		t.Errorf("error = %v, want wrapping model.ErrHTTPAuth", err)
	}
	if !strings.Contains(err.Error(), "even after re-authenticating") {
		t.Errorf("error = %q, want it to say the retry also failed", err)
	}
	if got := wcds(); got != 2 {
		t.Errorf("wcd hits = %d, want exactly 2 (initial + one retry, no further looping)", got)
	}
}

func TestPostXMLNeverRetriesOnExpiredSessionAndNamesTheWriteNotResent(t *testing.T) {
	const password, sessionPath = "secret", "cs3"
	server, arm, logins, wcds := xmlAPIExpiringWcdServer(t, password, sessionPath)

	client := webui.NewHTTPClient(trimScheme(server.URL), password, webui.HTTPSpecs["gs728tpp"])
	ctx := context.Background()
	if err := client.Login(ctx); err != nil {
		t.Fatalf("Login() = %v, want nil", err)
	}
	loginsBefore := logins()

	arm(1)
	_, err := client.PostXML(ctx, "wcd", "<DeviceConfiguration/>")
	if err == nil {
		t.Fatal("PostXML() = nil, want an error (expired session)")
	}
	if !errors.Is(err, model.ErrHTTPAuth) {
		t.Errorf("error = %v, want wrapping model.ErrHTTPAuth", err)
	}
	if !strings.Contains(err.Error(), "NOT re-sent") {
		t.Errorf("error = %q, want it to name the write as NOT re-sent", err)
	}
	if got := wcds(); got != 1 {
		t.Errorf("wcd hits = %d, want exactly 1 (a write is NEVER retried)", got)
	}
	if got := logins(); got != loginsBefore {
		t.Errorf("logins = %d, want unchanged at %d (a write does not silently re-login)", got, loginsBefore)
	}
}

// TestReLoginClearsStaleSessionCookiesBeforeReAuthenticating is a regression
// test for loginXMLAPI's stale-cookie deletion (parity commit 64ac7c7's
// Python comment: "logging in again over a DEAD session's cookies sends the
// switch credentials it has already rejected"). This fake 403s a login
// request that still carries any of the three session cookies, so if
// loginXMLAPI regressed to NOT clearing them first, GetPage's re-login
// would fail this 403 and the whole transparent-recovery contract above
// would break.
func TestReLoginClearsStaleSessionCookiesBeforeReAuthenticating(t *testing.T) {
	const password, sessionPath = "secret", "cs4"
	var mu sync.Mutex
	wcdCalls := 0

	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Location", "/"+sessionPath+"/")
		w.WriteHeader(http.StatusFound)
	})
	mux.HandleFunc("/"+sessionPath+"/System.xml", func(w http.ResponseWriter, r *http.Request) {
		for _, stale := range []string{"userStatus", "usernme", "sessionID"} {
			if _, err := r.Cookie(stale); err == nil {
				http.Error(w, "stale "+stale+" cookie present on login", http.StatusForbidden)
				return
			}
		}
		if r.URL.Query().Get("user") != "admin" || r.URL.Query().Get("password") != password {
			_, _ = fmt.Fprint(w, "<statusCode>1</statusCode>")
			return
		}
		w.Header().Set("sessionID", "sid-999")
		_, _ = fmt.Fprint(w, "<statusCode>0</statusCode>")
	})
	mux.HandleFunc("/"+sessionPath+"/wcd", func(w http.ResponseWriter, _ *http.Request) {
		mu.Lock()
		wcdCalls++
		expired := wcdCalls == 1
		mu.Unlock()
		if expired {
			_, _ = fmt.Fprint(w, "<statusCode>4</statusCode>")
			return
		}
		_, _ = fmt.Fprint(w, "WCD-OK")
	})
	server := httptest.NewServer(mux)
	defer server.Close()

	client := webui.NewHTTPClient(trimScheme(server.URL), password, webui.HTTPSpecs["gs728tpp"])
	ctx := context.Background()
	if err := client.Login(ctx); err != nil {
		t.Fatalf("Login() = %v, want nil", err)
	}

	text, err := client.GetPage(ctx, "wcd")
	if err != nil {
		t.Fatalf("GetPage() = %v, want nil -- the re-login must have cleared the stale cookies first", err)
	}
	if text != "WCD-OK" {
		t.Errorf("GetPage() = %q, want %q", text, "WCD-OK")
	}
}

// ---------------------------------------------------------------------
// Shared validateResponse behaviour (dossier §6.7): >=400 -> HttpError;
// mid-session "redirect to login" body -> HttpAuthError, GET only.
// ---------------------------------------------------------------------

func TestGetPageHTTPErrorOnStatus(t *testing.T) {
	const password, rand = "secret", "abc"
	mux := http.NewServeMux()
	mux.HandleFunc("/login.cgi", gs305epLoginHandler(password, rand, "SID", "sesh"))
	mux.HandleFunc("/broken.cgi", func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "boom", http.StatusInternalServerError)
	})
	server := httptest.NewServer(mux)
	defer server.Close()

	client := webui.NewHTTPClient(trimScheme(server.URL), password, webui.HTTPSpecs["gs305ep"])
	_, err := client.GetPage(context.Background(), "/broken.cgi")
	if err == nil {
		t.Fatal("GetPage() = nil, want an error (HTTP 500)")
	}
	if !errors.Is(err, model.ErrHTTP) {
		t.Errorf("error = %v, want wrapping model.ErrHTTP", err)
	}
	if errors.Is(err, model.ErrHTTPAuth) {
		t.Errorf("error = %v, a 500 must NOT be classified as an auth error", err)
	}
}

func TestGetPageRedirectToLoginIsAuthError(t *testing.T) {
	const password, rand = "secret", "abc"
	mux := http.NewServeMux()
	mux.HandleFunc("/login.cgi", gs305epLoginHandler(password, rand, "SID", "sesh"))
	mux.HandleFunc("/stale.cgi", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = fmt.Fprint(w, "<html>Please Redirect To Login page</html>")
	})
	server := httptest.NewServer(mux)
	defer server.Close()

	client := webui.NewHTTPClient(trimScheme(server.URL), password, webui.HTTPSpecs["gs305ep"])
	_, err := client.GetPage(context.Background(), "/stale.cgi")
	if err == nil {
		t.Fatal("GetPage() = nil, want an error (stale session)")
	}
	if !errors.Is(err, model.ErrHTTPAuth) {
		t.Errorf("error = %v, want wrapping model.ErrHTTPAuth", err)
	}
}

// A script may contain what marks a login page. A login page in place of a script is one.
func TestScriptIsNotTakenForTheLoginPage(t *testing.T) {
	const password, rand, field = "secret", "abc", `<input type="password" name="password" id="rand">`
	for body, isScript := range map[string]bool{
		"// code\nvar form = '" + field + "';":            true,
		"\r\n/* on error redirect to login */ var a = 1;": true,
		"<html><body>" + field + "</body></html>":         false,
		"\n<!DOCTYPE html>" + field:                       false,
		"<html>Please Redirect To Login page</html>":      false,
	} {
		mux := http.NewServeMux()
		mux.HandleFunc("/login.cgi", gs305epLoginHandler(password, rand, "SID", "sesh"))
		answer := func(w http.ResponseWriter, _ *http.Request) { _, _ = fmt.Fprint(w, body) }
		mux.HandleFunc("/a.js", answer)
		mux.HandleFunc("/a.cgi", answer)
		server := httptest.NewServer(mux)
		client := webui.NewHTTPClient(trimScheme(server.URL), password, webui.HTTPSpecs["gs305ep"])
		if text, err := client.GetPage(context.Background(), "/a.js?v=1"); isScript && (err != nil || text != body) || !isScript && !errors.Is(err, model.ErrHTTPAuth) {
			t.Errorf("%q as a script: %q, %v", body, text, err)
		}
		if _, err := client.GetPage(context.Background(), "/a.cgi"); !errors.Is(err, model.ErrHTTPAuth) {
			t.Errorf("%q as a page: %v", body, err)
		}
		server.Close()
	}
}

func TestPostFormHTTPErrorOnStatus(t *testing.T) {
	const password, rand = "secret", "abc"
	mux := http.NewServeMux()
	mux.HandleFunc("/login.cgi", gs305epLoginHandler(password, rand, "SID", "sesh"))
	mux.HandleFunc("/write.cgi", func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "boom", http.StatusInternalServerError)
	})
	server := httptest.NewServer(mux)
	defer server.Close()

	client := webui.NewHTTPClient(trimScheme(server.URL), password, webui.HTTPSpecs["gs305ep"])
	_, err := client.PostForm(context.Background(), "/write.cgi", map[string]string{"a": "b"})
	if err == nil {
		t.Fatal("PostForm() = nil, want an error (HTTP 500)")
	}
	if !errors.Is(err, model.ErrHTTP) {
		t.Errorf("error = %v, want wrapping model.ErrHTTP", err)
	}
}

// TestPostFormDoesNotCheckRedirectToLogin pins the GET-only asymmetry in
// dossier §6.7's _validate_response: post_form's call site never passes
// path=, so a "redirect to login" body (which WOULD fail a GET) is not an
// error on a POST.
func TestPostFormDoesNotCheckRedirectToLogin(t *testing.T) {
	const password, rand = "secret", "abc"
	mux := http.NewServeMux()
	mux.HandleFunc("/login.cgi", gs305epLoginHandler(password, rand, "SID", "sesh"))
	mux.HandleFunc("/write.cgi", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = fmt.Fprint(w, "please redirect to login")
	})
	server := httptest.NewServer(mux)
	defer server.Close()

	client := webui.NewHTTPClient(trimScheme(server.URL), password, webui.HTTPSpecs["gs305ep"])
	text, err := client.PostForm(context.Background(), "/write.cgi", map[string]string{"a": "b"})
	if err != nil {
		t.Fatalf("PostForm() = %v, want nil (POST never checks redirect-to-login)", err)
	}
	if text != "please redirect to login" {
		t.Errorf("PostForm() = %q, want the literal body echoed back", text)
	}
}

// ---------------------------------------------------------------------
// PostMultipart: file + data fields + token field threading.
// ---------------------------------------------------------------------

func TestPostMultipartSendsFileFieldsAndToken(t *testing.T) {
	const password, rand, token = "secret", "xyz789", "tok-9"
	var gotFieldA, gotToken, gotFileContent, gotFileName, gotFileContentType string

	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = fmt.Fprintf(w, `<input id="rand" value="%s">`, rand)
	})
	mux.HandleFunc("/redirect.html", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = fmt.Fprintf(w, `<input type="hidden" name="Gambit" value="%s">`, token)
	})
	mux.HandleFunc("/upload", func(w http.ResponseWriter, r *http.Request) {
		if err := r.ParseMultipartForm(1 << 20); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		gotFieldA = r.FormValue("a")
		gotToken = r.FormValue("Gambit")
		file, hdr, err := r.FormFile("cert")
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		defer func() { _ = file.Close() }()
		data, err := io.ReadAll(file)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		gotFileContent = string(data)
		gotFileName = hdr.Filename
		gotFileContentType = hdr.Header.Get("Content-Type")
		_, _ = fmt.Fprint(w, "UPLOAD-OK")
	})
	server := httptest.NewServer(mux)
	defer server.Close()

	client := webui.NewHTTPClient(trimScheme(server.URL), password, webui.HTTPSpecs["gs110emx"])
	text, err := client.PostMultipart(context.Background(), "/upload", map[string]string{"a": "1"}, webui.MultipartFile{
		Field:       "cert",
		Filename:    "cert.pem",
		Content:     []byte("PEMDATA"),
		ContentType: "application/octet-stream",
	})
	if err != nil {
		t.Fatalf("PostMultipart() = %v, want nil", err)
	}
	if text != "UPLOAD-OK" {
		t.Errorf("PostMultipart() = %q, want %q", text, "UPLOAD-OK")
	}
	if gotFieldA != "1" {
		t.Errorf("data field a = %q, want \"1\"", gotFieldA)
	}
	if gotToken != token {
		t.Errorf("Gambit field = %q, want %q", gotToken, token)
	}
	if gotFileContent != "PEMDATA" {
		t.Errorf("file content = %q, want %q", gotFileContent, "PEMDATA")
	}
	if gotFileName != "cert.pem" {
		t.Errorf("file name = %q, want %q", gotFileName, "cert.pem")
	}
	if gotFileContentType != "application/octet-stream" {
		t.Errorf("file Content-Type = %q, want %q", gotFileContentType, "application/octet-stream")
	}
}

// TestPostMultipartFieldsWrittenInSortedOrder pins PostMultipart's field
// write order to sorted-by-key, matching PostForm's (url.Values.Encode-
// derived) determinism. http.Request.ParseMultipartForm reassembles fields
// into a map, discarding wire order, so this test walks the RAW body bytes
// with mime/multipart.Reader instead -- the only way to observe the
// sequence actually written to the wire.
func TestPostMultipartFieldsWrittenInSortedOrder(t *testing.T) {
	const password, rand, token = "secret", "xyz789", "tok-9"
	var gotFieldNames []string

	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = fmt.Fprintf(w, `<input id="rand" value="%s">`, rand)
	})
	mux.HandleFunc("/redirect.html", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = fmt.Fprintf(w, `<input type="hidden" name="Gambit" value="%s">`, token)
	})
	mux.HandleFunc("/upload", func(w http.ResponseWriter, r *http.Request) {
		raw, err := io.ReadAll(r.Body)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		_, params, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		mr := multipart.NewReader(bytes.NewReader(raw), params["boundary"])
		for {
			part, err := mr.NextPart()
			if err == io.EOF {
				break
			}
			if err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			gotFieldNames = append(gotFieldNames, part.FormName())
			_, _ = io.Copy(io.Discard, part)
		}
		_, _ = fmt.Fprint(w, "UPLOAD-OK")
	})
	server := httptest.NewServer(mux)
	defer server.Close()

	client := webui.NewHTTPClient(trimScheme(server.URL), password, webui.HTTPSpecs["gs110emx"])
	_, err := client.PostMultipart(context.Background(), "/upload", map[string]string{
		"zebra": "1",
		"apple": "2",
		"mango": "3",
	}, webui.MultipartFile{
		Field:       "cert",
		Filename:    "cert.pem",
		Content:     []byte("PEMDATA"),
		ContentType: "application/octet-stream",
	})
	if err != nil {
		t.Fatalf("PostMultipart() = %v, want nil", err)
	}

	// The token field (spec.SessionTokenField="Gambit" for gs110emx) is
	// merged into data before the sort, so it participates in the same
	// sorted-key ordering as the caller's own fields; the file part is
	// always written last (a separate CreatePart call after the field
	// loop), so it trails regardless of its own field name.
	want := []string{"Gambit", "apple", "mango", "zebra", "cert"}
	if !reflect.DeepEqual(gotFieldNames, want) {
		t.Errorf("multipart part order = %v, want %v (sorted data/token keys, file part last)", gotFieldNames, want)
	}
}

// ---------------------------------------------------------------------
// GET retry-on-dropped-connection (2x), POST never retried (dossier §6.4).
// countingTransport is a webui.WithTransport unit-test seam: it can be
// told to fail the next N RoundTrips with an EOF-shaped error (simulating
// a switch that drops the connection mid-request) before delegating to a
// real transport -- deterministic in a way a real dropped socket is not.
// ---------------------------------------------------------------------

type countingTransport struct {
	real http.RoundTripper

	mu    sync.Mutex
	fail  int
	calls int
}

func (t *countingTransport) setFail(n int) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.fail = n
}

func (t *countingTransport) resetCalls() {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.calls = 0
}

func (t *countingTransport) callCount() int {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.calls
}

func (t *countingTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	t.mu.Lock()
	t.calls++
	shouldFail := t.fail > 0
	if shouldFail {
		t.fail--
	}
	t.mu.Unlock()
	if shouldFail {
		return nil, io.ErrUnexpectedEOF
	}
	return t.real.RoundTrip(req) //nolint:wrapcheck // test double: the raw transport error IS the thing under test.
}

func TestGetRetriesOnDroppedConnectionThenSucceeds(t *testing.T) {
	const password, rand = "secret", "abc123"
	mux := http.NewServeMux()
	mux.HandleFunc("/login.cgi", gs305epLoginHandler(password, rand, "SID", "sesh"))
	mux.HandleFunc("/dashboard.cgi", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = fmt.Fprint(w, "DASHBOARD-OK")
	})
	server := httptest.NewServer(mux)
	defer server.Close()

	ct := &countingTransport{real: http.DefaultTransport}
	client := webui.NewHTTPClient(trimScheme(server.URL), password, webui.HTTPSpecs["gs305ep"], webui.WithTransport(ct))
	ctx := context.Background()

	if err := client.Login(ctx); err != nil {
		t.Fatalf("Login() = %v, want nil", err)
	}

	ct.resetCalls()
	ct.setFail(2) // droppedConnectionRetries=2 -> 3 attempts total: fail, fail, succeed.

	text, err := client.GetPage(ctx, "/dashboard.cgi")
	if err != nil {
		t.Fatalf("GetPage() = %v, want nil (should succeed on the 3rd attempt)", err)
	}
	if text != "DASHBOARD-OK" {
		t.Errorf("GetPage() = %q, want %q", text, "DASHBOARD-OK")
	}
	if got := ct.callCount(); got != 3 {
		t.Errorf("transport RoundTrip calls = %d, want 3 (2 dropped + 1 success)", got)
	}
}

func TestGetFailsAfterExhaustingRetries(t *testing.T) {
	const password, rand = "secret", "abc123"
	mux := http.NewServeMux()
	mux.HandleFunc("/login.cgi", gs305epLoginHandler(password, rand, "SID", "sesh"))
	mux.HandleFunc("/dashboard.cgi", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = fmt.Fprint(w, "DASHBOARD-OK")
	})
	server := httptest.NewServer(mux)
	defer server.Close()

	ct := &countingTransport{real: http.DefaultTransport}
	client := webui.NewHTTPClient(trimScheme(server.URL), password, webui.HTTPSpecs["gs305ep"], webui.WithTransport(ct))
	ctx := context.Background()

	if err := client.Login(ctx); err != nil {
		t.Fatalf("Login() = %v, want nil", err)
	}

	ct.resetCalls()
	ct.setFail(3) // every attempt fails.

	_, err := client.GetPage(ctx, "/dashboard.cgi")
	if err == nil {
		t.Fatal("GetPage() = nil, want an error (every attempt dropped)")
	}
	if !errors.Is(err, model.ErrHTTP) {
		t.Errorf("error = %v, want wrapping model.ErrHTTP", err)
	}
	if !strings.Contains(err.Error(), "connection dropped by switch") {
		t.Errorf("error = %v, want it to mention %q", err, "connection dropped by switch")
	}
	if got := ct.callCount(); got != 3 {
		t.Errorf("transport RoundTrip calls = %d, want 3 (droppedConnectionRetries+1)", got)
	}
}

func TestPostNeverRetriedOnDroppedConnection(t *testing.T) {
	const password, rand = "secret", "abc123"
	mux := http.NewServeMux()
	mux.HandleFunc("/login.cgi", gs305epLoginHandler(password, rand, "SID", "sesh"))
	mux.HandleFunc("/write.cgi", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = fmt.Fprint(w, "WRITE-OK")
	})
	server := httptest.NewServer(mux)
	defer server.Close()

	ct := &countingTransport{real: http.DefaultTransport}
	client := webui.NewHTTPClient(trimScheme(server.URL), password, webui.HTTPSpecs["gs305ep"], webui.WithTransport(ct))
	ctx := context.Background()

	if err := client.Login(ctx); err != nil {
		t.Fatalf("Login() = %v, want nil", err)
	}

	ct.resetCalls()
	ct.setFail(1) // a single dropped connection must NOT be retried on POST.

	_, err := client.PostForm(ctx, "/write.cgi", map[string]string{"x": "1"})
	if err == nil {
		t.Fatal("PostForm() = nil, want an error (dropped connection)")
	}
	if strings.Contains(err.Error(), "connection dropped by switch") {
		t.Errorf("error = %v, POST must NOT get the GET-only retry-exhaustion wrapping", err)
	}
	if !strings.Contains(err.Error(), "transport error") {
		t.Errorf("error = %v, want it to mention %q", err, "transport error")
	}
	if got := ct.callCount(); got != 1 {
		t.Errorf("transport RoundTrip calls = %d, want 1 (POST must never retry)", got)
	}
}

// ---------------------------------------------------------------------
// Transport shape: no keep-alive, ctx-aware.
// ---------------------------------------------------------------------

func TestNoKeepAliveNeverReusesAConnection(t *testing.T) {
	const password, rand = "secret", "abc123"
	mux := http.NewServeMux()
	mux.HandleFunc("/login.cgi", gs305epLoginHandler(password, rand, "SID", "sesh"))
	mux.HandleFunc("/dashboard.cgi", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = fmt.Fprint(w, "DASHBOARD-OK")
	})
	server := httptest.NewServer(mux)
	defer server.Close()

	client := webui.NewHTTPClient(trimScheme(server.URL), password, webui.HTTPSpecs["gs305ep"])

	var mu sync.Mutex
	var reused []bool
	trace := &httptrace.ClientTrace{
		GotConn: func(info httptrace.GotConnInfo) {
			mu.Lock()
			defer mu.Unlock()
			reused = append(reused, info.Reused)
		},
	}
	ctx := httptrace.WithClientTrace(context.Background(), trace)

	if _, err := client.GetPage(ctx, "/dashboard.cgi"); err != nil {
		t.Fatalf("GetPage() #1 = %v, want nil", err)
	}
	if _, err := client.GetPage(ctx, "/dashboard.cgi"); err != nil {
		t.Fatalf("GetPage() #2 = %v, want nil", err)
	}

	mu.Lock()
	defer mu.Unlock()
	if len(reused) < 2 {
		t.Fatalf("got %d GotConn events, want at least 2 (one per GetPage call)", len(reused))
	}
	for i, r := range reused {
		if r {
			t.Errorf("connection %d was reused; DisableKeepAlives should force a fresh connection every request", i)
		}
	}
}

func TestContextCancellationPropagates(t *testing.T) {
	mux := http.NewServeMux()
	server := httptest.NewServer(mux)
	defer server.Close()

	client := webui.NewHTTPClient(trimScheme(server.URL), "secret", webui.HTTPSpecs["gs305ep"])

	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	_, err := client.GetPage(ctx, "/dashboard.cgi")
	if err == nil {
		t.Fatal("GetPage() with a canceled context = nil, want an error")
	}
	if !errors.Is(err, model.ErrHTTP) {
		t.Errorf("error = %v, want wrapping model.ErrHTTP", err)
	}
}

// TestGetPageTokenQueryParamAppendsWithAmpersandWhenPathHasQuery pins
// appendQueryParam's "&" branch: a token-session GET whose path already
// carries a query string (as GS728TPP's own wcd? paths do, though that
// model uses cookies not a token -- this exercises the general case)
// appends with "&", not a second "?".
func TestGetPageTokenQueryParamAppendsWithAmpersandWhenPathHasQuery(t *testing.T) {
	const password, rand, token = "secret", "xyz789", "tok-7"
	var gotRawQuery string
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = fmt.Fprintf(w, `<input id="rand" value="%s">`, rand)
	})
	mux.HandleFunc("/redirect.html", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = fmt.Fprintf(w, `<input type="hidden" name="Gambit" value="%s">`, token)
	})
	mux.HandleFunc("/iss/specific/port_settings.html", func(w http.ResponseWriter, r *http.Request) {
		gotRawQuery = r.URL.RawQuery
		_, _ = fmt.Fprint(w, "PORTS-OK")
	})
	server := httptest.NewServer(mux)
	defer server.Close()

	client := webui.NewHTTPClient(trimScheme(server.URL), password, webui.HTTPSpecs["gs110emx"])
	if _, err := client.GetPage(context.Background(), "/iss/specific/port_settings.html?unit=1"); err != nil {
		t.Fatalf("GetPage() = %v, want nil", err)
	}
	want := "unit=1&Gambit=" + token
	if gotRawQuery != want {
		t.Errorf("raw query = %q, want %q", gotRawQuery, want)
	}
}

// ---------------------------------------------------------------------
// ensureLoggedIn propagation: PostForm/PostMultipart/PostXML must fail the
// same way GetPage does when the implicit login fails.
// ---------------------------------------------------------------------

func failingLoginServer() *httptest.Server {
	mux := http.NewServeMux()
	mux.HandleFunc("/login.cgi", func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "boom", http.StatusInternalServerError)
	})
	return httptest.NewServer(mux)
}

func TestPostFormFailsWhenLoginFails(t *testing.T) {
	server := failingLoginServer()
	defer server.Close()
	client := webui.NewHTTPClient(trimScheme(server.URL), "secret", webui.HTTPSpecs["gs305ep"])
	_, err := client.PostForm(context.Background(), "/write.cgi", map[string]string{"a": "b"})
	if err == nil {
		t.Fatal("PostForm() = nil, want an error (login itself fails)")
	}
	if !errors.Is(err, model.ErrHTTP) {
		t.Errorf("error = %v, want wrapping model.ErrHTTP", err)
	}
}

func TestPostMultipartFailsWhenLoginFails(t *testing.T) {
	server := failingLoginServer()
	defer server.Close()
	client := webui.NewHTTPClient(trimScheme(server.URL), "secret", webui.HTTPSpecs["gs305ep"])
	_, err := client.PostMultipart(context.Background(), "/upload", nil, webui.MultipartFile{
		Field: "f", Filename: "f.bin", Content: []byte("x"), ContentType: "application/octet-stream",
	})
	if err == nil {
		t.Fatal("PostMultipart() = nil, want an error (login itself fails)")
	}
	if !errors.Is(err, model.ErrHTTP) {
		t.Errorf("error = %v, want wrapping model.ErrHTTP", err)
	}
}

func TestPostXMLFailsWhenLoginFails(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "boom", http.StatusInternalServerError)
	})
	server := httptest.NewServer(mux)
	defer server.Close()
	client := webui.NewHTTPClient(trimScheme(server.URL), "secret", webui.HTTPSpecs["gs728tpp"])
	_, err := client.PostXML(context.Background(), "wcd", "<x/>")
	if err == nil {
		t.Fatal("PostXML() = nil, want an error (login itself fails)")
	}
	if !errors.Is(err, model.ErrHTTPAuth) {
		t.Errorf("error = %v, want wrapping model.ErrHTTPAuth (no session-path redirect)", err)
	}
}

// ---------------------------------------------------------------------
// PostMultipart/PostXML share PostForm's >=400 -> HttpError validation.
// ---------------------------------------------------------------------

func TestPostMultipartHTTPErrorOnStatus(t *testing.T) {
	const password, rand = "secret", "abc"
	mux := http.NewServeMux()
	mux.HandleFunc("/login.cgi", gs305epLoginHandler(password, rand, "SID", "sesh"))
	mux.HandleFunc("/upload", func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "boom", http.StatusInternalServerError)
	})
	server := httptest.NewServer(mux)
	defer server.Close()

	client := webui.NewHTTPClient(trimScheme(server.URL), password, webui.HTTPSpecs["gs305ep"])
	_, err := client.PostMultipart(context.Background(), "/upload", nil, webui.MultipartFile{
		Field: "f", Filename: "f.bin", Content: []byte("x"), ContentType: "application/octet-stream",
	})
	if err == nil {
		t.Fatal("PostMultipart() = nil, want an error (HTTP 500)")
	}
	if !errors.Is(err, model.ErrHTTP) {
		t.Errorf("error = %v, want wrapping model.ErrHTTP", err)
	}
}

func TestPostXMLHTTPErrorOnStatus(t *testing.T) {
	const sessionPath = "cs3"
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Location", "/"+sessionPath+"/")
		w.WriteHeader(http.StatusFound)
	})
	mux.HandleFunc("/"+sessionPath+"/System.xml", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("sessionID", "sid-1")
		_, _ = fmt.Fprint(w, "<statusCode>0</statusCode>")
	})
	mux.HandleFunc("/"+sessionPath+"/wcd", func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "boom", http.StatusInternalServerError)
	})
	server := httptest.NewServer(mux)
	defer server.Close()

	client := webui.NewHTTPClient(trimScheme(server.URL), "secret", webui.HTTPSpecs["gs728tpp"])
	_, err := client.PostXML(context.Background(), "wcd", "<x/>")
	if err == nil {
		t.Fatal("PostXML() = nil, want an error (HTTP 500)")
	}
	if !errors.Is(err, model.ErrHTTP) {
		t.Errorf("error = %v, want wrapping model.ErrHTTP", err)
	}
}

// ---------------------------------------------------------------------
// WithVerifyTLS / Close.
// ---------------------------------------------------------------------

// TestWithVerifyTLSRejectsUntrustedCert confirms WithVerifyTLS(true)
// actually re-enables certificate verification (the default is off, since
// every switch web UI this library talks to uses a self-signed cert) --
// against server.Client()'s own untrusted-by-default cert, a verifying
// client must fail the TLS handshake instead of silently accepting it.
func TestWithVerifyTLSRejectsUntrustedCert(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/v1/poeInterfaceConfiguration.html", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = fmt.Fprint(w, "POE-OK")
	})
	server := httptest.NewTLSServer(mux)
	defer server.Close()

	client := webui.NewHTTPClient(trimScheme(server.URL), "secret", webui.HTTPSpecs["m4300-16x"], webui.WithVerifyTLS(true))
	_, err := client.GetPage(context.Background(), "/v1/poeInterfaceConfiguration.html")
	if err == nil {
		t.Fatal("GetPage() with WithVerifyTLS(true) against a self-signed cert = nil, want a TLS verification error")
	}
}

// TestCloseIsSafeToCall confirms HTTPClient.Close() (idle-connection
// cleanup, mirroring Python's close()/__exit__) doesn't panic and can be
// called after normal use.
func TestCloseIsSafeToCall(t *testing.T) {
	const password, rand = "secret", "abc"
	mux := http.NewServeMux()
	mux.HandleFunc("/login.cgi", gs305epLoginHandler(password, rand, "SID", "sesh"))
	server := httptest.NewServer(mux)
	defer server.Close()

	client := webui.NewHTTPClient(trimScheme(server.URL), password, webui.HTTPSpecs["gs305ep"])
	if err := client.Login(context.Background()); err != nil {
		t.Fatalf("Login() = %v, want nil", err)
	}
	_ = client.Close() // this server has no logout page
}

// TestCloseReportsAFailedLogout: a session left open holds one of the switch's
// few slots, so Close must say so rather than hide it.
func TestCloseReportsAFailedLogout(t *testing.T) {
	const password, rand = "secret", "abc"
	logouts := 0
	mux := http.NewServeMux()
	mux.HandleFunc("/login.cgi", gs305epLoginHandler(password, rand, "SID", "sesh"))
	mux.HandleFunc("/logout.cgi", func(w http.ResponseWriter, _ *http.Request) {
		logouts++
		w.WriteHeader(http.StatusInternalServerError)
	})
	server := httptest.NewServer(mux)
	defer server.Close()

	client := webui.NewHTTPClient(trimScheme(server.URL), password, webui.HTTPSpecs["gs305ep"])
	if err := client.Login(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := client.Close(); !errors.Is(err, model.ErrHTTP) || !strings.Contains(err.Error(), "left open on the switch") {
		t.Errorf("Close() = %v, want a failed logout", err)
	}
	if err := client.Close(); err != nil || logouts != 1 {
		t.Errorf("second Close() = %v after %d logouts, want nil and no second logout", err, logouts)
	}
}

// A pin replaces no other check, and one that could never be checked stops every call.
func TestWithCertificateSHA256(t *testing.T) {
	requests := 0
	server := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { requests++ }))
	defer server.Close()
	right := fmt.Sprintf("%x", sha256.Sum256(server.Certificate().Raw))
	secure, plain := webui.HTTPSpecs["m4300-16x"], webui.HTTPSpecs["gs305ep"]
	get := func(spec *webui.HTTPModelSpec, opts ...webui.ClientOption) error {
		requests = 0
		_, err := webui.NewHTTPClient(trimScheme(server.URL), "secret", spec, opts...).GetPage(t.Context(), "/x")
		return err
	}
	if err := get(secure, webui.WithCertificateSHA256(right), webui.WithVerifyTLS(true)); err == nil || errors.Is(err, model.ErrIdentityMismatch) || requests != 0 {
		t.Errorf("pinned but not trusted: %v, %d requests", err, requests)
	}
	if _ = get(secure, webui.WithCertificateSHA256(right)); requests == 0 {
		t.Error("pinned: no request came")
	}
	if err := get(secure, webui.WithCertificateSHA256(strings.Repeat("0", 64))); !errors.Is(err, model.ErrIdentityMismatch) || requests != 0 {
		t.Errorf("another one: %v, %d requests", err, requests)
	}
	for name, err := range map[string]error{
		"plain HTTP":      get(plain, webui.WithCertificateSHA256(right)),
		"other transport": get(secure, webui.WithCertificateSHA256(right), webui.WithTransport(http.DefaultTransport)),
		"none":            get(secure, webui.WithCertificateSHA256()),
		"not one":         get(secure, webui.WithCertificateSHA256("x")),
	} {
		if !errors.Is(err, model.ErrConfig) || requests != 0 {
			t.Errorf("%s: %v, want ErrConfig", name, err)
		}
	}
}
