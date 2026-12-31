package recording

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/mithro/go-netgear-switch-library/model"
	"github.com/mithro/go-netgear-switch-library/webui"
)

// Exchange is one web request and its answer. Of what a login sends it has only the
// names of the fields.
type Exchange struct {
	At       time.Time   // of the request
	Method   string      // GET, or POST for a login
	Path     string      // without the session
	Fields   []string    // of a form, only the names
	Status   int         // 0 if there was no answer
	Header   http.Header // of the answer
	Body     []byte      // of the answer
	Failed   string      // why there is no answer
	forLogin bool
}

type webPhase int

const (
	webLogin webPhase = iota
	webPages
	webLogout
)

const maxPage = 8 << 20

// Web is the guard of a web client. It refuses all but one login, one GET of each page
// of the plan, and the logout, and records what passes.
type Web struct {
	spec    *webui.HTTPModelSpec
	secrets *Secrets
	inner   http.RoundTripper

	mu         sync.Mutex
	phase      webPhase
	pages      []string // still to read
	loginSent  bool
	logoutSent bool
	stopped    bool
	exchanges  []Exchange
}

// NewWeb returns the guard for a client of spec that is to read pages.
func NewWeb(spec *webui.HTTPModelSpec, pages []Page, secrets *Secrets) *Web {
	w := &Web{spec: spec, secrets: secrets}
	for _, page := range pages {
		w.pages = append(w.pages, page.Path)
	}
	return w
}

// Around is for [webui.WithTransportAround].
func (w *Web) Around(inner http.RoundTripper) http.RoundTripper {
	w.inner = inner
	return w
}

// Exchanges returns what was recorded so far.
func (w *Web) Exchanges() []Exchange {
	w.mu.Lock()
	defer w.mu.Unlock()
	return slices.Clone(w.exchanges)
}

// Run logs in, reads the pages and logs out, all with client, which must have w around
// its transport.
func (w *Web) Run(ctx context.Context, client *webui.HTTPClient, timing Timing) (err error) {
	defer func() {
		w.enter(webLogout)
		if closeErr := client.Close(); closeErr != nil && err == nil {
			err = fmt.Errorf("%w: %w", ErrTrouble, closeErr)
		}
	}()
	pages := slices.Clone(w.pages)
	if err := client.Login(ctx); err != nil {
		if errors.Is(err, model.ErrHTTPAuth) && w.answered() {
			return fmt.Errorf("%w: %w: %w", ErrTrouble, ErrLoginRefused, err)
		}
		return fmt.Errorf("%w: %w", ErrTrouble, err)
	}
	w.enter(webPages)
	for _, page := range pages {
		if err := Wait(ctx, timing.Pause); err != nil {
			return err
		}
		if _, err := client.GetPage(ctx, page); err != nil && !w.notFound() {
			return fmt.Errorf("%w: %w", ErrTrouble, err)
		}
	}
	return Wait(ctx, timing.Pause)
}

func (w *Web) enter(phase webPhase) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.phase = phase
}

// answered says that the switch answered the login itself.
func (w *Web) answered() bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.loginSent && !w.stopped
}

// notFound says that the last answer was a 404, which is a result like any other.
func (w *Web) notFound() bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	return !w.stopped && len(w.exchanges) > 0 && w.exchanges[len(w.exchanges)-1].Status == http.StatusNotFound
}

var (
	xmlLoginRE   = regexp.MustCompile(`^/[A-Za-z0-9]+/System\.xml$`)
	xmlSessionRE = regexp.MustCompile(`^/([A-Za-z0-9]+)/`)
)

// allow says whether req may be sent, and returns its address without the session.
func (w *Web) allow(req *http.Request) (string, bool) {
	path, query := req.URL.EscapedPath(), req.URL.RawQuery
	get := req.Method == http.MethodGet && (req.Body == nil || req.Body == http.NoBody)
	switch {
	case w.phase == webLogout:
		page := w.withoutSession(path, query)
		ok := get && !w.logoutSent && page != "" && page == w.spec.LogoutPath
		w.logoutSent = w.logoutSent || ok
		return page, ok
	case w.stopped:
		return path, false
	case w.phase == webPages:
		page := w.withoutSession(path, query)
		i := slices.Index(w.pages, page)
		if i < 0 || !get || !allowedPage(page) {
			return page, false
		}
		w.pages = slices.Delete(w.pages, i, i+1)
		return page, true
	case w.spec.Scheme == webui.LoginSchemeXMLAPI && xmlLoginRE.MatchString(path):
		ok := get && !w.loginSent && strings.HasPrefix(query, "action=login&")
		w.loginSent = w.loginSent || ok
		return "/(session)/System.xml", ok
	case req.Method == http.MethodPost:
		to := w.spec.LoginPostPath
		if to == "" {
			to = w.spec.LoginPath
		}
		ok := w.spec.Scheme != webui.LoginSchemeXMLAPI && path == to && query == "" && !w.loginSent
		w.loginSent = w.loginSent || ok
		return path, ok
	default:
		return path, get && path == w.spec.LoginPath && query == ""
	}
}

// withoutSession is the address as the plan has it.
func (w *Web) withoutSession(path, query string) string {
	if field := w.spec.SessionTokenField; field != "" && strings.HasPrefix(query, field+"=") && !strings.Contains(query, "&") {
		query = ""
	}
	if w.spec.Scheme == webui.LoginSchemeXMLAPI {
		path = xmlSessionRE.ReplaceAllString(path, "")
	}
	if query != "" {
		path += "?" + strings.ReplaceAll(query, "%20", " ")
	}
	return path
}

// RoundTrip sends req if the plan has it.
func (w *Web) RoundTrip(req *http.Request) (*http.Response, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	path, ok := w.allow(req)
	if !ok {
		w.stopped = true
		page, _, _ := strings.Cut(path, "?")
		return nil, fmt.Errorf("%w: the guard refused %s %s, which is not in the list", ErrTrouble, req.Method, w.secrets.Text(page))
	}
	exchange := Exchange{At: time.Now(), Method: req.Method, Path: path, forLogin: w.phase == webLogin}
	if req.Method == http.MethodPost {
		body, err := io.ReadAll(req.Body)
		_ = req.Body.Close()
		if err != nil {
			return nil, err
		}
		if form, err := url.ParseQuery(string(body)); err == nil {
			for name := range form {
				exchange.Fields = append(exchange.Fields, name)
			}
			slices.Sort(exchange.Fields)
		}
		req = req.Clone(req.Context())
		req.Body = io.NopCloser(bytes.NewReader(body))
		req.GetBody = nil // so that net/http cannot send it twice
	}

	resp, err := w.inner.RoundTrip(req)
	if err == nil {
		exchange.Body, err = io.ReadAll(io.LimitReader(resp.Body, maxPage+1))
		_ = resp.Body.Close()
		if err == nil && len(exchange.Body) > maxPage {
			err = errors.New("the page is too long")
		}
		exchange.Status, exchange.Header = resp.StatusCode, resp.Header.Clone()
		w.learn(resp, exchange.Body)
	}
	if err != nil {
		w.stopped = true
		exchange.Failed = err.Error()
		w.exchanges = append(w.exchanges, exchange)
		return nil, err
	}
	w.exchanges = append(w.exchanges, exchange)
	if req.Method == http.MethodPost {
		// The client would follow a redirect, to a page that is not in the list. How a real
		// switch answers a login was never seen. A cookie that came with it still counts.
		resp.Header = resp.Header.Clone()
		resp.Header.Del("Location")
	}
	resp.Body = io.NopCloser(bytes.NewReader(exchange.Body))
	return resp, nil
}

// learn makes the secrets of the session known.
func (w *Web) learn(resp *http.Response, body []byte) {
	for _, cookie := range resp.Cookies() {
		if cookie.Name == w.spec.CookieName || cookie.Name == w.spec.OtherCookieName || len(cookie.Value) >= 8 {
			w.secrets.Add("web session", cookie.Value)
		}
	}
	w.secrets.Add("web session", resp.Header.Get("sessionID"))
	if w.spec.SessionTokenField != "" {
		if token, ok := webui.ParseGambitToken(string(body)); ok {
			w.secrets.Add("web session", token)
		}
	}
	if location, err := url.Parse(resp.Header.Get("Location")); err == nil && w.spec.Scheme == webui.LoginSchemeXMLAPI && w.phase == webLogin {
		if m := xmlSessionRE.FindStringSubmatch(location.Path); m != nil {
			w.secrets.Add("web session", m[1])
		}
	}
}
