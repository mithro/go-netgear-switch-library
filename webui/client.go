package webui

// Ported field-for-field from
// src/netgear_switch/transport/http/client.py at pin b26eb1f in
// python-netgear-switch-library (frozen snapshot worktree
// go-port-pin-b26eb1f): HttpClient/AsyncHttpClient collapse into one Go
// type, HTTPClient, implementing the Session interface (types.go) --
// context.Context-first parameters cover what Python needed two classes
// (sync httpx.Client / async httpx.AsyncClient) for (dossier D-HTTP-P
// §6/§7.4). Any discrepancy between this file and that pin is a bug in this
// file, not a deliberate deviation, unless called out in a comment.
//
// net/http equivalents of the httpx knobs (dossier §6.1/§7.1):
//   - 15s timeout (http.Client.Timeout).
//   - No keep-alive (http.Transport.DisableKeepAlives=true -- NOT
//     MaxIdleConnsPerHost=0, which has looser semantics): real Plus
//     hardware aggressively closes idle keep-alive connections, so a
//     pooled connection is often already dead by the next request.
//   - TLS verification off by default (self-signed switch certs).
//   - A fresh cookiejar.Jar PER CLIENT INSTANCE (never shared across
//     switches -- that would leak SID cookies between hosts).
//   - A GET follows a redirect, but only on the same switch (see doRequest).
//     The XML_API login's two GETs follow none (doRequestNoRedirect): the
//     first reads the 302's Location header itself, and the second has the
//     password in its URL. A POST does not follow one (see postOnce),
//     except the login's (see postLogin).
//
// Login dispatch (Login): every scheme except LoginSchemeXMLAPI shares one
// GET-then-POST flow (loginStandard) -- even LoginSchemeCheetahForm, whose
// dossier §1.1 prose says "no GET-for-nonce step": that describes the
// SCHEME's wire semantics (no nonce is scraped), not the literal request
// sequence -- client.py's login() unconditionally GETs login_path first for
// every non-XML_API scheme, and loginBody's CHEETAH_FORM branch simply
// never reads the fetched page text. Preserved here on purpose, verified
// against the actual pin source (not just the dossier's prose summary).
//
// Error wrapping mirrors client.py's two shapes exactly (source lines
// 344-345, 374-375 etc.): a GENUINE transport failure (net/http returning
// an error instead of a response, or a body read failing) is wrapped as
// "<context> transport error: <err>" (login's GET+POST share ONE generic
// "web-UI login transport error: <err>" instead, since Python wraps both
// under a single try/except); an HTTP status >=400 or a stale-session
// "redirect to login" body is validateResponse's job and is NEVER
// re-wrapped as a transport error (it is a different Python exception type
// that the surrounding try/except does not catch).

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"mime/multipart"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptrace"
	"net/netip"
	"net/textproto"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/mithro/go-netgear-switch-library/internal/ipv6"
	"github.com/mithro/go-netgear-switch-library/internal/pin"
	"github.com/mithro/go-netgear-switch-library/internal/presented"
	"github.com/mithro/go-netgear-switch-library/model"
)

// httpClientTimeout is Go's equivalent of client.py's module-level
// _TIMEOUT = 15.0 (dossier §6.1).
const httpClientTimeout = 15 * time.Second

// vlanRowsTimeout is the limit for a request to VlanRowsPath. Reading, writing and
// reading back that page took a GSM7252PS with 102 VLANs up to 17.3 s in all. How long
// an S3300 or a GS110EMX takes was not measured. On the latter only the write gets this
// limit, because the page is also what an ordinary read of the VLANs asks for.
const vlanRowsTimeout = 60 * time.Second

// droppedConnectionRetries is client.py's _DROPPED_CONNECTION_RETRIES: up to
// 2 retries (3 attempts total) of a GET whose connection was dropped mid-
// request -- see isDroppedConnection and getWithRetry (dossier §6.4).
const droppedConnectionRetries = 2

// ClientOption changes an optional setting of [NewHTTPClient].
type ClientOption func(*clientConfig)

type clientConfig struct {
	verifyTLS bool
	pinned    *[]string
	transport http.RoundTripper
	around    func(http.RoundTripper) http.RoundTripper
	now       func() time.Time
}

// WithVerifyTLS sets whether the certificate of an HTTPS switch is checked
// against the system's trusted roots and the host name. The default is false,
// because the switches ship with self-signed certificates. It has no effect on
// a model reached over plain HTTP, or together with [WithTransport].
func WithVerifyTLS(verify bool) ClientOption {
	return func(c *clientConfig) { c.verifyTLS = verify }
}

// WithCertificateSHA256 makes the client accept only a switch that presents one of the
// certificates with these fingerprints: 64 hexadecimal digits each, with or without
// colons. Only the switch's own certificate is compared, not those sent with it.
// Another one gives an error wrapping [model.ErrIdentityMismatch], and the switch gets
// no request. Every other check stays as it is, that of [WithVerifyTLS] too.
//
// If it could never be checked, because the model uses plain HTTP or [WithTransport] is
// given too, every call fails with an error wrapping [model.ErrConfig]. So it does if a
// fingerprint cannot be read, or none is given.
func WithCertificateSHA256(fingerprints ...string) ClientOption {
	return func(c *clientConfig) { c.pinned = &fingerprints }
}

// WithTransport replaces the transport that sends the requests, for example to
// simulate a network fault in a test. The caller's transport is used as it is:
// the client's own settings (no connection reuse, no certificate check) are not
// applied to it.
func WithTransport(rt http.RoundTripper) ClientOption {
	return func(c *clientConfig) { c.transport = rt }
}

// WithTransportAround puts a transport of the caller's around the one that the client
// uses, for example to watch or refuse requests. Unlike [WithTransport] it leaves the
// client's own settings and [WithCertificateSHA256] in force.
func WithTransportAround(around func(http.RoundTripper) http.RoundTripper) ClientOption {
	return func(c *clientConfig) { c.around = around }
}

// WithLoginClock replaces the clock that times the pause after useless logins,
// which the package comment describes. It is meant for tests.
func WithLoginClock(now func() time.Time) ClientOption {
	return func(c *clientConfig) { c.now = now }
}

// maxUselessLogins is how many logins in a row may fail to give a working
// session before the client stops logging in for loginPause. It is below the
// about five sessions that fill a GS110EMX. Requests made with withoutLoginLimit
// are counted, but never stopped.
const maxUselessLogins = 3

type noLoginLimitKey struct{}

// withoutLoginLimit exempts the requests made with the returned context from
// maxUselessLogins. It is for restoreGoAheadPoE: a port left without power is
// worse than a few more sessions, and the restore has bounds of its own.
func withoutLoginLimit(ctx context.Context) context.Context {
	return context.WithValue(ctx, noLoginLimitKey{}, true)
}

// loginPause is how long a client that has stopped logging in waits before it
// tries one more login. It is a choice, not a measured session lifetime.
const loginPause = time.Minute

// HTTPClient is the [Session] that talks to a real switch over net/http. It
// holds one login to one switch and logs in on first use. Call
// [HTTPClient.Close] when finished. Connections are not reused, because Plus
// switches close idle ones.
//
// Where [HTTPModelSpec].LoginSavesConfig is true, as on the gsm7228ps, every login makes
// the switch save its running configuration. That includes a login only to read, and
// each further one after a session has ended.
//
// Goroutines that start together share one login, but see the package comment
// on concurrency: the switch keeps state per session too.
type HTTPClient struct {
	spec     *HTTPModelSpec
	password string
	baseURL  string // "<scheme>://<host>", no trailing slash
	unusable error  // the host or a pin cannot be used; every call reports it

	// refererHeader/originHeader are "" unless spec.NeedsReferer -- computed
	// once at construction and sent on EVERY request (dossier §6.6): Go's
	// http.Client has no per-client default-header hook the way httpx does,
	// so newRequest sets them explicitly on every request it builds instead
	// of via a shared RoundTripper wrapper.
	refererHeader string
	originHeader  string

	client *http.Client
	// ends are the two ends of the last connection, see ConnectedTo.
	ends atomic.Pointer[[2]netip.Addr]
	// given is true for a transport from the caller. It can go over a proxy.
	given bool

	// loginGate serialises logging in and out, so that goroutines starting
	// together share one of the switch's few sessions. It is a one-slot channel,
	// not a mutex, so that a caller can stop waiting at its deadline. Always
	// taken before mu.
	loginGate chan struct{}
	// closeTimeout bounds Close, waiting included.
	closeTimeout time.Duration
	now          func() time.Time

	mu          sync.Mutex
	generation  int // counts logins; see requestDone
	loggedIn    bool
	fresh       bool      // logged in for a request that has not been answered yet
	useless     int       // logins in a row that did not help; see requestDone
	pausedAt    time.Time // when useless last grew
	closed      bool
	token       string // Gambit session token (LoginSchemeGambit only)
	sessionPath string // GoAhead per-session URL path (LoginSchemeXMLAPI only)
}

var _ Session = (*HTTPClient)(nil)

// NewHTTPClient returns a client for the switch at host, without a scheme. It
// sends nothing. host is a name or address, with ":port" if needed and an IPv6
// address in brackets. Any other host, such as one containing "@", makes every
// call fail with an error wrapping [model.ErrConfig]. password is the
// plain-text web password, and spec (from [HTTPSpec]) selects the login scheme
// and HTTP or HTTPS.
//
// spec.WebPort is not applied, so the m4300-16x needs "address:49152". The root
// package adds it.
func NewHTTPClient(host, password string, spec *HTTPModelSpec, opts ...ClientOption) *HTTPClient {
	cfg := clientConfig{verifyTLS: false, now: time.Now}
	for _, opt := range opts {
		opt(&cfg)
	}

	scheme := "http"
	if spec.Secure {
		scheme = "https"
	}

	unusable := checkWebHost(host)
	tlsConfig := &tls.Config{
		InsecureSkipVerify: !cfg.verifyTLS, //nolint:gosec // switch web UIs use self-signed certs; matches Python's verify=False default.
	}
	if spec.OldTLS {
		presented.AllowOldTLS(tlsConfig)
	}
	if cfg.pinned != nil {
		want, err := pinnedCertificates(*cfg.pinned, spec, cfg.transport)
		if unusable == nil {
			unusable = err
		}
		tlsConfig.VerifyConnection = pinnedCertificate(host, want)
	}

	transport := cfg.transport
	if transport == nil {
		transport = &http.Transport{DisableKeepAlives: true, TLSClientConfig: tlsConfig}
	}

	if cfg.around != nil {
		transport = cfg.around(transport)
	}

	// nil PublicSuffixList: this jar is scoped to exactly one host for
	// exactly one HTTPClient's lifetime (dossier §7.1's "per session, never
	// per process" -- never share this jar across switches).
	jar, _ := cookiejar.New(nil)

	var referer, origin string
	if spec.NeedsReferer {
		referer = fmt.Sprintf("%s://%s/", scheme, host)
		origin = fmt.Sprintf("%s://%s", scheme, host)
	}

	return &HTTPClient{
		spec:          spec,
		password:      password,
		baseURL:       scheme + "://" + host,
		unusable:      unusable,
		refererHeader: referer,
		originHeader:  origin,
		loginGate:     make(chan struct{}, 1),
		closeTimeout:  httpClientTimeout,
		now:           cfg.now,
		given:         cfg.transport != nil,
		client: &http.Client{
			Timeout:   httpClientTimeout,
			Transport: transport,
			Jar:       jar,
		},
	}
}

// String does not show the password or the session.
func (c *HTTPClient) String() string { return "webui.HTTPClient for " + c.spec.ModelKey }

// GoString is String.
func (c *HTTPClient) GoString() string { return c.String() }

func pinnedCertificates(fingerprints []string, spec *HTTPModelSpec, given http.RoundTripper) (*pin.List, error) {
	switch {
	case !spec.Secure:
		return nil, fmt.Errorf("%s: a certificate is pinned, but the web UI of this model is used over plain HTTP, where it could never be checked: %w", spec.ModelKey, model.ErrConfig)
	case given != nil:
		return nil, fmt.Errorf("%s: a certificate is pinned, but it could never be checked with the transport given to WithTransport: %w", spec.ModelKey, model.ErrConfig)
	}
	return pin.Certificates(fingerprints)
}

// pinnedCertificate accepts the certificates in want. crypto/tls calls it before the
// server has proved that it has the key. The handshake then goes on to check that, and
// net/http sends nothing until it is complete.
func pinnedCertificate(host string, want *pin.List) func(tls.ConnectionState) error {
	return func(state tls.ConnectionState) error {
		cert := state.PeerCertificates[0].Raw // crypto/tls refuses a server that sends none
		if want.Fits(cert) {
			return nil
		}
		return want.Mismatch("the web server at "+host, "certificate", cert, "no request, and so no password, was sent to it")
	}
}

// checkWebHost refuses a host that is not a name or address with an optional
// port, an IPv6 address being in brackets.
func checkWebHost(host string) error {
	if err := model.CheckHost(host); err != nil {
		return err
	}
	u, err := url.Parse("http://" + host)
	ok := err == nil && host != "" && u.Host != "" &&
		u.Path == "" && u.RawQuery == "" && u.Fragment == "" && !strings.ContainsAny(host, "?#") &&
		u.Hostname() != "" && !strings.HasSuffix(host, ":")
	if ok && strings.Contains(u.Hostname(), ":") {
		_, err := netip.ParseAddr(u.Hostname())
		ok = err == nil && strings.HasPrefix(u.Host, "[")
	}
	if ok {
		return nil
	}
	return fmt.Errorf("%q is not a web-UI host: want a name or address, with :port if needed and an IPv6 address in brackets: %w", host, model.ErrConfig)
}

// Logout ends the session on the switch and frees the slot it holds. It does
// nothing when not logged in, or when no logout page is known for the model.
// The client forgets the session whatever the switch answers, so a failed
// logout is not retried and the next request logs in again. It waits for a
// login under way; if ctx ends first, it returns an error and the session is
// kept.
func (c *HTTPClient) Logout(ctx context.Context) error {
	release, err := c.lockLogin(ctx)
	if err != nil {
		return err
	}
	defer release()
	return c.logoutLocked(ctx)
}

func (c *HTTPClient) logoutLocked(ctx context.Context) error {
	path := c.spec.LogoutPath
	if path == "" || !c.isLoggedIn() {
		return nil
	}
	reqPath := c.sessionURL(path)
	c.setLoggedOut() // first, so that no new call picks up the dying session
	status, text, err := c.attemptGet(ctx, reqPath)
	var elsewhere *elsewhereError
	if errors.As(err, &elsewhere) && elsewhere.login {
		return nil // the login page under another address: nobody is logged in now
	}
	if err != nil {
		return wrapTransportErr("GET", path, err)
	}
	return validateResponse(status, text, fmt.Sprintf("GET %s", path), "")
}

// Close logs out and closes idle connections. The client refuses every later
// request and login, on every model, with an error wrapping [model.ErrHTTP].
//
// Close takes at most 15 seconds, including waiting for a login already under
// way. An error means the session may still hold one of the switch's few slots: a
// gs110emx refuses every new login once about five have piled up.
//
// On a model with no known logout page, which is the gs728tpp and the managed
// models, Close sends nothing and the session stays open until the switch drops
// it.
func (c *HTTPClient) Close() error {
	defer c.client.CloseIdleConnections()
	c.mu.Lock()
	c.closed = true
	c.mu.Unlock()
	ctx, cancel := context.WithTimeout(context.Background(), c.closeTimeout)
	defer cancel()
	if err := c.Logout(ctx); err != nil {
		return fmt.Errorf("%s: the web session was left open on the switch: logout failed: %w", c.spec.ModelKey, err)
	}
	return nil
}

// lockLogin waits for its turn to log in or out, or for ctx to end.
func (c *HTTPClient) lockLogin(ctx context.Context) (release func(), err error) {
	select {
	case c.loginGate <- struct{}{}:
		return func() { <-c.loginGate }, nil
	case <-ctx.Done():
		return nil, errHTTPCause(ctx.Err(), "waiting for another web-UI login or logout")
	}
}

// refuseUnusable is the error of every call on a closed client, or on one whose
// host is no good.
func (c *HTTPClient) refuseUnusable() error {
	if c.unusable != nil {
		return c.unusable
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return errHTTP("%s: this web client has been closed", c.spec.ModelKey)
	}
	return nil
}

// ---------------------------------------------------------------------
// Session state (loggedIn/token/sessionPath), guarded by mu.
// ---------------------------------------------------------------------

func (c *HTTPClient) isLoggedIn() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.loggedIn
}

func (c *HTTPClient) setLoggedIn(token, sessionPath string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.loggedIn = true
	c.fresh = false
	c.generation++
	c.token = token
	c.sessionPath = sessionPath
}

func (c *HTTPClient) setLoggedOut() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.loggedIn = false
}

func (c *HTTPClient) sessionGeneration() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.generation
}

// requestEnd is what the end of a request says about its session.
type requestEnd int

const (
	sessionUnknown requestEnd = iota // no reply, or one that does not tell
	sessionWorks
	sessionLost
)

func endOf(lost bool, status int) requestEnd {
	switch {
	case lost:
		return sessionLost
	case status == http.StatusOK:
		return sessionWorks
	}
	return sessionUnknown
}

// requestDone records how a request in the session numbered generation ended.
// After sessionLost the next call logs in again. A late reply about an old
// session does not discard a newer one. (Python keeps using the dead session.)
//
// If the session was opened just for this request, that login was useless. Most
// models have no known logout, so each one may leave another session on the
// switch. After maxUselessLogins in a row the client stops logging in for
// loginPause, and the error returned says so. It then tries one login per
// loginPause. A request that works, or a call of Login, ends this.
func (c *HTTPClient) requestDone(ctx context.Context, generation int, end requestEnd) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.generation != generation {
		return nil
	}
	fresh := c.fresh
	c.fresh = false
	switch end {
	case sessionWorks:
		c.useless = 0
		return nil
	case sessionUnknown:
		return nil
	}
	c.loggedIn = false
	if !fresh {
		return nil
	}
	c.useless++
	c.pausedAt = c.now()
	return c.uselessLoginLocked(ctx)
}

// uselessLoginLocked is the error of a client that has stopped logging in. It is
// nil for a ctx from withoutLoginLimit.
func (c *HTTPClient) uselessLoginLocked(ctx context.Context) error {
	if ctx.Value(noLoginLimitKey{}) != nil {
		return nil
	}
	left := loginPause - c.now().Sub(c.pausedAt)
	if c.useless < maxUselessLogins || left <= 0 {
		return nil
	}
	return errHTTPAuth("%s: the switch accepted the last %d logins, but answered the first request after each as if nobody had logged in; so as not to use up the switch's sessions, this client has stopped logging in for another %s (wait that long and try again; a new Switch would try at once)",
		c.spec.ModelKey, c.useless, max(left.Round(time.Second), time.Second))
}

func (c *HTTPClient) uselessLogin(ctx context.Context) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.uselessLoginLocked(ctx)
}

func (c *HTTPClient) getToken() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.token
}

func (c *HTTPClient) getSessionPath() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.sessionPath
}

// ---------------------------------------------------------------------
// Login (dossier §1.1/§6.2/§6.3/§6.8)
// ---------------------------------------------------------------------

// Login logs in and stores the cookie or token. The other methods call it when
// needed, so a caller only needs it to check a password, or to end the pause
// after useless logins that the package comment describes.
//
// If the client already holds a session, Login logs that one out first, and
// returns the error without logging in if the logout fails. The client has then
// forgotten the old session, so calling Login again starts a new one. On a
// model with no known logout page the old session stays open until the switch
// drops it.
//
// Only one goroutine logs in or out at a time. Waiting for another one stops
// when ctx ends, with an error wrapping [model.ErrHTTP] and the error of ctx.
//
// A refused password returns an error wrapping [model.ErrHTTPAuth]. A login
// page without the expected random value returns one wrapping
// [model.ErrHTTPUnexpectedPage], which usually means a different model.
//
// Logging in after [HTTPClient.Close] is an error wrapping [model.ErrHTTP].
func (c *HTTPClient) Login(ctx context.Context) error {
	release, err := c.lockLogin(ctx)
	if err != nil {
		return err
	}
	defer release()
	if err := c.logoutLocked(ctx); err != nil {
		return err
	}
	c.mu.Lock()
	c.useless = 0
	c.mu.Unlock()
	return c.loginLocked(ctx)
}

func (c *HTTPClient) loginLocked(ctx context.Context) error {
	if err := c.refuseUnusable(); err != nil {
		return err
	}
	login := c.loginStandard
	if c.spec.Scheme == LoginSchemeXMLAPI {
		login = c.loginXMLAPI
	}
	if err := login(ctx); err != nil {
		if c.spec.HTTPSOnRequest && !errors.Is(err, model.ErrIdentityMismatch) {
			err = fmt.Errorf("%w (%s)", err, c.spec.untriedHTTPS())
		}
		return &loginError{err}
	}
	return nil
}

// ensureLoggedIn mirrors every Session method's own "if not self._logged_in:
// self.login()" guard (source lines 366-367 etc.).
func (c *HTTPClient) ensureLoggedIn(ctx context.Context) error {
	if err := c.refuseUnusable(); err != nil {
		return err
	}
	if c.isLoggedIn() {
		return nil
	}
	release, err := c.lockLogin(ctx)
	if err != nil {
		return err
	}
	defer release()
	if c.isLoggedIn() { // another goroutine got there first
		return nil
	}
	if err := c.uselessLogin(ctx); err != nil {
		return err
	}
	if err := c.loginLocked(ctx); err != nil {
		return err
	}
	c.mu.Lock()
	c.fresh = true
	c.mu.Unlock()
	return nil
}

// loginStandard is the shared MERGE_HASH_CGI/GAMBIT/CHEETAH_FORM/CHEETAH_V1
// flow, mirroring Python HttpClient.login's non-XML_API branch (source
// lines 337-350) exactly: GET spec.LoginPath, build the scheme-specific
// body from that page's HTML, POST it to (LoginPostPath or LoginPath), then
// check for a session cookie or a Gambit token depending on the scheme.
func (c *HTTPClient) loginStandard(ctx context.Context) error {
	if c.spec.CookieName != "" {
		// Success is judged by this cookie, so an old one must not be left to
		// make a refused login look accepted.
		c.deleteCookie(c.spec.CookieName)
		c.deleteCookie(c.spec.OtherCookieName)
	}
	resp, err := c.doRequest(ctx, http.MethodGet, c.spec.LoginPath, nil, "")
	if err != nil {
		return errHTTPCause(err, "web-UI login transport error")
	}
	pageText, rerr := readBody(resp)
	_ = resp.Body.Close()
	if rerr != nil {
		return errHTTPCause(rerr, "web-UI login transport error")
	}
	if err := validateResponse(resp.StatusCode, pageText, fmt.Sprintf("GET %s", c.spec.LoginPath), ""); err != nil {
		return err
	}

	body, err := c.loginBody(pageText)
	if err != nil {
		return err
	}

	postPath := c.spec.LoginPostPath
	if postPath == "" {
		postPath = c.spec.LoginPath
	}

	resp2, err := c.postLogin(ctx, postPath, strings.NewReader(encodeForm(body)))
	if err != nil {
		return errHTTPCause(err, "web-UI login transport error")
	}
	respText, rerr := readBody(resp2)
	_ = resp2.Body.Close()
	if rerr != nil {
		return errHTTPCause(rerr, "web-UI login transport error")
	}
	if err := validateResponse(resp2.StatusCode, respText, fmt.Sprintf("POST %s", postPath), ""); err != nil {
		return err
	}
	redirect := "" // a cookie that came with it counts even so
	if resp2.StatusCode >= 300 {
		redirect = fmt.Sprintf("; the switch answered HTTP %d, a redirect to %q, which is not followed%s", resp2.StatusCode, c.loginRedirectTarget(resp2), askForHTTPS(c.spec, c.loginRedirectTarget(resp2)))
	}

	if c.spec.SessionTokenField != "" {
		token, ok := ParseGambitToken(respText)
		if !ok || token == "" {
			// If the switch explained itself, quote it instead of guessing.
			if ParseLoginErrMsg(respText) != "" {
				said := quoteDeviceText(loginErrRE.FindStringSubmatch(respText)[1], func(text string) string {
					return c.HideSecrets(text, body[c.spec.PasswordField])
				})
				return errHTTPAuth("web-UI login refused for %s; the switch said: %s", c.spec.ModelKey, said)
			}
			return errHTTPAuth("web-UI login failed for %s -- no %s token returned (check password, or switch may be locked out)%s",
				c.spec.ModelKey, c.spec.SessionTokenField, redirect)
		}
		c.setLoggedIn(token, "")
		return nil
	}

	if !c.hasCookie(c.spec.CookieName) && !c.hasCookie(c.spec.OtherCookieName) {
		return errHTTPAuth("web-UI login failed for %s -- no %s cookie (check password, or switch may be locked out)%s",
			c.spec.ModelKey, c.spec.CookieName, redirect)
	}
	c.setLoggedIn("", "")
	return nil
}

// loginBody builds the login POST body for c.spec given the login page's
// HTML, mirroring Python _login_body (source lines 60-100) exactly.
func (c *HTTPClient) loginBody(loginPageHTML string) (map[string]string, error) {
	spec := c.spec
	switch spec.Scheme {
	case LoginSchemeCheetahV1:
		// M4300 /v1: plaintext username + password, no nonce. The AV-era
		// 16X firmware issues a per-page CSRFToken and binds the session
		// cookie to it (older 24X firmware has no such field), so include
		// it only when present.
		unameField := spec.UsernameField
		if unameField == "" {
			unameField = "uname"
		}
		body := map[string]string{
			unameField:         spec.Username,
			spec.PasswordField: c.password,
		}
		if token, ok := cheetahCSRFToken(loginPageHTML); ok {
			body["CSRFToken"] = token
		}
		return body, nil
	case LoginSchemeCheetahForm:
		body := map[string]string{spec.PasswordField: c.password}
		if spec.UsernameField != "" {
			body[spec.UsernameField] = spec.Username
		}
		return body, nil
	default: // LoginSchemeMergeHashCGI, LoginSchemeGambit
		var rand string
		if spec.NeedsRand {
			if r, ok := ParseLoginRand(loginPageHTML); ok {
				rand = r
			}
			if rand == "" {
				return nil, errUnexpectedPage("no login 'rand' nonce on %s -- not a %s?", spec.LoginPath, spec.ModelKey)
			}
		}
		hashed := MergeHashMD5(c.password, rand)
		return map[string]string{spec.PasswordField: hashed}, nil
	}
}

// cheetahCSRFTokenNameFirstRE/cheetahCSRFTokenValueFirstRE together mirror
// Python client.py's _CHEETAH_CSRF_RE (source lines 44-48): the M4300
// Cheetah login form's CSRFToken hidden input, whose attribute order
// (name= before value=, or the reverse) varies by firmware. Two separate
// regexes tried in order -- the same "alternated regex" idiom
// parse_standard.go's ParseSelectedVlan already uses -- rather than one
// combined-alternation regex, which would make it ambiguous (via Go's
// FindStringSubmatch) whether an unmatched vs. an empty-string capture
// group fired.
var (
	cheetahCSRFTokenNameFirstRE  = regexp.MustCompile(`(?i)name=["']?CSRFToken["']?[^>]*?value=["']([^"']*)["']`)
	cheetahCSRFTokenValueFirstRE = regexp.MustCompile(`(?i)value=["']([^"']*)["'][^>]*?name=["']?CSRFToken["']?`)
)

// cheetahCSRFToken scrapes the M4300 login form's CSRFToken value, or
// ok=false if the form has no such field (older 24X firmware).
func cheetahCSRFToken(html string) (string, bool) {
	if m := cheetahCSRFTokenNameFirstRE.FindStringSubmatch(html); m != nil {
		return m[1], true
	}
	if m := cheetahCSRFTokenValueFirstRE.FindStringSubmatch(html); m != nil {
		return m[1], true
	}
	return "", false
}

// xmlAPISessionPathRE mirrors Python's _XML_API_SESSION_PATH_RE (source
// line 106): pulls the opaque per-session path segment out of the GoAhead
// login redirect's Location header, e.g. "/cs5f72b8e1/..." -> "cs5f72b8e1".
var xmlAPISessionPathRE = regexp.MustCompile(`/([A-Za-z0-9]+)/`)

var wordRE = regexp.MustCompile(`[\pL\pN]+`)

// xmlAPISessionPath mirrors Python _xml_api_session_path (source lines
// 109-119).
func xmlAPISessionPath(spec *HTTPModelSpec, resp *http.Response) (string, error) {
	location := resp.Header.Get("Location")
	m := xmlAPISessionPathRE.FindStringSubmatch(location)
	if m == nil {
		// The session can be in it all the same, in another place.
		return "", errHTTPAuth("%s login: GET %s gave no session-path redirect (Location=%q, with x for each word)", spec.ModelKey, spec.LoginPath, wordRE.ReplaceAllString(location, "x"))
	}
	return m[1], nil
}

// xmlAPIUnauthenticatedStatus/xmlAPIStatusRE mirror Python's
// _XML_API_UNAUTHENTICATED/_XML_API_STATUS_RE (parity commit 64ac7c7): what
// the GS728TPP answers a "wcd" request once its session has expired.
// CAPTURED from 10.2.5.10 (firmware 6.0.1.30) by making a request with a
// stale sessionID cookie -- HTTP **200**, with no <DeviceConfiguration>:
//
//	<ResponseData><ActionStatus>
//	  <requestURL>/cs5f72b8e1/wcd</requestURL>
//	  <statusCode>4</statusCode><deviceStatusCode>0</deviceStatusCode>
//	  <statusString>Request Is not authenticated</statusString>
//	</ActionStatus></ResponseData>
//
// The status code is the signal. The absence of <ResponseData> is NOT: this
// reply has one, which is why an earlier guess at the signal did not catch
// it, and the expiry surfaced several layers up as "no <DeviceConfiguration>
// data block found" -- reading like a parser bug rather than an expired
// cookie.
const xmlAPIUnauthenticatedStatus = 4

var xmlAPIStatusRE = regexp.MustCompile(`<statusCode>(\d+)</statusCode>`)

// xmlAPISessionLost reports whether text is a "wcd" response saying the
// session is no longer authenticated, mirroring Python
// _xml_api_session_lost EXACTLY: always false for a non-XML_API model (this
// detection only applies to the GS728TPP GoAhead dialect).
func xmlAPISessionLost(spec *HTTPModelSpec, text string) bool {
	if spec.Scheme != LoginSchemeXMLAPI {
		return false
	}
	m := xmlAPIStatusRE.FindStringSubmatch(text)
	if m == nil {
		return false
	}
	code, err := strconv.Atoi(m[1])
	return err == nil && code == xmlAPIUnauthenticatedStatus
}

// xmlAPIQuote percent-encodes s exactly like the pin's _xml_api_login_url
// (client.py:150-154, pin b26eb1f:
// f"...&user={quote(spec.username)}&password={quote(password)}"), i.e.
// Python's urllib.parse.quote(s) with its DEFAULT safe='/': RFC 3986
// unreserved bytes (A-Za-z0-9_.-~) plus '/' pass through unescaped; every
// other byte of s's UTF-8 encoding is
// percent-encoded with uppercase hex digits. Neither of net/url's escapers
// matches that: url.QueryEscape encodes space as '+' (form/query-string
// encoding, not this) AND encodes '/'; url.PathEscape encodes space
// correctly as %20 but ALSO encodes '/' (it targets a single path segment,
// whereas this login URL's session-path prefix already contains real '/'
// separators the credentials must not be confused with, but a password
// containing a literal '/' must still travel unescaped, matching Python).
func xmlAPIQuote(s string) string {
	const hex = "0123456789ABCDEF"
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		if isUnreservedOrSlash(c) {
			b.WriteByte(c)
			continue
		}
		b.WriteByte('%')
		b.WriteByte(hex[c>>4])
		b.WriteByte(hex[c&0x0f])
	}
	return b.String()
}

// isUnreservedOrSlash reports whether c is one of Python quote()'s
// always-safe RFC 3986 unreserved characters (A-Za-z0-9_.-~) or '/' (its
// default safe set) -- see xmlAPIQuote.
func isUnreservedOrSlash(c byte) bool {
	switch {
	case 'A' <= c && c <= 'Z', 'a' <= c && c <= 'z', '0' <= c && c <= '9':
		return true
	case c == '_' || c == '.' || c == '-' || c == '~' || c == '/':
		return true
	default:
		return false
	}
}

// loginXMLAPI is the GS728TPP GoAhead three-step handshake, mirroring
// Python HttpClient._xml_api_login (source lines 352-363, updated by parity
// commit 64ac7c7) exactly: clear any stale session cookies first (this is
// now also a RE-login path -- see GetPage's session-expiry retry -- and
// logging in again over a DEAD session's cookies would re-present
// credentials the switch has already rejected), GET login_path WITHOUT
// following the redirect to capture its session-path Location header, GET
// the session-scoped System.xml login query, then validate the body's
// <statusCode>0</statusCode> + sessionID response header and set the three
// cookies the firmware itself never does.
func (c *HTTPClient) loginXMLAPI(ctx context.Context) error {
	for _, stale := range []string{"userStatus", "usernme", "sessionID"} {
		c.deleteCookie(stale)
	}
	resp, err := c.doRequestNoRedirect(ctx, c.spec.LoginPath)
	if err != nil {
		return errHTTPCause(err, "web-UI login transport error")
	}
	sessionPath, perr := xmlAPISessionPath(c.spec, resp)
	_ = resp.Body.Close()
	if perr != nil {
		return perr
	}

	loginURL := fmt.Sprintf("/%s/System.xml?action=login&user=%s&password=%s",
		sessionPath, xmlAPIQuote(c.spec.Username), xmlAPIQuote(c.password))

	resp2, err := c.doRequestNoRedirect(ctx, loginURL)
	if err != nil {
		return errHTTPCause(err, "web-UI login transport error")
	}
	text, rerr := readBody(resp2)
	_ = resp2.Body.Close()
	if rerr != nil {
		return errHTTPCause(rerr, "web-UI login transport error")
	}
	if err := validateResponse(resp2.StatusCode, text, "GET System.xml?action=login", ""); err != nil {
		return err
	}
	if resp2.StatusCode >= 300 {
		return errHTTPAuth("web-UI login failed for %s -- the switch answered HTTP %d, a redirect to %q, which is not followed",
			c.spec.ModelKey, resp2.StatusCode, hideSecrets(c.loginRedirectTarget(resp2), sessionPath)) // not in c yet
	}

	if !strings.Contains(text, "<statusCode>0</statusCode>") {
		return errHTTPAuth("web-UI login failed for %s -- no <statusCode>0</statusCode> (check password, or switch may be locked out)", c.spec.ModelKey)
	}
	sessionID := resp2.Header.Get("sessionID")
	if sessionID == "" {
		return errHTTPAuth("web-UI login failed for %s -- no sessionID response header", c.spec.ModelKey)
	}

	c.setCookie("userStatus", "ok")
	c.setCookie("usernme", c.spec.Username) // sic -- the firmware's own real (misspelled) cookie name, preserved verbatim
	c.setCookie(c.spec.CookieName, sessionID)
	c.setLoggedIn("", sessionPath)
	return nil
}

// ---------------------------------------------------------------------
// The five Session methods (dossier §6.8)
// ---------------------------------------------------------------------

// readURL prefixes path with the captured GoAhead session path for
// LoginSchemeXMLAPI, mirroring Python HttpClient._read_url (source lines
// 315-320); every other scheme passes path through unchanged.
func (c *HTTPClient) readURL(path string) string {
	if c.spec.Scheme == LoginSchemeXMLAPI {
		return "/" + c.getSessionPath() + "/" + path
	}
	return path
}

// GetPage fetches path, logging in first if needed, and returns the body. path
// is one of the paths in [HTTPModelSpec]; the session token or session path is
// added here.
//
// A dropped connection is retried twice. A status of 400 or more returns an
// error wrapping [model.ErrHTTP], and a lost session one wrapping
// [model.ErrHTTPAuth]. On the gs728tpp a lost session is first renewed and the
// request repeated once; on the other models the next call logs in again.
func (c *HTTPClient) GetPage(ctx context.Context, path string) (string, error) {
	if err := c.ensureLoggedIn(ctx); err != nil {
		return "", err
	}
	text, err := c.getPageOnce(ctx, path)
	if err != nil {
		return "", err
	}
	if !xmlAPISessionLost(c.spec, text) {
		return text, nil
	}
	if err := c.ensureLoggedIn(ctx); err != nil {
		return "", err
	}
	text, err = c.getPageOnce(ctx, path)
	if err != nil {
		return "", err
	}
	if xmlAPISessionLost(c.spec, text) {
		return "", errHTTPAuth("GET %s: the web UI answered with its login page even after re-authenticating -- the session cannot be kept", path)
	}
	return text, nil
}

// getPageOnce performs exactly one GET+retry-on-dropped-connection+validate
// cycle for path -- factored out of GetPage so the session-expiry retry
// (once, see GetPage's own doc comment) can share it without duplicating
// the session-path prefix / Gambit token query param logic.
func (c *HTTPClient) getPageOnce(ctx context.Context, path string) (string, error) {
	generation := c.sessionGeneration()
	status, text, err := c.getWithRetry(ctx, c.sessionURL(path), path)
	var elsewhere *elsewhereError
	if errors.As(err, &elsewhere) && elsewhere.login {
		// M4300 switches redirect reads to their login page once the session is gone.
		if stopped := c.requestDone(ctx, generation, sessionLost); stopped != nil {
			return "", fmt.Errorf("GET %s: %w", path, stopped)
		}
		return "", errHTTPAuth("GET %s: %v; the session is gone", path, elsewhere)
	}
	if err != nil {
		_ = c.requestDone(ctx, generation, sessionUnknown)
		return "", err
	}
	lost, checked := isLoginPage(c.spec, text), path
	if isScript(path, text) {
		lost, checked = false, "" // it may well contain the HTML of a password field
	}
	if err := c.requestDone(ctx, generation, endOf(lost || checked != "" && redirectsToLogin(text) || xmlAPISessionLost(c.spec, text), status)); err != nil {
		return "", fmt.Errorf("GET %s: %w", path, err)
	}
	if err := validateResponse(status, text, fmt.Sprintf("GET %s", path), checked); err != nil {
		return "", err
	}
	if lost {
		return "", errHTTPAuth("GET %s: the switch answered with its login page; the session is gone", path)
	}
	return text, nil
}

// PostForm posts data as a URL-encoded form and returns the body of the answer.
// It logs in first if needed and adds the session token on a gs110emx. The
// request is never repeated.
//
// If the session was lost, the error wraps [model.ErrHTTPAuth] and the next
// call logs in again. On a gs110emx the form was then not applied. On the other
// models that is not known.
func (c *HTTPClient) PostForm(ctx context.Context, path string, data map[string]string) (string, error) {
	if err := c.ensureLoggedIn(ctx); err != nil {
		return "", &notSentError{error: err}
	}
	generation := c.sessionGeneration()
	body := mergeTokenField(c.spec, c.getToken(), data)
	status, text, err := c.postOnce(ctx, path, path, strings.NewReader(c.encodeBody(body)), "application/x-www-form-urlencoded")
	if err != nil {
		return "", c.postFailed(ctx, generation, err)
	}
	bounced, login := isGambitBounce(text), isLoginPage(c.spec, text)
	stopped := c.requestDone(ctx, generation, endOf(bounced || login, status))
	if err := validateResponse(status, text, fmt.Sprintf("POST %s", path), ""); err != nil {
		return "", err
	}
	if bounced {
		// The switch does not act for a session it does not hold. Report it and
		// do not send it again: the caller decides whether to repeat a write.
		return "", &postBouncedError{path: path, stopped: stopped}
	}
	if login {
		return "", errPostLoginPage(path, stopped)
	}
	return text, nil
}

// PostMultipart posts data and one file as multipart/form-data and returns the
// body of the answer. Fields are sent in sorted order, then the file. The
// request is never repeated. A lost session is reported as by
// [HTTPClient.PostForm].
func (c *HTTPClient) PostMultipart(ctx context.Context, path string, data map[string]string, file MultipartFile) (string, error) {
	if err := c.ensureLoggedIn(ctx); err != nil {
		return "", &notSentError{error: err}
	}
	generation := c.sessionGeneration()
	body := mergeTokenField(c.spec, c.getToken(), data)

	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	keys := make([]string, 0, len(body))
	for k := range body {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		if err := mw.WriteField(k, body[k]); err != nil {
			return "", errHTTPCause(err, "POST %s: encoding multipart field %q", path, k)
		}
	}
	// mime/multipart.Writer.CreateFormFile hardcodes
	// Content-Type: application/octet-stream, ignoring file.ContentType --
	// build the part header manually to preserve the caller's MIME type
	// (Python's httpx files={field: (filename, content, content_type)}
	// sends exactly the given content_type).
	h := make(textproto.MIMEHeader)
	h.Set("Content-Disposition", fmt.Sprintf(`form-data; name=%q; filename=%q`, file.Field, file.Filename))
	h.Set("Content-Type", file.ContentType)
	part, err := mw.CreatePart(h)
	if err != nil {
		return "", errHTTPCause(err, "POST %s: creating multipart file part", path)
	}
	if _, err := part.Write(file.Content); err != nil {
		return "", errHTTPCause(err, "POST %s: writing multipart file content", path)
	}
	if err := mw.Close(); err != nil {
		return "", errHTTPCause(err, "POST %s: closing multipart writer", path)
	}

	status, text, err := c.postOnce(ctx, path, path, &buf, mw.FormDataContentType())
	if err != nil {
		return "", c.postFailed(ctx, generation, err)
	}
	login := isLoginPage(c.spec, text)
	stopped := c.requestDone(ctx, generation, endOf(login, status))
	if err := validateResponse(status, text, fmt.Sprintf("POST %s", path), ""); err != nil {
		return "", err
	}
	if login {
		return "", errPostLoginPage(path, stopped)
	}
	return text, nil
}

// PostXML posts body as application/xml and returns the body of the answer. The
// gs728tpp takes all its writes this way. The request is never repeated: if the
// session was lost the error wraps [model.ErrHTTPAuth] and the caller decides
// whether to send it again. Call [HTTPClient.Login] or GetPage first, since
// PostXML does not replace the lost session itself.
func (c *HTTPClient) PostXML(ctx context.Context, path string, body string) (string, error) {
	if err := c.ensureLoggedIn(ctx); err != nil {
		return "", &notSentError{error: err}
	}
	generation := c.sessionGeneration()
	reqPath := c.readURL(path)
	status, text, err := c.postOnce(ctx, reqPath, path, strings.NewReader(body), "application/xml; charset=utf-8")
	if err != nil {
		return "", c.postFailed(ctx, generation, err)
	}
	end := sessionUnknown // a lost session is left for the next read to find
	if !xmlAPISessionLost(c.spec, text) {
		end = endOf(false, status)
	}
	_ = c.requestDone(ctx, generation, end)
	if err := validateResponse(status, text, fmt.Sprintf("POST %s", path), ""); err != nil {
		return "", err
	}
	if xmlAPISessionLost(c.spec, text) {
		return "", errHTTPAuth("POST %s: the web UI answered with its login page -- the session expired, and this write was NOT re-sent (log in again and retry it deliberately)", path)
	}
	return text, nil
}

// mergeTokenField mirrors Python _token_form_field (source lines 186-192):
// {} (here, a plain copy of data) for a cookie-session model, or data plus
// {SessionTokenField: token} for a token-session model (only
// LoginSchemeGambit today).
func mergeTokenField(spec *HTTPModelSpec, token string, data map[string]string) map[string]string {
	merged := make(map[string]string, len(data)+1)
	for k, v := range data {
		merged[k] = v
	}
	if spec.SessionTokenField != "" {
		merged[spec.SessionTokenField] = token
	}
	return merged
}

// sessionURL is the URL a GET of path must use, carrying the session token on
// the models that keep one.
func (c *HTTPClient) sessionURL(path string) string {
	reqPath := c.readURL(path)
	if c.spec.SessionTokenField != "" {
		reqPath = appendQueryParam(reqPath, c.spec.SessionTokenField, c.getToken())
	}
	return reqPath
}

// appendQueryParam adds key=value to path's query string, mirroring Python
// _token_params (source lines 178-183) folded into the URL httpx's
// params=... kwarg would build. path may already contain a "?" (the
// GS728TPP GoAhead read paths carry a literal query already), so this
// appends with "&" in that case rather than assuming a bare path.
func appendQueryParam(path, key, value string) string {
	sep := "?"
	if strings.Contains(path, "?") {
		sep = "&"
	}
	return path + sep + key + "=" + url.QueryEscape(value)
}

// ---------------------------------------------------------------------
// Low-level request plumbing
// ---------------------------------------------------------------------

// newRequest builds a request for path (which must start with "/"),
// attaching the Referer/Origin headers baked in at construction when
// spec.NeedsReferer (dossier §6.6) -- Go's http.Client has no per-client
// default-header hook the way httpx.Client(headers=...) does, so every
// call site funnels through here instead.
//
// A literal space is percent-encoded to "%20" before the URL is built: at
// least one real HttpModelSpec path -- gs728tpp's MacTablePath, "wcd?{file=
// /Switching/Address Table/DynamicAddresses_master.xml}{ForwardingTable}"
// -- carries an unescaped space in what net/url treats as the RAW QUERY
// (everything after "?"), and unlike u.Path, u.RawQuery is sent to the wire
// VERBATIM by (*http.Request).Write/RequestURI -- never auto-escaped. A raw
// space there breaks HTTP request-line framing and the peer (including this
// package's own httpface_test.go virtual face) answers a bare 400 Bad
// Request before the request even reaches the server's handler. httpx (the
// Python reference's transport) percent-encodes this automatically, which
// is why the Python client never needed a workaround here.
func (c *HTTPClient) newRequest(ctx context.Context, method, path string, body io.Reader, contentType string) (*http.Request, error) {
	if !c.given {
		ctx = httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{GotConn: func(info httptrace.GotConnInfo) {
			local, remote := ipv6.Ends(info.Conn)
			c.ends.Store(&[2]netip.Addr{local, remote})
		}})
	}
	req, err := http.NewRequestWithContext(ctx, method, c.baseURL+strings.ReplaceAll(path, " ", "%20"), body)
	if err != nil {
		return nil, err
	}
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	if c.spec.NeedsReferer {
		req.Header.Set("Referer", c.refererHeader)
		req.Header.Set("Origin", c.originHeader)
	}
	return req, nil
}

// doRequest sends one request via c.client. A GET follows a redirect on the same
// switch; see doRequestNoRedirect for the exceptions. net/http would name the page it
// came from in a Referer, and the GS110EMX's session token is in that URL, so it is
// taken out. A POST follows none: net/http would send it again after a 307 or 308, up
// to ten times.
func (c *HTTPClient) doRequest(ctx context.Context, method, path string, body io.Reader, contentType string) (*http.Response, error) {
	req, err := c.newRequest(ctx, method, path, body, contentType)
	if err != nil {
		return nil, err
	}
	client := *c.client
	client.CheckRedirect = func(next *http.Request, via []*http.Request) error {
		switch {
		case method == http.MethodPost:
			return http.ErrUseLastResponse
		case !sameSwitch(c.spec, via[len(via)-1].URL, next.URL):
			return &elsewhereError{to: c.withoutSecrets(next.URL), hint: askForHTTPS(c.spec, c.withoutSecrets(next.URL)), login: leadsToLogin(c.spec, next.URL)}
		case len(via) >= 10: // as net/http does by itself
			return errors.New("stopped after 10 redirects")
		}
		if !c.spec.NeedsReferer {
			next.Header.Del("Referer")
		}
		return nil
	}
	page, _, _ := strings.Cut(path, "?") // the GS110EMX's token follows
	if rows := c.spec.VlanRowsPath; rows != "" && (page == rows || page == rows+"/a1") &&
		(method == http.MethodPost || c.spec.Scheme != LoginSchemeGambit) {
		client.Timeout = vlanRowsTimeout
	}
	return client.Do(req) //nolint:bodyclose // callers close resp.Body themselves (they need it before closing, to read the body).
}

// postLogin posts the login form. What the M4300 and Plus models answer to it was
// never recorded, and their cookie could come from a page behind a redirect. So a 301,
// 302 or 303 is followed, with a GET that has no body. The password is sent once and
// to one place: a 307 or 308, which asks for the form again, is not followed, nor is a
// redirect to another host.
func (c *HTTPClient) postLogin(ctx context.Context, path string, form io.Reader) (*http.Response, error) {
	req, err := c.newRequest(ctx, http.MethodPost, path, form, "application/x-www-form-urlencoded")
	if err != nil {
		return nil, err
	}
	client := *c.client
	client.CheckRedirect = func(next *http.Request, via []*http.Request) error {
		if next.Method != http.MethodGet || !sameSwitch(c.spec, via[len(via)-1].URL, next.URL) {
			return http.ErrUseLastResponse
		}
		if len(via) >= 10 { // as net/http does by itself
			return errors.New("stopped after 10 redirects")
		}
		return nil
	}
	return client.Do(req) //nolint:bodyclose // caller closes resp.Body.
}

// sameSwitch reports whether a redirect stays on the same host, port and scheme. One from
// http to https on the same host counts too, but not on a model where HTTPS can be asked
// for: there the caller says which of the two is used. The others have no other way to it.
func sameSwitch(spec *HTTPModelSpec, from, to *url.URL) bool {
	if !strings.EqualFold(from.Hostname(), to.Hostname()) {
		return false
	}
	port := func(u *url.URL) string {
		if u.Port() == "" {
			return map[string]string{"http": "80", "https": "443"}[u.Scheme]
		}
		return u.Port()
	}
	return from.Scheme == to.Scheme && port(from) == port(to) ||
		from.Scheme == "http" && to.Scheme == "https" && !spec.asksForHTTPS()
}

// loginRedirectTarget is where resp redirects to, without the query.
func (c *HTTPClient) loginRedirectTarget(resp *http.Response) string {
	to, err := resp.Location()
	if err != nil {
		return ""
	}
	return c.withoutSecrets(to)
}

// withoutSecrets is u for an error: without a user, a password and the query, and with
// what the client knows to be a secret hidden in the rest.
func (c *HTTPClient) withoutSecrets(u *url.URL) string {
	return c.HideSecrets(u.Scheme + "://" + u.Host + u.Path)
}

// leadsToLogin reports whether u is the login page, on whichever host.
func leadsToLogin(spec *HTTPModelSpec, u *url.URL) bool {
	return u.Path == spec.LoginPath || strings.Contains(strings.ToLower(u.Path), "login")
}

// elsewhereError is a GET answered with a redirect to another host, scheme or port,
// which was not followed.
type elsewhereError struct {
	to    string // from withoutSecrets
	hint  string // from askForHTTPS
	login bool   // to is the login page
}

func (e *elsewhereError) Error() string {
	return fmt.Sprintf("the switch answered with a redirect to %q, another address, which is not followed%s", e.to, e.hint)
}

// askForHTTPS is what an error about a redirect to that address adds.
func askForHTTPS(spec *HTTPModelSpec, to string) string {
	if !strings.HasPrefix(to, "https:") || !spec.asksForHTTPS() {
		return ""
	}
	return "; if the switch wants HTTPS, that has to be asked for"
}

// doRequestNoRedirect sends a GET that does NOT follow redirects, for the
// XML_API login. Python does so for its first GET only (follow_redirects=False,
// dossier §6.1/§7.1): CheckRedirect: http.ErrUseLastResponse is Go's idiom for
// "give me the 3xx response itself". Reuses c.client's Transport/Jar/
// Timeout so this one-off client shares connection/cookie state.
func (c *HTTPClient) doRequestNoRedirect(ctx context.Context, path string) (*http.Response, error) {
	req, err := c.newRequest(ctx, http.MethodGet, path, nil, "")
	if err != nil {
		return nil, err
	}
	noRedirect := &http.Client{
		Transport: c.client.Transport,
		Jar:       c.client.Jar,
		Timeout:   c.client.Timeout,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	return noRedirect.Do(req) //nolint:bodyclose // caller closes resp.Body.
}

// readBody fully reads and returns resp.Body as a string (httpx downloads
// the whole body eagerly by default; net/http requires an explicit read --
// this is that read, shared by every call site).
func readBody(resp *http.Response) (string, error) {
	data, err := io.ReadAll(resp.Body)
	if err != nil {
		return "", err
	}
	return string(data), nil
}

// encodeBody encodes the form of a page. A gs110emx gets a space as %20 in every form. Its
// port page sends the form from a script that is noted to URL-encode the text, which would be
// %20; the script was not kept. Whether the switch takes a "+" for a space is not known.
func (c *HTTPClient) encodeBody(data map[string]string) string {
	if isGS110EMXDialect(c.spec) {
		return strings.ReplaceAll(encodeForm(data), "+", "%20") // a real + is %2B
	}
	return encodeForm(data)
}

// encodeForm form-urlencodes data, mirroring httpx's data=... kwarg.
func encodeForm(data map[string]string) string {
	values := url.Values{}
	for k, v := range data {
		values.Set(k, v)
	}
	return values.Encode()
}

// ---------------------------------------------------------------------
// GET retry-on-dropped-connection (dossier §6.4/§7.1)
// ---------------------------------------------------------------------

// isDroppedConnection reports whether err looks like httpx.RemoteProtocolError
// -- a connection that was dropped mid-request (the server closed it before
// sending a full response) -- as opposed to any OTHER transport failure
// (DNS/dial failure, TLS handshake failure, timeout: httpx's
// ConnectError/TimeoutException family, which Python's retry helper does
// NOT catch and so does NOT retry). Only this narrower class is retried;
// see getWithRetry.
func isDroppedConnection(err error) bool {
	if err == nil || errors.Is(err, model.ErrIdentityMismatch) {
		return false
	}
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
		return true
	}
	msg := err.Error()
	return strings.Contains(msg, "EOF") ||
		strings.Contains(msg, "connection reset") ||
		strings.Contains(msg, "server closed idle connection")
}

// wrapTransportErr mirrors client.py's f"{method} {path} transport error:
// {exc}" message shape (e.g. source lines 374-375, 390-391).
func wrapTransportErr(method, path string, err error) error {
	return errHTTPCause(err, "%s %s transport error", method, path)
}

// attemptGet performs exactly one GET+body-read attempt against reqPath,
// returning the RAW (unwrapped) error so getWithRetry can classify it via
// isDroppedConnection before deciding whether to retry or wrap-and-return.
func (c *HTTPClient) attemptGet(ctx context.Context, reqPath string) (int, string, error) {
	resp, err := c.doRequest(ctx, http.MethodGet, reqPath, nil, "")
	if err != nil {
		return 0, "", err
	}
	defer func() { _ = resp.Body.Close() }()
	text, err := readBody(resp)
	if err != nil {
		return 0, "", err
	}
	return resp.StatusCode, text, nil
}

// getWithRetry mirrors Python _retry_on_dropped_connection wired into
// get_page (source lines 213-223, 370-375): reqPath is the actual request
// URL (session-prefixed / token-suffixed); displayPath is the caller's
// original path, used in error messages exactly like Python's retry
// context uses the ORIGINAL path, not the rewritten url. A non-dropped-
// connection error is wrapped and returned immediately, with NO retry
// (matching Python: only httpx.RemoteProtocolError is caught by the retry
// loop at all -- any other httpx.HTTPError propagates straight out of the
// single attempt). Exhausting all droppedConnectionRetries+1 attempts on a
// genuinely dropped connection wraps the last error as "connection dropped
// by switch".
func (c *HTTPClient) getWithRetry(ctx context.Context, reqPath, displayPath string) (int, string, error) {
	var lastErr error
	for attempt := 0; attempt <= droppedConnectionRetries; attempt++ {
		status, text, err := c.attemptGet(ctx, reqPath)
		if err == nil {
			return status, text, nil
		}
		if !isDroppedConnection(err) {
			return 0, "", wrapTransportErr("GET", displayPath, err)
		}
		lastErr = err
		if ctx.Err() != nil {
			break
		}
	}
	return 0, "", errHTTPCause(lastErr, "GET %s: connection dropped by switch", displayPath)
}

// postOnce performs exactly one POST+body-read attempt, wrapping any
// transport failure immediately -- POST is NEVER retried (dossier §6.4).
// A redirect is an error too, a redirectedError. Errors name path, since reqPath can have
// the session in it.
func (c *HTTPClient) postOnce(ctx context.Context, reqPath, path string, body io.Reader, contentType string) (int, string, error) {
	resp, err := c.doRequest(ctx, http.MethodPost, reqPath, body, contentType)
	if isBadLocation(err) {
		return 0, "", &redirectedError{path: path}
	}
	if err != nil {
		return 0, "", postTransportErr(path, err)
	}
	defer func() { _ = resp.Body.Close() }()
	text, err := readBody(resp)
	if err != nil {
		return 0, "", postTransportErr(path, err)
	}
	if resp.StatusCode >= 300 && resp.StatusCode < 400 {
		return 0, "", c.redirected(path, resp)
	}
	return resp.StatusCode, text, nil
}

// postTransportErr is a POST whose connection failed. Only if there never was one is it
// known that the switch did not get the request.
func postTransportErr(path string, err error) error {
	var network *net.OpError
	if errors.Is(err, model.ErrIdentityMismatch) || errors.As(err, &network) && network.Op == "dial" {
		return &notSentError{errHTTPCause(err, "POST %s transport error; this request was not sent", path), true}
	}
	return &unknownOutcomeError{errHTTPCause(err, "POST %s transport error; it is not known whether the request was applied, and it was NOT re-sent", path)}
}

// postFailed ends a POST for which postOnce returned err.
func (c *HTTPClient) postFailed(ctx context.Context, generation int, err error) error {
	end := sessionUnknown
	var redirect *redirectedError
	if errors.As(err, &redirect) && redirect.login {
		end = sessionLost
	}
	if stopped := c.requestDone(ctx, generation, end); stopped != nil {
		return fmt.Errorf("%w; %w", err, stopped)
	}
	return err
}

// redirectedError is a POST answered with a redirect, which was not followed. No
// capture has one. It says nothing of whether the switch acted on the request.
type redirectedError struct {
	path   string
	status int    // 0 if net/http could not read the address, as it then hides the answer
	to     string // without the query, and with secrets hidden
	login  bool   // to is the login page: the session is gone
	other  bool   // to is on another host, scheme or port, and names it
	hint   string // see askForHTTPS
}

func (c *HTTPClient) redirected(path string, resp *http.Response) *redirectedError {
	e := &redirectedError{path: path, status: resp.StatusCode}
	if to, err := resp.Location(); err == nil {
		e.to = c.HideSecrets(to.Path)
		e.login = leadsToLogin(c.spec, to)
		if resp.Request != nil && !sameSwitch(c.spec, resp.Request.URL, to) {
			e.to, e.other = c.withoutSecrets(to), true
			e.hint = askForHTTPS(c.spec, e.to)
		}
	}
	return e
}

func (e *redirectedError) Error() string {
	if e.status == 0 {
		return fmt.Sprintf("POST %s: the request was sent, but %s; it is not known whether the request was applied, and it was NOT re-sent: %s", e.path, errBadLocation, e.Unwrap())
	}
	to := "to no address"
	if e.other { // perhaps the switch's new one
		to = fmt.Sprintf("to %q, another address%s", e.to, e.hint)
	} else if e.login {
		to = fmt.Sprintf("to its login page %q, so the session is gone", e.to)
	} else if e.to != "" {
		to = fmt.Sprintf("to %q", e.to)
	}
	return fmt.Sprintf("POST %s: the request was sent, but the switch answered HTTP %d, a redirect %s; it is not known whether the request was applied, and it was NOT re-sent: %s", e.path, e.status, to, e.Unwrap())
}

func (e *redirectedError) Unwrap() error {
	if e.login {
		return model.ErrHTTPAuth
	}
	return model.ErrHTTP
}

// ---------------------------------------------------------------------
// Shared response validation + cookie helpers
// ---------------------------------------------------------------------

// gambitBounceMax bounds the size of the GS110EMX's login-redirect page, which
// is 298 bytes. A full page that merely contains the words, say in a port
// description, is far larger.
const gambitBounceMax = 1024

// isGambitBounce reports whether text is the page a GS110EMX answers any
// request with when it does not hold the request's token. It decides whether a
// write is reported as not applied, so it matches the body tag and the size.
func isGambitBounce(text string) bool {
	return len(text) <= gambitBounceMax && strings.Contains(text, `<body onLoad="RedirectToLoginPage()">`)
}

// isLoginPage reports whether text is spec's login page, which a switch may send
// with HTTP 200 to a request whose session has died. It is told by the fields the
// login itself needs: the password field, or the Plus login's rand. No captured
// page but the login pages has either field.
//
// On a model that logs in at /login.cgi, a page that only sends the browser there
// counts too. A GS308EP answers with one, so its sister gs305ep is taken to. What
// the gs105pe sends is not known.
//
// Not measured: the M4300 login page, and what any other switch but the GS110EMX
// and GS728TPP sends for a dead session.
func isLoginPage(spec *HTTPModelSpec, text string) bool {
	if spec.Scheme == LoginSchemeXMLAPI {
		return false // xmlAPISessionLost
	}
	if m := redirectRE.FindStringSubmatch(text); m != nil && spec.Scheme == LoginSchemeMergeHashCGI && m[1] == spec.LoginPath {
		return true
	}
	for _, m := range inputTagRE.FindAllString(text, -1) {
		for _, name := range inputNameRE.FindAllStringSubmatch(m, -1) {
			if name[1] == spec.PasswordField || spec.NeedsRand && name[1] == "rand" {
				return true
			}
		}
	}
	return false
}

var (
	inputTagRE  = regexp.MustCompile(`(?i)<input\b[^>]*>`)
	inputNameRE = regexp.MustCompile(`(?i)\b(?:name|id)=["']?([\w-]+)`)
	// redirectRE matches a page that has nothing but a script that opens another
	// page. A page with a body may well mention /login.cgi in its scripts.
	redirectRE = regexp.MustCompile(`(?s)top\.location\.href\s*=\s*["']([^"']*)["']\s*;?\s*</script>\s*</head>\s*<body>\s*</body>\s*</html>\s*$`)
)

// errPostLoginPage is a POST answered with the login page. Unlike the GS110EMX's
// redirect (postBouncedError), nobody has measured whether the switch acts on
// the request first.
func errPostLoginPage(path string, stopped error) error {
	err := errHTTPAuth("POST %s: the request was sent, but the switch answered with its login page, so the session is gone; it is not known whether the request was applied, and it was NOT re-sent", path)
	if stopped != nil {
		err = fmt.Errorf("%w; %w", err, stopped)
	}
	return &unknownOutcomeError{err}
}

// isScript reports whether text is the script at path, and not a page sent in its place.
func isScript(path, text string) bool {
	path, _, _ = strings.Cut(path, "?")
	return strings.HasSuffix(path, ".js") && !strings.HasPrefix(strings.TrimLeft(text, "\ufeff \t\r\n"), "<")
}

// redirectsToLogin reports whether a page that was read says that it leads to the
// login page. It decides both what validateResponse reports and whether the client
// logs in again.
func redirectsToLogin(text string) bool {
	return isGambitBounce(text) || strings.Contains(strings.ToLower(text), "redirect to login")
}

// validateResponse mirrors Python _validate_response (source lines
// 268-283): status>=400 is always an error wrapping model.ErrHTTP; a
// non-empty path ALSO checks bodyText for a case-insensitive "redirect to
// login" substring (a mid-session soft-bounce back to the login page some
// firmware use instead of a hard 401/403), wrapping model.ErrHTTPAuth.
// path=="" (every login call site, and every post_*) skips that second
// check -- mirrors Python's path=None default.
func validateResponse(status int, bodyText, context, path string) error {
	if status >= 400 {
		return &statusError{context, status}
	}
	if path != "" && redirectsToLogin(bodyText) {
		return errHTTPAuth("session lost fetching %s", path)
	}
	return nil
}

// statusError is the HTTP status of an answer that is an error.
type statusError struct {
	request string
	status  int
}

func (e *statusError) Error() string {
	return fmt.Sprintf("%s returned HTTP %d: %v", e.request, e.status, model.ErrHTTP)
}

func (e *statusError) Unwrap() error { return model.ErrHTTP }

// loginError marks an error of the login, for [IsPageError].
type loginError struct{ error }

func (e *loginError) Unwrap() error { return e.error }

// vlanError marks an error about the VLAN that was asked for, for [IsPageError]: the
// page was read well, and shows that the write is not possible.
type vlanError struct{ error }

func (e *vlanError) Unwrap() error { return e.error }

// IsPageError reports whether err is about a page itself: the switch answered its
// request with an HTTP error, or with a page that this library cannot interpret.
// It is false for a failed login, a lost session and a failed connection, which say
// nothing about the page that was asked for, and for a VLAN that a well-read page shows
// to be missing or there already.
func IsPageError(err error) bool {
	var login *loginError
	var vlan *vlanError

	if errors.As(err, &login) || errors.As(err, &vlan) || errors.Is(err, model.ErrHTTPAuth) {
		return false
	}
	var status *statusError
	return errors.Is(err, model.ErrHTTPUnexpectedPage) || errors.As(err, &status)
}

// errHTTPAuth wraps model.ErrHTTPAuth with a formatted message, the
// login/session-loss counterpart to types.go's errHTTP (which wraps the
// more general model.ErrHTTP).
func errHTTPAuth(format string, a ...any) error {
	return fmt.Errorf("%s: %w", fmt.Sprintf(format, a...), model.ErrHTTPAuth)
}

// errHTTPCause wraps model.ErrHTTP AND cause (a Go 1.20+ multi-%w Errorf),
// so errors.Is matches either the general HTTP sentinel or the underlying
// transport/encoding error -- mirrors nsdp/client.go's errNSDPCause. Used
// for every genuine net/http (or stdlib encoding) failure client.go wraps;
// contrast types.go's errHTTP, used for logical/structural failures (a bad
// status code, a missing cookie) with no underlying Go error to preserve.
//
// net/http puts the request URL in its errors. Ours can carry the session token
// or, on the GS728TPP's login, the password, so only the reason is kept. A redirect's
// address can carry the token too.
//
// A server that is not the pinned one is no HTTP failure, and its error says all there is
// to say.
func errHTTPCause(cause error, format string, a ...any) error {
	var other *pin.MismatchError
	if errors.As(cause, &other) {
		return other
	}
	var urlErr *url.Error
	if errors.As(cause, &urlErr) {
		cause = urlErr.Err
	}
	if isBadLocation(cause) {
		cause = errBadLocation
	}
	return fmt.Errorf("%s: %w: %w", fmt.Sprintf(format, a...), model.ErrHTTP, cause)
}

var errBadLocation = errors.New("the switch answered with a redirect to an address that cannot be read")

// isBadLocation reports whether err is net/http's for a Location header that it cannot
// parse. It has no type, and quotes the header.
func isBadLocation(err error) bool {
	return err != nil && strings.Contains(err.Error(), "failed to parse Location header")
}

// cookieURL is the URL every cookie-jar lookup/set uses: the client's own
// base origin's root path, which is where every login response sets its
// session cookie (default Path, per RFC 6265, is the directory of the
// request that set it -- every login_path used by this package is directly
// under "/").
func (c *HTTPClient) cookieURL() *url.URL {
	u, _ := url.Parse(c.baseURL + "/")
	return u
}

// hasCookie mirrors Python _check_authed's `spec.cookie_name not in
// cookies` check (source lines 155-160).
func (c *HTTPClient) hasCookie(name string) bool {
	for _, ck := range c.client.Jar.Cookies(c.cookieURL()) {
		if ck.Name == name {
			return true
		}
	}
	return false
}

// setCookie mirrors Python _apply_xml_api_login's cookies.set(...) calls
// (source lines 150-152): the GS728TPP GoAhead firmware never sends
// Set-Cookie itself, so the client sets these three into its own jar.
func (c *HTTPClient) setCookie(name, value string) {
	c.client.Jar.SetCookies(c.cookieURL(), []*http.Cookie{{Name: name, Value: value}})
}

// deleteCookie mirrors Python loginXMLAPI's re-login-path
// `self._client.cookies.delete(stale)` calls (parity commit 64ac7c7).
// net/http/cookiejar.Jar exposes no direct delete method, but per RFC 6265
// (and (*cookiejar.Jar).newEntry's own handling of it) a cookie submitted
// via SetCookies with a negative MaxAge is a removal instruction, not a
// value to store -- the jar drops any existing entry for that name instead
// of keeping this one. Uses the SAME cookieURL every set/delete call in
// this file does, so the jar's internal (host, path) key always matches.
func (c *HTTPClient) deleteCookie(name string) {
	c.client.Jar.SetCookies(c.cookieURL(), []*http.Cookie{{Name: name, MaxAge: -1}})
}

// postBouncedError is a POST that was answered with the login redirect: the
// session is gone and the switch did not act on the request.
type postBouncedError struct {
	path    string
	stopped error // set if the client has stopped logging in
}

func (e *postBouncedError) Error() string {
	msg := fmt.Sprintf("POST %s: the switch answered with its login redirect; the session is gone, and this request was NOT applied and NOT re-sent: %s", e.path, model.ErrHTTPAuth)
	if e.stopped != nil {
		msg += "; " + e.stopped.Error()
	}
	return msg
}

func (e *postBouncedError) Unwrap() error { return model.ErrHTTPAuth }

// unknownOutcomeError is a POST that the switch may have acted on, and says so.
type unknownOutcomeError struct{ error }

func (e *unknownOutcomeError) Unwrap() error { return e.error }

// notSentError is a POST that was not sent, because there was no session or no
// connection for it. An earlier request of the same call may have been sent.
type notSentError struct {
	error
	said bool // the text says so already
}

func (e *notSentError) Unwrap() error { return e.error }

// NotSent marks err, from a [Session], as the reason why a request was not sent at all.
// A [Writer] otherwise has to say that the change may have been made. The errors of
// [HTTPClient] are marked already.
func NotSent(err error) error { return &notSentError{error: err} }

// errSelect is the error for a POST that failed with err and that only selects the VLAN
// that a page shows. What err says of the request would sound like a change otherwise.
func errSelect(vlan int, err error) error {
	return fmt.Errorf("selecting VLAN %d to read it, which changes nothing: %w", vlan, err)
}

// errWrite is the error for the write what, whose request failed with err.
func errWrite(what string, err error) error {
	var bounced *postBouncedError
	var redirect *redirectedError
	var unknown *unknownOutcomeError
	var notSent *notSentError
	switch {
	case errors.As(err, &bounced), errors.As(err, &redirect), errors.As(err, &unknown),
		errors.As(err, &notSent) && notSent.said: // which say it all
		return fmt.Errorf("%s: %w", what, err)
	case errors.As(err, &notSent):
		return fmt.Errorf("%s: this request was not sent: %w", what, err)
	}
	return fmt.Errorf("%s: the request failed, and it is not known whether the change was applied: %w", what, err)
}
