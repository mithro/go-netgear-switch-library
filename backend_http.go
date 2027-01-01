// backend_http.go: the HTTP BackendBuilder/WriteBackendBuilder, registered
// into dispatch.go's/write_dispatch.go's registries from THIS file's own
// init() -- follows backend_nsdp.go's exact shape (see that file's own doc
// comment, and backend_snmp.go's, for the pattern rationale: a root-package
// shim per backend, since only code in THIS package can reach Switch's
// unexported fields). Ported from src/netgear_switch/_dispatch.py's
// build_sync_http_client/_require_http_password/http_reads_supported and
// sync_api.py's HTTP branches of _reader_for/_writer_for/upload_certificate/
// _cert_writer (the normative source; that repo is read-only from here).
// Any discrepancy between this file and the pinned Python source is a bug
// in this file. See D-HTTP-F (docs/superpowers/plans/
// 2026-07-31-slice-06-dossier-http-readwrite-face.md) §6-§7 for the full
// porting dossier this implements.
//
// The reads_verified gate (httpReadsSupported below) is checked as the
// LITERAL FIRST statement in both buildHTTPReader and buildHTTPWriter --
// BEFORE any password resolution or session construction -- mirroring
// Python's exact ordering (dossier §7.2): a model whose HTTP reads/writes
// are UNVERIFIED-pending-capture must refuse with a plain
// UnsupportedCapabilityError, never a CredentialError from resolving a web
// password this backend will never use. Session construction itself is
// ALSO deferred past that point via lazyHTTPSession (mirroring Python's
// _LazyHttpSession): an op that refuses honestly without ever touching the
// wire (e.g. GetPoE on a model with no PoE page) must never trigger HTTP
// password resolution or a live connection either -- only an op HTTP
// actually ends up serving pays that cost.

package netgearswitch

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/mithro/go-netgear-switch-library/capabilities"
	"github.com/mithro/go-netgear-switch-library/model"
	"github.com/mithro/go-netgear-switch-library/snmp"
	"github.com/mithro/go-netgear-switch-library/webui"
)

func init() {
	registerBackend(model.BackendHTTP, buildHTTPReader)
	registerWriteBackend(model.BackendHTTP, buildHTTPWriter)
}

// requireHTTPPassword mirrors Python's _require_http_password: a nil OR
// EMPTY-STRING password is rejected with an error wrapping
// model.ErrCredential naming host -- a falsy check, matching the write-side
// SNMP-community gate's stricter semantics (requireSNMPWriteCommunity), NOT
// the NSDP password gate's nil-only check (requireNSDPPassword) -- this
// codebase's three password/community gates are deliberately non-uniform;
// see each one's own doc comment.
func requireHTTPPassword(host string, password *string) (string, error) {
	if password == nil || *password == "" {
		return "", fmt.Errorf("no HTTP password configured for %q: %w", host, model.ErrCredential)
	}
	return *password, nil
}

// httpHost is the host[:port] of spec's web UI. A port in host is used as
// given; without one, a model on a non-standard port (m4300-16x's :49152) gets
// that. An IPv6 address may be written with or without brackets. Anything else
// is returned unchanged for webui.NewHTTPClient to judge.
func httpHost(host string, spec *webui.HTTPModelSpec) string {
	name, port := splitHost(host)
	if addr, err := netip.ParseAddr(name); err == nil && addr.Is6() {
		name = "[" + strings.ReplaceAll(name, "%", "%25") + "]" // a zone's % is escaped in a URL
	} else if strings.ContainsAny(name, ":[]") {
		return host
	}
	if port == "" && spec.WebPort != nil {
		port = strconv.Itoa(*spec.WebPort)
	}
	if port == "" || spec.Secure && port == strconv.Itoa(defaultHTTPSPort) {
		return name // as a browser writes it in Host, Referer and Origin
	}
	return name + ":" + port
}

// httpReadsSupported mirrors Python's http_reads_supported(model): false if
// m has no HTTP backend at all, or its HTTPModelSpec is missing/its
// ReadsVerified flag is false. The facade uses this to gate BOTH HTTP reads
// and HTTP writes (Python reuses the same function for its "_writer_for"
// HTTP branch too -- there is no separate http_writes_supported).
func httpReadsSupported(m *model.SwitchModel) bool {
	if !m.HasBackend(model.BackendHTTP) {
		return false
	}
	spec, err := webui.HTTPSpec(m)
	if err != nil {
		return false
	}
	return spec.ReadsVerified
}

// buildDefaultHTTPSession resolves sw's OWN httpPassword resolveOnce cell
// and builds a not-yet-connected webui.HTTPClient targeting
// sw.webHost(spec) -- mirroring build_sync_http_client. No I/O:
// webui.NewHTTPClient only constructs an http.Client/cookie jar; the first
// real network request happens on first Login/GetPage/PostForm/etc, which
// is why this is safe to call from lazyHTTPSession's deferred build
// closure (never eagerly, from a BackendBuilder itself, per this file's own
// package doc comment).
func buildDefaultHTTPSession(sw *Switch, spec *webui.HTTPModelSpec) (webui.Session, error) {
	password, err := sw.httpPassword.resolve()
	if err != nil {
		return nil, err
	}
	required, err := requireHTTPPassword(sw.host, password)
	if err != nil {
		return nil, err
	}
	var opts []webui.ClientOption
	if sw.httpsCertificateList != nil {
		opts = append(opts, webui.WithCertificateSHA256(sw.httpsCertificateList.Fingerprints()...))
	}
	return webui.NewHTTPClient(sw.webHost(spec), required, spec, opts...), nil
}

// httpSession returns s's injected webui.Session as-is (WithHTTPClient), or
// the SAME lazily-built default lazyHTTPSession every call returns --
// cached on s.httpSessionCache so the reader, the writer AND
// UploadCertificate all share ONE login session (one password resolution,
// one cookie jar/Gambit token), mirroring Python's single memoized
// self._built_http_client reused by _reader_for/_writer_for/_cert_writer
// alike. The returned session defers its own first build (and therefore
// password resolution) until its first actual Login/GetPage/PostForm/etc
// call -- see lazyHTTPSession's own doc comment. Receiver named `s`,
// matching switch.go's/switch_write.go's own convention for every other
// *Switch method (backend_http.go's remaining functions all take `sw
// *Switch` as a plain PARAMETER, mirroring backend_nsdp.go/backend_snmp.go's
// BackendBuilder-function convention instead -- only an actual METHOD
// receiver follows switch.go's naming).
func (s *Switch) httpSession(spec *webui.HTTPModelSpec) webui.Session {
	if s.httpClient != nil {
		return s.httpClient
	}
	s.httpSessionMu.Lock()
	defer s.httpSessionMu.Unlock()
	if s.httpSessionCache == nil {
		s.httpSessionCache = newLazyHTTPSession(func() (webui.Session, error) { return buildDefaultHTTPSession(s, spec) })
	}
	return s.httpSessionCache
}

// buildHTTPReader is the BackendBuilder registered for model.BackendHTTP:
// the reads_verified gate (httpReadsSupported) runs FIRST -- before
// webui.HTTPSpec is even resolved a second time or any session is touched
// -- then wraps sw's shared HTTP session in a *webui.Reader via
// webui.NewReader, which itself re-checks the SAME gate (belt-and-braces;
// see webui/reader.go's NewReader doc comment) but never touches the
// session either. *webui.Reader already satisfies the BackendReader
// interface verbatim, so no adapter shim is needed.
func buildHTTPReader(sw *Switch) (BackendReader, error) {
	if !httpReadsSupported(sw.model) {
		return nil, fmt.Errorf("model %q HTTP reads are UNVERIFIED-pending-capture: %w", sw.model.Key, model.ErrUnsupportedCapability)
	}
	spec, err := sw.webSpec()
	if err != nil {
		return nil, err
	}
	r, err := webui.NewReader(sw.httpSession(spec), sw.model)
	if err != nil {
		return nil, err
	}
	return httpReader{r, sw.model}, nil
}

// httpReader is a webui.Reader whose errors say what a page rests on, if that is
// not a capture of this project. Somebody whose switch sends another page should
// learn that from the error.
type httpReader struct {
	*webui.Reader
	model *model.SwitchModel
}

// GetPorts implements [BackendReader].
func (r httpReader) GetPorts(ctx context.Context) ([]model.PortStatus, error) {
	v, err := r.Reader.GetPorts(ctx)
	return v, withCaveat(r.model, "get_ports", err)
}

// GetStats implements [BackendReader].
func (r httpReader) GetStats(ctx context.Context) ([]model.PortStats, error) {
	v, err := r.Reader.GetStats(ctx)
	return v, withCaveat(r.model, "get_stats", err)
}

// GetVLANs implements [BackendReader].
func (r httpReader) GetVLANs(ctx context.Context) ([]model.VLANInfo, error) {
	v, err := r.Reader.GetVLANs(ctx)
	return v, withCaveat(r.model, "get_vlans", err)
}

// GetVLAN reads one VLAN, as [webui.Reader.GetVLAN] does.
func (r httpReader) GetVLAN(ctx context.Context, vlan int) (*model.VLANInfo, error) {
	v, err := r.Reader.GetVLAN(ctx, vlan)
	return v, withCaveat(r.model, "get_vlans", err)
}

// GetPVIDs implements [BackendReader].
func (r httpReader) GetPVIDs(ctx context.Context) ([]model.Pvid, error) {
	v, err := r.Reader.GetPVIDs(ctx)
	return v, withCaveat(r.model, "get_pvids", err)
}

// GetPoE implements [BackendReader].
func (r httpReader) GetPoE(ctx context.Context) ([]model.PoEStatus, error) {
	v, err := r.Reader.GetPoE(ctx)
	return v, withCaveat(r.model, "get_poe", err)
}

// withCaveat adds the caveat of op to err, if err is about a page and not about the
// login or the connection, and names NSDP where that has the operation.
func withCaveat(m *model.SwitchModel, op string, err error) error {
	if !webui.IsPageError(err) {
		return err
	}
	c, lookupErr := capabilities.ForKey(m.Key, model.BackendHTTP, op)
	if lookupErr != nil || c.Caveat == "" {
		return err
	}
	hint := ""
	if other, otherErr := capabilities.ForKey(m.Key, model.BackendNSDP, op); otherErr == nil && other.Support == capabilities.SupportSupported {
		hint = "; the backend nsdp has this operation too"
	}
	return fmt.Errorf("%w (%s%s)", err, c.Caveat, hint)
}

// buildHTTPWriter is the WriteBackendBuilder registered for
// model.BackendHTTP: gated on the SAME httpReadsSupported check as
// buildHTTPReader (mirroring Python's _writer_for HTTP branch, which reuses
// http_reads_supported verbatim for writes too -- there is no separate
// "http_writes_supported"), checked BEFORE any session use. Wraps sw's
// shared HTTP session in a *webui.Writer via webui.NewWriter (passing
// sw.protectedPorts through), then wraps THAT in httpWriterAdapter to fill
// the two BackendWriter methods package webui's Writer doesn't define under
// the shared signature (CyclePoE/ClearPoEFault).
func buildHTTPWriter(sw *Switch) (BackendWriter, error) {
	if !httpReadsSupported(sw.model) {
		return nil, fmt.Errorf("model %q HTTP writes are UNVERIFIED-pending-capture: %w", sw.model.Key, model.ErrUnsupportedCapability)
	}
	spec, err := sw.webSpec()
	if err != nil {
		return nil, err
	}
	writer, err := webui.NewWriter(sw.httpSession(spec), sw.model, webui.WithProtectedPorts(sw.protectedPorts...))
	if err != nil {
		return nil, err
	}
	return &httpWriterAdapter{Writer: writer, model: sw.model, noSaveConfig: noSaveConfig{sw.model.Key}}, nil
}

// httpWriterAdapter wraps *webui.Writer to satisfy the full 9-method
// BackendWriter interface: package webui's Writer implements 7 of those
// verbatim, plus CyclePoE/ClearPoEFault under a DIFFERENT signature (no
// timeouts parameter -- HTTP's PoE-cycle mechanism is fire-and-forget,
// never polled; see webui/writer.go's own package doc comment). This
// adapter DROPS the timeouts argument and delegates -- unlike
// nsdpWriterAdapter's CyclePoE/ClearPoEFault (constant
// ErrUnsupportedCapability stubs, since NSDP has no PoE-cycle mechanism at
// all), HTTP genuinely has one on every managed/FASTPATH model, so this
// adapter forwards rather than refuses.
type httpWriterAdapter struct {
	*webui.Writer
	noSaveConfig
	model *model.SwitchModel
}

// SetPoE implements [BackendWriter]. Its errors, and those of the methods below, say
// what a page rests on, as those of httpReader do.
func (a *httpWriterAdapter) SetPoE(ctx context.Context, port int, on, force bool) error {
	return withCaveat(a.model, "set_poe", a.Writer.SetPoE(ctx, port, on, force))
}

// SetPoEConfig implements [BackendWriter].
func (a *httpWriterAdapter) SetPoEConfig(ctx context.Context, port int, c model.PoEConfig, force bool) error {
	return withCaveat(a.model, "set_poe_config", a.Writer.SetPoEConfig(ctx, port, c, force))
}

// SetPVID implements [BackendWriter].
func (a *httpWriterAdapter) SetPVID(ctx context.Context, port, vlan int, force bool) error {
	return withCaveat(a.model, "set_pvid", a.Writer.SetPVID(ctx, port, vlan, force))
}

// SetVlanMembership implements [BackendWriter].
func (a *httpWriterAdapter) SetVlanMembership(ctx context.Context, vlanID, port int, mode model.VlanMode, force bool) error {
	return withCaveat(a.model, "set_vlan_membership", a.Writer.SetVlanMembership(ctx, vlanID, port, mode, force))
}

// CreateVlan implements [BackendWriter].
func (a *httpWriterAdapter) CreateVlan(ctx context.Context, vlanID int, name string) error {
	return withCaveat(a.model, "create_vlan", a.Writer.CreateVlan(ctx, vlanID, name))
}

// DeleteVlan implements [BackendWriter].
func (a *httpWriterAdapter) DeleteVlan(ctx context.Context, vlanID int, force bool) error {
	return withCaveat(a.model, "delete_vlan", a.Writer.DeleteVlan(ctx, vlanID, force))
}

// CyclePoE power-cycles port's PD over HTTP, dropping the timeouts argument
// (accepted-but-unused, purely so this method's signature matches the
// shared BackendWriter surface) before delegating to *webui.Writer.CyclePoE.
func (a *httpWriterAdapter) CyclePoE(ctx context.Context, port int, _ snmp.PoeCycleTimeouts, force bool) error {
	return withCaveat(a.model, "cycle_poe", a.Writer.CyclePoE(ctx, port, force))
}

// ClearPoEFault clears a PoE fault on port over HTTP, dropping the timeouts
// argument the same way CyclePoE does.
func (a *httpWriterAdapter) ClearPoEFault(ctx context.Context, port int, _ snmp.PoeCycleTimeouts, force bool) error {
	return withCaveat(a.model, "clear_poe_fault", a.Writer.ClearPoEFault(ctx, port, force))
}

// lazyHTTPSession defers webui.Session construction -- and therefore this
// Switch's own httpPassword resolution and the (not-yet-connected, but
// still worth deferring) webui.HTTPClient construction -- until the FIRST
// actual session method call, mirroring Python's _LazyHttpSession (dossier
// D-HTTP-F §7.2). A successful build is cached (never re-built); a FAILED
// build is NOT cached, so the next call retries the resolver from scratch
// (mirroring resolveOnce's own "an error is never marked resolved"
// contract, switch.go) -- e.g. a `!command` HTTP-password secret spec that
// failed once must still get a fresh chance on the next call.
type lazyHTTPSession struct {
	mu      sync.Mutex
	build   func() (webui.Session, error)
	session webui.Session
	retired bool // set by Switch.Close; see retire
}

// newLazyHTTPSession wraps build in a lazyHTTPSession cell.
func newLazyHTTPSession(build func() (webui.Session, error)) *lazyHTTPSession {
	return &lazyHTTPSession{build: build}
}

// resolve returns the cached session if this cell has already built one
// successfully; otherwise it runs build now, caching a successful result.
func (l *lazyHTTPSession) resolve() (webui.Session, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.retired {
		return nil, fmt.Errorf("%w: %w", errRetiredSession, model.ErrHTTP)
	}
	if l.session != nil {
		return l.session, nil
	}
	s, err := l.build()
	if err != nil {
		return nil, err
	}
	l.session = s
	return s, nil
}

// retire returns the session, if one was built, for Switch.Close to end, and
// refuses to build one later. A call that overlaps Close would otherwise open a
// session that nothing can close.
func (l *lazyHTTPSession) retire() webui.Session {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.retired = true
	return l.session
}

var _ webui.Session = (*lazyHTTPSession)(nil)

// Login implements webui.Session by resolving (building on first use) then
// delegating.
func (l *lazyHTTPSession) Login(ctx context.Context) error {
	s, err := l.resolve()
	if err != nil {
		return err
	}
	return s.Login(ctx)
}

// HideSecrets hides the secrets of the session, if there is one, in what a switch
// answered. See [webui.HTTPClient.HideSecrets].
func (l *lazyHTTPSession) HideSecrets(text string, more ...string) string {
	l.mu.Lock()
	defer l.mu.Unlock()
	if s, ok := l.session.(interface {
		HideSecrets(string, ...string) string
	}); ok {
		return s.HideSecrets(text, more...)
	}
	return text
}

// ConnectedTo is [webui.ConnectedTo] for the session, if there is one.
func (l *lazyHTTPSession) ConnectedTo() (local, remote netip.Addr) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return webui.ConnectedTo(l.session)
}

// GetPage implements webui.Session by resolving then delegating.
func (l *lazyHTTPSession) GetPage(ctx context.Context, path string) (string, error) {
	s, err := l.resolve()
	if err != nil {
		return "", err
	}
	return s.GetPage(ctx, path)
}

// PostForm implements webui.Session by resolving then delegating.
func (l *lazyHTTPSession) PostForm(ctx context.Context, path string, data map[string]string) (string, error) {
	s, err := l.resolve()
	if err != nil {
		return "", webui.NotSent(err)
	}
	return s.PostForm(ctx, path, data)
}

// PostMultipart implements webui.Session by resolving then delegating.
func (l *lazyHTTPSession) PostMultipart(ctx context.Context, path string, data map[string]string, file webui.MultipartFile) (string, error) {
	s, err := l.resolve()
	if err != nil {
		return "", webui.NotSent(err)
	}
	return s.PostMultipart(ctx, path, data, file)
}

// PostXML implements webui.Session by resolving then delegating.
func (l *lazyHTTPSession) PostXML(ctx context.Context, path, body string) (string, error) {
	s, err := l.resolve()
	if err != nil {
		return "", webui.NotSent(err)
	}
	return s.PostXML(ctx, path, body)
}

// UploadCertificate installs an HTTPS certificate and private key, both in PEM
// form, through the web UI. It works on the S3300 (gsm7228ps) and the GS728TPP;
// the latter accepts RSA keys only. The M4300s and the GSM7252PS return an
// error wrapping [ErrKnownUnimplemented]; use [Switch.UploadCertificateSCP]
// there. Other models return one wrapping [ErrUnsupportedCapability].
//
// The files are checked first, see [Switch.CheckCertificateAndKey]; the error wraps
// [ErrConfig]. If either file holds both the certificate and the key, only what belongs
// in it is sent. Chain certificates must be in certPEM: those that are only in keyPEM are
// not sent.
// Without force it then always refuses, with an error wrapping [ErrProtectedPort]:
// a bad certificate can lock everyone out of the web UI, and over plain HTTP the
// private key crosses the network unencrypted. On the S3300 [WithHTTPS] avoids that. Add
// [WithHTTPSCertificate], or whatever answers at the switch's address gets the key.
//
// NETGEAR's manuals for both models say that a certificate can be loaded only while HTTPS
// is off. By them an upload over HTTPS cannot work, but an S3300-52X said that it had
// taken one with HTTPS on (July 2026). This does not look whether it is on, nor turn it
// off or on. If the switch refuses, turn HTTPS off, upload, take the error below that
// wraps [ErrCouldNotRead], turn HTTPS on and compare [Switch.GetHTTPSCertificate].
//
// It logs in to the web UI whatever the backend of the Switch is. On the S3300 that makes
// the switch save its running configuration, see [Switch.LoginWarning].
//
// Success means that the switch presents the new certificate, as
// [Switch.GetHTTPSCertificate] shows it. An error wrapping [ErrCertificateNotInUse]
// means that the switch accepted the upload but still presents another one after
// 15 s. One wrapping [ErrCouldNotRead] means that it accepted the upload and nothing
// more is known, which is always so while HTTPS is off. If the reply was lost or not
// recognised, the error says so, and what the switch then presents.
func (s *Switch) UploadCertificate(ctx context.Context, certPEM, keyPEM string, force bool) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if !s.model.HasBackend(model.BackendHTTP) {
		return fmt.Errorf("model %q has no HTTP backend: %w", s.model.Key, model.ErrUnsupportedCapability)
	}
	spec, err := s.webSpec()
	if err != nil {
		return err
	}
	writer, err := webui.NewWriter(s.httpSession(spec), s.model, webui.WithProtectedPorts(s.protectedPorts...))
	if err != nil {
		return err
	}
	var want *x509.Certificate
	if spec.CertUploadPath != "" {
		if want, err = s.checkPair(certPEM, keyPEM, time.Now()); err != nil {
			return err
		}
		if err := s.checkNewCertificate(want); err != nil {
			return err
		}
		if !force {
			switch {
			case spec.Secure && s.httpsCertificateList == nil:
				return errNeedsForce("no certificate is pinned, so whatever answers at the switch's address gets the private key; " +
					"pin the one it has now and the new one, with https.certificate_sha256 in the inventory, --https-certificate-sha256 or WithHTTPSCertificate")
			case spec.Secure:
				return errNeedsForce("a bad certificate can lock everyone out of the web UI, which is used over HTTPS here")
			}
			return errNeedsForce("this model's web UI is plain HTTP, so the private key crosses the network unencrypted")
		}
	}
	err = writer.UploadCertificate(ctx, certPEM, keyPEM, force)
	if errors.Is(err, webui.ErrUploadNotKnown) {
		return s.lookAfterUnknown(ctx, err, want)
	}
	if err != nil {
		return err
	}
	return s.confirmCertificate(ctx, "the switch accepted the certificate", want, nil)
}
