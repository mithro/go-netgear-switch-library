package netgearswitch

import (
	"fmt"
	"net"
	"strconv"

	"github.com/mithro/go-netgear-switch-library/model"
	"github.com/mithro/go-netgear-switch-library/webui"
)

// WithHTTPS says whether the web UI is used over HTTPS or over plain HTTP. Without it, it is
// plain HTTP, except on the M4300-16X. There is no falling back in either direction: if the
// one asked for does not answer, that is an error.
//
// HTTPS can be asked for on the GSM7252PS, S3300 and M4300-24X. That it answers on port 443
// was measured on the first and last of them, but nobody has logged in there, so the rest is
// ASSUMED to be as over HTTP. For the first two the web client then accepts TLS 1.0 and its
// ciphers, which are weak, as they have nothing newer. The switch has to have HTTPS turned
// on, see [Switch.GetServices].
//
// HTTPS alone hides the password from who only listens, not from a machine that answers in
// place of the switch. For that add [WithHTTPSCertificate].
//
// It connects to port 443, to the port in the host given to [New], or to that of
// [WithHTTPSPort], which wins.
//
// [New] returns an error wrapping [ErrConfig] if the model does not have what is asked for:
// plain HTTP on the M4300-16X, or HTTPS on the others. So it does for HTTPS together with
// [WithHTTPClient], whose client decides that itself. A later version may use HTTPS without
// being asked. WithHTTPS(false) then still means plain HTTP.
func WithHTTPS(on bool) SwitchOption {
	return func(sw *Switch) { sw.https = &on }
}

// WebOverHTTPS reports whether this Switch uses the web UI over HTTPS: always on the
// M4300-16X, elsewhere if [WithHTTPS] asks for it. It is false for a model without a web UI,
// and says nothing about a client given with [WithHTTPClient].
func (s *Switch) WebOverHTTPS() bool {
	spec, err := s.webSpec()
	return err == nil && spec.Secure
}

// webSpec describes the web UI as this Switch uses it, over HTTP or HTTPS.
func (s *Switch) webSpec() (*webui.HTTPModelSpec, error) { return webSpec(s.model, s.https) }

func webSpec(m *model.SwitchModel, https *bool) (*webui.HTTPModelSpec, error) {
	spec, err := webui.HTTPSpec(m)
	if err != nil || https == nil || !*https {
		return spec, err
	}
	return spec.OverHTTPS()
}

// checkHTTPS refuses what WithHTTPS cannot do for m. It wraps only ErrConfig: the model may
// well have the operation that is wanted, by another setting.
func checkHTTPS(m *model.SwitchModel, https *bool) error {
	if https == nil {
		return nil
	}
	spec, err := webSpec(m, https)
	switch {
	case err != nil:
		return fmt.Errorf("the web UI was asked for over %s, which cannot be: %w: %w", map[bool]string{true: "HTTPS", false: "plain HTTP"}[*https], hideKind{err}, model.ErrConfig)
	case spec.Secure && !*https:
		return fmt.Errorf("the web UI was asked for over plain HTTP, but model %q is used over HTTPS only: %w", m.Key, model.ErrConfig)
	}
	return nil
}

// hideKind is an error that is shown but matches nothing.
type hideKind struct{ err error }

func (h hideKind) Error() string { return h.err.Error() }

// webHost is the host[:port] of the web UI.
func (s *Switch) webHost(spec *webui.HTTPModelSpec) string {
	host := s.host
	if s.https != nil && *s.https && s.httpsPort != nil {
		name, _ := splitHost(host)
		host = net.JoinHostPort(name, strconv.Itoa(*s.httpsPort))
	}
	return httpHost(host, spec)
}

// webInUse says why this Switch needs service, HTTP or HTTPS, for its web UI, or returns "".
// It does if it was told to use it, or has used it.
func (s *Switch) webInUse(service model.Service) string {
	uses := model.ServiceHTTP
	if s.WebOverHTTPS() {
		uses = model.ServiceHTTPS
	}
	s.httpSessionMu.Lock()
	opened := s.httpSessionCache != nil
	s.httpSessionMu.Unlock()
	told := s.https != nil || s.backend != nil && *s.backend == model.BackendHTTP
	if service != uses || s.httpClient != nil || !told && !opened {
		return ""
	}
	return fmt.Sprintf("the web UI is used over %s here, and nothing else is tried instead", service)
}
