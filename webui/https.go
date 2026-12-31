package webui

import (
	"fmt"

	"github.com/mithro/go-netgear-switch-library/model"
)

// overHTTPS are the models whose web UI can be used over HTTPS on request. That HTTPS
// answers on port 443 was measured on the gsm7252ps and m4300-24x, and is from the manual
// for the gsm7228ps. Nobody has logged in there: HTTPS-1 in docs/hardware-findings.md.
//
// The value says that the model has nothing newer than TLS 1.0. The gsm7252ps's own page
// offers SSL 3 and TLS 1, and the manual of the gsm7228ps has the same two. The m4300-24x's
// page says 1.2.
var overHTTPS = map[string]bool{"gsm7252ps": true, "gsm7228ps": true, "m4300-24x": false}

// OverHTTPS returns the description of the same web interface over HTTPS, for
// [NewHTTPClient]. s itself is not changed, and is returned if it uses HTTPS already.
//
// It works on the gsm7252ps, gsm7228ps and m4300-24x, and nobody has tried it on a real
// one. ASSUMED: that the pages and the login are those of plain HTTP. For the other models
// the error wraps [model.ErrUnsupportedCapability].
func (s *HTTPModelSpec) OverHTTPS() (*HTTPModelSpec, error) {
	if s.Secure {
		return s, nil
	}
	old, ok := overHTTPS[s.ModelKey]
	if !ok {
		why := "NETGEAR's manual for this model mentions no HTTPS"
		if s.Scheme == LoginSchemeXMLAPI {
			why = "nobody has looked at its web UI over HTTPS"
		}
		return nil, fmt.Errorf("model %q: the web UI is used over plain HTTP only: %s: %w", s.ModelKey, why, model.ErrUnsupportedCapability)
	}
	out := *s
	out.Secure, out.OldTLS, out.HTTPSOnRequest = true, old, true
	// The m4300-16x calls its cookie so over HTTPS, measured. If these keep the name that
	// they have over HTTP, that is taken too.
	out.OtherCookieName = "SIDSSL"
	return &out, nil
}

// asksForHTTPS reports whether HTTPS is there for the asking but is not used.
func (s *HTTPModelSpec) asksForHTTPS() bool {
	_, ok := overHTTPS[s.ModelKey]
	return ok && !s.Secure
}

// untriedHTTPS is what an error of a login over HTTPS adds.
func (s *HTTPModelSpec) untriedHTTPS() string {
	limits := "accepts older versions and ciphers than this login"
	if s.OldTLS {
		limits = "accepts RC4 too, which this login does not. A switch that has nothing newer than SSL 3 cannot be reached by either"
	}
	return "HTTPS was asked for, so plain HTTP is not tried. Nobody has tried this model's web UI over HTTPS. " +
		"What the switch offers there is shown by GetHTTPSCertificate, or \"gngsw https-certificate\", which " + limits
}
