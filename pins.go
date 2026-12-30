package netgearswitch

import (
	"crypto/x509"
	"fmt"

	"github.com/mithro/go-netgear-switch-library/internal/pin"
	"github.com/mithro/go-netgear-switch-library/internal/presented"
	"github.com/mithro/go-netgear-switch-library/model"
	"github.com/mithro/go-netgear-switch-library/webui"
)

// readHostKeyPins reads the pinned SSH host keys for m. A pin that could never be
// checked is an error, since it looks like protection.
func readHostKeyPins(m *model.SwitchModel, fingerprints []string) (*pin.List, error) {
	if !m.HasBackend(model.BackendSSH) {
		return nil, fmt.Errorf("an SSH host key is pinned, but no SSH server is known on model %q, so it could never be checked: %w", m.Key, model.ErrConfig)
	}
	return pin.HostKeys(fingerprints)
}

// readCertificatePins is readHostKeyPins for HTTPS certificates.
func readCertificatePins(m *model.SwitchModel, fingerprints []string) (*pin.List, error) {
	if spec, err := webui.HTTPSpec(m); err != nil || !m.HasBackend(model.BackendHTTP) || !spec.Secure {
		return nil, fmt.Errorf("an HTTPS certificate is pinned, but this library uses no HTTPS for the web UI of model %q, so it could never be checked: %w", m.Key, model.ErrConfig)
	}
	return pin.Certificates(fingerprints)
}

func (s *Switch) readPins() (err error) {
	if s.sshHostKeys != nil {
		if s.cliClient != nil {
			return fmt.Errorf("an SSH host key is pinned, but it could never be checked with the session given to WithCLIClient: %w", model.ErrConfig)
		}
		if s.sshHostKeyList, err = readHostKeyPins(s.model, *s.sshHostKeys); err != nil {
			return err
		}
	}
	if s.httpsCertificates != nil {
		if s.httpClient != nil {
			return fmt.Errorf("an HTTPS certificate is pinned, but it could never be checked with the client given to WithHTTPClient: %w", model.ErrConfig)
		}
		s.httpsCertificateList, err = readCertificatePins(s.model, *s.httpsCertificates)
	}
	return err
}

// checkNewCertificate refuses to install a certificate that this Switch would not
// accept afterwards. want is nil if there is no copy of it.
func (s *Switch) checkNewCertificate(want *x509.Certificate) error {
	switch {
	case s.httpsCertificateList == nil:
		return nil
	case want == nil:
		return fmt.Errorf("an HTTPS certificate is pinned, and without a copy of the new one (SCPCertificate.CertPEM) nothing says whether it is that; nothing was sent: %w", model.ErrConfig)
	case !s.httpsCertificateList.Fits(want.Raw):
		return fmt.Errorf("the new certificate, with SHA-256 %s, is not a pinned one, so the web UI would be refused afterwards; add it to the pinned ones first, and take the old one out when all is done. Nothing was sent: %w",
			presented.Fingerprint(want.Raw), model.ErrConfig)
	}
	return nil
}
