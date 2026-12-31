package netgearswitch

import (
	"crypto/x509"
	"fmt"
	"slices"
	"strings"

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
func readCertificatePins(m *model.SwitchModel, https *bool, fingerprints []string) (*pin.List, error) {
	if spec, err := webSpec(m, https); err != nil || !spec.Secure {
		if on := true; checkHTTPS(m, &on) == nil {
			return nil, fmt.Errorf("an HTTPS certificate is pinned, but the web UI of model %q is used over plain HTTP unless HTTPS is asked for, with https.use = true in the inventory, --https or WithHTTPS(true), so it could never be checked: %w", m.Key, model.ErrConfig)
		}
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
		s.httpsCertificateList, err = readCertificatePins(s.model, s.https, *s.httpsCertificates)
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
		return fmt.Errorf("an HTTPS certificate is pinned, and without a copy of the new one (SCPCertificate.CertPEM, or --cert) nothing says whether it is that; nothing was sent: %w", model.ErrConfig)
	case !s.httpsCertificateList.Fits(want.Raw):
		return fmt.Errorf("the new certificate, with SHA-256 %s, is not a pinned one, so the web UI would be refused afterwards; add it to the pinned ones first, and take the old one out when all is done. Nothing was sent: %w",
			presented.Fingerprint(want.Raw), model.ErrConfig)
	}
	return nil
}

// certificatePinned says that this Switch accepts only certain certificates, or is "".
func (s *Switch) certificatePinned() string {
	if s.httpsCertificateList == nil {
		return ""
	}
	return "an HTTPS certificate is pinned, by WithHTTPSCertificate, --https-certificate-sha256 or the inventory's https.certificate_sha256"
}

// hostKeyNotPinned says that this Switch would not accept the SSH host key with that
// fingerprint, or is "".
func (s *Switch) hostKeyNotPinned(sha256 string) string {
	if s.sshHostKeyList == nil || slices.Contains(s.sshHostKeyList.Fingerprints(), sha256) {
		return ""
	}
	return "an SSH host key is pinned, by WithSSHHostKey, --ssh-host-key-sha256 or the inventory's ssh.host_key_sha256, and the new one, " +
		sha256 + ", is not among the pinned ones, so SSH would be refused afterwards; add it first"
}

// PinnedIdentities returns the fingerprints that this Switch accepts over backend: of the
// SSH host key for [BackendSSH], of the certificate for [BackendHTTP]. It is nil if none is
// pinned there, and for every other backend.
func (s *Switch) PinnedIdentities(backend model.Backend) []string {
	switch {
	case backend == model.BackendSSH && s.sshHostKeyList != nil:
		return s.sshHostKeyList.Fingerprints()
	case backend == model.BackendHTTP && s.httpsCertificateList != nil:
		return s.httpsCertificateList.Fingerprints()
	}
	return nil
}

// PinWarning says what is not protected if backend is used, in words for people: the
// password, if a host key or certificate is pinned for this Switch but backend sends the
// password to whatever answers. It is empty if there is no pin, if backend checks one, or
// if it sends no password, as SNMP. Nothing in this library shows it by itself.
func (s *Switch) PinWarning(backend model.Backend) string {
	if s.sshHostKeyList == nil && s.httpsCertificateList == nil {
		return ""
	}
	pinned, over := "an SSH host key", ""
	if s.sshHostKeyList == nil {
		pinned = "an HTTPS certificate"
	}
	switch {
	case backend == model.BackendTelnet:
		over = "telnet, which is not encrypted and checks nothing"
	case backend == model.BackendConsole && s.remoteConsole():
		over = "TCP to a console server, which is not encrypted and checks nothing"
	case backend == model.BackendSSH && s.sshHostKeyList == nil:
		over = "SSH, where no host key is pinned"
	case backend == model.BackendHTTP && s.httpsCertificateList == nil:
		over = "the web UI, where no certificate is pinned"
		if !s.WebOverHTTPS() {
			over = "the web UI, which is not encrypted and checks nothing"
		}
	default:
		return ""
	}
	return fmt.Sprintf("%s is pinned for this switch, but the PASSWORD goes over %s; anything that answers at its address gets it", pinned, over)
}

func (s *Switch) remoteConsole() bool {
	return s.console != nil && strings.HasPrefix(s.console.device, "tcp://")
}

// LoginWarning says what a login over backend itself does to this switch, in words for
// people, or "" if nothing is known of it. On the S3300 (gsm7228ps) every login to the web
// UI, reads included, makes the switch save its running configuration. Nothing in this
// library shows it by itself.
//
// [Switch.UploadCertificate] logs in to the web UI whatever the backend is.
func (s *Switch) LoginWarning(backend model.Backend) string {
	if spec, err := webui.HTTPSpec(s.model); backend != model.BackendHTTP || err != nil || !spec.LoginSavesConfig {
		return ""
	}
	return "every login to this switch's web UI, also one only to read, makes the switch save its running configuration, " +
		"so changes that were not saved become permanent, whoever made them (measured with firmware 6.6.4.26)"
}

// LogoutWarning says what the logout by [Switch.Close] may do to changes made over the
// console, in words for people. It is empty if none was sent, or [Switch.SaveConfig]
// went over the console after them and the switch said that it saved, and nothing that puts
// that in doubt. Ask before Close. Nothing in this library shows it by itself.
//
// NETGEAR's help for the command that logs out says "Any unsaved changes are lost". Whether
// that means what is running was never tried.
func (s *Switch) LogoutWarning() string {
	if l := s.ownCLISession(model.BackendConsole); l == nil || !l.unsavedChanges() {
		return ""
	}
	return "the console is logged out after this, and NETGEAR's help says of that: \"Any unsaved changes are lost\". " +
		"Nobody has tried whether that takes back what was just changed. Read the setting back with another command, and save the configuration if it is to stay"
}

// CheckSCPCertificate makes the checks that [Switch.UploadCertificateSCP] makes of
// c.CertPEM before it sends anything: those of [CheckCertificate], and that it is a
// pinned one if there is a pin. Without c.CertPEM only a pin makes it an error. It
// contacts no switch. The warnings are those of CheckCertificate.
func (s *Switch) CheckSCPCertificate(c SCPCertificate) (warnings []string, err error) {
	cert, err := c.check()
	if err != nil {
		return nil, err
	}
	if err := s.checkNewCertificate(cert); err != nil {
		return nil, err
	}
	if cert == nil {
		return nil, nil
	}
	return warnAboutName(cert, s.host), nil
}
