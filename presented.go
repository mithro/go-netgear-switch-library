package netgearswitch

import (
	"context"
	"fmt"
	"net"
	"strconv"

	"github.com/mithro/go-netgear-switch-library/internal/hostport"
	"github.com/mithro/go-netgear-switch-library/internal/presented"
	"github.com/mithro/go-netgear-switch-library/model"
)

// defaultHTTPSPort is where every model but the M4300-16X has HTTPS. That is
// measured on the GSM7252PS and M4300-24X, and from the manuals for the S3300 and
// GS728TPP.
const defaultHTTPSPort = 443

// GetHTTPSCertificate returns the certificate that the switch's HTTPS server
// presents. It uses no backend, needs no password and sends none: it connects,
// takes the certificate and hangs up. A context without a deadline gets 20 s.
//
// Any certificate is accepted, and TLS versions down to 1.0, for this one
// connection only. Nothing shows that the switch sent it: compare the fingerprint
// with a value from elsewhere. With [WithHTTPSCertificate] too it returns what it finds,
// with a warning if that is not a pinned one.
//
// It connects to port 443, or on the M4300-16X to the port of its web UI, which is
// 49152 unless the host names another. For a switch that was set to a different
// one use [WithHTTPSPort].
//
// An error wrapping [ErrCouldNotRead] means that nothing is known: the port did not
// answer, the time ran out, or the switch offers only SSL 3, for example. It does
// not mean that HTTPS is off or that there is no certificate:
// [Switch.GetHTTPSCertificateStatus] can tell on some models. Up to TLS 1.2 that is
// also the error if the switch stops directly after it sent the certificate. The
// error wraps [ErrUnsupportedCapability] for the Plus models, whose manuals mention
// no HTTPS, and [ErrKnownUnimplemented] for the M7300 and XS748T, which nobody has
// looked at.
func (s *Switch) GetHTTPSCertificate(ctx context.Context) (model.PresentedCertificate, error) {
	address, err := s.httpsAddress()
	if err != nil {
		return model.PresentedCertificate{}, err
	}
	if s.trial != nil {
		return model.PresentedCertificate{}, s.trial.stop()
	}
	return presented.Certificate(ctx, address, s.httpsCertificateList)
}

// GetSSHHostKey returns the host key that the switch's SSH server presents. It uses
// no backend, and hangs up before the login, so no user name or password is needed
// or sent. A context without a deadline gets 20 s.
//
// Nothing shows that the key is the switch's: compare the fingerprint with a value
// from elsewhere. With [WithSSHHostKey] too it returns what it finds, with a warning if
// that is not a pinned one. A switch can have several keys. This is the one that the library's
// SSH connections get, an RSA key if there is one.
//
// The port is 22, or the one from [WithSSHPort], which is needed if the host has a port. An error wrapping [ErrCouldNotRead]
// means that nothing is known, not that SSH is off or has no key. Models without
// SSH return an error wrapping [ErrUnsupportedCapability].
func (s *Switch) GetSSHHostKey(ctx context.Context) (model.PresentedHostKey, error) {
	if !s.model.HasBackend(model.BackendSSH) {
		return model.PresentedHostKey{}, fmt.Errorf("model %q: no SSH server is known on this model, so there is no host key to read: %w",
			s.model.Key, model.ErrUnsupportedCapability)
	}
	port, err := s.cliPort(model.BackendSSH)
	if err != nil {
		return model.PresentedHostKey{}, err
	}
	if s.trial != nil {
		return model.PresentedHostKey{}, s.trial.stop()
	}
	name, _ := splitHost(s.host)
	return presented.HostKey(ctx, net.JoinHostPort(name, strconv.Itoa(port)), s.sshHostKeyList)
}

// httpsAddress is the host and port of the switch's HTTPS server.
func (s *Switch) httpsAddress() (string, error) {
	if !s.model.HasBackend(model.BackendHTTP) {
		return "", fmt.Errorf("model %q is registered from its data sheet only, and its HTTPS server was never looked at: %w",
			s.model.Key, model.ErrKnownUnimplemented)
	}
	if s.model.HasBackend(model.BackendNSDP) {
		return "", fmt.Errorf("model %q: NETGEAR's manual for this Plus model mentions no HTTPS: %w", s.model.Key, model.ErrUnsupportedCapability)
	}
	spec, err := s.webSpec()
	if err != nil {
		return "", err
	}
	name, webPort := splitHost(s.host)
	port := strconv.Itoa(defaultHTTPSPort)
	if spec.Secure {
		// This web UI is the HTTPS server. On the others a port in the host is that
		// of SNMP or of plain HTTP.
		if spec.WebPort != nil {
			port = strconv.Itoa(*spec.WebPort)
		}
		if webPort != "" {
			port = webPort
		}
	}
	if s.httpsPort != nil {
		port = strconv.Itoa(*s.httpsPort)
	}
	return net.JoinHostPort(name, port), nil
}

// splitHost takes a host apart that New has checked.
func splitHost(host string) (name, port string) {
	name, port, _ = hostport.Split(host)
	return name, port
}
