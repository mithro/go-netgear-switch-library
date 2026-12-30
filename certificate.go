package netgearswitch

import (
	"context"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"strings"
	"time"

	"github.com/mithro/go-netgear-switch-library/internal/presented"
	"github.com/mithro/go-netgear-switch-library/model"
)

// minRSABits is the smallest RSA key that is uploaded.
const minRSABits = 2048

// CheckCertificate returns an error wrapping [ErrConfig] if a switch could not use
// certPEM, or browsers would refuse it whatever the switch: it cannot be read, is not
// valid today, has an RSA key below 2048 bits, or does not belong to keyPEM. An empty
// keyPEM is not looked at. Of several certificates the first must be the switch's.
//
// The warning is for a certificate that does not name host, which is how the switch
// is reached. That is not an error, since others may use another name. host can have
// a port. [Switch.UploadCertificate] makes the same checks but cannot return the
// warning.
func CheckCertificate(certPEM, keyPEM, host string) (warnings []string, err error) {
	cert, err := checkCertificate(certPEM, keyPEM, time.Now())
	if err != nil {
		return nil, err
	}
	name, _ := splitHost(host)
	if err := cert.VerifyHostname(name); err != nil {
		warnings = append(warnings, fmt.Sprintf("the certificate does not name %q, so programs that check it will refuse the switch under that name", name))
	}
	return warnings, nil
}

func checkCertificate(certPEM, keyPEM string, now time.Time) (*x509.Certificate, error) {
	cert, err := firstCertificate(certPEM)
	if err != nil {
		return nil, err
	}
	if now.After(cert.NotAfter) {
		return nil, badCertificate("it is no longer valid: it ended on %s", cert.NotAfter.UTC().Format(time.DateOnly))
	}
	if now.Before(cert.NotBefore) {
		return nil, badCertificate("it is not valid yet: it starts on %s", cert.NotBefore.UTC().Format(time.DateOnly))
	}
	if key, ok := cert.PublicKey.(*rsa.PublicKey); ok && key.N.BitLen() < minRSABits {
		return nil, badCertificate("its RSA key has %d bits, and at least %d are needed", key.N.BitLen(), minRSABits)
	}
	if keyPEM != "" {
		if _, err := tls.X509KeyPair([]byte(certPEM), []byte(keyPEM)); err != nil {
			return nil, badCertificate("the private key cannot be used with it: %w", err)
		}
	}
	return cert, nil
}

func firstCertificate(certPEM string) (*x509.Certificate, error) {
	for rest := []byte(certPEM); ; {
		var block *pem.Block
		if block, rest = pem.Decode(rest); block == nil {
			return nil, badCertificate("there is no PEM certificate in it")
		}
		if block.Type == "CERTIFICATE" {
			cert, err := x509.ParseCertificate(block.Bytes)
			if err != nil {
				return nil, badCertificate("it cannot be read: %w", err)
			}
			return cert, nil
		}
	}
}

func badCertificate(format string, args ...any) error {
	return fmt.Errorf("the certificate was not sent, because %w: %w", fmt.Errorf(format, args...), model.ErrConfig)
}

// certificateWait is how long a switch gets to present a new certificate, and
// certificatePoll how long to wait between looks. Both are assumed: nobody has
// measured how long a web server takes to restart.
var certificateWait, certificatePoll = 15 * time.Second, time.Second

// confirmCertificate waits until the switch presents want, or if that is nil any
// certificate but the one it presented before. before is nil if that is not known.
// done says what the switch has already accepted.
func (s *Switch) confirmCertificate(ctx context.Context, done string, want *x509.Certificate, before *model.PresentedCertificate) error {
	deadline := time.Now().Add(certificateWait)
	for {
		got, err := s.presentedCertificate(ctx)
		var wrong error
		switch {
		case err != nil:
			wrong = fmt.Errorf("%s, but whether the switch uses it is NOT KNOWN; if HTTPS is off, turn it on and compare the certificate it presents: %w", done, err)
		case want == nil && before == nil:
			return fmt.Errorf("%s, but whether the switch uses it is NOT KNOWN: it presents the one with SHA-256 %s, and nothing says what the new one is or what was there before: %w",
				done, got.SHA256, model.ErrCouldNotRead)
		case want != nil && got.SHA256 != presented.Fingerprint(want.Raw):
			wrong = notInUse(done, "it presents another one, with SHA-256 "+got.SHA256)
		case want == nil && got.SHA256 == before.SHA256:
			wrong = notInUse(done, "it still presents the one it had before, with SHA-256 "+got.SHA256+"; that is as it should be only if the same one was sent again")
		case !got.KeyProven:
			// The first warning says why; the connection may just have broken off.
			wrong = fmt.Errorf("%s and the switch presents it, but whether HTTPS works with it is NOT KNOWN: %s: %w",
				done, strings.Join(got.Warnings[:min(1, len(got.Warnings))], ""), model.ErrCouldNotRead)
		default:
			return nil
		}
		if ctx.Err() != nil || !time.Now().Before(deadline) {
			return wrong
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("%w; stopped while waiting for it: %w", wrong, ctx.Err())
		case <-time.After(certificatePoll):
		}
	}
}

func notInUse(done, why string) error {
	return fmt.Errorf("%s, %w: %s", done, model.ErrCertificateNotInUse, why)
}

// presentedCertificate is GetHTTPSCertificate, unless a test replaced it.
func (s *Switch) presentedCertificate(ctx context.Context) (model.PresentedCertificate, error) {
	if s.readCertificate != nil {
		return s.readCertificate(ctx)
	}
	return s.GetHTTPSCertificate(ctx)
}

// SCPCertificate says where a switch fetches its certificate for
// [Switch.UploadCertificateSCP].
type SCPCertificate struct {
	// Source is the SCP server as seen from the switch, as "user@host". A port, as in
	// "user@host:22", is passed on as given, but nobody has tried whether the
	// switches accept one.
	Source string
	// Password is the password of that user.
	Password string
	// RemoteDir is the directory on the server, an absolute path.
	RemoteDir string
	// Chain says to fetch BASE-root.pem as well.
	Chain bool
	// CertPEM is a copy of the certificate in BASE-server.pem, without the key. It is
	// checked before anything is sent and compared with what the switch presents
	// afterwards. If it is empty, the check is only that the switch presents another
	// certificate than before.
	CertPEM string
}

// check returns the certificate to expect, or nil if there is no copy.
func (c SCPCertificate) check() (*x509.Certificate, error) {
	if c.CertPEM == "" {
		return nil, nil
	}
	return checkCertificate(c.CertPEM, "", time.Now())
}

// errNeedsForce is the refusal of both uploads without force.
func errNeedsForce(why string) error {
	return fmt.Errorf("a certificate upload replaces the one the switch uses, and a bad one can lock everyone out of its web UI; %s; pass force=true: %w",
		why, model.ErrProtectedPort)
}
