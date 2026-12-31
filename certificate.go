package netgearswitch

import (
	"context"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/mithro/go-netgear-switch-library/fastpath"
	"github.com/mithro/go-netgear-switch-library/internal/hidden"
	"github.com/mithro/go-netgear-switch-library/internal/pempart"
	"github.com/mithro/go-netgear-switch-library/internal/presented"
	"github.com/mithro/go-netgear-switch-library/model"
	"github.com/mithro/go-netgear-switch-library/webui"
)

// minRSABits is the smallest RSA key that is uploaded.
const minRSABits = 2048

// CheckCertificate returns an error wrapping [ErrConfig] if certPEM cannot be read, is
// not valid now by this computer's clock, or has an RSA key below 2048 bits. That last
// one is a rule of this library; whether the switches take smaller keys is not known. Of
// several certificates the first must be the switch's. It does not look for a private
// key; [Switch.CheckCertificateAndKey] does.
//
// The warning is for a certificate that does not name host, which is how the switch
// is reached. That is not an error, since others may use another name. host can have
// a port.
func CheckCertificate(certPEM, host string) (warnings []string, err error) {
	cert, err := checkCertificate(certPEM, time.Now())
	if err != nil {
		return nil, err
	}
	return warnAboutName(cert, host), nil
}

// CheckCertificateAndKey makes the checks that [Switch.UploadCertificate] makes before it
// sends anything: those of [CheckCertificate], that keyPEM has the private key of the
// certificate, not encrypted, and on the GS728TPP that it is an RSA key. If one fails,
// the error wraps [ErrConfig]. It contacts no switch. The warnings are those of
// CheckCertificate for the host of this Switch, and one for certificates that are only in
// keyPEM, as they are not sent.
func (s *Switch) CheckCertificateAndKey(certPEM, keyPEM string) (warnings []string, err error) {
	cert, err := s.checkPair(certPEM, keyPEM, time.Now())
	if err != nil {
		return nil, err
	}
	warnings = warnAboutName(cert, s.host)
	if n := pempart.MissingCertificates(certPEM, keyPEM); n > 0 {
		warnings = append(warnings, fmt.Sprintf("the key's file has %d certificate(s) that are not in the certificate's file, and they are not sent; if they are its chain, put them into the certificate's file, after the certificate itself", n))
	}
	return warnings, nil
}

func warnAboutName(cert *x509.Certificate, host string) (warnings []string) {
	name, _ := splitHost(host)
	if err := cert.VerifyHostname(name); err != nil {
		warnings = append(warnings, fmt.Sprintf("the certificate does not name %q, so programs that check it will refuse the switch under that name", name))
	}
	return warnings
}

func (s *Switch) checkPair(certPEM, keyPEM string, now time.Time) (*x509.Certificate, error) {
	cert, err := checkCertificate(certPEM, now)
	if err != nil {
		return nil, err
	}
	if _, err := pempart.WithoutKey(certPEM); err != nil {
		return nil, badCertificate("%w", err)
	}
	if strings.TrimSpace(keyPEM) == "" {
		return nil, badCertificate("the private key is empty; if it is in the same file as the certificate, give that file as the key too")
	}
	if _, err := tls.X509KeyPair([]byte(certPEM), []byte(keyPEM)); err != nil {
		return nil, badCertificate("the private key cannot be used with it: %w", err)
	}
	if spec, err := webui.HTTPSpec(s.model); err == nil && spec.HTMLDialect == webui.HTMLDialectGoAheadXML {
		if _, ok := cert.PublicKey.(*rsa.PublicKey); !ok {
			return nil, badCertificate("model %q takes only RSA keys, and this is one of type %s", s.model.Key, cert.PublicKeyAlgorithm)
		}
	}
	return cert, nil
}

func checkCertificate(certPEM string, now time.Time) (*x509.Certificate, error) {
	cert, err := firstCertificate(certPEM)
	if err != nil {
		return nil, err
	}
	if now.After(cert.NotAfter) {
		return nil, badCertificate("it is no longer valid: it ended at %s, and this computer's clock says %s", clock(cert.NotAfter), clock(now))
	}
	if now.Before(cert.NotBefore) {
		return nil, badCertificate("it is not valid yet: it starts at %s, and this computer's clock says %s", clock(cert.NotBefore), clock(now))
	}
	if key, ok := cert.PublicKey.(*rsa.PublicKey); ok && key.N.BitLen() < minRSABits {
		return nil, badCertificate("its RSA key has %d bits, and this library sends none below %d, whether or not the switch would take it", key.N.BitLen(), minRSABits)
	}
	return cert, nil
}

func clock(t time.Time) string { return t.UTC().Format("2006-01-02 15:04:05 UTC") }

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

// certificateWait is how long a switch gets to present a new certificate, the last look
// included, and certificatePoll how long to wait between looks. Both are assumed: nobody has
// measured how long a web server takes to restart.
var certificateWait, certificatePoll = 15 * time.Second, time.Second

// certificateFirstLook is what the first look gets if certificateWait is shorter, as in
// tests, where a slow machine must not decide the result.
var certificateFirstLook = 15 * time.Second

// confirmCertificate waits until the switch presents want, or if that is nil any
// certificate but the one it presented before. before is nil if that is not known.
// done says what the switch has already accepted.
func (s *Switch) confirmCertificate(ctx context.Context, done string, want *x509.Certificate, before *model.PresentedCertificate) error {
	start := time.Now()
	deadline := start.Add(certificateWait)
	lookUntil := start.Add(max(certificateWait, certificateFirstLook))
	var wrong error
	for {
		until := lookUntil
		lookUntil = deadline
		look, cancel := context.WithDeadline(ctx, until)
		got, err := s.presentedCertificate(look)
		// The connection's own time limit can run out just before look ends.
		cutShort := err != nil && ctx.Err() == nil && !time.Now().Before(until)
		cancel()
		switch {
		case cutShort && wrong != nil: // the look before says more
			return wrong
		case err != nil:
			wrong = fmt.Errorf("%s, but whether the switch uses it is NOT KNOWN; if HTTPS is off, turn it on and compare the certificate it presents: %w", done, err)
		case want == nil && before == nil:
			return fmt.Errorf("%s, but whether the switch uses it is NOT KNOWN: %s presents the one with SHA-256 %s, and nothing says what the new one is or what was there before: %w",
				done, got.Address, got.SHA256, model.ErrCouldNotRead)
		case want != nil && slices.Contains(got.ChainSHA256, presented.Fingerprint(want.Raw)):
			wrong = notInUse(done, got.Address+" sends it only after another one, with SHA-256 "+got.SHA256+", which is what programs take for the switch's; the switch's own certificate must come first in the file")
		case want != nil && got.SHA256 != presented.Fingerprint(want.Raw):
			wrong = notInUse(done, got.Address+" presents another one, with SHA-256 "+got.SHA256+elsewhere)
		case want == nil && got.SHA256 == before.SHA256:
			wrong = notInUse(done, got.Address+" still presents the one it had before, with SHA-256 "+got.SHA256+"; that is as it should be only if the same one was sent again"+elsewhere)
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

// elsewhere ends the errors that say that another certificate is in use.
const elsewhere = ". If the switch's HTTPS server is not at that address, this says nothing about it"

// lookAfterUnknown adds to err, the error of an upload whose result is not known, what
// the switch presents. It stays an error, but a person can tell what to do next.
func (s *Switch) lookAfterUnknown(ctx context.Context, err error, want *x509.Certificate) error {
	if ctx.Err() != nil {
		return err
	}
	looked := s.confirmCertificate(ctx, "its HTTPS server was asked for the certificate", want, nil)
	if looked == nil {
		return fmt.Errorf("%w. But the switch does present the new certificate, so it IS IN USE; if it was already before, that does not show that this upload worked", err)
	}
	if errors.Is(looked, model.ErrCertificateNotInUse) {
		return fmt.Errorf("%w. The new certificate is not in use: %s", err, looked.Error())
	}
	return fmt.Errorf("%w. Nor does looking help: %s", err, looked.Error())
}

// lookAfterCopy adds to err what the switch presents, if the certificate was copied and
// only saving the configuration went wrong or is not known. want and before are as for
// confirmCertificate.
func (s *Switch) lookAfterCopy(ctx context.Context, err error, want *x509.Certificate, before *model.PresentedCertificate) error {
	const next = `Do not upload the same file again: it is on the switch, and only the save is open. ` +
		`Look at the switch's answer in this error, or save with "write memory" on the switch's own command line`
	if ctx.Err() != nil {
		return fmt.Errorf("%w. What the switch presents was not looked at. %s", err, next)
	}
	looked := s.confirmCertificate(ctx, "the certificate was copied", want, before)
	switch {
	case looked == nil:
		return fmt.Errorf("%w. The switch presents the new certificate, so it IS IN USE. %s", err, next)
	case errors.Is(looked, model.ErrCertificateNotInUse):
		return fmt.Errorf("%w. The new certificate is not in use: %s. Do not upload the same file again: it is on the switch. Find out first why the switch does not use it", err, looked.Error())
	}
	return fmt.Errorf("%w. Whether the new certificate is in use is NOT KNOWN: %s. %s", err, looked.Error(), next)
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
	return checkCertificate(c.CertPEM, time.Now())
}

// String hides the password from fmt, which does not call it for a value in an
// unexported field of another struct.
func (c SCPCertificate) String() string { return fmt.Sprintf("%+v", c.shown()) }

// GoString hides the password from fmt.
func (c SCPCertificate) GoString() string { return fmt.Sprintf("%#v", c.shown()) }

func (c SCPCertificate) shown() any {
	type plain SCPCertificate
	p := plain(c)
	p.Source = strings.TrimPrefix(fastpath.HideSCPPassword("scp://"+p.Source), "scp://")
	p.Password = hidden.Text(p.Password)
	return p
}

// errNeedsForce is the refusal of both uploads without force.
func errNeedsForce(why string) error {
	return fmt.Errorf("a certificate upload replaces the one the switch uses, and a bad one can lock everyone out of its web UI; %s; pass force=true: %w",
		why, model.ErrProtectedPort)
}
