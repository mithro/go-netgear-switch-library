// Package presented reads the certificate and the SSH host key that a server
// shows to whoever connects. It logs in nowhere and sends no user name, password
// or request.
//
// It accepts any certificate and any key, and speaks versions of TLS and SSH
// algorithms that are no longer secure, because showing what is there is its
// purpose. All of these settings are made here, for one connection at a time, which
// is closed before a function returns. Nothing hands them or the connection out, except
// [AllowOldTLS], for a web UI that has only old TLS.
package presented

import (
	"context"
	"crypto/dsa" //nolint:staticcheck // old switches have DSA host keys
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"slices"
	"strings"
	"time"
	"unicode"

	"golang.org/x/crypto/ssh"

	"github.com/mithro/go-netgear-switch-library/internal/pin"
	"github.com/mithro/go-netgear-switch-library/model"
)

// Timeout limits each function of this package, connecting included. A context can
// make it shorter.
const Timeout = 20 * time.Second

// What is shown of what the other side sends, which chooses its length.
const (
	maxText  = 300 // characters of one name or error
	maxNames = 20
	maxChain = 10
)

// minCheckedBits is the size below which crypto/rsa refuses to check a signature.
const minCheckedBits = 1024

// minBits is the RSA and DSA key size below which a warning is given.
const minBits = 2048

// Certificate returns the certificate that the TLS server at address, a host and
// port, presents. Every failure to get one wraps [model.ErrCouldNotRead].
//
// If expected is not nil, there is a warning if the certificate is not one of them.
func Certificate(ctx context.Context, address string, expected *pin.List) (model.PresentedCertificate, error) {
	const what = "the HTTPS certificate"
	ctx, cancel := context.WithTimeout(ctx, Timeout)
	defer cancel()
	conn, err := dial(ctx, address)
	if err != nil {
		return model.PresentedCertificate{}, couldNotRead(ctx, what, address, "", err)
	}
	defer func() { _ = conn.Close() }()

	host, _, _ := net.SplitHostPort(address) // dial has checked it
	var sent []*x509.Certificate
	var version uint16
	client := tls.Client(conn, &tls.Config{
		ServerName:         host,
		InsecureSkipVerify: true,             //nolint:gosec // showing any certificate is the purpose; nothing is sent
		MinVersion:         tls.VersionTLS10, //nolint:gosec // old switches have nothing newer
		CipherSuites:       allCipherSuites(),
		// Without the large post-quantum key the first message fits in one packet.
		// Some old servers cannot read one that comes in two.
		CurvePreferences: smallCurves(),
		// Called before the server has proved that it has the key, so that the
		// certificate is known even if that then fails.
		VerifyConnection: func(state tls.ConnectionState) error {
			sent, version = state.PeerCertificates, state.Version
			return nil
		},
	})
	err = client.HandshakeContext(ctx)
	if len(sent) == 0 {
		if err == nil {
			err = errors.New("the server sent none")
		}
		return model.PresentedCertificate{}, couldNotRead(ctx, what, address,
			"the port answered, but not in a way this program understands; the switch may offer only SSL 3 or "+
				"ciphers this program does not have, or a certificate it cannot read, or the port may not be HTTPS", err)
	}
	if err != nil && errors.Is(ctx.Err(), context.Canceled) {
		return model.PresentedCertificate{}, couldNotRead(ctx, what, address, "", err)
	}
	out := describeCertificate(address, version, sent, err, time.Now())
	if expected != nil && !expected.Fits(sent[0].Raw) {
		out.Warnings = append(out.Warnings, notExpected("certificate", expected))
	}
	return out, nil
}

func smallCurves() []tls.CurveID {
	return []tls.CurveID{tls.X25519, tls.CurveP256, tls.CurveP384, tls.CurveP521}
}

// AllowOldTLS lets config use TLS 1.0 and the ciphers of its time, but not RC4. It is for
// the login to a switch that has nothing newer, so config must be for that switch alone.
//
// All is named here, since what Go allows by default depends on its version and on GODEBUG.
func AllowOldTLS(config *tls.Config) {
	config.MinVersion = tls.VersionTLS10
	config.CurvePreferences = smallCurves()
	config.CipherSuites = slices.DeleteFunc(allCipherSuites(), func(id uint16) bool {
		return strings.Contains(tls.CipherSuiteName(id), "RC4")
	})
}

// allCipherSuites are the insecure ones too.
func allCipherSuites() []uint16 {
	var ids []uint16
	for _, suite := range append(tls.CipherSuites(), tls.InsecureCipherSuites()...) {
		ids = append(ids, suite.ID)
	}
	return ids
}

func describeCertificate(address string, version uint16, sent []*x509.Certificate, handshake error, now time.Time) model.PresentedCertificate {
	cert := sent[0]
	out := model.PresentedCertificate{
		Address:            address,
		TLSVersion:         tls.VersionName(version),
		Subject:            printable(cert.Subject.String()),
		Issuer:             printable(cert.Issuer.String()),
		SelfSigned:         string(cert.RawSubject) == string(cert.RawIssuer),
		Names:              []string{},
		NotBefore:          cert.NotBefore.UTC(),
		NotAfter:           cert.NotAfter.UTC(),
		SignatureAlgorithm: cert.SignatureAlgorithm.String(),
		SHA256:             Fingerprint(cert.Raw),
		ChainSHA256:        []string{},
		KeyProven:          handshake == nil,
		Warnings:           []string{},
	}
	out.KeyType, out.KeyBits = keySize(cert.PublicKey)
	for _, name := range cert.DNSNames {
		out.Names = append(out.Names, printable(name))
	}
	for _, ip := range cert.IPAddresses {
		out.Names = append(out.Names, ip.String())
	}
	names, chain := len(out.Names), len(sent)-1
	out.Names = out.Names[:min(names, maxNames)]
	for _, further := range sent[1:min(len(sent), 1+maxChain)] {
		out.ChainSHA256 = append(out.ChainSHA256, Fingerprint(further.Raw))
	}

	warn := func(format string, args ...any) { out.Warnings = append(out.Warnings, fmt.Sprintf(format, args...)) }
	if handshake != nil {
		warn("%s: %s", whyNotProven(handshake, out.KeyType, out.KeyBits), printable(handshake.Error()))
	}
	if names > maxNames {
		warn("the certificate has more names: the first %d are shown, and %d more are not", maxNames, names-maxNames)
	}
	if chain > maxChain {
		warn("the server sent more certificates with it: the first %d are shown, and %d more are not", maxChain, chain-maxChain)
	}
	switch {
	case now.After(cert.NotAfter):
		warn("the certificate is no longer valid: it ended on %s", out.NotAfter.Format(time.DateOnly))
	case now.Before(cert.NotBefore):
		warn("the certificate is not valid yet: it starts on %s", out.NotBefore.Format(time.DateOnly))
	}
	if weakSize(out.KeyType, out.KeyBits) {
		warn("the %s key has only %d bits", out.KeyType, out.KeyBits)
	}
	switch cert.SignatureAlgorithm {
	case x509.MD2WithRSA, x509.MD5WithRSA, x509.SHA1WithRSA, x509.DSAWithSHA1, x509.ECDSAWithSHA1:
		warn("the certificate is signed with %s, which is no longer secure", out.SignatureAlgorithm)
	}
	if version < tls.VersionTLS12 {
		warn("the switch offered nothing newer than %s, which is no longer secure", out.TLSVersion)
	}
	return out
}

// wrongKeyAlerts are how a handshake with RSA key exchange ends if the server does not
// have the key: neither side can then read what the other encrypted. crypto/tls has no
// values for them.
var wrongKeyAlerts = []string{"tls: bad record MAC", "tls: decryption failed", "tls: error decrypting message"}

// tooLargeForTheKey is what a server says if what we encrypted with the certificate's
// key is too large for its own, which happens now and then if that is another key.
// After the certificate the server gets nothing else from us that it could mean. When
// we say it, it is about something that the server sent, and no reason to suspect it.
const tooLargeForTheKey = "tls: illegal parameter"

// whyNotProven says why the handshake failed after the certificate was seen. "Did not
// prove" is a reason to suspect the server; the other answers are not.
func whyNotProven(handshake error, keyType string, bits int) string {
	const notProven = "the server did not prove that it has the certificate's private key"
	var timeout net.Error
	var op *net.OpError
	isOp := errors.As(handshake, &op)
	switch {
	case isOp && op.Err != nil && (slices.Contains(wrongKeyAlerts, op.Err.Error()) ||
		op.Op == "remote error" && op.Err.Error() == tooLargeForTheKey):
		return notProven
	case errors.Is(handshake, context.DeadlineExceeded), errors.As(handshake, &timeout) && timeout.Timeout(),
		errors.Is(handshake, io.EOF), errors.Is(handshake, io.ErrUnexpectedEOF), isOp:
		// An OpError is a broken connection, or another alert that ended it.
		return "the connection ended before the server could prove that it has the certificate's private key"
	case keyType == "RSA" && bits < minCheckedBits:
		return fmt.Sprintf("whether the server has the certificate's private key is not known, since this program does not check RSA keys below %d bits", minCheckedBits)
	}
	return notProven
}

// errSeen ends the SSH handshake once the key is known, before any login.
var errSeen = errors.New("host key seen")

// HostKey returns the host key that the SSH server at address, a host and port,
// presents. A server with several keys presents the one that this library's own SSH
// connections get, since the same types are asked for in the same order. Every
// failure to get one wraps [model.ErrCouldNotRead].
//
// If expected is not nil, there is a warning if the key is not one of them.
func HostKey(ctx context.Context, address string, expected *pin.List) (model.PresentedHostKey, error) {
	const what = "the SSH host key"
	ctx, cancel := context.WithTimeout(ctx, Timeout)
	defer cancel()
	conn, err := dial(ctx, address)
	if err != nil {
		return model.PresentedHostKey{}, couldNotRead(ctx, what, address, "", err)
	}
	defer func() { _ = conn.Close() }()
	defer context.AfterFunc(ctx, func() { _ = conn.Close() })()

	secure, old := ssh.SupportedAlgorithms(), ssh.InsecureAlgorithms()
	var key ssh.PublicKey
	_, _, _, err = ssh.NewClientConn(conn, address, &ssh.ClientConfig{
		Config: ssh.Config{
			KeyExchanges: slices.Concat(secure.KeyExchanges, old.KeyExchanges),
			Ciphers:      slices.Concat(secure.Ciphers, old.Ciphers),
			MACs:         slices.Concat(secure.MACs, old.MACs),
		},
		HostKeyAlgorithms: hostKeyAlgorithms(secure, old),
		// Called once the server has proved that it has the key, and before the
		// user name is sent.
		HostKeyCallback: func(_ string, _ net.Addr, presented ssh.PublicKey) error {
			key = presented
			return errSeen
		},
	})
	if key == nil {
		var negotiation *ssh.AlgorithmNegotiationError
		if errors.As(err, &negotiation) { // its own text has our long list first
			offers := printable(strings.Join(negotiation.RequestedAlgorithms, ", "))
			if offers == "" {
				offers = "an empty list"
			}
			return model.PresentedHostKey{}, couldNotRead(ctx, what, address, fmt.Sprintf("the switch offers no %s that this program knows, but only %s",
				printable(negotiation.What), offers), err)
		}
		// crypto/rsa has no error value for this. The server's key is known only once
		// its signature was checked.
		if err != nil && strings.Contains(err.Error(), "-bit keys are insecure") {
			return model.PresentedHostKey{}, couldNotRead(ctx, what, address,
				fmt.Sprintf("the switch has an RSA key below %d bits, and this program does not check keys this small", minCheckedBits), err)
		}
		return model.PresentedHostKey{}, couldNotRead(ctx, what, address,
			"the port answered, but not in a way this program understands; the switch may offer only algorithms "+
				"this program does not have, or the port may not be SSH", err)
	}
	out := describeHostKey(address, key)
	if expected != nil && !expected.Fits(key.Marshal()) {
		out.Warnings = append(out.Warnings, notExpected("host key", expected))
	}
	return out, nil
}

func notExpected(what string, expected *pin.List) string {
	return fmt.Sprintf("this is not the pinned %s, which is %s: either the switch has a new one or this is not the switch", what, expected)
}

// hostKeyAlgorithms are all of them, ssh-rsa first as in fastpath.NewSSHTransport.
func hostKeyAlgorithms(secure, old ssh.Algorithms) []string {
	out := []string{ssh.KeyAlgoRSA}
	for _, algorithm := range slices.Concat(secure.HostKeys, old.HostKeys) {
		// Certificates of host keys are left out: a switch has none.
		if !slices.Contains(out, algorithm) && !strings.Contains(algorithm, "-cert-") {
			out = append(out, algorithm)
		}
	}
	return out
}

func describeHostKey(address string, key ssh.PublicKey) model.PresentedHostKey {
	out := model.PresentedHostKey{
		Address:   address,
		Type:      key.Type(),
		SHA256:    ssh.FingerprintSHA256(key),
		PublicKey: key.Type() + " " + base64.StdEncoding.EncodeToString(key.Marshal()),
		Warnings:  []string{},
	}
	var kind string
	if inner, ok := key.(ssh.CryptoPublicKey); ok {
		kind, out.Bits = keySize(inner.CryptoPublicKey())
	}
	if weakSize(kind, out.Bits) {
		out.Warnings = append(out.Warnings, fmt.Sprintf("the %s key has only %d bits", kind, out.Bits))
	}
	if kind == "DSA" {
		out.Warnings = append(out.Warnings, "DSA keys are no longer secure, and current SSH programs refuse them")
	}
	return out
}

func dial(ctx context.Context, address string) (net.Conn, error) {
	conn, err := (&net.Dialer{}).DialContext(ctx, "tcp", address)
	if err != nil {
		return nil, err
	}
	if deadline, ok := ctx.Deadline(); ok {
		if err := conn.SetDeadline(deadline); err != nil {
			_ = conn.Close()
			return nil, err
		}
	}
	return conn, nil
}

// shownError is an error whose text may come from the other side.
type shownError struct{ error }

func (e shownError) Error() string { return printable(e.error.Error()) }
func (e shownError) Unwrap() error { return e.error }

// couldNotRead is the error for a failure. If answered is empty, nothing answered.
func couldNotRead(ctx context.Context, what, address, answered string, err error) error {
	var timeout net.Error
	why := answered
	switch {
	case errors.Is(ctx.Err(), context.Canceled):
		why = "the read was cancelled"
	case ctx.Err() != nil || (errors.As(err, &timeout) && timeout.Timeout()):
		why = "the time ran out"
	case answered == "":
		why = "no connection to that port; the service may be off, on another port, or blocked on the way"
	}
	if ctx.Err() != nil && !errors.Is(err, ctx.Err()) {
		err = fmt.Errorf("%w: %w", ctx.Err(), err)
	}
	return fmt.Errorf("%s at %s %w: %s: %w", what, address, model.ErrCouldNotRead, why, shownError{err})
}

func keySize(key any) (kind string, bits int) {
	switch key := key.(type) {
	case *rsa.PublicKey:
		return "RSA", key.N.BitLen()
	case *dsa.PublicKey:
		return "DSA", key.P.BitLen()
	case *ecdsa.PublicKey:
		return "ECDSA", key.Curve.Params().BitSize
	case ed25519.PublicKey:
		return "Ed25519", 256
	}
	return "unknown", 0
}

func weakSize(kind string, bits int) bool {
	return (kind == "RSA" || kind == "DSA") && bits < minBits
}

// Fingerprint is the SHA-256 of a certificate in upper case, with a colon after each byte.
func Fingerprint(der []byte) string {
	return pin.ShowCertificate(sha256.Sum256(der))
}

// printable replaces what could disturb a terminal, and cuts the text at maxText
// characters: it comes from whoever answered.
func printable(text string) string {
	text = strings.Map(func(r rune) rune {
		if unicode.IsPrint(r) && r != unicode.ReplacementChar {
			return r
		}
		return '?'
	}, text)
	if runes := []rune(text); len(runes) > maxText {
		return string(runes[:maxText]) + "..."
	}
	return text
}
