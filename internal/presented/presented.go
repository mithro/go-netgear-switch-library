// Package presented reads the certificate and the SSH host key that a server
// shows to whoever connects. It logs in nowhere and sends no user name, password
// or request.
//
// It accepts any certificate and any key, and speaks versions of TLS and SSH
// algorithms that are no longer secure, because showing what is there is its
// purpose. All of these settings are made here, for one connection at a time, which
// is closed before a function returns. Nothing hands them or the connection out.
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
	"net"
	"slices"
	"strings"
	"time"
	"unicode"

	"golang.org/x/crypto/ssh"

	"github.com/mithro/go-netgear-switch-library/model"
)

// Timeout limits each function of this package, connecting included. A context can
// make it shorter.
const Timeout = 20 * time.Second

// minBits is the RSA and DSA key size below which a warning is given.
const minBits = 2048

// Certificate returns the certificate that the TLS server at address, a host and
// port, presents. Every failure to get one wraps [model.ErrCouldNotRead].
func Certificate(ctx context.Context, address string) (model.PresentedCertificate, error) {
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
				"ciphers this program does not have, or the port may not be HTTPS", err)
	}
	return describeCertificate(address, version, sent, err, time.Now()), nil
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
	for _, further := range sent[1:] {
		out.ChainSHA256 = append(out.ChainSHA256, Fingerprint(further.Raw))
	}

	warn := func(format string, args ...any) { out.Warnings = append(out.Warnings, fmt.Sprintf(format, args...)) }
	if handshake != nil {
		warn("the server did not prove that it has the certificate's private key: %s", printable(handshake.Error()))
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

// errSeen ends the SSH handshake once the key is known, before any login.
var errSeen = errors.New("host key seen")

// HostKey returns the host key that the SSH server at address, a host and port,
// presents. A server with several keys presents the one that this library's own SSH
// connections get, since the same types are asked for in the same order. Every
// failure to get one wraps [model.ErrCouldNotRead].
func HostKey(ctx context.Context, address string) (model.PresentedHostKey, error) {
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
		return model.PresentedHostKey{}, couldNotRead(ctx, what, address,
			"the port answered, but not in a way this program understands; the switch may offer only algorithms "+
				"this program does not have, or the port may not be SSH", err)
	}
	return describeHostKey(address, key), nil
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
	return fmt.Errorf("%s at %s %w: %s: %w", what, address, model.ErrCouldNotRead, why, err)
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
	return strings.ReplaceAll(fmt.Sprintf("% X", sha256.Sum256(der)), " ", ":")
}

// printable replaces what could disturb a terminal: the text comes from whoever
// answered.
func printable(text string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsPrint(r) && r != unicode.ReplacementChar {
			return r
		}
		return '?'
	}, text)
}
