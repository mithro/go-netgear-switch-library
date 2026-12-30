package presented

import (
	"bytes"
	"context"
	"crypto"
	"crypto/dsa" //nolint:staticcheck // old switches have DSA host keys
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/mithro/go-netgear-switch-library/model"
)

// newCertificate makes a self-signed certificate. Nothing is read from a file.
func newCertificate(t *testing.T, bits int, change func(*x509.Certificate)) tls.Certificate {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, bits)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "switch.example"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		DNSNames: []string{"switch.example"}, IPAddresses: []net.IP{net.IPv4(192, 0, 2, 1)},
	}
	if change != nil {
		change(template)
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

// listen serves every connection with serve and returns the address.
func listen(t *testing.T, serve func(net.Conn)) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer func() { _ = conn.Close() }()
				serve(conn)
			}()
		}
	}()
	return ln.Addr().String()
}

// tlsServer answers handshakes and sends to got what a client says after one.
func tlsServer(t *testing.T, cfg *tls.Config) (address string, got <-chan []byte) {
	t.Helper()
	said := make(chan []byte, 10)
	cfg.CipherSuites = allCipherSuites()
	return listen(t, func(conn net.Conn) {
		server := tls.Server(conn, cfg)
		if server.Handshake() != nil {
			return
		}
		data, _ := io.ReadAll(server)
		said <- data
	}), said
}

func TestCertificateOverEveryVersionOfTLS(t *testing.T) {
	cert := newCertificate(t, 2048, nil)
	sum := sha256.Sum256(cert.Certificate[0])
	for version, name := range map[uint16]string{
		tls.VersionTLS10: "TLS 1.0", tls.VersionTLS11: "TLS 1.1", tls.VersionTLS12: "TLS 1.2", tls.VersionTLS13: "TLS 1.3",
	} {
		address, said := tlsServer(t, &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: version, MaxVersion: version}) //nolint:gosec // on purpose
		got, err := Certificate(t.Context(), address, nil)
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		if got.TLSVersion != name || got.Address != address || got.Subject != "CN=switch.example" || !got.SelfSigned || !got.KeyProven ||
			!slices.Equal(got.Names, []string{"switch.example", "192.0.2.1"}) || got.KeyType != "RSA" || got.KeyBits != 2048 ||
			strings.ReplaceAll(got.SHA256, ":", "") != strings.ToUpper(hex.EncodeToString(sum[:])) || len(got.ChainSHA256) != 0 {
			t.Errorf("%s: %+v", name, got)
		}
		if old := version < tls.VersionTLS12; old != (len(got.Warnings) == 1) || old && !strings.Contains(got.Warnings[0], "nothing newer than "+name) {
			t.Errorf("%s: warnings %q", name, got.Warnings)
		}
		select {
		case data := <-said:
			if len(data) > 0 {
				t.Errorf("%s: sent %q after the handshake, want nothing", name, data)
			}
		case <-time.After(5 * time.Second):
			t.Errorf("%s: the connection was not closed", name)
		}
	}
}

// The oldest switches may have only ciphers that Go leaves out by default.
func TestCertificateOverAnInsecureCipher(t *testing.T) {
	address := listen(t, func(conn net.Conn) {
		_ = tls.Server(conn, &tls.Config{ //nolint:gosec // on purpose
			Certificates: []tls.Certificate{newCertificate(t, 1024, nil)}, MinVersion: tls.VersionTLS10, MaxVersion: tls.VersionTLS10,
			CipherSuites: []uint16{tls.TLS_RSA_WITH_RC4_128_SHA},
		}).Handshake()
	})
	if got, err := Certificate(t.Context(), address, nil); err != nil || !got.KeyProven {
		t.Errorf("%+v, %v", got, err)
	}
}

func TestCertificateWarnings(t *testing.T) {
	now := time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)
	good := func() *x509.Certificate {
		return &x509.Certificate{
			PublicKey: &rsa.PublicKey{N: new(big.Int).Lsh(big.NewInt(1), 2047), E: 65537}, SignatureAlgorithm: x509.SHA256WithRSA,
			NotBefore: now.AddDate(-1, 0, 0), NotAfter: now.AddDate(1, 0, 0),
		}
	}
	for want, change := range map[string]func(*x509.Certificate){
		"": func(*x509.Certificate) {},
		"no longer valid: it ended on 2026-05-31": func(c *x509.Certificate) { c.NotAfter = now.AddDate(0, 0, -1) },
		"not valid yet: it starts on 2026-06-02":  func(c *x509.Certificate) { c.NotBefore = now.AddDate(0, 0, 1) },
		"only 1024 bits": func(c *x509.Certificate) {
			c.PublicKey = &rsa.PublicKey{N: new(big.Int).Lsh(big.NewInt(1), 1023), E: 65537}
		},
		"signed with SHA1-RSA": func(c *x509.Certificate) { c.SignatureAlgorithm = x509.SHA1WithRSA },
		"signed with MD5-RSA":  func(c *x509.Certificate) { c.SignatureAlgorithm = x509.MD5WithRSA },
	} {
		cert := good()
		change(cert)
		got := describeCertificate("a", tls.VersionTLS12, []*x509.Certificate{cert}, nil, now).Warnings
		if want == "" && len(got) != 0 || want != "" && (len(got) != 1 || !strings.Contains(got[0], want)) {
			t.Errorf("warnings = %q, want %q", got, want)
		}
	}
	ec, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	cert := good()
	cert.PublicKey = ec.Public()
	if got := describeCertificate("a", tls.VersionTLS12, []*x509.Certificate{cert, good()}, nil, now); got.KeyType != "ECDSA" || got.KeyBits != 256 || len(got.Warnings) > 0 || len(got.ChainSHA256) != 1 {
		t.Errorf("ECDSA: %+v", got)
	}
}

// Whoever answers chooses the names, and they are shown on a terminal.
func TestCertificateNamesArePrintable(t *testing.T) {
	cert := newCertificate(t, 1024, func(c *x509.Certificate) { c.Subject.CommonName = "a\x1b[2Jb\nc\u202ed" })
	address, _ := tlsServer(t, &tls.Config{Certificates: []tls.Certificate{cert}}) //nolint:gosec // a test server
	got, err := Certificate(t.Context(), address, nil)
	if err != nil || got.Subject != got.Issuer || strings.ContainsAny(got.Subject, "\x1b\n\u202e") || !strings.Contains(got.Subject, "?[2Jb") {
		t.Errorf("%q, %v", got.Subject, err)
	}
}

// Somebody can show a certificate copied from the switch. With RSA key exchange, which
// old switches may use, it is the server that then ends the handshake.
func TestCertificateWithoutItsKey(t *testing.T) {
	honest := newCertificate(t, 2048, nil)
	copied := honest
	copied.PrivateKey = newCertificate(t, 2048, nil).PrivateKey
	for _, tt := range []struct {
		version, cipher uint16
	}{
		{tls.VersionTLS10, tls.TLS_RSA_WITH_AES_128_CBC_SHA},
		{tls.VersionTLS12, tls.TLS_RSA_WITH_AES_128_CBC_SHA},
		{tls.VersionTLS12, tls.TLS_RSA_WITH_AES_128_GCM_SHA256},
		{tls.VersionTLS10, tls.TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA},
		{tls.VersionTLS12, tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256},
		{tls.VersionTLS13, 0}, // it has its own ciphers
	} {
		name := tls.VersionName(tt.version) + " " + tls.CipherSuiteName(tt.cipher)
		for _, cert := range []tls.Certificate{honest, copied} {
			address := listen(t, func(conn net.Conn) {
				_ = tls.Server(conn, &tls.Config{ //nolint:gosec // on purpose
					Certificates: []tls.Certificate{cert}, MinVersion: tt.version, MaxVersion: tt.version, CipherSuites: []uint16{tt.cipher},
				}).Handshake()
			})
			got, err := Certificate(t.Context(), address, nil)
			text := strings.Join(got.Warnings, "\n")
			isHonest := cert.PrivateKey == honest.PrivateKey
			if err != nil || got.SHA256 != Fingerprint(honest.Certificate[0]) || got.KeyProven != isHonest ||
				strings.Contains(text, "the server did not prove") == isHonest || strings.Contains(text, "the connection ended") {
				t.Errorf("%s, honest %v: proven %v, %v, warnings:\n%s", name, isHonest, got.KeyProven, err, text)
			}
		}
	}
}

func TestWhyNotProven(t *testing.T) {
	for _, tt := range []struct {
		op, alert string
		suspect   bool
	}{
		{"remote error", "tls: bad record MAC", true},
		{"remote error", "tls: decryption failed", true},
		{"remote error", "tls: error decrypting message", true},
		{"local error", "tls: bad record MAC", true}, // it answered with garbage
		{"remote error", "tls: illegal parameter", true},
		{"local error", "tls: illegal parameter", false},
		{"remote error", "tls: handshake failure", false},
		{"remote error", "tls: bad certificate", false}, // it wants one from the client
		{"remote error", "tls: internal error", false},
		{"read", "connection reset by peer", false},
	} {
		got := whyNotProven(&net.OpError{Op: tt.op, Err: errors.New(tt.alert)}, "RSA", 2048)
		if strings.Contains(got, "did not prove") != tt.suspect || strings.Contains(got, "the connection ended") == tt.suspect {
			t.Errorf("%s, %s: %q", tt.op, tt.alert, got)
		}
	}
}

// cutOff passes on what the server says up to the message after the certificate, and
// then calls then. TLS 1.2 sends all of these in the clear. Go looks at a certificate
// only when the next message is there, so one that comes alone could not be read.
type cutOff struct {
	net.Conn
	certificate []byte
	then        func()
}

func (c cutOff) Write(data []byte) (int, error) {
	at := bytes.Index(data, c.certificate)
	if at < 0 {
		return c.Conn.Write(data)
	}
	for start, after := 0, 0; after < 2; {
		end := start + 5 + int(data[start+3])<<8 + int(data[start+4])
		if _, err := c.Conn.Write(data[start:end]); err != nil {
			return 0, err
		}
		if start = end; end > at {
			after++
		}
	}
	c.then()
	return 0, io.ErrClosedPipe
}

// The certificate is known, but the connection ends before the proof.
func TestCertificateWhenTheConnectionEndsAfterIt(t *testing.T) {
	cert := newCertificate(t, 2048, nil)
	server := func(then func(net.Conn)) string {
		return listen(t, func(conn net.Conn) {
			_ = tls.Server(cutOff{conn, cert.Certificate[0], func() { then(conn) }}, &tls.Config{
				Certificates: []tls.Certificate{cert}, MaxVersion: tls.VersionTLS12,
			}).Handshake()
		})
	}
	stall := func(conn net.Conn) { _, _ = io.Copy(io.Discard, conn) }
	const ended = "the connection ended before the server could prove"

	for name, address := range map[string]string{"stalls": server(stall), "hangs up": server(func(conn net.Conn) { _ = conn.Close() })} {
		ctx, cancel := context.WithTimeout(t.Context(), time.Second)
		got, err := Certificate(ctx, address, nil)
		cancel()
		if err != nil || got.KeyProven || got.SHA256 != Fingerprint(cert.Certificate[0]) || len(got.Warnings) != 1 || !strings.Contains(got.Warnings[0], ended) {
			t.Errorf("%s: %+v, %v; want the certificate and %q", name, got, err, ended)
		}
	}

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	address := server(func(conn net.Conn) {
		time.AfterFunc(200*time.Millisecond, cancel)
		stall(conn)
	})
	if got, err := Certificate(ctx, address, nil); !errors.Is(err, context.Canceled) || !errors.Is(err, model.ErrCouldNotRead) || got.SHA256 != "" {
		t.Errorf("cancelled: %+v, %v; want an error", got, err)
	}
}

// A server that insists on a certificate from the client ends the handshake.
func TestCertificateOfAServerThatWantsOne(t *testing.T) {
	address, _ := tlsServer(t, &tls.Config{
		Certificates: []tls.Certificate{newCertificate(t, 2048, nil)}, MaxVersion: tls.VersionTLS12, ClientAuth: tls.RequireAnyClientCert,
	})
	got, err := Certificate(t.Context(), address, nil)
	if err != nil || got.KeyProven || len(got.Warnings) != 1 || !strings.Contains(got.Warnings[0], "the connection ended before") {
		t.Errorf("%+v, %v", got, err)
	}
}

// smallKey is an RSA key that crypto/rsa refuses to use. Its signatures are junk.
type smallKey struct{ rsa.PublicKey }

func (k smallKey) Public() crypto.PublicKey { return &k.PublicKey }

func (k smallKey) Sign(io.Reader, []byte, crypto.SignerOpts) ([]byte, error) {
	return make([]byte, k.Size()), nil
}

func newSmallKey() smallKey {
	n := new(big.Int).Lsh(big.NewInt(1), 767)
	return smallKey{rsa.PublicKey{N: n.Add(n, big.NewInt(1)), E: 65537}}
}

// signed returns a certificate for key that signer signed, and signer's own.
func signed(t *testing.T, key crypto.PublicKey) [][]byte {
	t.Helper()
	signer := newCertificate(t, 2048, func(c *x509.Certificate) {
		c.Subject.CommonName, c.IsCA, c.BasicConstraintsValid = "ca.example", true, true
	})
	parent, err := x509.ParseCertificate(signer.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{
		SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "switch.example"}, NotBefore: parent.NotBefore, NotAfter: parent.NotAfter,
	}, parent, key, signer.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	return [][]byte{der, signer.Certificate[0]}
}

func TestKeysTooSmallToCheck(t *testing.T) {
	key := newSmallKey()
	address, _ := tlsServer(t, &tls.Config{Certificates: []tls.Certificate{{Certificate: signed(t, key.Public()), PrivateKey: key}}, MaxVersion: tls.VersionTLS12})
	got, err := Certificate(t.Context(), address, nil)
	if err != nil || got.KeyProven || got.KeyBits != 768 || !strings.Contains(got.Warnings[0], "does not check RSA keys below 1024 bits") {
		t.Errorf("HTTPS: %+v, %v", got, err)
	}
	address, _ = sshServer(t, &ssh.ServerConfig{}, key)
	if got, err := HostKey(t.Context(), address, nil); !errors.Is(err, model.ErrCouldNotRead) || !strings.Contains(err.Error(), "does not check keys this small") || strings.Contains(err.Error(), "may offer") {
		t.Errorf("SSH: %+v, %v", got, err)
	}
}

func TestCertificateSignedByAnother(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	chain := signed(t, key.Public())
	address, _ := tlsServer(t, &tls.Config{Certificates: []tls.Certificate{{Certificate: chain, PrivateKey: key}}}) //nolint:gosec // a test server
	got, err := Certificate(t.Context(), address, nil)
	if err != nil || got.Subject != "CN=switch.example" || got.Issuer != "CN=ca.example" || got.SelfSigned || !got.KeyProven ||
		got.SHA256 != Fingerprint(chain[0]) || !slices.Equal(got.ChainSHA256, []string{Fingerprint(chain[1])}) {
		t.Errorf("%+v, %v", got, err)
	}
}

// Whoever answers chooses how much there is to show.
func TestLongAnswersAreCut(t *testing.T) {
	cert := newCertificate(t, 2048, func(c *x509.Certificate) {
		c.Subject.CommonName = strings.Repeat("n", 1000)
		for i := range 30 {
			c.DNSNames = append(c.DNSNames, fmt.Sprintf("n%d.example", i))
		}
	})
	for range 14 {
		cert.Certificate = append(cert.Certificate, cert.Certificate[0])
	}
	address, _ := tlsServer(t, &tls.Config{Certificates: []tls.Certificate{cert}}) //nolint:gosec // a test server
	got, err := Certificate(t.Context(), address, nil)
	if err != nil || len(got.Names) != 20 || len(got.ChainSHA256) != 10 || len(got.Subject) > 310 {
		t.Errorf("%d names, %d more certificates, %d characters, %v", len(got.Names), len(got.ChainSHA256), len(got.Subject), err)
	}
	if text := strings.Join(got.Warnings, "\n"); !strings.Contains(text, "and 12 more") || !strings.Contains(text, "and 4 more") {
		t.Errorf("warnings: %s", text)
	}
}

// sshOffering is an SSH server that offers text as every list of algorithms.
func sshOffering(t *testing.T, text string) (address string) {
	t.Helper()
	return listen(t, func(conn net.Conn) {
		body := append([]byte{20}, make([]byte, 16)...)
		for range 10 {
			body = append(binary.BigEndian.AppendUint32(body, uint32(len(text))), text...) //nolint:gosec // short
		}
		body = append(body, 0, 0, 0, 0, 0)
		padding := 16 - (len(body)+5)%8
		packet := binary.BigEndian.AppendUint32(nil, uint32(len(body)+1+padding)) //nolint:gosec // short
		packet = append(append(append(packet, byte(padding)), body...), make([]byte, padding)...)
		_, _ = conn.Write(append([]byte("SSH-2.0-x\r\n"), packet...))
		_, _ = io.Copy(io.Discard, conn)
	})
}

// An SSH server's list of algorithms ends up in the error.
func TestHostileSSHServerCannotWriteToTheTerminal(t *testing.T) {
	_, err := HostKey(t.Context(), sshOffering(t, "\x1b[2Jevil\r\n"+strings.Repeat("x", 2000)), nil)
	if !errors.Is(err, model.ErrCouldNotRead) || !strings.Contains(err.Error(), "?[2Jevil") || strings.ContainsAny(err.Error(), "\x1b\r\n") || len(err.Error()) > 900 {
		t.Errorf("%d characters: %q", len(err.Error()), err)
	}
	var negotiation *ssh.AlgorithmNegotiationError
	if !errors.As(err, &negotiation) {
		t.Errorf("%T is not wrapped", negotiation)
	}
}

func TestSSHServerWithoutAlgorithms(t *testing.T) {
	if _, err := HostKey(t.Context(), sshOffering(t, ""), nil); !errors.Is(err, model.ErrCouldNotRead) || !strings.Contains(err.Error(), "but only an empty list:") {
		t.Errorf("%v", err)
	}
}

// Some old servers cannot read a first message that comes in two packets.
func TestFirstMessageFitsInOnePacket(t *testing.T) {
	size := make(chan int, 1)
	address := listen(t, func(conn net.Conn) {
		header := make([]byte, 5)
		_, _ = io.ReadFull(conn, header)
		size <- 5 + int(header[3])<<8 + int(header[4])
	})
	_, _ = Certificate(t.Context(), address, nil)
	if got := <-size; got < 100 || got > 1200 {
		t.Errorf("the first message has %d bytes, want at most 1200", got)
	}
}

// An address that nothing listens on. The connection holds the port, so that no other
// test can get it.
func closedPort(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	conn, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	accepted, err := ln.Accept() // otherwise closing the listener resets the connection
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = accepted.Close() })
	return conn.LocalAddr().String()
}

// None of these says anything about whether there is a certificate or key.
func TestWhatCannotBeReadIsNotCalledMissing(t *testing.T) {
	answer := func(text string) func(net.Conn) {
		return func(conn net.Conn) {
			buf := make([]byte, 4096)
			_, _ = conn.Read(buf)
			_, _ = conn.Write([]byte(text))
			_, _ = io.Copy(io.Discard, conn)
		}
	}
	silent := func(conn net.Conn) { _, _ = io.Copy(io.Discard, conn) }
	// A ServerHello of SSL 3: a record of type 22 with version 3.0, holding a
	// message of type 2 with 38 bytes: version, random, no session, RC4-SHA, null.
	ssl3 := "\x16\x03\x00\x00\x2a\x02\x00\x00\x26\x03\x00" + strings.Repeat("r", 32) + "\x00\x00\x05\x00"
	junk := tls.Certificate{Certificate: [][]byte{[]byte("junk")}, PrivateKey: newCertificate(t, 2048, nil).PrivateKey}
	for name, tt := range map[string]struct {
		address string
		says    string
	}{
		"refused":    {closedPort(t), "no connection to that port"},
		"silent":     {listen(t, silent), "the time ran out"},
		"hangs up":   {listen(t, func(net.Conn) {}), "the port answered"},
		"plain HTTP": {listen(t, answer("HTTP/1.1 400 Bad Request\r\n\r\n")), "the port answered"},
		"SSL 3":      {listen(t, answer(ssl3)), "SSL 3"},
		"bad certificate": {listen(t, func(conn net.Conn) {
			_ = tls.Server(conn, &tls.Config{Certificates: []tls.Certificate{junk}, MaxVersion: tls.VersionTLS12}).Handshake() //nolint:gosec // a test server
		}), "a certificate it cannot read"},
		"no common version": {listen(t, answer("\x15\x03\x00\x00\x02\x02\x46")), "SSL 3"},
	} {
		for what, read := range map[string]func(context.Context, string) error{
			"HTTPS": func(ctx context.Context, a string) error { _, err := Certificate(ctx, a, nil); return err },
			"SSH":   func(ctx context.Context, a string) error { _, err := HostKey(ctx, a, nil); return err },
		} {
			limit := Timeout
			if what == "SSH" || name == "silent" {
				limit = 300 * time.Millisecond // some of these never end by themselves
			}
			ctx, cancel := context.WithTimeout(t.Context(), limit)
			err := read(ctx, tt.address)
			cancel()
			if !errors.Is(err, model.ErrCouldNotRead) || !strings.Contains(err.Error(), "nothing is known") || !strings.Contains(err.Error(), tt.address) {
				t.Errorf("%s, %s: %v, want ErrCouldNotRead", what, name, err)
				continue
			}
			says := tt.says
			if what == "SSH" && says == "SSL 3" {
				continue // the wait for an SSH greeting ends in one way or another
			}
			if !strings.Contains(err.Error(), says) && what == "HTTPS" {
				t.Errorf("%s, %s: %v, want %q", what, name, err, says)
			}
			for _, wrong := range []string{"no certificate", "has no", "HTTPS is off", "SSH is off"} {
				if strings.Contains(err.Error(), wrong) {
					t.Errorf("%s, %s: %v says %q", what, name, err, wrong)
				}
			}
		}
	}
}

func TestCancelledRead(t *testing.T) {
	address := listen(t, func(conn net.Conn) { _, _ = io.Copy(io.Discard, conn) })
	for name, read := range map[string]func(context.Context) error{
		"HTTPS": func(ctx context.Context) error { _, err := Certificate(ctx, address, nil); return err },
		"SSH":   func(ctx context.Context) error { _, err := HostKey(ctx, address, nil); return err },
	} {
		ctx, cancel := context.WithCancel(t.Context())
		time.AfterFunc(100*time.Millisecond, cancel)
		start := time.Now()
		err := read(ctx)
		if !errors.Is(err, context.Canceled) || !strings.Contains(err.Error(), "was cancelled") || time.Since(start) > 5*time.Second {
			t.Errorf("%s: %v after %s", name, err, time.Since(start))
		}
	}
}

// sshServer counts the logins that clients try.
func sshServer(t *testing.T, cfg *ssh.ServerConfig, keys ...any) (address string, logins <-chan string) {
	t.Helper()
	tried := make(chan string, 10)
	ended := make(chan string, 10)
	cfg.PasswordCallback = func(c ssh.ConnMetadata, _ []byte) (*ssh.Permissions, error) {
		tried <- c.User()
		return nil, errors.New("no")
	}
	cfg.AuthLogCallback = func(_ ssh.ConnMetadata, method string, _ error) { tried <- method }
	for _, key := range keys {
		signer, err := ssh.NewSignerFromKey(key)
		if err != nil {
			t.Fatal(err)
		}
		cfg.AddHostKey(signer)
	}
	return listen(t, func(conn net.Conn) {
		_, _, _, _ = ssh.NewServerConn(conn, cfg)
		select {
		case login := <-tried:
			ended <- login
		default:
			ended <- ""
		}
	}), ended
}

func TestHostKey(t *testing.T) {
	old, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Fatal(err)
	}
	ec, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	legacy := &ssh.ServerConfig{Config: ssh.Config{
		KeyExchanges: []string{ssh.InsecureKeyExchangeDH1SHA1}, Ciphers: []string{ssh.InsecureCipherTripleDESCBC}, MACs: []string{ssh.InsecureHMACSHA196},
	}}
	for name, tt := range map[string]struct {
		cfg      *ssh.ServerConfig
		keys     []any
		kind     string
		bits     int
		warnings int
	}{
		"only old algorithms": {legacy, []any{old}, ssh.KeyAlgoRSA, 1024, 1},
		"RSA before ECDSA":    {&ssh.ServerConfig{}, []any{ec, old}, ssh.KeyAlgoRSA, 1024, 1},
		"only ECDSA":          {&ssh.ServerConfig{}, []any{ec}, ssh.KeyAlgoECDSA256, 256, 0},
	} {
		address, login := sshServer(t, tt.cfg, tt.keys...)
		got, err := HostKey(t.Context(), address, nil)
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		if got.Type != tt.kind || got.Bits != tt.bits || len(got.Warnings) != tt.warnings || got.Address != address ||
			!strings.HasPrefix(got.SHA256, "SHA256:") || !strings.HasPrefix(got.PublicKey, tt.kind+" ") {
			t.Errorf("%s: %+v", name, got)
		}
		if parsed, _, _, _, err := ssh.ParseAuthorizedKey([]byte(got.PublicKey)); err != nil || ssh.FingerprintSHA256(parsed) != got.SHA256 {
			t.Errorf("%s: the public key does not have the fingerprint: %v", name, err)
		}
		if tried := <-login; tried != "" {
			t.Errorf("%s: a login was tried: %q", name, tried)
		}
	}
}

func TestDSAHostKeyIsReported(t *testing.T) {
	p := new(big.Int).Lsh(big.NewInt(1), 1023)
	key, err := ssh.NewPublicKey(&dsa.PublicKey{Parameters: dsa.Parameters{P: p, Q: new(big.Int).Lsh(big.NewInt(1), 159), G: big.NewInt(2)}, Y: big.NewInt(3)})
	if err != nil {
		t.Fatal(err)
	}
	if got := describeHostKey("a", key); got.Bits != 1024 || len(got.Warnings) != 2 || !strings.Contains(got.Warnings[1], "DSA") {
		t.Errorf("%+v", got)
	}
	algorithms := hostKeyAlgorithms(ssh.SupportedAlgorithms(), ssh.InsecureAlgorithms())
	if algorithms[0] != ssh.KeyAlgoRSA || !slices.Contains(algorithms, "ssh-dss") || !slices.Contains(algorithms, ssh.KeyAlgoED25519) {
		t.Errorf("algorithms asked for: %q", algorithms)
	}
}
