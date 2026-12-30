package presented

import (
	"context"
	"crypto/dsa" //nolint:staticcheck // old switches have DSA host keys
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"errors"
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
		got, err := Certificate(t.Context(), address)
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
	if got, err := Certificate(t.Context(), address); err != nil || !got.KeyProven {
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
	got, err := Certificate(t.Context(), address)
	if err != nil || got.Subject != got.Issuer || strings.ContainsAny(got.Subject, "\x1b\n\u202e") || !strings.Contains(got.Subject, "?[2Jb") {
		t.Errorf("%q, %v", got.Subject, err)
	}
}

// Somebody can show a certificate copied from the switch.
func TestCertificateWithoutItsKey(t *testing.T) {
	cert := newCertificate(t, 2048, nil)
	cert.PrivateKey = newCertificate(t, 2048, nil).PrivateKey
	for _, version := range []uint16{tls.VersionTLS12, tls.VersionTLS13} {
		address, _ := tlsServer(t, &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: version, MaxVersion: version})
		got, err := Certificate(t.Context(), address)
		if err != nil || got.KeyProven || len(got.Warnings) == 0 || !strings.Contains(got.Warnings[0], "did not prove") || got.SHA256 == "" {
			t.Errorf("%s: %+v, %v; want the certificate, not proven", tls.VersionName(version), got, err)
		}
	}
}

// An address that nothing listens on.
func closedPort(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	return ln.Addr().String()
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
	for name, tt := range map[string]struct {
		address string
		says    string
	}{
		"refused":           {closedPort(t), "no connection to that port"},
		"silent":            {listen(t, silent), "the time ran out"},
		"hangs up":          {listen(t, func(net.Conn) {}), "the port answered"},
		"plain HTTP":        {listen(t, answer("HTTP/1.1 400 Bad Request\r\n\r\n")), "the port answered"},
		"SSL 3":             {listen(t, answer(ssl3)), "SSL 3"},
		"no common version": {listen(t, answer("\x15\x03\x00\x00\x02\x02\x46")), "SSL 3"},
	} {
		for what, read := range map[string]func(context.Context, string) error{
			"HTTPS": func(ctx context.Context, a string) error { _, err := Certificate(ctx, a); return err },
			"SSH":   func(ctx context.Context, a string) error { _, err := HostKey(ctx, a); return err },
		} {
			ctx, cancel := context.WithTimeout(t.Context(), 300*time.Millisecond)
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
		"HTTPS": func(ctx context.Context) error { _, err := Certificate(ctx, address); return err },
		"SSH":   func(ctx context.Context) error { _, err := HostKey(ctx, address); return err },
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
		got, err := HostKey(t.Context(), address)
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
