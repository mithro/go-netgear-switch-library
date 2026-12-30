package virtual

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"fmt"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"strconv"
	"sync"
	"time"

	"github.com/mithro/go-netgear-switch-library/model"
)

// tlsRange is the oldest and newest version of TLS that a fake speaks.
type tlsRange struct{ oldest, newest uint16 }

// tlsVersions are the versions by model.
//
//   - gsm7252ps: its web page offers SSL 3 and TLS 1. Go has no SSL 3.
//   - m4300-24x: its web page shows a fixed "TLS Version 1.2".
//   - gsm7228ps, m4300-16x, gs728tpp: ASSUMED, the first two to be like those above.
var tlsVersions = map[string]tlsRange{
	"gsm7252ps": {tls.VersionTLS10, tls.VersionTLS10},
	"gsm7228ps": {tls.VersionTLS10, tls.VersionTLS10},
	"m4300-24x": {tls.VersionTLS12, tls.VersionTLS12},
	"m4300-16x": {tls.VersionTLS12, tls.VersionTLS12},
	"gs728tpp":  {tls.VersionTLS10, tls.VersionTLS12},
}

// HTTPSFace is the HTTPS server of a switch. It serves the pages of an HTTPFace over
// TLS. While https is off in State.Services it hangs up on whoever connects; a switch
// would refuse the connection, which a fake cannot do without giving up its port.
type HTTPSFace struct {
	pages    *HTTPFace
	versions tlsRange
	given    *tls.Certificate // from WithHTTPSCertificate, or nil

	generate func() (*tls.Certificate, error)

	port int
	srv  *http.Server
	wg   sync.WaitGroup
}

// NewHTTPSFace returns the HTTPS server of the given model, which serves pages without
// their having been started. The error wraps [model.ErrUnsupportedCapability] for a
// model that has none.
func NewHTTPSFace(pages *HTTPFace, modelKey string) (*HTTPSFace, error) {
	versions, ok := tlsVersions[modelKey]
	if !ok {
		return nil, fmt.Errorf("model %q has no HTTPS server: %w", modelKey, model.ErrUnsupportedCapability)
	}
	return newHTTPSFace(pages, versions, nil), nil
}

// SetPort sets the port for Start. The default, 0, lets the operating system choose.
func (f *HTTPSFace) SetPort(port int) { f.port = port }

func newHTTPSFace(pages *HTTPFace, versions tlsRange, given *tls.Certificate) *HTTPSFace {
	f := &HTTPSFace{pages: pages, versions: versions, given: given}
	// Made when first asked for, as most tests never connect here.
	f.generate = sync.OnceValues(func() (*tls.Certificate, error) { return selfSigned(pages.host) })
	return f
}

func (f *HTTPSFace) certificate(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	f.pages.state.LockState()
	uploaded := f.pages.state.webCertificate
	f.pages.state.UnlockState()
	if uploaded != nil {
		return uploaded, nil
	}
	if f.given != nil {
		return f.given, nil
	}
	return f.generate()
}

// Start listens and returns the port.
func (f *HTTPSFace) Start() (int, error) {
	ln, err := net.Listen("tcp", net.JoinHostPort(f.pages.host, strconv.Itoa(f.port)))
	if err != nil {
		return 0, fmt.Errorf("virtual: HTTPS: %w", err)
	}
	var ciphers []uint16
	for _, suite := range append(tls.CipherSuites(), tls.InsecureCipherSuites()...) {
		ciphers = append(ciphers, suite.ID)
	}
	f.srv = &http.Server{
		Handler: http.HandlerFunc(f.pages.serveHTTP),
		TLSConfig: &tls.Config{
			GetCertificate: f.certificate,
			MinVersion:     f.versions.oldest, //nolint:gosec // as old as the switch
			MaxVersion:     f.versions.newest,
			CipherSuites:   ciphers,
		},
		ErrorLog: log.New(io.Discard, "", 0), // clients that hang up early are normal here
		// HTTP/2 is off, as on a switch.
		TLSNextProto: map[string]func(*http.Server, *tls.Conn, http.Handler){},
	}
	f.wg.Go(func() { _ = f.srv.ServeTLS(httpsListener{ln, f.pages.state}, "", "") })
	return ln.Addr().(*net.TCPAddr).Port, nil
}

// Stop closes the port and every connection.
func (f *HTTPSFace) Stop() error {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	err := f.srv.Shutdown(ctx)
	if errors.Is(err, context.DeadlineExceeded) {
		err = f.srv.Close() // a client that never finished its handshake
	}
	f.wg.Wait()
	return err
}

// httpsListener hangs up on clients while HTTPS is off.
type httpsListener struct {
	net.Listener
	state *State
}

func (l httpsListener) Accept() (net.Conn, error) {
	for {
		conn, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		l.state.LockState()
		https, known := l.state.Services["https"]
		l.state.UnlockState()
		if known && !https.Enabled {
			_ = conn.Close()
			continue
		}
		return conn, nil
	}
}

// selfSigned makes a certificate like the one that NETGEAR's manuals say a switch
// generates: RSA with 1024 bits, valid for 365 days, for the switch's address.
func selfSigned(host string) (*tls.Certificate, error) {
	key, err := rsa.GenerateKey(rand.Reader, 1024) //nolint:gosec // as weak as the switch's
	if err != nil {
		return nil, err
	}
	now := time.Now()
	template := &x509.Certificate{
		SerialNumber: big.NewInt(now.UnixNano()),
		Subject:      pkix.Name{CommonName: host},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(365*24*time.Hour - time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
	if err != nil {
		return nil, err
	}
	return &tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, nil
}
