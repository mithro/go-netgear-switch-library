package fastpath

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"errors"
	"io"
	"net"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	gossh "golang.org/x/crypto/ssh"

	"github.com/mithro/go-netgear-switch-library/internal/pin"
	"github.com/mithro/go-netgear-switch-library/model"
)

func TestSSHConfigHostKeyMustBeUsable(t *testing.T) {
	for _, keys := range [][]string{{}, {""}, {"SHA256:short"}} {
		// Nothing is dialled, or the error would be another.
		if _, err := NewSSHTransport(SSHConfig{Host: "192.0.2.1", HostKeySHA256: keys}); !errors.Is(err, model.ErrConfig) {
			t.Errorf("%q: %v, want ErrConfig", keys, err)
		}
	}
}

// The key is checked again when the connection changes its encryption keys. That the
// login was not attempted would then be wrong.
func TestPinnedHostKeyWhenItChangesLater(t *testing.T) {
	newKey := func() gossh.PublicKey {
		key, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			t.Fatal(err)
		}
		public, err := gossh.NewPublicKey(key.Public())
		if err != nil {
			t.Fatal(err)
		}
		return public
	}
	first, second := newKey(), newKey()
	want, err := pin.HostKeys([]string{gossh.FingerprintSHA256(first)})
	if err != nil {
		t.Fatal(err)
	}
	if err := (&hostKeyCheck{addr: "192.0.2.1:22", want: want}).check("", nil, second); !errors.Is(err, model.ErrIdentityMismatch) || !strings.Contains(err.Error(), "no user name or password was sent") {
		t.Errorf("at the start: %v", err)
	}
	check := (&hostKeyCheck{addr: "192.0.2.1:22", want: want}).check
	if err := check("", nil, first); err != nil {
		t.Fatal(err)
	}
	if err := check("", nil, second); !errors.Is(err, model.ErrIdentityMismatch) || strings.Contains(err.Error(), "no user name") || !strings.Contains(err.Error(), "when this connection began") {
		t.Errorf("later: %v", err)
	}
}

// changingSigner is a host key that can be exchanged while connections use it.
type changingSigner struct {
	keys [2]gossh.Signer
	now  atomic.Int32
}

func (s *changingSigner) PublicKey() gossh.PublicKey { return s.keys[s.now.Load()].PublicKey() }
func (s *changingSigner) Sign(random io.Reader, data []byte) (*gossh.Signature, error) {
	return s.keys[s.now.Load()].Sign(random, data)
}

// startRekeyingServer serves shells that send much, so that the connection soon changes
// its encryption keys.
func startRekeyingServer(t *testing.T, hostKey gossh.Signer) (port int) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	config := &gossh.ServerConfig{
		Config:           gossh.Config{RekeyThreshold: 1}, // the least that is possible
		PasswordCallback: func(gossh.ConnMetadata, []byte) (*gossh.Permissions, error) { return nil, nil },
	}
	config.AddHostKey(hostKey)
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer func() { _ = conn.Close() }()
		_, channels, requests, err := gossh.NewServerConn(conn, config)
		if err != nil {
			return
		}
		go gossh.DiscardRequests(requests)
		for offered := range channels {
			channel, requests, err := offered.Accept()
			if err != nil {
				return
			}
			go func() {
				for request := range requests {
					_ = request.Reply(true, nil)
				}
			}()
			go func() {
				buf := make([]byte, 64)
				for {
					if _, err := channel.Read(buf); err != nil {
						return
					}
					// Each packet is over the limit, so the next one waits for new keys.
					for range 4 {
						if _, err := channel.Write([]byte(strings.Repeat("x", 1000))); err != nil {
							return
						}
					}
				}
			}()
		}
	}()
	return ln.Addr().(*net.TCPAddr).Port
}

// x/crypto/ssh closes the connection then, but the caller must hear why.
func TestHostKeyThatChangesOnARunningConnection(t *testing.T) {
	hostKey := &changingSigner{}
	for i := range hostKey.keys {
		_, private, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		if hostKey.keys[i], err = gossh.NewSignerFromKey(private); err != nil {
			t.Fatal(err)
		}
	}
	first := gossh.FingerprintSHA256(hostKey.PublicKey())
	transport, err := NewSSHTransport(SSHConfig{Host: "127.0.0.1", Port: startRekeyingServer(t, hostKey), Username: "u", Password: "p", HostKeySHA256: []string{first}, Timeout: 10 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = transport.Close() }()
	buf := make([]byte, 4096)
	talk := func() error {
		if _, err := transport.Write([]byte("show\r\n")); err != nil {
			return err
		}
		_, err := transport.Read(buf)
		return err
	}
	for range 5 { // with the same key it goes on
		if err := talk(); err != nil {
			t.Fatal(err)
		}
	}
	hostKey.now.Store(1)
	_, _ = transport.Write([]byte("show\r\n")) // what comes back makes the server change keys
	for err == nil {
		_, err = transport.Read(buf)
	}
	if !errors.Is(err, model.ErrIdentityMismatch) || !strings.Contains(err.Error(), "when this connection began") {
		t.Errorf("%v, want ErrIdentityMismatch", err)
	}
	if _, err := transport.Write([]byte("x")); !errors.Is(err, model.ErrIdentityMismatch) {
		t.Errorf("a write after it: %v", err)
	}
}

// The connection knows at once why it was lost, x/crypto/ssh a little later.
func TestReadReportsALostConnectionAtOnce(t *testing.T) {
	reset := errors.New("connection reset by peer")
	transport := &sshTransport{stdout: strings.NewReader(""), hostKey: &hostKeyCheck{}, conn: &watchedConn{cause: reset}, output: make(chan []byte)}
	go transport.pump()
	if n, err := transport.Read(make([]byte, 1)); n != 0 || err != reset { //nolint:errorlint // exactly this one
		t.Errorf("%d, %v, want 0, %v", n, err, reset)
	}
}

// Read must not depend on how soon the connection says why it ended: on a busy computer
// that can take longer than Read waits. The connection here never does.
func TestReadReportsAChangedHostKeyAtOnce(t *testing.T) {
	changed := errors.New("another key")
	transport := &sshTransport{stdout: strings.NewReader(""), hostKey: &hostKeyCheck{failed: changed}, output: make(chan []byte)}
	go transport.pump()
	if n, err := transport.Read(make([]byte, 1)); n != 0 || err != changed { //nolint:errorlint // exactly this one
		t.Errorf("%d, %v, want 0, %v", n, err, changed)
	}
}
