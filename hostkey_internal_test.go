package netgearswitch

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"errors"
	"net"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/mithro/go-netgear-switch-library/internal/cli"
	"github.com/mithro/go-netgear-switch-library/model"
)

// The look at the new key is repeated until the switch presents it, also after Ctrl-C, but
// not once an MCP server has to stop.
func TestConfirmHostKey(t *testing.T) {
	usualWait, usualPoll := hostKeyWait, hostKeyPoll
	defer func() { hostKeyWait, hostKeyPoll = usualWait, usualPoll }()
	hostKeyPoll = 10 * time.Millisecond

	signer := func() ssh.Signer {
		key, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			t.Fatal(err)
		}
		out, err := ssh.NewSignerFromKey(key)
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	older, newer := signer(), signer()
	want := ssh.FingerprintSHA256(newer.PublicKey())
	ended, cancel := context.WithCancel(t.Context())
	cancel()
	closed := make(chan struct{})
	close(closed)

	for name, tc := range map[string]struct {
		ctx     context.Context
		changes int32 // the first look that gets the new key
		wait    time.Duration
		ok      bool
	}{
		"at the third look": {t.Context(), 3, 20 * time.Second, true},
		"after Ctrl-C":      {ended, 3, 20 * time.Second, true},
		"never":             {t.Context(), 1 << 30, 300 * time.Millisecond, false},
		"in a hurry":        {cli.WithHurry(ended, closed), 1 << 30, time.Hour, false},
	} {
		listener, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		var looks atomic.Int32
		go func() {
			for {
				conn, err := listener.Accept()
				if err != nil {
					return
				}
				config := &ssh.ServerConfig{NoClientAuth: true}
				config.AddHostKey(map[bool]ssh.Signer{true: newer, false: older}[looks.Add(1) >= tc.changes])
				_, _, _, _ = ssh.NewServerConn(conn, config)
				_ = conn.Close()
			}
		}()
		m, err := model.GetModel("m4300-24x")
		if err != nil {
			t.Fatal(err)
		}
		sw, err := New(m, "127.0.0.1", WithSSHPort(listener.Addr().(*net.TCPAddr).Port))
		if err != nil {
			t.Fatal(err)
		}
		hostKeyWait = tc.wait
		start := time.Now()
		err = sw.confirmHostKey(tc.ctx, want)
		_ = listener.Close()
		var wrong *WriteVerificationError
		if (err == nil) != tc.ok || err != nil && !strings.Contains(err.Error(), want) || time.Since(start) > 15*time.Second ||
			name == "never" && !errors.As(err, &wrong) || tc.ok && looks.Load() != tc.changes {
			t.Errorf("%s: %v after %d looks and %s", name, err, looks.Load(), time.Since(start))
		}
	}
}
