// ssh.go ports src/netgear_switch/transport/cli/ssh.py (147 lines) at pin
// b26eb1f -- the SSH byte transport old FASTPATH firmware (the
// GSM7252PS/M4300 generation) needs, built on
// golang.org/x/crypto/ssh. Scope is deliberately narrower than the Python
// class: SshCliTransport (ssh.py:47-147) bundles connect + ShellDriver
// construction + Setup + the CliSession methods into one object; this file
// only produces the byte-level Transport (io.ReadWriteCloser) that Task 5's
// ShellDriver/NewShellDriver already consumes -- wiring a Transport into a
// ready Session (NewShellDriver + Setup) is left to whatever constructs a
// session per model (a later task), matching session.go's own file-level
// doc comment ("ssh.go/telnet.go/serial.go ... each only need to construct
// a Transport value").
//
// Fidelity notes (Python -> Go), mirroring the pin as closely as the
// library difference allows:
//
//   - paramiko.Transport is used directly (ssh.py:98), never
//     paramiko.SSHClient, so there is NO host-key verification at all --
//     "any host key is accepted implicitly because it is never checked."
//     The Go equivalent is ssh.ClientConfig.HostKeyCallback:
//     ssh.InsecureIgnoreHostKey().
//   - Legacy algorithms (module docstring, ssh.py:7-27, and
//     _LEGACY_KEX/_LEGACY_HOSTKEYS, ssh.py:41-42): old FASTPATH firmware
//     "only offers the legacy key exchange diffie-hellman-group14-sha1 and
//     the ssh-rsa (SHA-1) host-key algorithm." x/crypto/ssh still ships
//     both (unlike paramiko>=3, which dropped them from its default lists)
//     but at LOW preference; _prefer_legacy_algorithms (ssh.py:70-88,
//     "moves the legacy KEX/host-key algorithm to the FRONT of the
//     preferred list, doesn't remove others") is mirrored by the
//     ClientConfig built in NewSSHTransport, which puts them first in
//     Config.KeyExchanges / HostKeyAlgorithms ahead of everything
//     ssh.SupportedAlgorithms() reports -- belt-and-suspenders exactly like
//     the Python comment: still correct even if a future x/crypto/ssh
//     release merely de-prioritises (rather than removes) these
//     primitives.
//   - Auth is password-only (ssh.py:101, `transport.auth_password`): no
//     pubkey, no keyboard-interactive, no agent.
//   - Default port 22, default timeout 20s (ssh.py:44,57-58) bound the TCP
//     dial via net.DialTimeout AND every subsequent blocking Read, mirroring
//     paramiko's channel.settimeout(self._timeout) (ssh.py:105). x/crypto/ssh's
//     Channel has no per-Read deadline of its own (it is an in-memory buffer
//     fed by the Client's background packet-dispatch loop, not a direct
//     socket proxy), so a goroutine reads it and Read waits for that with a
//     timer. A deadline on the net.Conn would end the whole connection.
//   - PTY requested as paramiko's get_pty() does (ssh.py:103: "vt100", 80 by
//     24), but wider, see terminalWidth.
//   - Shell mode, not exec (ssh.py:104, `channel.invoke_shell()`):
//     Session.Shell(), matching FASTPATH needing one live interactive PTY
//     channel for multiple commands.
//   - Close (ssh.py:138-147) closes the channel before the transport and
//     suppresses ALL teardown exceptions ("teardown must not raise").
//     session.go's ShellDriver.Close deliberately does NOT suppress the
//     Transport's Close error (see its doc comment); this file follows
//     that same Go-idiom deviation and returns real errors from Close
//     instead of swallowing them -- callers wanting Python's
//     never-raise-on-teardown behavior can discard the error themselves.

package fastpath

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/mithro/go-netgear-switch-library/internal/hidden"
	"github.com/mithro/go-netgear-switch-library/internal/pin"
	"github.com/mithro/go-netgear-switch-library/model"
)

// Legacy algorithm identifiers old FASTPATH firmware requires, mirroring
// ssh.py:41-42's _LEGACY_KEX/_LEGACY_HOSTKEYS.
const (
	legacySSHKeyExchange = "diffie-hellman-group14-sha1"
	legacySSHHostKeyAlgo = "ssh-rsa"
)

// defaultSSHPort/defaultSSHTimeout mirror ssh.py:57-58's
// `port: int = 22, timeout: float = _DEFAULT_TIMEOUT` and ssh.py:44's
// `_DEFAULT_TIMEOUT = 20.0`.
const (
	defaultSSHPort    = 22
	defaultSSHTimeout = 20 * time.Second
)

// SSHConfig holds the parameters of [NewSSHTransport]. Password is the only
// authentication method.
type SSHConfig struct {
	// Host is the switch's host name or IP address, without a port.
	Host string
	// Port is the TCP port. Zero means 22.
	Port int
	// Username is the login name. There is no default.
	Username string
	// Password is the login password.
	Password string
	// HostKeySHA256 are the fingerprints of the host keys to accept, such as
	// "SHA256:" and 43 characters. Nil accepts any key. An empty list is an error.
	HostKeySHA256 []string
	// Timeout limits connecting and logging in together, and then each read.
	// Zero or negative means 20 seconds.
	Timeout time.Duration
}

// sshTransport adapts an x/crypto/ssh interactive PTY shell channel to the
// Transport interface (io.ReadWriteCloser) ShellDriver consumes: Read/Write
// go straight to the channel's stdout/stdin pipes (ssh.py's
// channel.recv/channel.sendall), and Close tears down the channel then the
// client connection (ssh.py:138-147's close() order).
type sshTransport struct {
	screen
	conn        *watchedConn
	client      *ssh.Client
	session     *ssh.Session
	stdin       io.WriteCloser
	stdout      io.Reader
	readTimeout time.Duration
	hostKey     *hostKeyCheck // nil if any key is accepted
	closed      atomic.Bool
	ended       chan struct{} // closed once the connection has ended
	endErr      error         // why; read it after ended

	output    chan []byte // from pump, closed at the end
	outputErr error       // why; read it after output is closed
	rest      []byte      // of the last one
	done      chan struct{}
}

// NewSSHTransport connects to a switch over SSH, logs in with a password and
// opens an interactive shell. Pass the result to [NewShellDriver].
//
// The server's host key is checked only if cfg.HostKeySHA256 is set. Another key then
// gives an error wrapping [model.ErrIdentityMismatch], before the user name is sent.
// The key exchange diffie-hellman-group14-sha1 and the host key algorithm ssh-rsa are
// offered first, for old firmware, ahead of the current algorithms.
//
// A host containing "@" and a fingerprint that is none give an error wrapping
// [model.ErrConfig]. Every other error wraps [ErrCliTransport], a wrong password
// included. There is no context parameter; cfg.Timeout bounds the call.
func NewSSHTransport(cfg SSHConfig) (Transport, error) {
	return dialSSH(context.Background(), cfg)
}

// dialSSH is NewSSHTransport, but gives up when ctx ends.
func dialSSH(ctx context.Context, cfg SSHConfig) (Transport, error) {
	if err := model.CheckHost(cfg.Host); err != nil {
		return nil, err
	}
	port := cfg.Port
	if port == 0 {
		port = defaultSSHPort
	}
	timeout := cfg.Timeout
	if timeout <= 0 {
		timeout = defaultSSHTimeout
	}

	addr := net.JoinHostPort(cfg.Host, strconv.Itoa(port))
	checkHostKey := ssh.InsecureIgnoreHostKey()
	var pinned *hostKeyCheck
	if cfg.HostKeySHA256 != nil {
		want, err := pin.HostKeys(cfg.HostKeySHA256)
		if err != nil {
			return nil, err
		}
		pinned = &hostKeyCheck{addr: addr, want: want}
		checkHostKey = pinned.check
	}

	clientCfg := &ssh.ClientConfig{
		User: cfg.Username,
		Auth: []ssh.AuthMethod{ssh.PasswordCallback(func() (string, error) { return cfg.Password, ctx.Err() })},
		// paramiko.Transport (ssh.py:98) does no host-key check at all
		// (never paramiko.SSHClient) -- match that exactly, not a TOFU
		// or known_hosts check, unless the caller pinned a key.
		HostKeyCallback: checkHostKey,
		// Belt-and-suspenders legacy host-key algorithm, moved to the
		// front (ssh.py:70-88's _prefer_legacy_algorithms).
		HostKeyAlgorithms: preferAlgorithm(legacySSHHostKeyAlgo, ssh.SupportedAlgorithms().HostKeys),
		Timeout:           timeout,
		Config: ssh.Config{
			// Same belt-and-suspenders treatment for the legacy KEX.
			KeyExchanges: preferAlgorithm(legacySSHKeyExchange, ssh.SupportedAlgorithms().KeyExchanges),
		},
	}

	// Dial and handshake by hand (rather than ssh.Dial, which does the
	// same two steps internally) so the raw net.Conn can be retained on
	// sshTransport -- Read needs it to arm a per-call deadline (see
	// sshTransport.Read's doc comment); ssh.Client/ssh.Session never
	// expose the conn themselves.
	dialled, err := (&net.Dialer{Timeout: timeout}).DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, fmt.Errorf("%w: SSH connect/auth failed: %w", ErrCliTransport, endedBy(ctx, err))
	}
	conn := &watchedConn{Conn: dialled}
	finished := closeAtEnd(ctx, conn)
	// One limit for the handshake, the login and opening the shell: none of
	// them has a timeout of its own (ClientConfig.Timeout is for ssh.Dial).
	_ = conn.SetDeadline(time.Now().Add(timeout))
	sconn, chans, reqs, err := ssh.NewClientConn(conn, addr, clientCfg)
	if err != nil {
		_ = finished()
		_ = conn.Close()
		var other *pin.MismatchError
		if errors.As(err, &other) {
			return nil, other
		}
		return nil, fmt.Errorf("%w: SSH connect/auth failed: %w", ErrCliTransport, endedBy(ctx, err))
	}
	client := ssh.NewClient(sconn, chans, reqs)

	t, err := newSSHShellTransport(client, conn, timeout)
	if late := finished(); err == nil && late != nil {
		_ = t.Close()
		err = late
	}
	if err != nil {
		_ = client.Close() // also closes conn (Client.Close tears down the whole chain down to it).
		return nil, fmt.Errorf("%w: SSH connect/auth failed: %w", ErrCliTransport, endedBy(ctx, err))
	}
	_ = conn.SetDeadline(time.Time{})
	t.hostKey = pinned
	t.of("ssh " + addr)
	return t, nil
}

// hostKeyCheck accepts only the host keys in want.
type hostKeyCheck struct {
	addr string
	want *pin.List

	mu       sync.Mutex
	accepted bool
	failed   error
}

// check is an ssh.HostKeyCallback. x/crypto/ssh calls it once the server has proved that
// it has the key, before the user name is sent, and again each time the connection changes
// its encryption keys.
func (c *hostKeyCheck) check(_ string, _ net.Addr, key ssh.PublicKey) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.want.Fits(key.Marshal()) {
		c.accepted = true
		return nil
	}
	kept := "no user name or password was sent. A switch can have a key of each type, and the pin must be of the one shown here"
	if c.accepted {
		kept = "it had the pinned one when this connection began, and the login was to that one"
	}
	c.failed = c.want.Mismatch("the SSH server at "+c.addr, "host key ("+key.Type()+")", key.Marshal(), kept)
	return c.failed
}

// instead returns why the check failed, or err if it did not. If the key changes later,
// x/crypto/ssh closes the connection, and a write sees only that. A read learns why from
// ssh.Client.Wait.
func (c *hostKeyCheck) instead(err error) error {
	if c == nil {
		return err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.failed != nil {
		return c.failed
	}
	return err
}

// preferAlgorithm returns algos with prefer moved to the front, removing
// any pre-existing occurrence elsewhere in the list first so the result
// never lists an identifier twice -- mirrors ssh.py:70-88's
// _prefer_legacy_algorithms ("moves the legacy KEX/host-key algorithm to
// the FRONT of the preferred list, doesn't remove others"; its Python form
// is naturally dedup-safe via a set membership check, `if _LEGACY_KEX in
// available_kex`).
func preferAlgorithm(prefer string, algos []string) []string {
	out := make([]string, 0, len(algos)+1)
	out = append(out, prefer)
	for _, a := range algos {
		if a != prefer {
			out = append(out, a)
		}
	}
	return out
}

// newSSHShellTransport opens one session channel on client, requests a PTY,
// and starts an interactive shell on it -- ssh.py:102-104's
// `channel = transport.open_session(...); channel.get_pty(); channel.invoke_shell()`.
// conn is the raw net.Conn client was built on (retained for Read's
// deadline) and readTimeout is the per-Read deadline duration (see
// sshTransport.Read).
func newSSHShellTransport(client *ssh.Client, conn *watchedConn, readTimeout time.Duration) (*sshTransport, error) {
	session, err := client.NewSession()
	if err != nil {
		return nil, err
	}
	// The terminal of paramiko, which Python uses, but wider, see terminalWidth.
	if err := session.RequestPty("vt100", terminalHeight, terminalWidth, ssh.TerminalModes{}); err != nil {
		_ = session.Close()
		return nil, err
	}
	// StdinPipe/StdoutPipe expose the raw channel directly (must be
	// obtained before Shell() starts the session) -- this is what makes
	// Read return the channel's own bare io.EOF on close (session.go's
	// Transport contract) with no translation needed: x/crypto/ssh's
	// internal buffer.Read (ssh/buffer.go) returns exactly io.EOF, never
	// a wrapped error, once the channel is drained and closed.
	stdin, err := session.StdinPipe()
	if err != nil {
		_ = session.Close()
		return nil, err
	}
	stdout, err := session.StdoutPipe()
	if err != nil {
		_ = session.Close()
		return nil, err
	}
	// Shell mode, not exec (ssh.py:104) -- FASTPATH needs one live
	// interactive PTY channel for multiple commands.
	if err := session.Shell(); err != nil {
		_ = session.Close()
		return nil, err
	}
	t := &sshTransport{
		conn:        conn,
		client:      client,
		session:     session,
		stdin:       stdin,
		stdout:      stdout,
		readTimeout: readTimeout,
		ended:       make(chan struct{}),
		output:      make(chan []byte),
		done:        make(chan struct{}),
	}
	go t.pump()
	go func() {
		t.endErr = client.Wait()
		close(t.ended)
	}()
	return t, nil
}

// Read implements Transport. It waits for at most readTimeout, as ssh.py:105's
// `channel.settimeout(self._timeout)`, so that a switch that stops responding cannot block
// it forever. Nothing is lost then: the connection stays, and the next Read goes on.
//
// io.EOF is returned only if the switch closed the shell or the connection, or after
// Close. A connection that this side gave up because of a protocol error, such as a bad
// MAC, ends the channel in the same way, so Read asks the connection why it ended.
func (t *sshTransport) Read(p []byte) (int, error) {
	if len(t.rest) == 0 {
		var late <-chan time.Time
		if t.readTimeout > 0 {
			timer := time.NewTimer(t.readTimeout)
			defer timer.Stop()
			late = timer.C
		}
		select {
		case more, ok := <-t.output:
			if !ok {
				return 0, t.endOfOutput()
			}
			t.rest = more
		case <-late:
			return 0, fmt.Errorf("nothing received over SSH for %s: %w", t.readTimeout, os.ErrDeadlineExceeded)
		}
	}
	n := copy(p, t.rest)
	t.rest = t.rest[n:]
	return n, nil
}

// pump hands on what the shell prints, until it ends or this side closes it.
func (t *sshTransport) pump() {
	defer close(t.output)
	for {
		buf := make([]byte, recvChunkSize)
		n, err := t.stdout.Read(buf)
		if n > 0 {
			select {
			case t.output <- buf[:n]:
			case <-t.done:
				t.outputErr = io.EOF
				return
			}
		}
		if err != nil {
			t.outputErr = err
			return
		}
	}
}

// endOfOutput says why there is no more output.
func (t *sshTransport) endOfOutput() error {
	if !errors.Is(t.outputErr, io.EOF) || t.closed.Load() {
		return t.outputErr
	}
	if failed := t.hostKey.instead(nil); failed != nil {
		return failed // remembered before x/crypto closed the connection
	}
	if cause := t.conn.lost(); cause != nil {
		return cause
	}
	select {
	case <-t.ended:
		if !closedByPeer(t.endErr) {
			return fmt.Errorf("the SSH connection failed: %w", t.endErr)
		}
	case <-time.After(sshEndWait): // only the shell was closed
	}
	return io.EOF
}

// sshEndWait is how long Read waits for the reason after the shell has ended. A
// failed connection gives it at once; if only the shell closed, there is none.
const sshEndWait = 500 * time.Millisecond

// closedByPeer reports whether err, from ssh.Client.Wait, means that the switch
// ended the connection. x/crypto/ssh does not export its type for a disconnect
// message, so that one is known by its text.
func closedByPeer(err error) bool {
	return err == nil || errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) ||
		strings.HasPrefix(err.Error(), "ssh: disconnect, reason")
}

// watchedConn keeps the error that ended reading from a connection, unless it
// was an orderly io.EOF.
type watchedConn struct {
	net.Conn
	mu    sync.Mutex
	cause error
}

func (c *watchedConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if err != nil && !errors.Is(err, io.EOF) {
		c.mu.Lock()
		defer c.mu.Unlock()
		if c.cause == nil {
			c.cause = err
		}
	}
	return n, err
}

func (c *watchedConn) lost() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.cause
}

// Write implements Transport by writing to the shell channel's stdin --
// ssh.py's `channel.sendall`.
func (t *sshTransport) Write(p []byte) (int, error) {
	n, err := t.stdin.Write(p)
	if err != nil {
		err = t.hostKey.instead(err)
	}
	return n, err
}

// Close implements Transport, mirroring ssh.py:138-147's close() ORDER
// (channel before transport connection) but NOT its exception suppression
// -- see the file-level doc comment for why this file returns real errors
// instead of swallowing them.
func (t *sshTransport) Close() error {
	if !t.closed.Swap(true) {
		close(t.done)
	}
	sessErr := t.session.Close()
	clientErr := t.client.Close()
	return errors.Join(sessErr, clientErr)
}

// String hides the password from fmt, which does not call it for a value in an
// unexported field of another struct.
func (c SSHConfig) String() string { return fmt.Sprintf("%+v", c.shown()) }

// GoString hides the password from fmt.
func (c SSHConfig) GoString() string { return fmt.Sprintf("%#v", c.shown()) }

func (c SSHConfig) shown() any {
	type plain SSHConfig
	p := plain(c)
	p.Password = hidden.Text(p.Password)
	return p
}
