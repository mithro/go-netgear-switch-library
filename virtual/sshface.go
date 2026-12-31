package virtual

// sshface.go is [NEW DESIGN] (transport dossier §7.7): a REAL loopback SSH
// listener serving the FASTPATH shell (Task 11's CliFace, wrapped in
// cli_socket.go's byte-framing loop) over an actual TCP socket + SSH
// handshake, so a real CLI client -- this repo's own fastpath.NewSSHTransport
// (Task 6), or a future cross-language client (slice 10) -- can dial it
// exactly as it would dial real hardware. There is no Python source to port:
// the Python virtual CLI face (cli.py) is in-process only and never served
// FASTPATH over a real socket at all (dossier §7.5's own note, "cli_session()
// ... needing no socket").
//
// Built on github.com/gliderlabs/ssh (already a dependency, Task 6's own
// fastpath/ssh_test.go already uses it to fake a legacy-FASTPATH SSH server
// for the CLIENT side's tests -- this file is that same server shape,
// promoted from a test helper to a real, start/stop-able production face).
// Legacy-friendly by construction: the server is restricted to EXACTLY the
// key exchange old FASTPATH firmware offers (dossier: "old FASTPATH firmware
// only offers the legacy key exchange diffie-hellman-group14-sha1 and the
// ssh-rsa host-key algorithm", fastpath/ssh.go's own doc comment) -- an RSA
// host key (so "ssh-rsa" is negotiable) plus a ServerConfigCallback pinning
// KeyExchanges to legacySSHKeyExchange alone, mirroring
// fastpath/ssh_test.go's newLegacySSHTestServer exactly (proven there:
// TestSSHTransportRunRoundTripThroughShellDriver asserts the negotiated KEX
// and host-key algorithm are actually the legacy ones, not just offered).
// This is also the FAITHFUL choice, not merely the convenient one: real
// FASTPATH firmware genuinely has no other KEX to offer, so restricting the
// fake the same way is what proves NewSSHTransport's legacy-algorithm
// preference is load-bearing rather than merely offered-but-unused.
import (
	"bufio"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"fmt"
	"net"
	"sync"

	gliderssh "github.com/gliderlabs/ssh"
	gossh "golang.org/x/crypto/ssh"

	"github.com/mithro/go-netgear-switch-library/fastpath"
	"github.com/mithro/go-netgear-switch-library/model"
)

// sshLegacyKeyExchange duplicates fastpath's own unexported
// legacySSHKeyExchange constant (fastpath/ssh.go): old FASTPATH firmware's
// ONLY key exchange algorithm. Cannot import it directly (unexported,
// different package) -- see the file-level doc comment for why this fake
// restricts itself to exactly this value rather than a modern default set.
const sshLegacyKeyExchange = "diffie-hellman-group14-sha1"

// SSHFace is an SSH server giving a FASTPATH command line on a State. Each
// session has its own CliFace, so its own command mode, over the shared State.
//
// It offers only the old diffie-hellman-group14-sha1 key exchange, so a client
// must allow that.
type SSHFace struct {
	state    *State
	spec     *fastpath.CliModelSpec
	host     string
	username string
	password string
	hostKey  crypto.Signer // from WithSSHHostKey, or nil
	ownKey   gossh.Signer  // what Start made of that; guarded by mu

	mu       sync.Mutex // guards srv/listener/conns (Start/Stop lifecycle only)
	srv      *gliderssh.Server
	listener net.Listener
	// conns tracks every raw TCP connection accepted so far, keyed by the
	// value gliderlabs' Server.Accept itself handed to ConnCallback (see
	// trackConn's own doc comment for why Stop needs this in addition to
	// gliderlabs' own srv.Close(): srv.conns is only populated AFTER a
	// connection's SSH handshake completes, a race Stop's force-close must
	// not depend on winning).
	conns map[net.Conn]struct{}
	// wg tracks BOTH the background Serve goroutine Start spawns AND every
	// per-connection handleSession invocation gliderlabs itself spawns (see
	// handleSession's own doc comment for why this is the ONLY way to make
	// Stop's wait deterministic: gliderlabs' own connWg does not wait for
	// per-session handler goroutines, only for the outer per-TCP-connection
	// dispatch loop).
	wg sync.WaitGroup
}

// NewSSHFace returns an SSHFace serving state on host, normally "127.0.0.1", to
// a client that logs in with username and password. spec comes from
// fastpath.CLISpec. Nothing listens until Start.
func NewSSHFace(state *State, spec *fastpath.CliModelSpec, username, password, host string) *SSHFace {
	return &SSHFace{state: state, spec: spec, username: username, password: password, host: host}
}

// Start begins listening on a free port and returns it. Each call makes a new
// RSA host key, unless WithSSHHostKey gave one. Calling it again without a Stop is an error.
func (f *SSHFace) Start() (port int, err error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.listener != nil {
		return 0, fmt.Errorf("virtual: SSHFace.Start: already started")
	}

	hostKey := f.hostKey
	if hostKey == nil {
		if hostKey, err = rsa.GenerateKey(rand.Reader, 2048); err != nil {
			return 0, fmt.Errorf("virtual: SSHFace.Start: generate host key: %w", err)
		}
	}
	signer, err := gossh.NewSignerFromSigner(hostKey)
	if err != nil {
		return 0, fmt.Errorf("virtual: SSHFace.Start: %w", err)
	}

	srv := &gliderssh.Server{
		Handler: f.handleSession,
		PasswordHandler: func(ctx gliderssh.Context, password string) bool {
			return ctx.User() == f.username && password == f.password
		},
		// See the file-level doc comment: restrict to the ONE key exchange
		// real old FASTPATH firmware offers, exactly like
		// fastpath/ssh_test.go's newLegacySSHTestServer.
		ServerConfigCallback: func(gliderssh.Context) *gossh.ServerConfig {
			return &gossh.ServerConfig{
				Config: gossh.Config{KeyExchanges: []string{sshLegacyKeyExchange}},
				AuthLogCallback: func(_ gossh.ConnMetadata, method string, _ error) {
					f.state.received.userNames.Add(1) // every attempt has one
					if method == "password" {
						f.state.received.passwords.Add(1)
					}
				},
			}
		},
		// ConnCallback -- see trackConn's own doc comment for why Stop's
		// force-close needs this hook rather than trusting gliderlabs' own
		// (handshake-completion-gated) internal connection tracking alone.
		ConnCallback: f.trackConn,
	}
	srv.AddHostKey(signer)
	f.ownKey = signer

	ln, err := net.Listen("tcp", net.JoinHostPort(f.host, "0"))
	if err != nil {
		return 0, fmt.Errorf("virtual: SSHFace.Start: listen tcp on %s: %w", f.host, err)
	}
	f.listener = ln
	f.srv = srv
	f.conns = map[net.Conn]struct{}{}

	f.wg.Add(1)
	served := untilTurnedOff(ln, f.state, "ssh")
	go func() {
		defer f.wg.Done()
		_ = srv.Serve(served) // returns ssh.ErrServerClosed on a clean Close
	}()

	tcpAddr, ok := ln.Addr().(*net.TCPAddr)
	if !ok {
		// Unreachable: net.Listen("tcp", ...) always returns a *net.TCPAddr
		// from Addr().
		return 0, fmt.Errorf("virtual: SSHFace.Start: unexpected local addr type %T", ln.Addr())
	}
	return tcpAddr.Port, nil
}

// Stop closes the listener and every open connection and waits for the sessions
// to end. Clients need not be closed first. It does nothing if the face is not
// running.
func (f *SSHFace) Stop() error {
	f.mu.Lock()
	srv := f.srv
	ln := f.listener
	conns := f.conns
	f.srv = nil
	f.listener = nil
	f.conns = nil
	f.mu.Unlock()

	if srv == nil {
		return nil
	}
	err := srv.Close()
	// Belt-and-suspenders over srv.Close() -- see this method's own doc
	// comment for exactly which race each direct close below closes.
	// Errors are deliberately discarded: in the common (non-racy) case
	// srv.Close() already closed these, so a second Close here is expected
	// to report "already closed", not a real failure; in the racy case this
	// is the ONLY close that ever actually runs. Ordered after srv.Close()
	// so a genuine srv.Close() error (recorded in err above) is never
	// masked by one of these redundant closes' own error.
	if ln != nil {
		_ = ln.Close()
	}
	for c := range conns {
		_ = c.Close()
	}
	f.wg.Wait()
	if err != nil {
		return fmt.Errorf("virtual: SSHFace.Stop: %w", err)
	}
	return nil
}

// trackConn is gliderlabs' ConnCallback hook (wired in Start), invoked for
// every accepted raw TCP connection BEFORE any SSH handshake is attempted
// on it -- see Stop's own doc comment (gap 2) for exactly why this exists:
// it lets Stop force-close a connection even if gliderlabs' own handshake-
// gated srv.conns bookkeeping never catches up. Returning nil tells
// gliderlabs to close conn immediately and abandon it without attempting a
// handshake at all -- the correct behavior for a connection accepted AFTER
// Stop already ran (f.conns == nil): serving it would be pointless (no
// caller is left to talk to) and dangerous (nothing would ever force-close
// it again). Otherwise records conn in f.conns and returns it wrapped in
// sshUntrackOnClose, so f.conns is pruned again the moment ANYTHING in
// gliderlabs' own stack closes it -- without that, f.conns would grow by
// one entry for every connection ever accepted over this SSHFace's whole
// lifetime, never shrinking until Stop.
//
// It is also where the server takes up a host key that was copied to the switch.
func (f *SSHFace) trackConn(ctx gliderssh.Context, conn net.Conn) net.Conn {
	ctx.SetValue(bootKey{}, bootOf(conn))
	ctx.SetValue(connKey{}, conn)
	signer := f.presentedKey()
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.conns == nil {
		return nil
	}
	f.conns[conn] = struct{}{}
	f.srv.AddHostKey(signer) // in place of the one before, as it has the same type
	return &sshUntrackOnClose{Conn: conn, face: f}
}

// connKey is the context key of the connection that a session came over.
type connKey struct{}

// presentedKey is the host key that was copied to the switch, or that of Start.
func (f *SSHFace) presentedKey() gossh.Signer {
	f.state.LockState()
	copied := f.state.sshHostKey
	f.state.UnlockState()
	if copied != nil {
		if signer, err := gossh.NewSignerFromSigner(copied); err == nil {
			return signer
		}
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.ownKey
}

// untrackConn removes conn from f.conns (a no-op if Stop already cleared it
// to nil, or if conn was never tracked -- e.g. Stop's own force-close loop
// closes the raw, unwrapped conn directly, which never reaches
// sshUntrackOnClose.Close below and so never calls this).
func (f *SSHFace) untrackConn(conn net.Conn) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.conns != nil {
		delete(f.conns, conn)
	}
}

// sshUntrackOnClose wraps one accepted connection purely to prune it from
// f.conns (see trackConn's own doc comment) the moment it is closed through
// ANY path gliderlabs itself takes -- a normal per-session teardown
// (handleSession's own defers, ultimately gossh.ServerConn.Close), an
// auth/handshake failure (HandleConn's own `defer conn.Close()`), or Stop's
// own srv.Close() force-close above. once guards against double-untracking
// (harmless either way, but avoids a redundant lock acquisition) since more
// than one of those paths can call Close on the same connection.
type sshUntrackOnClose struct {
	net.Conn
	face *SSHFace
	once sync.Once
}

func (c *sshUntrackOnClose) Close() error {
	c.once.Do(func() { c.face.untrackConn(c.Conn) })
	return c.Conn.Close()
}

// handleSession is the gliderlabs/ssh Handler for every accepted, shell-
// requesting connection: builds a fresh *CliFace over f.state (independent
// mode stack, shared state) and drives it through cli_socket.go's shared
// framing loop until the channel closes.
//
// f.wg.Add(1) here (rather than relying on gliderlabs' own internal connWg)
// is load-bearing: gliderlabs spawns this Handler on its OWN goroutine
// (session.go's `go func() { sess.handler(sess); sess.Exit(0) }()`) that is
// NOT awaited by the per-TCP-connection dispatch loop whose completion
// connWg tracks (server.go's `for ch := range chans` loop moves on to the
// next channel, or exits when the connection itself closes, without waiting
// for spawned session handlers) -- so srv.Shutdown's own connWg.Wait() could
// return while a handleSession invocation is still running. Tracking it on
// f.wg instead (waited on by Stop, above) is what makes this fake's Stop
// contract as strong as HTTPFace's Go-native one, not merely as strong as
// gliderlabs' own (weaker) default.
func (f *SSHFace) handleSession(sess gliderssh.Session) {
	f.mu.Lock()
	if f.conns == nil { // Stop is waiting already, or has done so
		f.mu.Unlock()
		return
	}
	f.wg.Add(1)
	f.mu.Unlock()
	defer f.wg.Done()
	face := NewCliFace(f.state, f.spec)
	face.boot, _ = sess.Context().Value(bootKey{}).(*boot)
	conn, _ := sess.Context().Value(connKey{}).(net.Conn)
	face.over, face.hangUp = model.BackendSSH, func() { _ = conn.Close() }
	// CliFace.Close is a documented no-op (cliface.go); nothing to report.
	defer func() { _ = face.Close() }()
	// ModelKey is set once at construction and never changed afterward in
	// practice, but SnmpFace's SET rollback path (RestoreState) does write
	// it back (to the same value) under State's lock -- so this read needs
	// the SAME lock too, even though the value can never actually differ
	// (Go-only; see State.mu's own doc comment). A one-off read here, but
	// NOT the only direct State access cliListenerLoop's loop reaches:
	// cliPrompt -> CliFace.InterfaceName also reads f.state.Ports on every
	// iteration (locked independently there, cliface.go) -- this call does
	// not hold a lock across the whole loop, only around this one field.
	f.state.LockState()
	modelKey := f.state.ModelKey
	f.state.UnlockState()
	cliListenerLoop(sess.Context(), sess, bufio.NewReader(sess), face, modelKey)
}
