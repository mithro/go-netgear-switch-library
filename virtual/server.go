package virtual

// server.go ports src/netgear_switch/virtual/server.py's VirtualSwitch (the
// normative source; that repo is read-only from here -- pin b26eb1f). Any
// discrepancy between this file and the Python source is a bug here. See
// D-VIRT §5 and D-NSDP §7.4 for the full
// porting dossier this mirrors.
//
// VirtualSwitch is a mock switch server: a seeded State plus whichever
// protocol faces the model's registry entry supports, bound on Start. This
// package implements the SNMP face (snmpface.go), the NSDP face
// (nsdpface.go), the HTTP face (httpface.go), and real loopback SSH/Telnet
// CLI faces (sshface.go, telnetface.go) wrapping CliFace's in-process
// dispatcher -- all five bound the same way, independently, by Start.
//
// Matches the Python reference exactly (D-HTTP-F §6.1): VirtualSwitch.
// start() independently binds each backend the model supports, so a
// {NSDP, HTTP} model ends up with BOTH its NSDP face (NsdpPort) and its
// HTTP face (HTTPPort) live at once. This Go port keeps SnmpPort/NsdpPort/
// HTTPPort/SSHPort/TelnetPort as separate fields (see NsdpPort's own doc
// comment), so Start's "at least one face bound" check is "does this model
// have BackendSNMP, BackendNSDP, BackendHTTP, BackendSSH or BackendTelnet";
// the "no face bindable" branch is reachable only for a model with none of
// those five.

import (
	"context"
	"crypto"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"sync"
	"sync/atomic"

	"github.com/mithro/go-netgear-switch-library/fastpath"
	"github.com/mithro/go-netgear-switch-library/model"
	"github.com/mithro/go-netgear-switch-library/webui"
)

// VirtualSwitch is one fake switch: a State and a socket for each protocol the
// model speaks. Construct it with NewVirtualSwitch, then call Start and, when
// done, Stop.
type VirtualSwitch struct { //nolint:revive // name is mandated by D-VIRT §5/Task 13's brief, mirroring the Python reference's VirtualSwitch class exactly; renaming to "Switch" would break that intentional parity.
	// State is the device. Hold State.LockState around any access while the
	// switch is running. The pointer must not be replaced after Start.
	State *State

	// Host is the address the sockets listen on, "127.0.0.1" unless set with
	// [WithHost]. If it is a name, Start replaces it with the address it stands
	// for.
	Host string

	// SnmpPort is the UDP port of the SNMP agent, or 0 when the switch is not
	// running or does not speak SNMP.
	SnmpPort int

	// NsdpPort is the UDP port of the NSDP responder, or 0 when the switch is
	// not running or does not speak NSDP.
	NsdpPort int
	// HTTPPort is the TCP port of the web UI, or 0 when the switch is not
	// running or has none. It serves plain HTTP on every model.
	HTTPPort int
	// HTTPSPort is the TCP port of the same web UI over HTTPS, or 0 when the
	// switch is not running or the model has no HTTPS. While https is off in
	// State.Services, connections to it are closed at once.
	HTTPSPort int
	// SSHPort is the TCP port of the SSH command line, or 0 when the switch is
	// not running or has none.
	SSHPort int
	// TelnetPort is the TCP port of the Telnet command line, or 0 when the
	// switch is not running or has none.
	TelnetPort int
	// ConsolePath is a pseudo-terminal that stands in for the serial port. It is "" when
	// the switch is not running or has none; see [WithConsole].
	ConsolePath string
	// ConsolePort is the TCP port of a console server with one more console. It is 0 when
	// the switch is not running or has none.
	ConsolePort int

	modelKey     string
	modelInfo    *model.SwitchModel
	community    string
	httpPassword string
	cliUsername  string
	cliPassword  string
	// requestedPort/requestedHTTPPort are the caller-pinned ports Start
	// applies to whichever UDP face (SNMP or NSDP -- never both; no
	// registered model has both backends, see model/registry.go) and the
	// HTTP face bind, respectively. 0 (the default) asks the OS for an
	// ephemeral port, exactly like before WithPort/WithHTTPPort existed.
	// Mirrors the Python reference's VirtualSwitch(port=..., http_port=...)
	// constructor arguments (server.py), including its single shared "port"
	// field covering both SNMP and NSDP.
	requestedPort     int
	requestedHTTPPort int
	httpsVersions     *tlsRange // from WithTLSVersions
	httpsCertificate  *tls.Certificate
	sshHostKey        crypto.Signer

	mu         sync.Mutex
	snmpFace   *SnmpFace
	nsdpFace   *NsdpFace
	httpFace   *HTTPFace
	httpsFace  *HTTPSFace
	sshFace    *SSHFace
	telnetFace *TelnetFace
	hasConsole bool // from WithConsole
	consoles   *consoleServer
}

// Option configures a VirtualSwitch in NewVirtualSwitch.
type Option func(*VirtualSwitch)

// WithCommunity sets the one SNMP community that a new switch has, for reads and
// writes from every address. The default is "public". State.SNMPCommunities can have
// more.
func WithCommunity(community string) Option {
	return func(v *VirtualSwitch) { v.community = community }
}

// WithHost sets the address to listen on. The default is "127.0.0.1". A name is
// resolved to one address when the switch starts.
func WithHost(host string) Option {
	return func(v *VirtualSwitch) { v.Host = host }
}

// WithHTTPPassword sets the web UI password. The default is "password".
func WithHTTPPassword(password string) Option {
	return func(v *VirtualSwitch) { v.httpPassword = password }
}

// WithCLIUsername sets the SSH and Telnet user name. The default is "admin".
func WithCLIUsername(username string) Option {
	return func(v *VirtualSwitch) { v.cliUsername = username }
}

// WithCLIPassword sets the SSH and Telnet password. The default is "password".
func WithCLIPassword(password string) Option {
	return func(v *VirtualSwitch) { v.cliPassword = password }
}

// WithConsole gives the switch a serial console, if the model has a command line: on
// Linux a pseudo-terminal, and everywhere a TCP port that passes on every byte, for one
// client at a time. A session there stays open when the client leaves without "logout". The
// user name and password are those of SSH and Telnet. See [ConsoleFace].
//
// A program that is killed while it has the pseudo-terminal for itself (TIOCEXCL) leaves it
// so; only a real port gets free then.
func WithConsole() Option {
	return func(v *VirtualSwitch) { v.hasConsole = true }
}

// WithPort sets the UDP port for SNMP or NSDP, whichever the model speaks; no
// model speaks both. The default, 0, lets the operating system choose.
func WithPort(port int) Option {
	return func(v *VirtualSwitch) { v.requestedPort = port }
}

// WithHTTPPort sets the TCP port of the web UI. The default, 0, lets the
// operating system choose.
func WithHTTPPort(port int) Option {
	return func(v *VirtualSwitch) { v.requestedHTTPPort = port }
}

// WithTLSVersions sets the oldest and newest version of TLS that the HTTPS server
// speaks, such as tls.VersionTLS12. Without it they are TLS 1.0 only on gsm7252ps and
// 1.2 only on m4300-24x, from their web pages. The others are assumed: 1.0 only on
// gsm7228ps, 1.2 only on m4300-16x, and 1.0 to 1.2 on gs728tpp.
func WithTLSVersions(oldest, newest uint16) Option {
	return func(v *VirtualSwitch) { v.httpsVersions = &tlsRange{oldest, newest} }
}

// WithHTTPSCertificate sets what the HTTPS server presents. Without it, that is a
// new self-signed certificate with a 1024-bit RSA key, like the ones that the
// switches make for themselves according to their manuals.
func WithHTTPSCertificate(certificate tls.Certificate) Option {
	return func(v *VirtualSwitch) { v.httpsCertificate = &certificate }
}

// WithSSHHostKey sets the host key of the SSH server. Without it, each Start makes a
// new RSA key with 2048 bits.
func WithSSHHostKey(key crypto.Signer) Option {
	return func(v *VirtualSwitch) { v.sshHostKey = key }
}

// Received counts what clients have sent to the SSH, telnet, console and web servers of one
// State, right or wrong. A test can show with it that a client which does not
// trust the switch sends it nothing.
type Received struct {
	// UserNames counts user names over SSH, telnet and the console. SSH sends it with every attempt.
	UserNames int
	// Passwords counts passwords over the same three.
	Passwords int
	// WebRequests counts requests to the web UI, over HTTP or HTTPS.
	WebRequests int
	// WithoutLogin counts requests for pages behind the login without the cookie of a
	// login, on the models whose fake answers them all the same: gsm7252ps,
	// gsm7228ps, m4300-24x, m4300-16x, gs305ep and gs105pe.
	WithoutLogin int
}

// Received returns the counts since NewVirtualSwitch.
func (v *VirtualSwitch) Received() Received { return v.State.Received() }

// Received returns the counts since s was made. It needs no lock.
func (s *State) Received() Received {
	r := &s.received
	return Received{int(r.userNames.Load()), int(r.passwords.Load()), int(r.webRequests.Load()), int(r.withoutLogin.Load())}
}

// received is Received while it is being counted.
type received struct{ userNames, passwords, webRequests, withoutLogin atomic.Int64 }

// NewVirtualSwitch returns a switch of the given model with its seed data from
// BuildState. It opens no sockets; call Start for that. The error wraps
// model.ErrUnknownModel when modelKey is not registered.
func NewVirtualSwitch(modelKey string, opts ...Option) (*VirtualSwitch, error) {
	m, err := model.GetModel(modelKey) // wraps model.ErrUnknownModel on a miss
	if err != nil {
		return nil, err
	}
	v := &VirtualSwitch{
		State:        BuildState(modelKey),
		Host:         "127.0.0.1",
		community:    "public",
		httpPassword: "password",
		cliUsername:  "admin",
		cliPassword:  "password",
		modelKey:     modelKey,
		modelInfo:    m,
	}
	for _, opt := range opts {
		opt(v)
	}
	if v.modelInfo.HasBackend(model.BackendSNMP) {
		v.State.SNMPCommunities = openCommunity(v.community)
	}
	v.State.saveNow() // it starts from its saved configuration
	return v, nil
}

// Start opens a socket for each protocol the model speaks and sets the port
// fields. If one cannot be opened, those already open are closed and the error
// is returned. The error wraps [model.ErrUnsupportedCapability] when the model
// speaks none of the protocols.
//
// Starting a switch that is running is an error and leaves it running. Call
// Stop first.
func (v *VirtualSwitch) Start() error {
	v.mu.Lock()
	if v.snmpFace != nil || v.nsdpFace != nil || v.httpFace != nil || v.sshFace != nil || v.telnetFace != nil || v.consoles != nil {
		v.mu.Unlock()
		return errors.New("virtual: VirtualSwitch.Start: already started")
	}

	// fail stops whatever this call has bound so far and wraps err. Every error
	// return below goes through it, so a later face's failure, or a spec lookup
	// that fails before its face starts, never leaves an earlier face bound. It
	// detaches the faces before unlocking, so that it cannot stop a switch that
	// another caller starts in between.
	fail := func(err error) error {
		stop := v.detachLocked()
		v.mu.Unlock()
		_ = stop()
		return fmt.Errorf("virtual: VirtualSwitch.Start: %w", err)
	}

	// Resolve a host name once, so that every face is on the same address and
	// Host tells clients which. "localhost" can mean 127.0.0.1 and ::1.
	if v.Host != "" {
		addr, err := net.ResolveIPAddr("ip", v.Host)
		if err != nil {
			return fail(err)
		}
		v.Host = addr.String()
	}

	if v.modelInfo.HasBackend(model.BackendSNMP) {
		face := NewSnmpFace(NewMibView(v.State), v.community, v.Host)
		face.SetPort(v.requestedPort)
		port, err := face.Start()
		if err != nil {
			return fail(err)
		}
		v.SnmpPort = port
		v.snmpFace = face
	}

	if v.modelInfo.HasBackend(model.BackendNSDP) {
		face := NewNsdpFace(v.State, v.Host)
		face.SetPort(v.requestedPort)
		port, err := face.Start()
		if err != nil {
			return fail(err)
		}
		v.NsdpPort = port
		v.nsdpFace = face
	}

	if v.modelInfo.HasBackend(model.BackendHTTP) {
		spec, err := webui.HTTPSpec(v.modelInfo)
		if err != nil {
			return fail(err)
		}
		face := NewHTTPFace(v.State, spec, v.httpPassword, v.Host)
		face.SetPort(v.requestedHTTPPort)
		port, err := face.Start()
		if err != nil {
			return fail(err)
		}
		v.HTTPPort = port
		v.httpFace = face

		if versions, ok := tlsVersions[v.modelKey]; ok {
			if v.httpsVersions != nil {
				versions = *v.httpsVersions
			}
			secure := newHTTPSFace(face, versions, v.httpsCertificate)
			port, err := secure.Start()
			if err != nil {
				return fail(err)
			}
			v.HTTPSPort = port
			v.httpsFace = secure
		}
	}

	if v.modelInfo.HasBackend(model.BackendSSH) {
		spec, err := fastpath.CLISpec(v.modelInfo)
		if err != nil {
			return fail(err)
		}
		face := NewSSHFace(v.State, spec, v.cliUsername, v.cliPassword, v.Host)
		face.hostKey = v.sshHostKey
		port, err := face.Start()
		if err != nil {
			return fail(err)
		}
		v.SSHPort = port
		v.sshFace = face
	}

	if v.modelInfo.HasBackend(model.BackendTelnet) {
		spec, err := fastpath.CLISpec(v.modelInfo)
		if err != nil {
			return fail(err)
		}
		face := NewTelnetFace(v.State, spec, v.cliUsername, v.cliPassword, v.Host)
		port, err := face.Start()
		if err != nil {
			return fail(err)
		}
		v.TelnetPort = port
		v.telnetFace = face
	}

	if v.hasConsole && v.modelInfo.HasCommandLine() {
		spec, err := fastpath.CLISpec(v.modelInfo)
		if err != nil {
			return fail(err)
		}
		consoles, err := startConsoles(func() *ConsoleFace {
			return NewConsoleFace(v.State, spec, v.cliUsername, v.cliPassword)
		}, v.Host)
		if err != nil {
			return fail(err)
		}
		v.ConsolePath, v.ConsolePort, v.consoles = consoles.path, consoles.port, consoles
	}

	if v.snmpFace == nil && v.nsdpFace == nil && v.httpFace == nil && v.sshFace == nil && v.telnetFace == nil {
		v.mu.Unlock()
		return fmt.Errorf("model %q has no protocol face this package can bind (no SNMP/NSDP/HTTP/SSH/Telnet backend): %w",
			v.modelKey, model.ErrUnsupportedCapability)
	}
	v.mu.Unlock()
	return nil
}

// Stop closes every socket, waits for the serving goroutines and sets the port
// fields to 0. It tries every face even if one fails, and returns the first
// error. It does nothing if the switch is not running. State is kept.
//
// Requests in progress on the web UI get up to 5 seconds. SSH and Telnet
// connections are closed at once.
func (v *VirtualSwitch) Stop() error {
	v.mu.Lock()
	stop := v.detachLocked()
	v.mu.Unlock()
	return stop()
}

// detachLocked forgets every bound face and returns a function that stops
// them. v.mu must be held; the function must be called without it.
func (v *VirtualSwitch) detachLocked() func() error {
	snmpFace := v.snmpFace
	v.snmpFace = nil
	v.SnmpPort = 0
	nsdpFace := v.nsdpFace
	v.nsdpFace = nil
	v.NsdpPort = 0
	httpFace := v.httpFace
	v.httpFace = nil
	v.HTTPPort = 0
	httpsFace := v.httpsFace
	v.httpsFace = nil
	v.HTTPSPort = 0
	sshFace := v.sshFace
	v.sshFace = nil
	v.SSHPort = 0
	telnetFace := v.telnetFace
	v.telnetFace = nil
	v.TelnetPort = 0
	consoles := v.consoles
	v.consoles = nil
	v.ConsolePath, v.ConsolePort = "", 0
	return func() error {
		var firstErr error
		if consoles != nil {
			if err := consoles.Stop(); err != nil {
				firstErr = fmt.Errorf("virtual: VirtualSwitch.Stop: %w", err)
			}
		}
		if snmpFace != nil {
			if err := snmpFace.Stop(); err != nil {
				firstErr = fmt.Errorf("virtual: VirtualSwitch.Stop: %w", err)
			}
		}
		if nsdpFace != nil {
			if err := nsdpFace.Stop(); err != nil && firstErr == nil {
				firstErr = fmt.Errorf("virtual: VirtualSwitch.Stop: %w", err)
			}
		}
		if httpsFace != nil {
			if err := httpsFace.Stop(); err != nil && firstErr == nil {
				firstErr = fmt.Errorf("virtual: VirtualSwitch.Stop: %w", err)
			}
		}
		if httpFace != nil {
			if err := httpFace.Stop(); err != nil && firstErr == nil {
				firstErr = fmt.Errorf("virtual: VirtualSwitch.Stop: %w", err)
			}
		}
		if sshFace != nil {
			if err := sshFace.Stop(); err != nil && firstErr == nil {
				firstErr = fmt.Errorf("virtual: VirtualSwitch.Stop: %w", err)
			}
		}
		if telnetFace != nil {
			if err := telnetFace.Stop(); err != nil && firstErr == nil {
				firstErr = fmt.Errorf("virtual: VirtualSwitch.Stop: %w", err)
			}
		}
		return firstErr
	}
}

// CliSession returns a new command-line session on this switch's State, with no
// socket and no login. It works before Start. The error is that of
// fastpath.CLISpec for a model with no command line.
func (v *VirtualSwitch) CliSession() (fastpath.Session, error) {
	spec, err := fastpath.CLISpec(v.modelInfo)
	if err != nil {
		return nil, err
	}
	return NewCliFace(v.State, spec), nil
}

// --- EndpointProvider: conformance-harness seam (D-VIRT §5, slice 10) -----

// Endpoints is how to reach a started switch. A port is 0 when the switch does
// not serve that protocol.
type Endpoints struct {
	// Host is the address of every port.
	Host string
	// SnmpPort is the SNMP UDP port.
	SnmpPort int
	// NsdpPort is the NSDP UDP port.
	NsdpPort int
	// Community is the SNMP community for reads and writes.
	Community string
	// HTTPPort is the web UI TCP port.
	HTTPPort int
	// HTTPSPort is the TCP port of the web UI over HTTPS.
	HTTPSPort int
	// HTTPPassword is the web UI password.
	HTTPPassword string
	// SSHPort is the SSH TCP port.
	SSHPort int
	// TelnetPort is the Telnet TCP port.
	TelnetPort int
}

// EndpointProvider starts a fake switch by model key and says how to reach it.
// It lets one test suite run against different implementations of the fake.
type EndpointProvider interface {
	// StartModel starts a new switch of the given model and returns its
	// endpoints. The switch runs until ctx is done or the provider is closed.
	StartModel(ctx context.Context, modelKey string) (Endpoints, error)
}

// GoFakeProvider is the EndpointProvider that starts VirtualSwitch values with
// default settings. The zero value is ready to use, and it is safe for
// concurrent use. Call CloseAll when done.
type GoFakeProvider struct {
	mu       sync.Mutex
	switches []*trackedSwitch
}

// trackedSwitch pairs a started VirtualSwitch with the channel CloseAll
// closes to wake its watcher goroutine even when ctx is never cancelled.
type trackedSwitch struct {
	sw     *VirtualSwitch
	stopCh chan struct{}
}

// StartModel implements EndpointProvider. Every call starts another switch,
// even for a model already running. It returns the errors of NewVirtualSwitch
// and VirtualSwitch.Start.
func (p *GoFakeProvider) StartModel(ctx context.Context, modelKey string) (Endpoints, error) {
	sw, err := NewVirtualSwitch(modelKey)
	if err != nil {
		return Endpoints{}, err
	}
	if err := sw.Start(); err != nil {
		return Endpoints{}, err
	}

	tracked := &trackedSwitch{sw: sw, stopCh: make(chan struct{})}
	p.mu.Lock()
	p.switches = append(p.switches, tracked)
	p.mu.Unlock()

	go func() {
		select {
		case <-ctx.Done():
		case <-tracked.stopCh:
		}
		_ = sw.Stop() // idempotent: a no-op if CloseAll's own Stop call already ran.
	}()

	return Endpoints{
		Host:         sw.Host,
		SnmpPort:     sw.SnmpPort,
		NsdpPort:     sw.NsdpPort,
		Community:    sw.community,
		HTTPPort:     sw.HTTPPort,
		HTTPSPort:    sw.HTTPSPort,
		HTTPPassword: sw.httpPassword,
		SSHPort:      sw.SSHPort,
		TelnetPort:   sw.TelnetPort,
	}, nil
}

// CloseAll stops every switch this provider started. It may be called more than
// once, and StartModel may be used again after it.
func (p *GoFakeProvider) CloseAll() error {
	p.mu.Lock()
	switches := p.switches
	p.switches = nil
	p.mu.Unlock()

	var firstErr error
	for _, tracked := range switches {
		close(tracked.stopCh)
		if err := tracked.sw.Stop(); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}
