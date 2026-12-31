// switch.go: Switch construction -- model/host binding, option application,
// lazy once-only secret-resolution cells, and FromConfig's field mapping.
// Ported from src/netgear_switch/sync_api.py's SyncSwitch.__init__/
// from_config/close (the normative source; that repo is read-only from
// here). Any discrepancy between this file and the pinned Python source is
// a bug in this file. See D-FAC (docs/superpowers/plans/
// 2026-07-30-slice-03-dossier-facade.md) §2.2, §2.13, §2.16 for the exact
// semantics ported.

package netgearswitch

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"sort"
	"sync"

	"github.com/mithro/go-netgear-switch-library/capabilities"
	"github.com/mithro/go-netgear-switch-library/fastpath"
	"github.com/mithro/go-netgear-switch-library/internal/hostport"
	"github.com/mithro/go-netgear-switch-library/internal/pin"
	"github.com/mithro/go-netgear-switch-library/model"
	"github.com/mithro/go-netgear-switch-library/nsdp"
	"github.com/mithro/go-netgear-switch-library/snmp"
	"github.com/mithro/go-netgear-switch-library/webui"
)

// resolveOnce is a lazily-resolved optional secret cell: resolve() runs its
// resolver at most once, ever, and caches the result -- including a nil
// ("not configured") result -- so a later call never re-invokes it. This is
// the Go replacement for Python's `_Unset`/`_UNSET` sentinel pattern (D-FAC
// §2.2): Go has no ambient class-identity sentinel, so a resolved bool flag
// plus a cached *string plays the same role without overloading nil for
// both "unresolved" and "resolved-to-nil".
//
// Critically, a resolver that RETURNS AN ERROR is NOT marked resolved: the
// next resolve() call retries the resolver from scratch (D-FAC §2.13/trap
// #2 -- e.g. a `!command` secret spec that failed once must still get a
// fresh chance on the next write, while a spec that already resolved
// successfully must never re-exec its subprocess).
type resolveOnce struct {
	mu       sync.Mutex
	resolver func() (*string, error)
	resolved bool
	value    *string
}

// newResolveOnce wraps resolver in a resolveOnce cell. A nil resolver is
// valid and resolves to (nil, nil) -- "no resolver configured" -- exactly
// once (cheaply; it still only runs the "resolver is nil" check the first
// time, though that has no observable cost either way).
func newResolveOnce(resolver func() (*string, error)) *resolveOnce {
	return &resolveOnce{resolver: resolver}
}

// resolve returns the cached value if this cell has already resolved
// successfully; otherwise it runs the resolver now, caches a successful
// result (marking the cell resolved), and returns it as-is. A resolver
// error is returned to the caller WITHOUT marking the cell resolved.
func (c *resolveOnce) resolve() (*string, error) {
	c.mu.Lock()
	defer c.mu.Unlock()

	if c.resolved {
		return c.value, nil
	}
	if c.resolver == nil {
		c.resolved = true
		return nil, nil
	}
	v, err := c.resolver()
	if err != nil {
		return nil, err
	}
	c.resolved = true
	c.value = v
	return v, nil
}

// Switch reads and writes one physical switch. Create it with [New] or
// [FromConfig]; the zero value is not usable. Connections are opened and
// passwords looked up on first use.
//
// Call [Switch.Close] when done if the web UI or the command line may have been
// used.
//
// Several goroutines may read over SNMP and NSDP at once, and may use SSH and
// telnet, where each call waits for the one before it to finish or for its ctx to
// end. NSDP requests wait for each other too, also those to different switches.
// Use the web UI, and write over SNMP and NSDP, from one goroutine at a time.
type Switch struct {
	trial *trial // set only in the Switch that DryRun gives to a write

	model *model.SwitchModel
	host  string

	// snmpClient, if non-nil, is used as-is by the SNMP BackendBuilder
	// (slice 05's snmp registration) instead of building a default one.
	snmpClient snmp.Client
	// snmpCommunity is the SNMP read community; nil means "not configured"
	// (distinct from Python's plain `str | None`, matching the read-side
	// credential gate that rejects only a nil community, never "").
	snmpCommunity *string

	// snmpWriteCommunity resolves the write community lazily; consumed by
	// slice 04's write dispatch, stored here since construction already
	// accepts the resolver option.
	snmpWriteCommunity *resolveOnce
	// snmpWriteClient, if non-nil, is used as-is by the SNMP
	// WriteBackendBuilder (buildSNMPWriter, write_dispatch.go/backend_snmp.go)
	// instead of building a default one from host/write-community -- a
	// SEPARATE field from snmpClient, mirroring Python's distinct
	// _snmp_write_client constructor param (D-WR §3.4 point 1: Go does not
	// type-assert the read client into a WriteClient).
	snmpWriteClient snmp.WriteClient

	// nsdpInterface, if set, names the network interface NSDP UDP broadcast
	// discovery should bind to; stored for slice 05.
	nsdpInterface *string
	nsdpOptions   []nsdp.Option // for tests, which cannot have the fixed ports

	// nsdpClient, if non-nil, is used as-is by BOTH the NSDP BackendBuilder
	// and BackendWriter (backend_nsdp.go's buildNSDPClient) instead of
	// building a default one -- unlike SNMP's separate read/write client
	// fields, NSDP has only ONE injected-client field: package nsdp's
	// default-built client (nsdp.NewUDPClient) always satisfies both
	// nsdp.Client and nsdp.WriteClient (D-NSDP §10.2/§8.1), so there is
	// nothing to split.
	nsdpClient nsdp.Client

	// nsdpPassword resolves the NSDP v1 write-auth admin password lazily,
	// INDEPENDENT of httpPassword below -- mirroring Python's
	// SyncSwitch.__init__ exactly: nsdp_password/nsdp_password_resolver is a
	// SEPARATE constructor param and _resolved_nsdp_password a SEPARATE
	// resolve-once cell from http_password/http_password_resolver/
	// _resolved_http_password. Only SyncSwitch.from_config happens to feed
	// both from the same cfg.http_password(env) spec (via two independent
	// closures, each re-resolving that spec on its own first use) -- a
	// deliberate, source-commented choice ("the facade already accepts a
	// distinct nsdp_password/nsdp_password_resolver ... if a deployment
	// ever needs to split them; do NOT add a separate config key now") that
	// preserves the option for a New()+options caller to supply a genuinely
	// different NSDP password than the HTTP one, without an API break.
	// Consumed by backend_nsdp.go's buildNSDPWriter.
	nsdpPassword *resolveOnce

	// httpPassword resolves the HTTP admin password lazily; consumed by
	// slice 06's HTTP writer. See nsdpPassword's doc comment above for why
	// this is a SEPARATE cell, not a shared one, despite FromConfig feeding
	// both from the same underlying secret spec.
	httpPassword *resolveOnce

	// httpClient, if non-nil, is used AS-IS by every HTTP consumer
	// (backend_http.go's buildHTTPReader/buildHTTPWriter/
	// Switch.UploadCertificate) instead of a default one this Switch would
	// otherwise build+cache from host/the resolved HTTP password. Mirrors
	// WithSNMPClient/WithNSDPClient; unlike SNMP's split read/write client
	// fields, ONE field serves all three HTTP consumers here -- exactly
	// like NSDP's single nsdpClient field -- because webui.Session already
	// spans reads, writes AND cert-upload (webui/types.go).
	httpClient webui.Session

	https *bool // from WithHTTPS

	// httpSessionMu guards httpSessionCache below.
	httpSessionMu sync.Mutex
	// httpSessionCache is the lazily-built DEFAULT webui.Session this Switch
	// built for itself (nil until first built, or forever nil when
	// httpClient was injected instead) -- shared across
	// buildHTTPReader/buildHTTPWriter/UploadCertificate so all three reuse
	// the SAME login session (one password resolution, one cookie jar/
	// Gambit token), mirroring Python's SyncSwitch._built_http_client.
	// Closed by Close().
	httpSessionCache *lazyHTTPSession

	// cliClient, if non-nil, is used AS-IS by every FASTPATH-CLI consumer
	// (backend_cli.go's buildCLIReader/buildCLIWriter) instead of a default
	// SSH/telnet session this Switch would otherwise build+cache. Mirrors
	// httpClient/nsdpClient; ONE injected fastpath.Session spans CLI reads
	// AND writes (a CLI session is a single interactive shell), so no split
	// read/write field is drawn -- exactly like NSDP/HTTP.
	cliClient fastpath.Session

	// cliPassword resolves the FASTPATH-CLI login password lazily, and is
	// also the answer to an enable-password prompt. Unless one of the
	// WithCLIPassword options sets it, it IS the httpPassword cell: the switch
	// has one admin account for both, as in Python (sync_api.py's
	// _cli_session). Consumed by backend_cli.go's default-session builder.
	cliPassword *resolveOnce

	// cliUsername is the FASTPATH-CLI login username (default "admin"). The
	// per-model CliModelSpec carries no username (the device prompt is the
	// same regardless), so it lives here, set via WithCLIUsername.
	cliUsername string

	// sshPort / telnetPort override the CLI transport's TCP port when set
	// (0 = SSH's default 22 / the model's CliModelSpec.TelnetPort). Set via
	// WithSSHPort/WithTelnetPort -- needed to dial a fake's ephemeral loopback
	// listener (the virtual SSH/telnet faces, Task 12) in tests and the
	// cross-language suite.
	sshPort    int
	telnetPort int
	// console is where the serial console is, from WithConsole; nil if that is not known.
	console        *consolePort
	useOpenConsole bool
	// httpsPort is where GetHTTPSCertificate connects; nil means the model's own.
	httpsPort *int

	// sshHostKeys and httpsCertificates are the fingerprints to accept, nil meaning
	// that anything is. New reads them into the lists, and only those are used after it.
	sshHostKeys, httpsCertificates       *[]string
	sshHostKeyList, httpsCertificateList *pin.List

	// cliSessionMu guards cliSessionCache below.
	cliSessionMu sync.Mutex
	// cliSessionCache holds the lazily-built DEFAULT fastpath.Session per
	// transport kind (ssh/telnet) this Switch built for itself -- keyed by
	// kind so an explicit per-op WithReadBackend(SSH)+Write-over-telnet never
	// reuses the wrong transport's shell. Each entry is shared by the reader
	// AND writer for that kind (one login, one interactive shell), mirroring
	// Python's SyncSwitch._built_cli_client. Closed by Close().
	cliSessionCache map[cliTransportKind]*lazyCLISession

	// readCertificate is nil, except in tests that must not connect anywhere.
	readCertificate func(context.Context) (model.PresentedCertificate, error)

	// openCLISession is buildDefaultCLISession, except in tests.
	openCLISession func(context.Context, *Switch, cliTransportKind) (fastpath.Session, error)

	// cliTurn has room for one operation: the one now using a CLI session.
	// See runCLI.
	cliTurn chan struct{}

	// protectedPorts is stored sorted ascending with duplicates removed
	// (this codebase's canonical form for Python's frozenset[int]; see
	// config.go's protectedPorts helper for the same convention).
	protectedPorts []int

	// backend, if set, pins EVERY op on this Switch to exactly one backend
	// by default (nil = the model's highest-preference one -- see
	// resolveBackend in dispatch.go). Set via WithBackend to restrict a
	// whole session to one protocol ("talk to this switch over HTTP only");
	// a per-call ReadOption/Write.Backend override still wins over this.
	// Mirrors Python's SyncSwitch.backend (D-REC A.3).
	backend *model.Backend

	// mu guards readerCache/writerCache: readerFor/writerFor both read and
	// populate them, and a Switch may be dispatched from multiple
	// goroutines concurrently.
	mu          sync.Mutex
	readerCache map[model.Backend]BackendReader
	writerCache map[model.Backend]BackendWriter
}

// SwitchOption configures a [Switch] in [New] or [FromConfig].
type SwitchOption func(*Switch)

// WithSNMPCommunity sets the SNMP read community. SNMP reads fail with
// [ErrCredential] without it; there is no default.
func WithSNMPCommunity(s string) SwitchOption {
	return func(sw *Switch) { sw.snmpCommunity = &s }
}

// WithSNMPWriteCommunityResolver sets the function that supplies the SNMP write
// community. It is called on the first SNMP write and not again once it has
// succeeded. A nil or empty result makes SNMP writes fail with [ErrCredential].
func WithSNMPWriteCommunityResolver(r func() (*string, error)) SwitchOption {
	return func(sw *Switch) { sw.snmpWriteCommunity = newResolveOnce(r) }
}

// WithSNMPClient makes SNMP reads use c instead of a client opened for the
// host. The caller keeps ownership: [Switch.Close] does not close c.
func WithSNMPClient(c snmp.Client) SwitchOption {
	return func(sw *Switch) { sw.snmpClient = c }
}

// WithSNMPWriteClient makes SNMP writes use c instead of a client opened for
// the host. Reads made to verify a write also go through c. The caller keeps
// ownership.
func WithSNMPWriteClient(c snmp.WriteClient) SwitchOption {
	return func(sw *Switch) { sw.snmpWriteClient = c }
}

// WithProtectedPorts names ports that writes must not disturb. A write that
// would do so returns an error wrapping [ErrProtectedPort] unless [Write] has
// Force set.
func WithProtectedPorts(ports ...int) SwitchOption {
	return func(sw *Switch) { sw.protectedPorts = sortedUniquePorts(ports) }
}

// WithNSDPInterface names the network interface NSDP packets are sent from,
// such as "eth0". It has no effect together with [WithNSDPClient].
func WithNSDPInterface(s string) SwitchOption {
	return func(sw *Switch) { sw.nsdpInterface = &s }
}

// WithNSDPClient makes NSDP reads and writes use c instead of a client opened
// for the host. For writes, c must also implement [nsdp.WriteClient]. The
// caller keeps ownership. If the switch does not answer, the error says where its setting for
// NSDP is only if c was made with [nsdp.WithSettingPlace].
func WithNSDPClient(c nsdp.Client) SwitchOption {
	return func(sw *Switch) { sw.nsdpClient = c }
}

// WithNSDPPassword sets the admin password that NSDP writes need. NSDP reads
// need none. It is separate from the web UI password given to
// [WithHTTPPassword].
func WithNSDPPassword(s string) SwitchOption {
	return func(sw *Switch) {
		sw.nsdpPassword = newResolveOnce(func() (*string, error) { return &s, nil })
	}
}

// WithNSDPPasswordResolver sets the function that supplies the NSDP password.
// It is called on the first NSDP write and not again once it has succeeded.
func WithNSDPPasswordResolver(r func() (*string, error)) SwitchOption {
	return func(sw *Switch) { sw.nsdpPassword = newResolveOnce(r) }
}

// WithHTTPPasswordResolver sets the function that supplies the web UI password,
// which SSH and telnet use as well unless they have their own. It is called on
// first use and not again once it has succeeded.
func WithHTTPPasswordResolver(r func() (*string, error)) SwitchOption {
	return func(sw *Switch) { sw.httpPassword = newResolveOnce(r) }
}

// WithHTTPPassword sets the web UI admin password. The web UI cannot be used
// without one, for reads either. SSH and telnet use it as well, unless
// [WithCLIPassword] is given.
func WithHTTPPassword(s string) SwitchOption {
	return func(sw *Switch) {
		sw.httpPassword = newResolveOnce(func() (*string, error) { return &s, nil })
	}
}

// WithHTTPClient makes every use of the web UI go through session instead of
// one opened for the host. The caller keeps ownership: [Switch.Close] does not
// log it out.
func WithHTTPClient(session webui.Session) SwitchOption {
	return func(sw *Switch) { sw.httpClient = session }
}

// WithCLIPassword sets the password for the FASTPATH command line, over SSH or
// telnet. It is needed only if that differs from the web UI password, which is
// used otherwise. The same password is given if the switch asks for one to
// enter privileged mode.
func WithCLIPassword(s string) SwitchOption {
	return func(sw *Switch) {
		sw.cliPassword = newResolveOnce(func() (*string, error) { return &s, nil })
	}
}

// WithCLIPasswordResolver sets the function that supplies the command-line
// password, in place of the web UI password. It is called on the first use of
// the command line and not again once it has succeeded.
func WithCLIPasswordResolver(r func() (*string, error)) SwitchOption {
	return func(sw *Switch) { sw.cliPassword = newResolveOnce(r) }
}

// WithCLIUsername sets the command-line login name. The default is "admin".
func WithCLIUsername(username string) SwitchOption {
	return func(sw *Switch) { sw.cliUsername = username }
}

// WithSSHPassword is another name for [WithCLIPassword]. It sets the password
// for telnet too.
func WithSSHPassword(s string) SwitchOption { return WithCLIPassword(s) }

// WithHTTPSPort sets the TCP port on which [Switch.GetHTTPSCertificate] looks for
// the switch's HTTPS server. The default is 443, and on the M4300-16X the port of
// its web UI. The web UI backend connects there only if [WithHTTPS] asks for HTTPS.
func WithHTTPSPort(port int) SwitchOption {
	return func(sw *Switch) { p := port; sw.httpsPort = &p }
}

// WithSSHHostKey makes SSH accept only a switch that presents one of the host keys
// with these SHA-256 fingerprints, as [Switch.GetSSHHostKey] and "ssh-keygen -l" show
// them. Give two while the key is being changed. Without this option any key is
// accepted, and so is any machine that answers in place of the switch: it gets the
// password.
//
// Another key gives an error wrapping [ErrIdentityMismatch] before the user name or
// password is sent. No other way to reach the switch is tried instead.
//
// It protects SSH only. The password still goes out unprotected if telnet or the web UI
// is used. The library allows that; [Switch.PinWarning] tells.
//
// [New] returns an error wrapping [ErrConfig] if there is no fingerprint or one cannot
// be read, if the model has no SSH, or together with [WithCLIClient].
func WithSSHHostKey(fingerprints ...string) SwitchOption {
	return func(sw *Switch) { sw.sshHostKeys = &fingerprints }
}

// WithHTTPSCertificate makes the web UI accept only a switch that presents one of the
// certificates with these SHA-256 fingerprints, as [Switch.GetHTTPSCertificate] shows
// them. It is for the M4300-16X, and for the models on which [WithHTTPS] has asked for
// HTTPS. Give two while the certificate is being changed: [Switch.UploadCertificateSCP] and
// [Switch.UploadCertificate] refuse to install one that is not in the list.
//
// Another certificate gives an error wrapping [ErrIdentityMismatch] before anything is
// requested. No other way to reach the switch is tried instead. Without this option any
// certificate is accepted.
//
// It protects the web UI only. The password still goes out unprotected if telnet is
// used, or SSH without [WithSSHHostKey]. The library allows that; [Switch.PinWarning]
// tells.
//
// [New] returns an error wrapping [ErrConfig] if there is no fingerprint or one cannot
// be read, if the web UI is not used over HTTPS, or together with
// [WithHTTPClient].
func WithHTTPSCertificate(fingerprints ...string) SwitchOption {
	return func(sw *Switch) { sw.httpsCertificates = &fingerprints }
}

type consolePort struct {
	device string
	baud   int
}

// WithConsole says where the switch's serial console is, for [BackendConsole]. device is
// the path of a serial port, such as "/dev/ttyUSB0", or "tcp://HOST:PORT" for a raw TCP
// port of a console server, to which the password goes unencrypted. baud 0 means 115200;
// for a console server it must be 0. See [fastpath.SerialConfig].
//
// The console is used only if it is asked for, with [WithBackend] for instance. Nothing
// checks that it is that of the switch at the host of this Switch. The user name and
// password are those of SSH and telnet.
//
// Do not use it while the switch starts: the keys can stop the automatic boot or choose
// from a boot menu.
//
// The port stays taken and logged in until [Switch.Close], which logs out. An error
// wrapping [ErrConsoleInUse] says that another program has it or somebody is logged in.
//
// [New] returns an error wrapping [ErrConfig] if device or baud cannot be used, or if the
// model has no command line.
func WithConsole(device string, baud int) SwitchOption {
	return func(sw *Switch) { sw.console = &consolePort{device, baud} }
}

// WithOpenConsoleSession allows the use of a session that somebody left logged in on the
// console, except in a configuration mode. [Switch.Close] then logs it out.
func WithOpenConsoleSession() SwitchOption {
	return func(sw *Switch) { sw.useOpenConsole = true }
}

// WithCLIClient makes every use of the command line go through session,
// whichever of [BackendSSH], [BackendTelnet] and [BackendConsole] is asked for. The
// caller keeps ownership: [Switch.Close] does not close it.
//
// A session that this library opened is replaced after an error wrapping
// [ErrCliWrongAnswer] or [fastpath.ErrCliTransport]. This one cannot be, so the caller
// has to open another, and a new Switch for it.
func WithCLIClient(session fastpath.Session) SwitchOption {
	return func(sw *Switch) { sw.cliClient = session }
}

// WithBackend makes b the default backend of the Switch, in place of the
// model's own default. A call can still name another one, with
// [WithReadBackend] or Write.Backend. If the model does not have b, every call
// that uses it returns an error wrapping [ErrUnsupportedCapability]; New itself
// does not check. With [BackendHTTP] see [Switch.LoginWarning].
func WithBackend(b model.Backend) SwitchOption {
	return func(sw *Switch) { sw.backend = &b }
}

// sortedUniquePorts returns ports sorted ascending with duplicates removed,
// mirroring config.go's protectedPorts helper (this codebase's canonical
// form for Python's frozenset[int]). The result is never nil.
func sortedUniquePorts(ports []int) []int {
	seen := make(map[int]struct{}, len(ports))
	out := make([]int, 0, len(ports))
	for _, p := range ports {
		if _, dup := seen[p]; dup {
			continue
		}
		seen[p] = struct{}{}
		out = append(out, p)
	}
	sort.Ints(out)
	return out
}

// New returns a [Switch] for the switch of model m at host. It does no I/O and
// looks up no secret, so a wrong address or password shows up on the first
// read.
//
// host is an address or name. For SNMP and the web UI it may carry a port, as
// "192.0.2.10:8161" or "[2001:db8::1]:8161", also with [WithHTTPS]. The same one is used
// for whichever of the two a call goes over, so if they differ, use one Switch for each.
// NSDP and the console ignore it. SSH and telnet are refused with one that is not their own,
// unless [WithSSHPort] or [WithTelnetPort] says which they have.
// Without a port the web UI is reached on the model's own, which is 49152 on the
// M4300-16X.
//
// A nil m, a port that is no number from 1 to 65535, or a host that contains "@", returns an error wrapping [ErrConfig].
// An "@" usually means that a user name or password was put in front of the
// host. The error does not show it. A pin that cannot be used is an error too, see
// [WithSSHHostKey] and [WithHTTPSCertificate].
func New(m *model.SwitchModel, host string, opts ...SwitchOption) (*Switch, error) {
	if m == nil {
		return nil, fmt.Errorf("netgearswitch.New: model must not be nil: %w", model.ErrConfig)
	}
	if err := model.CheckHost(host); err != nil {
		return nil, err
	}
	if _, _, err := hostport.Split(host); err != nil {
		return nil, err
	}

	sw := &Switch{
		model:              m,
		host:               host,
		snmpWriteCommunity: newResolveOnce(nil),
		nsdpPassword:       newResolveOnce(nil),
		httpPassword:       newResolveOnce(nil),
		cliUsername:        "admin",
		cliSessionCache:    make(map[cliTransportKind]*lazyCLISession),
		openCLISession:     buildDefaultCLISession,
		cliTurn:            make(chan struct{}, 1),
		protectedPorts:     []int{},
		readerCache:        make(map[model.Backend]BackendReader),
		writerCache:        make(map[model.Backend]BackendWriter),
	}
	for _, opt := range opts {
		opt(sw)
	}
	if err := checkCLIPorts(sw.sshPort, sw.telnetPort); err != nil {
		return nil, err
	}
	if sw.cliPassword == nil {
		sw.cliPassword = sw.httpPassword
	}
	if err := checkHTTPS(m, sw.https); err != nil {
		return nil, err
	}
	if sw.https != nil && *sw.https && sw.httpClient != nil {
		return nil, fmt.Errorf("HTTPS is asked for, but the client given to WithHTTPClient decides that itself: %w", model.ErrConfig)
	}
	if err := sw.readPins(); err != nil {
		return nil, err
	}
	if sw.console != nil {
		if !m.HasCommandLine() {
			return nil, fmt.Errorf("a console is given, but model %q has no command line: %w", m.Key, model.ErrConfig)
		}
		if err := fastpath.CheckConsole(sw.console.device, sw.console.baud); err != nil {
			return nil, err
		}
	}
	return sw, nil
}

// FromConfig returns a [Switch] for one entry of an inventory. It does no I/O
// and looks up no secret. It uses the entry's settings like this:
//
//   - SNMP read community: [WithSNMPCommunity]
//   - SNMP write community: [WithSNMPWriteCommunityResolver]
//   - web UI password: [WithHTTPPasswordResolver] and
//     [WithNSDPPasswordResolver]
//   - NSDP interface: [WithNSDPInterface]
//   - protected ports: [WithProtectedPorts]
//   - web UI over HTTPS or not: [WithHTTPS]
//   - pinned SSH host keys: [WithSSHHostKey]
//   - pinned HTTPS certificates: [WithHTTPSCertificate]
//   - ports of SSH and telnet: [WithSSHPort] and [WithTelnetPort]
//   - console: [WithConsole]
//
// opts are applied afterwards and can replace any of these. SSH and telnet use
// the web UI password too, unless opts has [WithCLIPassword]. The errors are
// those of [New].
func FromConfig(cfg SwitchConfig, opts ...SwitchOption) (*Switch, error) {
	configOpts := make([]SwitchOption, 0, 11+len(opts))

	if cfg.SNMPCommunity != nil {
		configOpts = append(configOpts, WithSNMPCommunity(*cfg.SNMPCommunity))
	}
	configOpts = append(configOpts, WithSNMPWriteCommunityResolver(func() (*string, error) {
		return cfg.SNMPWriteCommunity(os.LookupEnv, nil)
	}))
	if cfg.NSDPInterface != nil {
		configOpts = append(configOpts, WithNSDPInterface(*cfg.NSDPInterface))
	}
	// TWO independent closures over the SAME cfg.HTTPPassword spec, wired
	// into TWO independent resolveOnce cells -- mirroring Python's
	// from_config, which defines _resolve_nsdp_password and
	// _resolve_http_password as separate functions that both happen to call
	// cfg.http_password(env=_env) (see nsdpPassword's doc comment on Switch).
	configOpts = append(configOpts, WithNSDPPasswordResolver(func() (*string, error) {
		return cfg.HTTPPassword(os.LookupEnv, nil)
	}))
	configOpts = append(configOpts, WithHTTPPasswordResolver(func() (*string, error) {
		return cfg.HTTPPassword(os.LookupEnv, nil)
	}))
	configOpts = append(configOpts, WithProtectedPorts(cfg.ProtectedPorts...), WithSSHPort(cfg.SSHPort), WithTelnetPort(cfg.TelnetPort))
	if cfg.HTTPS != nil {
		configOpts = append(configOpts, WithHTTPS(*cfg.HTTPS))
	}
	if cfg.SSHHostKeySHA256 != nil {
		configOpts = append(configOpts, WithSSHHostKey(cfg.SSHHostKeySHA256...))
	}
	if cfg.HTTPSCertificateSHA256 != nil {
		configOpts = append(configOpts, WithHTTPSCertificate(cfg.HTTPSCertificateSHA256...))
	}
	if cfg.ConsoleDevice != "" {
		configOpts = append(configOpts, WithConsole(cfg.ConsoleDevice, cfg.ConsoleBaud))
	}
	configOpts = append(configOpts, opts...)

	return New(cfg.Model, cfg.Host, configOpts...)
}

// errRetiredSession is what a call gets if the Switch was closed under it. The
// next call opens a new session.
var errRetiredSession = errors.New("the switch was closed during this call")

// Close logs out of the web UI and closes the command-line sessions this Switch
// opened. SNMP and NSDP need no closing, and clients passed in with an option
// are left alone. Calling it on a Switch that was never used is fine.
//
// The Switch can be used again afterwards: the next call opens new sessions, so
// Close must then be called again. A call that overlaps Close may fail. If one is just
// logging in to the command line, Close waits for that: seconds as a rule, and less than
// 5 minutes if the switch keeps sending something but never a prompt. The end of that
// call's context ends the login at once.
//
// Logging out works on the Plus models. No logout page is known for the
// GS728TPP and the managed models, so their web sessions stay open until the
// switch drops them. An error means that a web session may still be open on the
// switch, which allows only a few at a time, or that the console may still be logged in,
// also since a call before this one that failed. Logging out there takes up to 10 seconds.
// What that may do to a change is in [Switch.LogoutWarning].
func (s *Switch) Close() error {
	// Taken in the order the backend builders take them. The cached readers and
	// writers hold the sessions about to be closed, so they go too.
	s.mu.Lock()
	s.readerCache = make(map[model.Backend]BackendReader)
	s.writerCache = make(map[model.Backend]BackendWriter)
	s.httpSessionMu.Lock()
	cache := s.httpSessionCache
	s.httpSessionCache = nil
	s.httpSessionMu.Unlock()
	s.cliSessionMu.Lock()
	cliCaches := s.cliSessionCache
	s.cliSessionCache = make(map[cliTransportKind]*lazyCLISession)
	s.cliSessionMu.Unlock()
	s.mu.Unlock()

	var err error
	if cache != nil {
		if closable, ok := cache.retire().(io.Closer); ok {
			err = closable.Close()
		}
	}

	// Release every FASTPATH-CLI shell this Switch built for itself (one per
	// transport kind). A CLI session is a live SSH/telnet connection whose
	// socket MUST be closed -- Python's own SyncSwitch.close() forgets to do
	// this (a real socket leak, transport dossier §0/§4.3); the Go port
	// deliberately does NOT reproduce that bug. An INJECTED cliClient
	// (WithCLIClient) is never closed here -- this Switch does not own it.
	for _, c := range cliCaches {
		err = errors.Join(err, c.retire())
	}
	return err
}

// Model returns the model this Switch was created with. It is not read from the
// switch; [Switch.Identify] asks the switch. Do not modify the result.
func (s *Switch) Model() *model.SwitchModel {
	return s.model
}

// Host returns the host this Switch was created with.
func (s *Switch) Host() string {
	return s.host
}

// --- Read methods --------------------------------------------------------
//
// Every method below is a thin readVia wrapper, mirroring Python's
// SyncSwitch read methods: the ONLY per-method logic is which BackendReader
// method is invoked and how its result is captured; single-backend
// resolution/dispatch semantics live entirely in dispatch.go's readVia.
// GetMACs is the one exception with an extra guard (require_mac_table, run
// BEFORE dispatch); see getMACsNoGate below for the ungated variant
// snapshot.go's Snapshot uses instead of this method.
//
// Every method takes a trailing ...ReadOption (D-REC A.10.3): pass
// WithReadBackend(b) to run THIS ONE call over exactly b, overriding both
// this Switch's pinned default (WithBackend) and the model's own
// highest-preference backend. A zero-arg call costs nothing extra (Go's
// variadic-with-no-args is free) and resolves exactly as before this
// option existed.

// readOptions carries the per-call knobs every read method's trailing
// ...ReadOption accepts -- currently just an optional backend override.
// Mirrors CycleOption's role for CyclePoE/ClearPoEFault (switch_write.go).
type readOptions struct {
	backend *model.Backend
}

// ReadOption configures one read call.
type ReadOption func(*readOptions)

// WithReadBackend makes one read use backend b, whatever the default is. If b
// cannot serve the read, the error wraps [ErrUnsupportedCapability]; no other
// backend is tried.
//
// On the S3300 (gsm7228ps), a read over [BackendHTTP] makes the switch save its running
// configuration, because every web login does. See [Switch.LoginWarning].
func WithReadBackend(b model.Backend) ReadOption {
	return func(o *readOptions) { o.backend = &b }
}

// resolveReadOptions applies opts, in order, to a fresh readOptions,
// mirroring cycleTimeoutsFromOptions's default-then-override shape
// (switch_write.go).
func resolveReadOptions(opts []ReadOption) readOptions {
	var o readOptions
	for _, opt := range opts {
		opt(&o)
	}
	return o
}

// GetPorts returns the state of each port: enabled, link, speed, name and
// description. Every backend serves it. How much detail is filled in depends on
// the backend; see [model.PortStatus].
//
// A stack of M4300 switches is not supported. Over the web UI, SSH and telnet,
// port N of every unit is reported as N, and writes go to unit 1.
func (s *Switch) GetPorts(ctx context.Context, opts ...ReadOption) ([]model.PortStatus, error) {
	o := resolveReadOptions(opts)
	var out []model.PortStatus
	err := s.readVia(ctx, o.backend, func(r BackendReader) error {
		v, err := r.GetPorts(ctx)
		if err != nil {
			return err
		}
		out = v
		return nil
	})
	return out, err
}

// GetStats returns the traffic and error counters of each port. Every backend
// serves it, except the web UI of the GS728TPP. A counter the backend does not
// have is nil.
func (s *Switch) GetStats(ctx context.Context, opts ...ReadOption) ([]model.PortStats, error) {
	o := resolveReadOptions(opts)
	var out []model.PortStats
	err := s.readVia(ctx, o.backend, func(r BackendReader) error {
		v, err := r.GetStats(ctx)
		if err != nil {
			return err
		}
		out = v
		return nil
	})
	return out, err
}

// GetVLANs returns the VLANs configured on the switch, with their member ports.
// Every backend serves it.
func (s *Switch) GetVLANs(ctx context.Context, opts ...ReadOption) ([]model.VLANInfo, error) {
	o := resolveReadOptions(opts)
	var out []model.VLANInfo
	err := s.readVia(ctx, o.backend, func(r BackendReader) error {
		v, err := r.GetVLANs(ctx)
		if err != nil {
			return err
		}
		out = v
		return nil
	})
	return out, err
}

// GetPVIDs returns the default VLAN of each port. Every backend serves it.
func (s *Switch) GetPVIDs(ctx context.Context, opts ...ReadOption) ([]model.Pvid, error) {
	o := resolveReadOptions(opts)
	var out []model.Pvid
	err := s.readVia(ctx, o.backend, func(r BackendReader) error {
		v, err := r.GetPVIDs(ctx)
		if err != nil {
			return err
		}
		out = v
		return nil
	})
	return out, err
}

// GetLLDP returns the neighbours that announced themselves over LLDP. The Plus
// models do not support it.
func (s *Switch) GetLLDP(ctx context.Context, opts ...ReadOption) ([]model.LLDPNeighbor, error) {
	o := resolveReadOptions(opts)
	var out []model.LLDPNeighbor
	err := s.readVia(ctx, o.backend, func(r BackendReader) error {
		v, err := r.GetLLDP(ctx)
		if err != nil {
			return err
		}
		out = v
		return nil
	})
	return out, err
}

// getMACsNoGate dispatches get_macs WITHOUT the require_mac_table guard
// GetMACs applies below -- the exact code path Snapshot's macs field uses
// ("snapshot()'s macs field does NOT call require_mac_table -- it just lets
// _read exhaust naturally to the same outcome"). Exported only within this
// package; snapshot.go's Snapshot is its other caller.
func (s *Switch) getMACsNoGate(ctx context.Context, opts ...ReadOption) ([]model.MacEntry, error) {
	o := resolveReadOptions(opts)
	var out []model.MacEntry
	err := s.readVia(ctx, o.backend, func(r BackendReader) error {
		v, err := r.GetMACs(ctx)
		if err != nil {
			return err
		}
		out = v
		return nil
	})
	return out, err
}

// GetMACs returns the MAC address table. The Plus models do not support it over
// any backend, and return an error wrapping [ErrUnsupportedCapability] at once.
func (s *Switch) GetMACs(ctx context.Context, opts ...ReadOption) ([]model.MacEntry, error) {
	if !s.model.HasMACTable() {
		return nil, fmt.Errorf("model %q has no MAC/FDB table: %w", s.model.Key, model.ErrUnsupportedCapability)
	}
	return s.getMACsNoGate(ctx, opts...)
}

// GetPoE returns the Power over Ethernet state of each port that supplies
// power, with the configuration that the backend reports: the web UI of the
// managed switches has all of it, SNMP the priority and class, and the command
// line the maximum power and class. What is not reported is nil. That includes
// the configuration of a GS305EP port whose settings the switch says it could not
// read.
//
// A model without such ports returns an error wrapping
// [ErrUnsupportedCapability]. On the GS305EP only the web UI serves it, which
// is not the default backend.
func (s *Switch) GetPoE(ctx context.Context, opts ...ReadOption) ([]model.PoEStatus, error) {
	o := resolveReadOptions(opts)
	var out []model.PoEStatus
	err := s.readVia(ctx, o.backend, func(r BackendReader) error {
		v, err := r.GetPoE(ctx)
		if err != nil {
			return err
		}
		out = v
		return nil
	})
	return out, err
}

// GetPoEBudget returns the PoE power that the switch can supply and is
// supplying, for each group of ports with a power supply of its own. Every
// switch that was read has one group.
//
// It is served where a capture shows the values: over SNMP by all the managed
// models with PoE, and over the web UI and command line by the GSM7252PS and the
// S3300. The command line of the M4300-16X is read as its manual shows it. Otherwise
// the error wraps [ErrUnsupportedCapability] and says what is missing. If
// PowerUnitConfirmed is false, the unit of the powers is inferred, as on the GS728TPP,
// or not known: then both are nil, as on the M4300-16X if it prints no unit.
func (s *Switch) GetPoEBudget(ctx context.Context, opts ...ReadOption) ([]model.PoEBudget, error) {
	o := resolveReadOptions(opts)
	requested := o.backend
	if requested == nil {
		requested = s.backend
	}
	chosen, err := s.resolve(requested)
	if err != nil {
		return nil, err
	}
	// Refuse before a password is asked for.
	c, err := capabilities.ForKey(s.model.Key, chosen, "get_poe_budget")
	if err != nil {
		return nil, err
	}
	if !c.Supported() {
		return nil, s.cannotServe(chosen, requested, fmt.Errorf("%s: %w", c.Reason, model.ErrUnsupportedCapability))
	}
	var out []model.PoEBudget
	err = s.readVia(ctx, o.backend, func(r BackendReader) error {
		v, err := r.GetPoEBudget(ctx)
		if err != nil {
			return err
		}
		out = v
		return nil
	})
	return out, err
}

// GetSensors returns temperature, fan and power-supply readings. The Plus
// models do not support it, nor does the web UI of the S3300. Check each
// reading's Unit: some report only healthy or not.
func (s *Switch) GetSensors(ctx context.Context, opts ...ReadOption) ([]model.Sensor, error) {
	o := resolveReadOptions(opts)
	var out []model.Sensor
	err := s.readVia(ctx, o.backend, func(r BackendReader) error {
		v, err := r.GetSensors(ctx)
		if err != nil {
			return err
		}
		out = v
		return nil
	})
	return out, err
}

// GetUsers returns the local login accounts. The command line serves it, and so
// does the web UI of the M4300s and the GSM7252PS. SNMP is the default backend
// on those models and does not serve it, so name one that does.
func (s *Switch) GetUsers(ctx context.Context, opts ...ReadOption) ([]model.SwitchUser, error) {
	o := resolveReadOptions(opts)
	var out []model.SwitchUser
	err := s.readVia(ctx, o.backend, func(r BackendReader) error {
		v, err := r.GetUsers(ctx)
		if err != nil {
			return err
		}
		out = v
		return nil
	})
	return out, err
}

// GetServices says whether HTTP, HTTPS, telnet and SSH access to the switch are
// on, and on which ports. It is served by the same backends as
// [Switch.GetUsers].
func (s *Switch) GetServices(ctx context.Context, opts ...ReadOption) ([]model.ServiceStatus, error) {
	o := resolveReadOptions(opts)
	var out []model.ServiceStatus
	err := s.readVia(ctx, o.backend, func(r BackendReader) error {
		v, err := r.GetServices(ctx)
		if err != nil {
			return err
		}
		out = v
		return nil
	})
	return out, err
}

// GetSSHHostKeyStatus says which types of SSH host key the switch has, whether SSH is on,
// and, over the command line, whether a key is being generated. The web UI and the command
// line of the GSM7252PS, M4300-24X and M4300-16X serve it. "Keys Present" was captured in
// the web UI of the first two; on the command line it is from NETGEAR's manuals.
//
// No switch is known to show the size or fingerprint of its keys. [Switch.GetSSHHostKey]
// reads those of one key by connecting to the SSH server, which must be on.
func (s *Switch) GetSSHHostKeyStatus(ctx context.Context, opts ...ReadOption) (SSHHostKeyStatus, error) {
	o := resolveReadOptions(opts)
	var out SSHHostKeyStatus
	err := s.readVia(ctx, o.backend, func(r BackendReader) error {
		v, err := r.GetSSHHostKeyStatus(ctx)
		if err != nil {
			return err
		}
		out = v
		return nil
	})
	return out, err
}

// GetHTTPSCertificateStatus says whether the switch has a certificate for its web server,
// whether it is generating one, and whether HTTPS is on. Present and Generating are nil if
// the switch does not say, or says it in a word that is not known; the Warnings tell which.
// Only the command line serves it, on the GSM7252PS, M4300-24X and M4300-16X. The lines come
// from NETGEAR's manuals, and nobody has recorded them on a switch.
//
// [Switch.GetHTTPSCertificate] shows the certificate that the switch presents.
func (s *Switch) GetHTTPSCertificateStatus(ctx context.Context, opts ...ReadOption) (HTTPSCertificateStatus, error) {
	o := resolveReadOptions(opts)
	var out HTTPSCertificateStatus
	err := s.readVia(ctx, o.backend, func(r BackendReader) error {
		v, err := r.GetHTTPSCertificateStatus(ctx)
		if err != nil {
			return err
		}
		out = v
		return nil
	})
	if errors.Is(err, ErrUnsupportedCapability) || errors.Is(err, ErrCredential) { // as in SetService
		if why := fastpath.CheckCertificateWrites(s.model); why != nil {
			return out, why
		}
		if o.backend == nil && s.backend == nil {
			return out, fmt.Errorf("model %q: only the command line says whether there is a certificate; request backend ssh, telnet or console: %w",
				s.model.Key, ErrUnsupportedCapability)
		}
	}
	return out, err
}

// GetHostname returns the switch's host name. Every backend serves it, except the web
// UI of the GS305EP and M4300-16X.
func (s *Switch) GetHostname(ctx context.Context, opts ...ReadOption) (string, error) {
	o := resolveReadOptions(opts)
	var out string
	err := s.readVia(ctx, o.backend, func(r BackendReader) error {
		v, err := r.GetHostname(ctx)
		if err != nil {
			return err
		}
		out = v
		return nil
	})
	return out, err
}

// GetSyslog returns the remote logging configuration: whether it is on, and the
// collectors. SNMP, the web UI and the command line serve it. The GS728TPP and
// the Plus models do not support it.
func (s *Switch) GetSyslog(ctx context.Context, opts ...ReadOption) (model.SyslogConfig, error) {
	o := resolveReadOptions(opts)
	var out model.SyslogConfig
	err := s.readVia(ctx, o.backend, func(r BackendReader) error {
		v, err := r.GetSyslog(ctx)
		if err != nil {
			return err
		}
		out = v
		return nil
	})
	return out, err
}

// GetEventLog returns the log kept in the switch, newest event first: link
// changes, PoE and spanning-tree events. The switch keeps the last 256. For
// where the switch sends its log, see [Switch.GetSyslog].
//
// The switch may log commands. A password, a key or the name of an SNMP community in one is
// hidden here, but the switch's own log and its syslog servers still have it.
//
// Only SNMP serves it, and only on the GSM7252PS and the S3300, where a capture
// proves the table; other models return an error wrapping
// [ErrUnsupportedCapability]. The read takes about 5 s.
func (s *Switch) GetEventLog(ctx context.Context, opts ...ReadOption) (model.EventLog, error) {
	o := resolveReadOptions(opts)
	if err := s.requireSNMP(o.backend, eventLogOnlySNMP); err != nil {
		return model.EventLog{}, err
	}
	var out model.EventLog
	err := s.readVia(ctx, o.backend, func(r BackendReader) error {
		v, err := r.GetEventLog(ctx)
		if err != nil {
			return err
		}
		out = v
		return nil
	})
	return out, err
}

// EventLogPortName returns the name that event-log messages use for a port,
// such as "1/0/12", to pass to EventLog.ForPort. It is supported where
// [Switch.GetEventLog] is, and is much faster than [Switch.GetPorts]. A port that
// the switch does not have gives an error wrapping [ErrConfig].
func (s *Switch) EventLogPortName(ctx context.Context, port int, opts ...ReadOption) (string, error) {
	o := resolveReadOptions(opts)
	if err := s.requireSNMP(o.backend, eventLogOnlySNMP); err != nil {
		return "", err
	}
	var out string
	err := s.readVia(ctx, o.backend, func(r BackendReader) error {
		named, ok := r.(interface {
			GetPortName(ctx context.Context, port int) (string, error)
		})
		if !ok {
			return fmt.Errorf("this backend cannot name a port for the event log: %w", model.ErrUnsupportedCapability)
		}
		v, err := named.GetPortName(ctx, port)
		if err != nil {
			return err
		}
		out = v
		return nil
	})
	return out, err
}

const eventLogOnlySNMP = "this backend cannot serve the event log (it is read over SNMP only)"

// requireSNMP refuses a backend other than SNMP, with the given reason, before its
// reader or writer is built, so a backend that would first need a credential never
// asks for it.
func (s *Switch) requireSNMP(requested *model.Backend, reason string) error {
	if requested == nil {
		requested = s.backend
	}
	chosen, err := s.resolve(requested)
	if err != nil {
		return err
	}
	if chosen != model.BackendSNMP {
		return s.cannotServe(chosen, requested, fmt.Errorf("%s: %w", reason, model.ErrUnsupportedCapability))
	}
	return nil
}

// GetMgmtIP returns the switch's own address, netmask and gateway. Every
// backend serves it, except the web UI of the GS305EP.
func (s *Switch) GetMgmtIP(ctx context.Context, opts ...ReadOption) (model.MgmtIPConfig, error) {
	o := resolveReadOptions(opts)
	var out model.MgmtIPConfig
	err := s.readVia(ctx, o.backend, func(r BackendReader) error {
		v, err := r.GetMgmtIP(ctx)
		if err != nil {
			return err
		}
		out = v
		return nil
	})
	return out, err
}

// Identify asks the switch over SNMP what model it is. It ignores the model
// this Switch was created with, so it works even when that is wrong. It needs a
// read community or [WithSNMPClient]. See [DetectModel] for use before there is
// a Switch. That the switch is none of the registered models is not an error: the Key
// of the result is nil then.
func (s *Switch) Identify(ctx context.Context) (model.DetectedModel, error) {
	if err := ctx.Err(); err != nil {
		return model.DetectedModel{}, err
	}
	client, err := buildSNMPClient(s)
	if err != nil {
		return model.DetectedModel{}, err
	}
	return snmp.ReadSystemInfo(ctx, client)
}

// NSDPDevice returns everything the switch reports over NSDP in one exchange,
// including firmware version, serial number, port mirroring and loop detection,
// which no other read gives. Only the Plus models support it; others return an
// error wrapping [ErrUnsupportedCapability].
func (s *Switch) NSDPDevice(ctx context.Context) (model.NsdpDevice, error) {
	if err := ctx.Err(); err != nil {
		return model.NsdpDevice{}, err
	}
	if !s.model.HasBackend(model.BackendNSDP) {
		return model.NsdpDevice{}, fmt.Errorf("model %q has no NSDP backend: %w", s.model.Key, model.ErrUnsupportedCapability)
	}
	client, err := buildNSDPClient(s)
	if err != nil {
		return model.NsdpDevice{}, err
	}
	reader, err := nsdp.NewReader(client, s.model)
	if err != nil {
		return model.NsdpDevice{}, err
	}
	return reader.GetDevice(ctx)
}
