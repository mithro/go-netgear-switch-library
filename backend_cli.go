// backend_cli.go: the FASTPATH-CLI BackendBuilder/WriteBackendBuilder,
// registered into dispatch.go's/write_dispatch.go's registries from THIS
// file's own init() -- follows backend_http.go's/backend_nsdp.go's exact
// shape (a root-package shim per backend, since only code in THIS package can
// reach Switch's unexported fields). Ported from
// src/netgear_switch/_dispatch.py's build_sync_cli_client and sync_api.py's
// CLI branches of _reader_for/_writer_for (the normative source; that repo is
// read-only from here). Any discrepancy is a bug in this file. See the
// transport+fake dossier §4 for the facade semantics this implements.
//
// CLI is served over three transport backends -- model.BackendSSH, model.BackendTelnet
// and model.BackendConsole -- so all are registered here, each pointing at a
// builder that knows its own cliTransportKind. Session construction (the
// actual SSH/telnet dial + login + enable/disable-paging Setup, all blocking
// I/O) is DEFERRED past the BackendBuilder via lazyCLISession (mirroring
// backend_http.go's lazyHTTPSession and Python's memoized _built_cli_client):
// an op that refuses honestly without ever touching the wire must never dial
// a socket -- only an op the CLI actually ends up serving pays that cost.
//
// The reads/writes_verified gate (cliReadsSupported/cliWritesSupported below)
// is checked as the LITERAL FIRST statement in both buildCLIReader and
// buildCLIWriter -- BEFORE sw's CLI session is even looked up -- mirroring
// backend_http.go's httpReadsSupported gate ordering and Python's
// cli_reads_supported/cli_writes_supported checks in
// SyncSwitch._reader_for/_writer_for (sync_api.py:382, 442): a model whose
// CliModelSpec is not (yet) cross-verified against hardware must refuse with
// a plain UnsupportedCapabilityError, never dial an SSH/telnet session at
// all. All 4 registered CLI models (gsm7252ps, m4300-24x, m4300-16x,
// gsm7228ps) are ReadsVerified/WritesVerified=true at this pin, so this gate
// changes no real-model behavior -- it only closes a latent gap where an
// unverified CLI model would otherwise have been dialled.

package netgearswitch

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"sync"

	"github.com/mithro/go-netgear-switch-library/fastpath"
	"github.com/mithro/go-netgear-switch-library/internal/cli"
	"github.com/mithro/go-netgear-switch-library/model"
	"github.com/mithro/go-netgear-switch-library/snmp"
)

func init() {
	registerBackend(model.BackendSSH, buildCLIReaderSSH)
	registerBackend(model.BackendTelnet, buildCLIReaderTelnet)
	registerBackend(model.BackendConsole, func(sw *Switch) (BackendReader, error) { return buildCLIReader(sw, cliTransportConsole) })
	registerWriteBackend(model.BackendSSH, buildCLIWriterSSH)
	registerWriteBackend(model.BackendTelnet, buildCLIWriterTelnet)
	registerWriteBackend(model.BackendConsole, func(sw *Switch) (BackendWriter, error) { return buildCLIWriter(sw, cliTransportConsole) })
}

// cliTransportKind selects which byte transport a CLI session dials. A Switch
// caches at most one built session per kind (see Switch.cliSessionCache) so
// an SSH read and a telnet write on the same Switch never share the wrong
// shell.
type cliTransportKind int

const (
	cliTransportSSH cliTransportKind = iota
	cliTransportTelnet
	cliTransportConsole
)

var cliTransports = map[model.Backend]cliTransportKind{
	model.BackendSSH: cliTransportSSH, model.BackendTelnet: cliTransportTelnet, model.BackendConsole: cliTransportConsole,
}

func (k cliTransportKind) String() string { return string(k.backend()) }

// backend is the model.Backend that names this transport.
func (k cliTransportKind) backend() model.Backend {
	switch k {
	case cliTransportTelnet:
		return model.BackendTelnet
	case cliTransportConsole:
		return model.BackendConsole
	}
	return model.BackendSSH
}

func buildCLIReaderSSH(sw *Switch) (BackendReader, error) {
	return buildCLIReader(sw, cliTransportSSH)
}

func buildCLIReaderTelnet(sw *Switch) (BackendReader, error) {
	return buildCLIReader(sw, cliTransportTelnet)
}

func buildCLIWriterSSH(sw *Switch) (BackendWriter, error) {
	return buildCLIWriter(sw, cliTransportSSH)
}

func buildCLIWriterTelnet(sw *Switch) (BackendWriter, error) {
	return buildCLIWriter(sw, cliTransportTelnet)
}

// cliReadsSupported mirrors Python's cli_reads_supported (_dispatch.py:202-
// 217) and this package's HTTP sibling httpReadsSupported (backend_http.go):
// false if m has no CLI backend at all, or its CliModelSpec is missing/its
// ReadsVerified flag is false. Deliberately duplicated rather than shared
// with capabilities/support_cli.go's identically-behaved unexported helper
// of the same name -- that package's oracle and this package's live dispatch
// gate are independently maintained on purpose (see httpSupport's own doc
// comment in capabilities/support_http.go for the same duplication on the
// HTTP side); fastpath.CLISpec is the single source of truth both call.
func cliReadsSupported(m *model.SwitchModel) bool {
	spec, err := fastpath.CLISpec(m)
	if err != nil {
		return false
	}
	return spec.ReadsVerified
}

// cliWritesSupported additionally requires ReadsVerified AND WritesVerified
// -- a CLI write cannot be honestly verified by reading back through an
// unverified reader (every fastpath.Writer write verifies itself via its own
// internal Reader on the SAME session -- fastpath/writer.go's NewWriter).
// Mirrors Python's cli_writes_supported (_dispatch.py:220-234).
func cliWritesSupported(m *model.SwitchModel) bool {
	spec, err := fastpath.CLISpec(m)
	if err != nil {
		return false
	}
	return spec.ReadsVerified && spec.WritesVerified
}

// buildCLIReader is the BackendBuilder body for both CLI transports: the
// cliReadsSupported gate runs FIRST -- before sw's CLI session is even
// looked up -- mirroring buildHTTPReader's httpReadsSupported gate
// (backend_http.go) and Python's cli_reads_supported check in
// SyncSwitch._reader_for (sync_api.py:382). Unlike webui.NewReader,
// fastpath.NewReader does NOT re-check ReadsVerified itself (see that
// function's own doc comment, fastpath/reader.go) -- this gate is the ONLY
// place the Go read side enforces it. Past the gate: takes sw's shared
// (lazily-built) CLI session for kind, then wraps it in a *fastpath.Reader
// via fastpath.NewReader -- which still separately returns an error wrapping
// model.ErrUnsupportedCapability if sw.model has no CLI command spec at all
// (fastpath.CLISpec), a DIFFERENT failure mode than the verified gate above
// (no spec vs. an unverified spec). *fastpath.Reader already satisfies
// BackendReader verbatim (its Get* method set/signatures match the merged
// SNMP/HTTP readers), so no adapter shim is needed on the read side.
func buildCLIReader(sw *Switch, kind cliTransportKind) (BackendReader, error) {
	if !cliReadsSupported(sw.model) {
		return nil, fmt.Errorf("model %q CLI reads are UNVERIFIED-pending cross-verify: %w", sw.model.Key, model.ErrUnsupportedCapability)
	}
	session, err := sw.cliSession(kind)
	if err != nil {
		return nil, err
	}
	return fastpath.NewReader(session, sw.model)
}

// buildCLIWriter is the WriteBackendBuilder body for both CLI transports:
// the cliWritesSupported gate runs FIRST -- before sw's CLI session is even
// looked up -- mirroring buildHTTPWriter's httpReadsSupported gate
// (backend_http.go) and Python's cli_writes_supported check in
// SyncSwitch._writer_for (sync_api.py:442). Unlike webui.NewWriter,
// fastpath.NewWriter does NOT re-check WritesVerified itself -- this gate is
// the ONLY place the Go write side enforces it. Past the gate: wraps sw's
// shared CLI session in a *fastpath.Writer (passing sw.protectedPorts
// through), then wraps THAT in cliWriterAdapter to bridge the VLAN/Vlan
// method-name casing difference between package fastpath's Writer
// (CreateVLAN/DeleteVLAN/SetVLANMembership, matching its own
// Reader.GetVLANs) and the shared BackendWriter interface (CreateVlan/
// DeleteVlan/SetVlanMembership). Every other write method (SetPVID/SetPoE/
// SetPortEnabled/SetMgmtIP/CyclePoE/ClearPoEFault) already matches
// BackendWriter's name+signature and is promoted from the embedded Writer.
func buildCLIWriter(sw *Switch, kind cliTransportKind) (BackendWriter, error) {
	if !cliWritesSupported(sw.model) {
		return nil, fmt.Errorf("model %q CLI writes are UNVERIFIED-pending a live write run: %w", sw.model.Key, model.ErrUnsupportedCapability)
	}
	session, err := sw.cliSession(kind)
	if err != nil {
		return nil, err
	}
	writer, err := fastpath.NewWriter(session, sw.model, fastpath.WithProtectedPorts(sw.protectedPorts...),
		fastpath.WithSNMPCommunityUse(sw.usesCommunity), fastpath.WithServiceUse(sw.webInUse),
		fastpath.WithPinnedCertificate(sw.certificatePinned()), fastpath.WithHostKeyCheck(sw.hostKeyNotPinned))
	if err != nil {
		return nil, err
	}
	own, _ := session.(*lazyCLISession)
	return &cliWriterAdapter{Writer: writer, session: own}, nil
}

// requireCLIPassword rejects a nil (unresolved/unconfigured) CLI login
// password with an error wrapping model.ErrCredential naming host -- a plain
// nil check like the NSDP gate (requireNSDPPassword), NOT the falsy check the
// HTTP/SNMP-community gates use: an empty string is a configured (if useless)
// CLI password here, not an unconfigured one.
func requireCLIPassword(host string, password *string) (string, error) {
	if password == nil {
		return "", fmt.Errorf("no CLI password configured for %q: %w", host, model.ErrCredential)
	}
	return *password, nil
}

// cliSession returns sw's injected fastpath.Session as-is (WithCLIClient), or
// the SAME lazily-built default lazyCLISession for kind that every later call
// with the same kind returns -- cached on sw.cliSessionCache[kind] so the
// reader and the writer for a given transport share ONE interactive shell
// (one password resolution, one login), mirroring Python's memoized
// _built_cli_client. The returned session defers its own first build (the
// SSH/telnet dial + login + Setup, all blocking I/O) until its first actual
// Run/RunSCPCopy/RunWriteMemory call -- see lazyCLISession's doc comment.
func (s *Switch) cliSession(kind cliTransportKind) (fastpath.Session, error) {
	if s.cliClient != nil {
		return s.cliClient, nil
	}
	if kind == cliTransportConsole && (s.console == nil || s.console.device == "") {
		return nil, fmt.Errorf("no serial console is given for %q, so none was used: %w", s.host, model.ErrConfig)
	}
	s.cliSessionMu.Lock()
	defer s.cliSessionMu.Unlock()
	if s.cliSessionCache == nil {
		s.cliSessionCache = make(map[cliTransportKind]*lazyCLISession)
	}
	if cached, ok := s.cliSessionCache[kind]; ok {
		return cached, nil
	}
	lazy := newLazyCLISession(func(ctx context.Context) (fastpath.Session, error) {
		return s.openCLISession(ctx, s, kind)
	})
	lazy.carrier = kind.backend()
	s.cliSessionCache[kind] = lazy
	return lazy, nil
}

// runCLI runs op, one whole read or write, once no other command-line
// operation is using this Switch. A shell has one input and one output, and a
// write leaves it in a configuration mode between its commands, so operations
// must not overlap. On another backend op just runs. Waiting ends with ctx.
//
// A session this Switch opened may have died since it was last used. A read is
// then done once more on a new one, unless its host key changed, ctx has ended or a
// limit was reached. A write is not:
// the switch may have acted on the command that failed. So a write first checks an
// old session with the command that ended its login, and that nothing more comes after
// the answer, and replaces it before sending anything.
//
// A session that gave a wrong answer ([fastpath.ErrCliWrongAnswer]) may be one
// answer behind, so it is closed and the next operation gets a new one. A read is
// repeated once if the session was older than it: what an earlier answer left behind,
// such as a neighbour's name that looks like the prompt, must not fail other reads.
//
// The queue outlasts Close, so an operation on the next session waits for one
// that Close cut short. That one never gets another session: nothing could
// close it.
func (s *Switch) runCLI(ctx context.Context, backend model.Backend, write bool, op func() error) error {
	if _, ok := cliTransports[backend]; !ok {
		return op()
	}
	select {
	case s.cliTurn <- struct{}{}:
	case <-ctx.Done():
		return ctx.Err()
	}
	defer func() { <-s.cliTurn }()
	if err := ctx.Err(); err != nil { // both were ready
		return err
	}

	session := s.ownCLISession(backend)
	if session == nil { // injected, so whether anything was sent is not known
		err := op()
		if write && err != nil && ctx.Err() != nil && !errors.Is(err, fastpath.ErrNothingChanged) && !saysWhatIsSet(err) {
			return cancelledWrite(err)
		}
		return err
	}
	if session.begin() && write {
		spec, err := fastpath.CLISpec(s.model)
		if err != nil {
			return err
		}
		// Only a session that is dead or out of step matters here. Run has dropped a dead
		// one. But if its host key changed, a new session would hide that.
		_, err = session.do(ctx, "show ", func(s fastpath.Session) (string, error) { return s.Run(ctx, spec.PagingOffCmd) })
		if err == nil {
			err = session.checkQuiet()
		}
		switch {
		case errors.Is(err, model.ErrIdentityMismatch):
			return fmt.Errorf("%w: %w", fastpath.ErrNothingChanged, err)
		case errors.Is(err, fastpath.ErrCliWrongAnswer), errors.Is(err, fastpath.ErrCliTransport):
			session.drop()
		}
	}
	run := func() error {
		session.begin()
		err := op()
		if errors.Is(err, fastpath.ErrCliWrongAnswer) {
			_ = session.Close()
		}
		return err
	}
	err := run()
	sent, replaceable, lost := session.outcome()
	// What reached its limit once would most likely do so again, half an hour later.
	replaceable = replaceable && !errors.Is(err, cli.ErrCutOff)
	if !write && replaceable && errors.Is(err, fastpath.ErrCliWrongAnswer) && ctx.Err() == nil {
		return run()
	}
	switch {
	case err == nil:
		return nil
	case write && (errors.Is(err, fastpath.ErrNothingChanged) || saysWhatIsSet(err)):
		return err
	case write && !session.wrote() && (ctx.Err() != nil || lost != nil):
		return fmt.Errorf("%w: %w", fastpath.ErrNothingChanged, err)
	case write && sent && ctx.Err() != nil:
		return cancelledWrite(err)
	case lost == nil:
		return err
	case write:
		return fmt.Errorf("the command-line session failed during this write, so the switch may have done all, part or none of it; read the setting back before trying again: %w", err)
	case replaceable && ctx.Err() == nil && !errors.Is(err, model.ErrIdentityMismatch):
		return run()
	}
	return err
}

// saysWhatIsSet reports whether the error of a write says itself what became of it: it read
// the setting back, or the switch accepted the change and only reading it back failed.
func saysWhatIsSet(err error) bool {
	var stopped *fastpath.StoppedPartWayError
	return errors.As(err, &stopped) || errors.Is(err, model.ErrNotReadBack)
}

// cancelledWrite is the error of a write that was cancelled once under way.
func cancelledWrite(err error) error {
	return fmt.Errorf("the write was cancelled, but the change may have been made; read the setting back before trying again: %w", err)
}

// ownCLISession returns the session this Switch opens itself for backend, or
// nil when it has none, for instance because one was injected.
func (s *Switch) ownCLISession(backend model.Backend) *lazyCLISession {
	s.cliSessionMu.Lock()
	defer s.cliSessionMu.Unlock()
	return s.cliSessionCache[cliTransports[backend]]
}

// dialCLI connects and logs in over backend, unless ctx ends first. trace is not for SSH.
func (s *Switch) dialCLI(ctx context.Context, backend model.Backend, password string, trace func(sent bool, data []byte)) (fastpath.Transport, error) {
	if backend == model.BackendConsole {
		config := s.consoleConfig(password)
		config.Trace = trace
		return dialTransport(ctx, config)
	}
	port, err := s.cliPort(backend)
	if err != nil {
		return nil, err
	}
	host, _ := splitHost(s.host)
	if backend == model.BackendTelnet {
		return dialTransport(ctx, fastpath.TelnetConfig{
			Host: host, Port: port, Username: s.cliUsername, Password: password, Trace: trace,
		})
	}
	config := fastpath.SSHConfig{Host: host, Port: port, Username: s.cliUsername, Password: password}
	if s.sshHostKeyList != nil {
		config.HostKeySHA256 = s.sshHostKeyList.Fingerprints()
	}
	return dialTransport(ctx, config)
}

// buildDefaultCLISession resolves sw's OWN cliPassword cell, dials the
// kind-appropriate byte transport (SSH on sw.sshPort or 22; telnet on
// sw.telnetPort or the model's CliModelSpec.TelnetPort), wraps it in a
// fastpath.ShellDriver, and runs Setup (enable + disable paging) -- returning
// a ready fastpath.Session. Mirrors Python's build_sync_cli_client up through
// the transport's connect()+ShellDriver Setup. Called ONLY from
// lazyCLISession's deferred build closure (never eagerly from a
// BackendBuilder), so its blocking dial/login/Setup I/O never fires for an op
// the CLI does not actually serve. On any post-dial failure the transport is
// closed so a half-open socket never leaks.
func buildDefaultCLISession(ctx context.Context, sw *Switch, kind cliTransportKind) (fastpath.Session, error) {
	spec, err := fastpath.CLISpec(sw.model)
	if err != nil {
		return nil, err
	}
	password, err := sw.cliPassword.resolve()
	if err != nil {
		return nil, err
	}
	required, err := requireCLIPassword(sw.host, password)
	if err != nil {
		return nil, err
	}

	transport, err := sw.dialCLI(ctx, kind.backend(), required, nil)
	if err != nil {
		return nil, err
	}

	driver := fastpath.NewShellDriver(transport, fastpath.ShellDriverConfig{
		EnableCmd:      spec.EnableCmd,
		PagingOffCmd:   spec.PagingOffCmd,
		EnablePassword: required,
	})
	if err := driver.Setup(ctx); err != nil {
		closed := transport.Close()
		if kind == cliTransportConsole { // it may still be logged in
			err = errors.Join(err, closed)
		}
		return nil, err
	}
	return driver, nil
}

func (s *Switch) consoleConfig(password string) fastpath.SerialConfig {
	return fastpath.SerialConfig{
		Device: s.console.device, Baud: s.console.baud, UseOpenSession: s.useOpenConsole,
		Username: s.cliUsername, Password: password,
	}
}

// dialTransport connects with config, a [fastpath.SSHConfig], [fastpath.TelnetConfig] or
// [fastpath.SerialConfig].
// It ends with ctx, unlike the constructors for users.
func dialTransport(ctx context.Context, config any) (fastpath.Transport, error) {
	transport, err := cli.Dial(ctx, config)
	if err != nil {
		return nil, err
	}
	return transport.(fastpath.Transport), nil
}

// cliWriterAdapter wraps *fastpath.Writer to satisfy BackendWriter: it adds
// the three VLAN-op methods whose BackendWriter spelling differs from
// fastpath's own (Create/Delete/SetVlanMembership vs Create/Delete/
// SetVLANMembership), delegating each to the embedded Writer. All six other
// BackendWriter methods (SetPVID/SetPoE/SetPortEnabled/SetMgmtIP/CyclePoE/
// ClearPoEFault) already match name+signature -- CyclePoE/ClearPoEFault
// because fastpath.PoeCycleTimeouts is a type alias for snmp.PoeCycleTimeouts
// (fastpath/writer.go) -- and are promoted verbatim from the embedded Writer.
type cliWriterAdapter struct {
	*fastpath.Writer
	session *lazyCLISession // nil for one that was injected
}

var _ BackendWriter = (*cliWriterAdapter)(nil)

// CreateVlan delegates to the embedded Writer's CreateVLAN (name-casing
// bridge only).
func (a *cliWriterAdapter) CreateVlan(ctx context.Context, vlanID int, name string) error {
	return a.CreateVLAN(ctx, vlanID, name)
}

// DeleteVlan delegates to the embedded Writer's DeleteVLAN.
func (a *cliWriterAdapter) DeleteVlan(ctx context.Context, vlanID int, force bool) error {
	return a.DeleteVLAN(ctx, vlanID, force)
}

// SaveConfig delegates to the embedded Writer's SaveConfig, which has fixed waits.
func (a *cliWriterAdapter) SaveConfig(ctx context.Context, _ snmp.SaveConfigTimeouts, force bool) (model.SaveConfigResult, error) {
	result, err := a.Writer.SaveConfig(ctx, force)
	if a.session != nil && err == nil && result.Said != "" && result.AlsoSaid == "" { // the switch said that it saved
		a.session.setUnsaved(false)
	}
	return result, err
}

// SetVlanMembership delegates to the embedded Writer's SetVLANMembership.
func (a *cliWriterAdapter) SetVlanMembership(ctx context.Context, vlanID, port int, mode model.VlanMode, force bool) error {
	return a.SetVLANMembership(ctx, vlanID, port, mode, force)
}

// lazyCLISession defers fastpath.Session construction -- the SSH/telnet dial,
// login, and enable/disable-paging Setup, plus this Switch's own cliPassword
// resolution -- until the FIRST actual Run/RunSCPCopy/RunWriteMemory call,
// mirroring backend_http.go's lazyHTTPSession. A successful build is cached;
// a FAILED build is NOT cached, so the next call retries the resolver+dial
// from scratch (mirroring resolveOnce's "an error is never marked resolved").
// The build closure receives the caller's ctx so the Setup handshake honors
// it. Unlike lazyHTTPSession, Close is load-bearing: a CLI session is a live
// socket, and Switch.Close closes every built one (Python's SyncSwitch.close
// forgets to -- a real leak this port refuses to reproduce).
//
// A session that fails is closed and forgotten, but only the next operation
// (begin) gets a new one. A new shell starts outside every configuration mode,
// so the rest of the failed operation must not run on it.
type lazyCLISession struct {
	mu      sync.Mutex
	build   func(ctx context.Context) (fastpath.Session, error)
	session fastpath.Session
	retired bool // set by Switch.Close; see retire
	sent    bool // the current operation has used the session
	// changing is true once the current operation sent more than "show" commands.
	changing bool
	lost     error // why the current operation lost its session
	// unsaved is true once more than "show" commands were sent, until they were saved.
	unsaved bool
	// leftOpen is why a console may still be logged in. Later calls may work all the
	// same, so [Switch.Close] returns it.
	leftOpen error
	reused   bool // the current operation started with a session already open

	carrier model.Backend
}

// begin starts a new operation, and reports whether a session is already open.
func (l *lazyCLISession) begin() bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.sent, l.changing, l.lost = false, false, nil
	l.reused = l.session != nil
	return l.reused
}

// renew lets the current operation go on with a new session, after it lost its own.
func (l *lazyCLISession) renew() {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.lost = nil
}

// Renew is renew for package fastpath, after cause cut a change short: what follows only
// reads what is set. After a wrong answer the session may be out of step, so it is closed;
// Resync is only for after a "show" command.
func (l *lazyCLISession) Renew(cause error) {
	if errors.Is(cause, fastpath.ErrCliWrongAnswer) {
		_ = l.Close()
	}
	l.renew()
}

// outcome reports whether the current operation used the session, whether a new
// one may serve it (that session was older than the operation, and Close has not
// ended this holder), and why it lost the session, if it did.
func (l *lazyCLISession) outcome() (sent, replaceable bool, lost error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.sent, l.reused && !l.retired, l.lost
}

// do runs one command, and drops the session if the command broke it.
func (l *lazyCLISession) do(ctx context.Context, text string, command func(fastpath.Session) (string, error)) (string, error) {
	s, err := l.resolve(ctx)
	if err != nil {
		return "", err
	}
	if ctx.Err() == nil && !strings.HasPrefix(text, "show ") { // else nothing goes out
		l.mu.Lock()
		l.changing = true
		l.mu.Unlock()
	}
	out, err := command(s)
	if errors.Is(err, fastpath.ErrCliTransport) {
		l.mu.Lock()
		defer l.mu.Unlock()
		if l.retired {
			err = fmt.Errorf("%w: %w", errRetiredSession, err)
		}
		if l.session == s { // else Close took it
			l.end()
		}
		l.lost = err
	}
	return out, err
}

// end closes the session, if there is one. Call it with l.mu held.
func (l *lazyCLISession) end() {
	if l.session == nil {
		return
	}
	// Over SSH and telnet the session is gone in any case. If this one is logged out, so is
	// any before it, or this one would not have got in.
	if err := l.session.Close(); l.carrier == model.BackendConsole {
		l.leftOpen = err
	}
	l.session = nil
}

func newLazyCLISession(build func(ctx context.Context) (fastpath.Session, error)) *lazyCLISession {
	return &lazyCLISession{build: build}
}

// resolve returns the cached session, or builds one now (with ctx), caching a
// successful result only.
func (l *lazyCLISession) resolve(ctx context.Context) (fastpath.Session, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.lost != nil {
		return nil, fmt.Errorf("%w: the command-line session has failed: %w", fastpath.ErrNotSent, l.lost)
	}
	if l.retired {
		err := fmt.Errorf("%w: %w", errRetiredSession, fastpath.ErrNotSent)
		if l.sent { // Close came between two commands of one operation
			l.lost = err
		}
		return nil, err
	}
	if l.session != nil {
		l.sent = true
		return l.session, nil
	}
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("%w: %w", fastpath.ErrNotSent, err)
	}
	s, err := l.build(ctx)
	if err != nil {
		return nil, err
	}
	l.session, l.sent = s, true
	return s, nil
}

// ConnectedTo is [fastpath.ConnectedTo] for the session, if there is one.
func (l *lazyCLISession) ConnectedTo() (local, remote netip.Addr) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return fastpath.ConnectedTo(l.session)
}

// checkQuiet is [fastpath.ShellDriver.CheckQuiet], for a session that has it.
func (l *lazyCLISession) checkQuiet() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if driver, ok := l.session.(interface{ CheckQuiet() error }); ok {
		return driver.CheckQuiet()
	}
	return nil
}

// Resync is [fastpath.ShellDriver.Resync], for a session that has it.
func (l *lazyCLISession) Resync(ctx context.Context) (late string, err error) {
	return l.do(ctx, "show ", func(s fastpath.Session) (string, error) {
		if driver, ok := s.(interface {
			Resync(ctx context.Context) (string, error)
		}); ok {
			return driver.Resync(ctx)
		}
		return "", nil
	})
}

// drop closes the session. The next command opens another.
func (l *lazyCLISession) drop() {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.end()
}

// wrote reports whether the current operation sent a command other than "show".
func (l *lazyCLISession) wrote() bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.changing
}

// unsavedChanges reports whether commands were sent that may have changed something, and
// the switch did not say since that it saved them.
func (l *lazyCLISession) unsavedChanges() bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.unsaved
}

// retire closes the session, if one was built, for [Switch.Close], and refuses to build one
// later. A call that overlaps Close would otherwise open a session that nothing can close.
// The error says that a console may still be logged in, from this session or an earlier one.
func (l *lazyCLISession) retire() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.retired = true
	l.end()
	return l.leftOpen
}

var _ fastpath.Session = (*lazyCLISession)(nil)

// Run builds (on first use) then delegates.
func (l *lazyCLISession) Run(ctx context.Context, command string) (string, error) {
	return l.do(ctx, command, func(s fastpath.Session) (string, error) {
		if !strings.HasPrefix(command, "show ") {
			l.setUnsaved(true)
		}
		return s.Run(ctx, command)
	})
}

func (l *lazyCLISession) setUnsaved(yes bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.unsaved = yes
}

// RunSCPCopy builds (on first use) then delegates.
func (l *lazyCLISession) RunSCPCopy(ctx context.Context, command, scpPassword string) (string, error) {
	return l.do(ctx, command, func(s fastpath.Session) (string, error) { return s.RunSCPCopy(ctx, command, scpPassword) })
}

// RunWriteMemory builds (on first use) then delegates.
func (l *lazyCLISession) RunWriteMemory(ctx context.Context, command string, prestuff bool) (string, error) {
	return l.do(ctx, command, func(s fastpath.Session) (string, error) { return s.RunWriteMemory(ctx, command, prestuff) })
}

// RunReload builds (on first use) then delegates. The session has ended
// afterwards, so it is closed whatever came of it.
func (l *lazyCLISession) RunReload(ctx context.Context, command string) error {
	_, err := l.do(ctx, command, func(s fastpath.Session) (string, error) { return "", s.RunReload(ctx, command) })
	l.drop()
	return err
}

// CarriedBy says what the session runs over; see [fastpath.CarriedBy].
func (l *lazyCLISession) CarriedBy() model.Backend { return l.carrier }

// Close closes the built session if one exists (idempotent). Never builds.
func (l *lazyCLISession) Close() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.end()
	return l.leftOpen
}

// defaultCLITransportKind picks the CLI transport UploadCertificateSCP dials
// for m, mirroring Python's build_sync_cli_client transport branch exactly
// (_dispatch.py:257-265): telnet ONLY when m declares TELNET but not SSH
// (today, only gsm7228ps -- the S3300/FASTPATH-Lite line, whose CLI has no
// SSH listener at all); SSH otherwise. Every model with a real copy-scp
// SSL-certificate profile (fastpath.ScpProfile) declares BOTH transports
// today, so this only decides gsm7228ps's session build -- which
// fastpath.ScpProfile refuses anyway, since gsm7228ps has no SCP cert
// profile (its cert upload is the separate HTTP-multipart mechanism,
// Switch.UploadCertificate).
func defaultCLITransportKind(m *model.SwitchModel) cliTransportKind {
	if m.HasBackend(model.BackendTelnet) && !m.HasBackend(model.BackendSSH) {
		return cliTransportTelnet
	}
	return cliTransportSSH
}

// UploadCertificateSCP makes the switch fetch its HTTPS certificate from an SCP
// server, over the FASTPATH command line. It works on the M4300-24X, M4300-16X
// and GSM7252PS. Other models return an error wrapping
// [ErrUnsupportedCapability]; for the S3300 and GS728TPP see
// [Switch.UploadCertificate].
//
// It goes over SSH, or over the console with [WithBackend] and [BackendConsole].
//
// The files must already be on the server, in from.RemoteDir: BASE-server.pem, and
// BASE-root.pem as well with from.Chain. BASE is the host this Switch was created
// with, with every "." replaced by "-".
//
// Without force it always refuses, with an error wrapping [ErrProtectedPort]. With
// it, it turns the switch's HTTPS service off, copies the files, turns HTTPS on
// again and saves the running configuration, including any other unsaved
// change. HTTPS is then on, and saved as on, even if it was off before.
//
// If a copy fails, HTTPS is put back as it was, over a new connection if need be. If that
// fails too, the error is a [*fastpath.HTTPSOffError], and someone may have to run "ip
// http secure-server" on the switch.
//
// If ctx ends during a copy, the copy may go on for up to 2 minutes, as HTTPS can be
// turned on safely only after it. If it needs longer, or prints nothing for 20 seconds,
// HTTPS is turned on over a new connection, perhaps while the switch still
// copies. Nobody has tried what a switch does then. Turning HTTPS on takes up to 50
// seconds for each of two attempts.
//
// Afterwards it looks at what the switch presents for up to 15 s, also if the connection
// broke off on the way and from.CertPEM is given. An error wrapping
// [ErrCertificateNotInUse] means that all of the above was done but the switch does not
// present the new certificate, and one wrapping [ErrCouldNotRead] that nothing more is
// known. If only saving the configuration failed, or whether it worked is not known, the
// error is a [*fastpath.OnlySaveFailedError]. It says whether the new certificate is in
// use, and that there is no need to upload it again. Give from.CertPEM, or the library
// cannot tell the new certificate from any other.
//
// With [WithHTTPSCertificate] the new certificate must be in that list already. If it is
// not, or from.CertPEM is empty, the error wraps [ErrConfig] and nothing is sent, with
// force too.
//
// It was tested against recorded output and the simulated switch, not against a
// real one.
func (s *Switch) UploadCertificateSCP(ctx context.Context, from SCPCertificate, force bool) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if _, err := fastpath.ScpProfile(s.model); err != nil {
		return err
	}
	want, err := from.check()
	if err != nil {
		return err
	}
	if err := s.checkNewCertificate(want); err != nil {
		return err
	}
	if !force {
		return errNeedsForce("this one also turns HTTPS off for the copy and saves the whole running configuration")
	}
	kind := defaultCLITransportKind(s.model)
	if s.backend != nil && *s.backend == model.BackendConsole {
		if strings.ContainsAny(s.host, "/\\") {
			return fmt.Errorf("the names of the files start with the host of the switch, so give that and not only its console: %w", model.ErrConfig)
		}
		kind = cliTransportConsole
	} else if _, err := s.cliPort(kind.backend()); err != nil && s.cliClient == nil {
		return err
	}
	session, err := s.cliSession(kind)
	if err != nil {
		return err
	}
	var before *model.PresentedCertificate
	if want == nil {
		if got, err := s.presentedCertificate(ctx); err == nil {
			before = &got
		}
	}
	name, _ := splitHost(s.host)
	base := strings.ReplaceAll(name, ".", "-")
	err = s.runCLI(ctx, kind.backend(), true, func() error {
		err := fastpath.DeployCertificateSCP(ctx, session, s.model, from.Source, from.Password, from.RemoteDir, base, from.Chain)
		var off *fastpath.HTTPSOffError
		if !errors.As(err, &off) {
			return err
		}
		// The session may be what failed, and renew lets a new one replace it.
		// Turning HTTPS on twice does no harm.
		if own := s.ownCLISession(kind.backend()); own != nil {
			if errors.Is(err, fastpath.ErrCliWrongAnswer) {
				_ = own.Close()
			}
			own.renew()
		}
		// Not an ErrNotSent, although the session may have refused the last commands: the
		// one that turns HTTPS off was sent.
		cause := cli.Without(fmt.Errorf("%w (the first attempt to turn HTTPS on failed: %w)", off.Cause, off.Restore), fastpath.ErrNotSent)
		if err := fastpath.EnableHTTPS(ctx, session, s.model); err != nil {
			return &fastpath.HTTPSOffError{Cause: cause, Restore: err}
		}
		return fmt.Errorf("%w; HTTPS was turned on at the second attempt", cause)
	})
	var onlySave *fastpath.OnlySaveFailedError
	if errors.As(err, &onlySave) {
		return s.lookAfterCopy(ctx, err, want, before)
	}
	if own := s.ownCLISession(kind.backend()); err != nil && want != nil && errors.Is(err, fastpath.ErrCliTransport) && own != nil && own.wrote() {
		return s.lookAfterUnknown(ctx, err, want) // the connection broke off after something was sent
	}
	if err != nil {
		return err
	}
	return s.confirmCertificate(ctx, "the certificate was copied and the configuration saved", want, before)
}
