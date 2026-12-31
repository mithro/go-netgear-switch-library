package netgearswitch

// backend_cli_session_test.go: where the CLI login comes from, and what the
// shared CLI session does when it dies or is used from several goroutines.

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mithro/go-netgear-switch-library/fastpath"
	"github.com/mithro/go-netgear-switch-library/internal/cli"
	"github.com/mithro/go-netgear-switch-library/model"
	"github.com/mithro/go-netgear-switch-library/virtual"
)

// startEnablePasswordTelnet serves telnet logins whose "enable" asks for a
// password, and reports each password it was given: login, then enable.
func startEnablePasswordTelnet(t *testing.T) (port int, passwords <-chan string) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	got := make(chan string, 2)
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer func() { _ = conn.Close() }()
		r := bufio.NewReader(conn)
		ask := func(prompt string) string {
			_, _ = io.WriteString(conn, prompt)
			line, _ := r.ReadString('\n')
			return strings.TrimRight(line, "\r\n")
		}
		ask("User:")
		got <- ask("Password:")
		ask("\r\n(SW) >")
		got <- ask("Password:")
		ask("\r\n(SW) #")
		ask("\r\n(SW) #")
	}()
	return ln.Addr().(*net.TCPAddr).Port, got
}

func TestCLIPassword_DefaultsToHTTPPasswordForLoginAndEnable(t *testing.T) {
	m, err := model.GetModel("gsm7228ps")
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("NGSW_TEST_CLI_PASSWORD", "web-secret")
	spec := "${NGSW_TEST_CLI_PASSWORD}"
	for name, build := range map[string]func(...SwitchOption) (*Switch, error){
		"New": func(opts ...SwitchOption) (*Switch, error) {
			return New(m, "127.0.0.1", append(opts, WithHTTPPassword("web-secret"))...)
		},
		"FromConfig": func(opts ...SwitchOption) (*Switch, error) {
			return FromConfig(SwitchConfig{Model: m, Host: "127.0.0.1", HTTPPasswordSpec: &spec}, opts...)
		},
	} {
		t.Run(name, func(t *testing.T) {
			port, passwords := startEnablePasswordTelnet(t)
			sw, err := build(WithTelnetPort(port))
			if err != nil {
				t.Fatal(err)
			}
			session, err := buildDefaultCLISession(context.Background(), sw, cliTransportTelnet)
			if err != nil {
				t.Fatalf("buildDefaultCLISession: %v", err)
			}
			defer func() { _ = session.Close() }()
			for _, step := range []string{"login", "enable"} {
				if got := <-passwords; got != "web-secret" {
					t.Errorf("%s password = %q, want the HTTP password", step, got)
				}
			}
		})
	}
}

func TestCLIPassword_ExplicitOptionWinsAndNoneIsACredentialError(t *testing.T) {
	sw := newCLISwitch(t, "gsm7252ps", WithCLIPassword("cli"), WithHTTPPassword("web"))
	if got, err := sw.cliPassword.resolve(); err != nil || got == nil || *got != "cli" {
		t.Errorf("CLI password with both set = %v, %v; want the CLI one", got, err)
	}
	_, err := newCLISwitch(t, "gsm7252ps", WithBackend(model.BackendSSH)).GetPorts(context.Background())
	if !errors.Is(err, model.ErrCredential) {
		t.Errorf("GetPorts with no password: %v, want ErrCredential", err)
	}
}

// modeTrackingSession fails the test if two operations overlap, which it sees
// as a command arriving in the wrong mode or while another is running.
type modeTrackingSession struct {
	*virtual.CliFace
	t    *testing.T
	busy atomic.Int32
}

func (m *modeTrackingSession) Run(ctx context.Context, command string) (string, error) {
	if m.busy.Add(1) != 1 {
		m.t.Errorf("%q sent while another command was running", command)
	}
	defer m.busy.Add(-1)
	if strings.HasPrefix(command, "show ") && m.Mode() != "exec" {
		m.t.Errorf("%q sent in %s mode, inside another operation", command, m.Mode())
	}
	runtime.Gosched()
	return m.CliFace.Run(ctx, command)
}

func TestCLIOperations_AreQueued(t *testing.T) {
	vsw, err := virtual.NewVirtualSwitch("gsm7252ps")
	if err != nil {
		t.Fatal(err)
	}
	face, err := vsw.CliSession()
	if err != nil {
		t.Fatal(err)
	}
	sw := newCLISwitch(t, "gsm7252ps", WithBackend(model.BackendSSH),
		WithCLIClient(&modeTrackingSession{CliFace: face.(*virtual.CliFace), t: t}))
	ctx := context.Background()
	var wg sync.WaitGroup
	for i := range 4 {
		wg.Add(2)
		go func() {
			defer wg.Done()
			if err := sw.CreateVlan(ctx, 3000+i, fmt.Sprintf("queue%d", i), Write{}); err != nil {
				t.Errorf("CreateVlan: %v", err)
			}
		}()
		go func() {
			defer wg.Done()
			if ports, err := sw.GetPorts(ctx); err != nil || len(ports) == 0 {
				t.Errorf("GetPorts = %d ports, %v", len(ports), err)
			}
		}()
	}
	wg.Wait()
}

func TestCLIOperations_WaitingEndsWithTheContext(t *testing.T) {
	sw := newCLISwitch(t, "gsm7252ps", WithBackend(model.BackendSSH), WithCLIClient(&recordingCLISession{}))
	sw.cliTurn <- struct{}{} // another operation is running
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Millisecond)
	defer cancel()
	if _, err := sw.GetPorts(ctx); !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("GetPorts while waiting = %v, want DeadlineExceeded", err)
	}
}

// mortalSession is a virtual switch's shell that dies, as a dropped
// connection does, when it is sent dieOn.
type mortalSession struct {
	fastpath.Session
	dieOn     string
	dieOnCopy bool
	dead      bool
	closed    bool
	sent      []string
	during    func(command string) // called while a command runs
	revives   bool                 // only the command dieOn fails
	reloadErr error
	why       error // beside ErrCliTransport, when it dies
}

func (m *mortalSession) RunReload(_ context.Context, command string) error {
	m.sent = append(m.sent, command)
	return m.reloadErr
}

func (m *mortalSession) RunSCPCopy(ctx context.Context, command, password string) (string, error) {
	if m.during != nil {
		m.during(command)
	}
	if m.dieOnCopy {
		m.dead = true
		return "", fmt.Errorf("%w: gone", fastpath.ErrCliTransport)
	}
	return m.Session.RunSCPCopy(ctx, command, password)
}

func (m *mortalSession) Run(ctx context.Context, command string) (string, error) {
	m.sent = append(m.sent, command)
	if m.during != nil {
		m.during(command)
	}
	if m.dead || command == m.dieOn {
		m.dead = !m.revives
		if m.why != nil {
			return "", fmt.Errorf("%w: %w", fastpath.ErrCliTransport, m.why)
		}
		return "", fmt.Errorf("%w: gone", fastpath.ErrCliTransport)
	}
	return m.Session.Run(ctx, command)
}

func (m *mortalSession) RunWriteMemory(ctx context.Context, command string, prestuff bool) (string, error) {
	m.sent = append(m.sent, command)
	if m.during != nil {
		m.during(command)
	}
	if m.dead {
		return "", fmt.Errorf("%w: gone", fastpath.ErrCliTransport)
	}
	return m.Session.RunWriteMemory(ctx, command, prestuff)
}

func (m *mortalSession) Close() error {
	m.closed = true
	return nil
}

// switchWithMortalSessions returns a Switch and the list of sessions it opens.
func switchWithMortalSessions(t *testing.T) (*Switch, *[]*mortalSession) {
	t.Helper()
	vsw, err := virtual.NewVirtualSwitch("gsm7252ps")
	if err != nil {
		t.Fatal(err)
	}
	sw := newCLISwitch(t, "gsm7252ps", WithBackend(model.BackendSSH))
	opened := &[]*mortalSession{}
	sw.openCLISession = func(context.Context, *Switch, cliTransportKind) (fastpath.Session, error) {
		face, err := vsw.CliSession()
		if err != nil {
			return nil, err
		}
		*opened = append(*opened, &mortalSession{Session: face})
		return (*opened)[len(*opened)-1], nil
	}
	return sw, opened
}

func TestDeadCLISession_IsReplacedForReads(t *testing.T) {
	sw, opened := switchWithMortalSessions(t)
	ctx := context.Background()
	for i := range 2 {
		if i == 1 {
			(*opened)[0].dead = true
		}
		if ports, err := sw.GetPorts(ctx); err != nil || len(ports) == 0 {
			t.Fatalf("GetPorts %d = %d ports, %v", i, len(ports), err)
		}
	}
	if len(*opened) != 2 || !(*opened)[0].closed {
		t.Errorf("%d sessions opened, first closed = %v; want 2 and the dead one closed", len(*opened), (*opened)[0].closed)
	}

	// A new session that dies too is a real fault, so it is reported.
	(*opened)[1].dead = true
	open := sw.openCLISession
	sw.openCLISession = func(ctx context.Context, sw *Switch, kind cliTransportKind) (fastpath.Session, error) {
		s, err := open(ctx, sw, kind)
		s.(*mortalSession).dead = true
		return s, err
	}
	if _, err := sw.GetPorts(ctx); !errors.Is(err, fastpath.ErrCliTransport) {
		t.Errorf("GetPorts on a switch that always hangs up = %v, want ErrCliTransport", err)
	}
	if len(*opened) != 3 {
		t.Errorf("%d sessions opened, want 3: a read is repeated only once", len(*opened))
	}
}

func TestDeadCLISession_WriteIsNeverRepeated(t *testing.T) {
	sw, opened := switchWithMortalSessions(t)
	ctx := context.Background()
	if _, err := sw.GetPorts(ctx); err != nil {
		t.Fatal(err)
	}
	const create = "vlan 3001"
	(*opened)[0].dieOn = create
	err := sw.CreateVlan(ctx, 3001, "once", Write{})
	if !errors.Is(err, fastpath.ErrCliTransport) || !strings.Contains(err.Error(), "read the setting back") {
		t.Errorf("CreateVlan on a dying session = %v; want it to say the outcome is unknown", err)
	}
	if last := (*opened)[0].sent[len((*opened)[0].sent)-1]; len(*opened) != 1 || last != create {
		t.Errorf("after the failure: %d sessions, last command %q; want nothing more sent", len(*opened), last)
	}
	if _, err := sw.GetPorts(ctx); err != nil {
		t.Errorf("the next read = %v, want a new session to serve it", err)
	}
}

func TestDeadCLISession_IsReplacedBeforeAWrite(t *testing.T) {
	sw, opened := switchWithMortalSessions(t)
	ctx := context.Background()
	if _, err := sw.GetPorts(ctx); err != nil {
		t.Fatal(err)
	}
	(*opened)[0].dead = true
	if err := sw.CreateVlan(ctx, 3001, "idle", Write{}); err != nil {
		t.Errorf("CreateVlan after an idle session died = %v", err)
	}
	if len(*opened) != 2 {
		t.Errorf("%d sessions opened, want 2", len(*opened))
	}
}

func TestSwitchClose_CLISessionIsReopenedOnNextUseAndClosedAgain(t *testing.T) {
	sw, opened := switchWithMortalSessions(t)
	for range 2 {
		if _, err := sw.GetPorts(context.Background()); err != nil {
			t.Fatal(err)
		}
		if err := sw.Close(); err != nil {
			t.Fatal(err)
		}
	}
	if len(*opened) != 2 || !(*opened)[0].closed || !(*opened)[1].closed {
		t.Errorf("%d sessions opened, want 2, each closed", len(*opened))
	}
}

// TestUploadCertificateSCP_TurnsHTTPSBackOnInANewSession: the session dies
// during the copy, so HTTPS can only be restored on another one.
func TestUploadCertificateSCP_TurnsHTTPSBackOnInANewSession(t *testing.T) {
	sw, opened := switchWithMortalSessions(t)
	open := sw.openCLISession
	sw.openCLISession = func(ctx context.Context, sw *Switch, kind cliTransportKind) (fastpath.Session, error) {
		s, err := open(ctx, sw, kind)
		if len(*opened) == 1 {
			(*opened)[0].dieOnCopy = true
		}
		return s, err
	}
	err := sw.UploadCertificateSCP(context.Background(), stagedCertificate(false), true)
	if !errors.Is(err, fastpath.ErrCliTransport) || !strings.Contains(err.Error(), "turned on at the second attempt") {
		t.Errorf("UploadCertificateSCP = %v, want the lost session and that HTTPS is back on", err)
	}
	services, err := sw.GetServices(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range services {
		if s.Name == "https" && !s.Enabled {
			t.Error("HTTPS was left off")
		}
	}
}

// The caller cancels during a copy that then fails with the session. Only a new
// session, opened in spite of the cancelled context, can turn HTTPS back on.
func TestUploadCertificateSCP_CancelledAndSessionLost(t *testing.T) {
	sw, opened := switchWithMortalSessions(t)
	if _, err := sw.GetPorts(context.Background()); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	(*opened)[0].dieOnCopy = true
	(*opened)[0].during = func(command string) {
		if strings.HasPrefix(command, "copy ") {
			cancel()
		}
	}
	open := sw.openCLISession
	sw.openCLISession = func(ctx context.Context, sw *Switch, kind cliTransportKind) (fastpath.Session, error) {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		return open(ctx, sw, kind)
	}
	err := sw.UploadCertificateSCP(ctx, stagedCertificate(false), true)
	if err == nil || !strings.Contains(err.Error(), "turned on at the second attempt") || !strings.Contains(err.Error(), "no certificate file was reported copied") {
		t.Errorf("UploadCertificateSCP = %v, want that HTTPS is back on and nothing was copied", err)
	}
	services, err := sw.GetServices(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range services {
		if s.Name == "https" && !s.Enabled {
			t.Error("HTTPS was left off")
		}
	}
}

func TestCancelledCLIWriteSaysTheChangeMayHaveBeenMade(t *testing.T) {
	const doubt = "the change may have been made"
	for _, injected := range []bool{false, true} {
		ctx, cancel := context.WithCancel(context.Background())
		during := func(command string) {
			if strings.HasPrefix(command, "vlan name") {
				cancel()
			}
		}
		sw, opened := switchWithMortalSessions(t)
		if injected {
			s, err := sw.openCLISession(ctx, sw, cliTransportSSH)
			if err != nil {
				t.Fatal(err)
			}
			sw = newCLISwitch(t, "gsm7252ps", WithBackend(model.BackendSSH), WithCLIClient(s))
		} else if _, err := sw.GetPorts(ctx); err != nil {
			t.Fatal(err)
		}
		(*opened)[0].during = during
		if err := sw.CreateVlan(ctx, 3001, "cut", Write{}); !errors.Is(err, context.Canceled) || !strings.Contains(err.Error(), doubt) {
			t.Errorf("injected %v: CreateVlan = %v, want context.Canceled and %q", injected, err, doubt)
		}
		// Cancelled before it began, with the queue free: nothing is sent.
		n := len((*opened)[0].sent)
		for range 50 {
			err := sw.runCLI(ctx, model.BackendSSH, true, func() error { t.Error("a cancelled write ran"); return nil })
			if !errors.Is(err, context.Canceled) || strings.Contains(err.Error(), doubt) {
				t.Fatalf("injected %v: a write with a cancelled context = %v, want only context.Canceled", injected, err)
			}
		}
		if len((*opened)[0].sent) != n {
			t.Errorf("injected %v: a cancelled write sent %q", injected, (*opened)[0].sent[n:])
		}
		cancel()
	}
}

// An error that says that the switch accepted the change gets no doubt in front.
func TestCancelledCLIWriteThatWasAcceptedIsNotInDoubt(t *testing.T) {
	sw := newCLISwitch(t, "gsm7252ps", WithBackend(model.BackendSSH), WithCLIClient(&recordingCLISession{}))
	ctx, cancel := context.WithCancel(t.Context())
	accepted := model.NotReadBack("VLAN 5", context.Canceled)
	if err := sw.runCLI(ctx, model.BackendSSH, true, func() error { cancel(); return accepted }); !errors.Is(err, accepted) || err.Error() != accepted.Error() {
		t.Errorf("runCLI = %v, want %v", err, accepted)
	}
}

func TestCLIWriteCancelledInTheQueueIsNotInDoubt(t *testing.T) {
	sw := newCLISwitch(t, "gsm7252ps", WithBackend(model.BackendSSH), WithCLIClient(&recordingCLISession{}))
	sw.cliTurn <- struct{}{} // another operation is running
	ctx, cancel := context.WithCancel(context.Background())
	time.AfterFunc(10*time.Millisecond, cancel)
	if err := sw.CreateVlan(ctx, 3001, "x", Write{}); !errors.Is(err, context.Canceled) || strings.Contains(err.Error(), "may have been made") {
		t.Errorf("CreateVlan while waiting = %v, want only context.Canceled", err)
	}
}

// A session that Close ended before "reload" is no sign of a reboot.
func TestRebootOverlappingCloseIsNotReported(t *testing.T) {
	sw, opened := switchWithMortalSessions(t)
	session, err := sw.cliSession(cliTransportSSH)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := session.Run(context.Background(), "show version"); err != nil {
		t.Fatal(err)
	}
	s := (*opened)[0]
	s.during = func(string) {
		if err := sw.Close(); err != nil {
			t.Error(err)
		}
	}
	w, err := fastpath.NewWriter(session, sw.model)
	if err != nil {
		t.Fatal(err)
	}
	if err := w.Reboot(context.Background(), true); !errors.Is(err, errRetiredSession) || !errors.Is(err, fastpath.ErrNotSent) {
		t.Errorf("Reboot = %v, want errRetiredSession and ErrNotSent", err)
	}
	if strings.Contains(strings.Join(s.sent, ","), "reload") {
		t.Errorf("sent %q", s.sent)
	}
}

// The session of a reload is closed, whatever came of it, and the next command
// gets a new one.
func TestAReloadEndsTheSwitchsSession(t *testing.T) {
	for _, end := range []error{nil, fastpath.ErrCliCommandRejected, fastpath.ErrCliTransport} {
		sw, opened := switchWithMortalSessions(t)
		session, err := sw.cliSession(cliTransportSSH)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := session.Run(context.Background(), "show version"); err != nil {
			t.Fatal(err)
		}
		(*opened)[0].reloadErr = end
		w, err := fastpath.NewWriter(session, sw.model)
		if err != nil {
			t.Fatal(err)
		}
		if err := w.Reboot(context.Background(), true); !errors.Is(err, end) || !(*opened)[0].closed {
			t.Errorf("Reboot = %v, session closed: %v; want %v and true", err, (*opened)[0].closed, end)
		}
		session.(*lazyCLISession).begin()
		if _, err := session.Run(context.Background(), "show version"); err != nil || len(*opened) != 2 {
			t.Errorf("after %v: next command: %v on session %d, want a second one", end, err, len(*opened))
		}
	}
}

// deafSession takes "ip http secure-server" without doing it.
type deafSession struct{ fastpath.Session }

func (s deafSession) Run(ctx context.Context, command string) (string, error) {
	if command == "ip http secure-server" {
		return "", nil
	}
	return s.Session.Run(ctx, command)
}

// The first attempt to turn HTTPS on ends with the session, so its result is
// unknown. The second reads that HTTPS is off, and that is what must be reported.
func TestUploadCertificateSCP_ReportsWhatTheSecondAttemptFound(t *testing.T) {
	sw, opened := switchWithMortalSessions(t)
	open := sw.openCLISession
	sw.openCLISession = func(ctx context.Context, sw *Switch, kind cliTransportKind) (fastpath.Session, error) {
		s, err := open(ctx, sw, kind)
		if len(*opened) == 1 {
			(*opened)[0].dieOnCopy = true
			return s, err
		}
		return deafSession{s}, err
	}
	err := sw.UploadCertificateSCP(context.Background(), stagedCertificate(false), true)
	var off *fastpath.HTTPSOffError
	if !errors.As(err, &off) || !errors.Is(err, fastpath.ErrCliTransport) || !strings.Contains(err.Error(), "left OFF") {
		t.Errorf("UploadCertificateSCP = %v, want the lost session and that HTTPS is off", err)
	}
}

// A deployment that cannot even read whether HTTPS is on has changed nothing, so
// its error must not say that it may have.
func TestUploadCertificateSCP_FirstReadFails(t *testing.T) {
	for _, cancelled := range []bool{false, true} {
		sw, opened := switchWithMortalSessions(t)
		if _, err := sw.GetPorts(context.Background()); err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		(*opened)[0].dieOn = "show ip http"
		(*opened)[0].during = func(command string) {
			if cancelled && command == "show ip http" {
				cancel()
			}
		}
		err := sw.UploadCertificateSCP(ctx, stagedCertificate(false), true)
		if !errors.Is(err, fastpath.ErrCliTransport) || !strings.HasPrefix(err.Error(), "nothing was copied or changed") {
			t.Errorf("cancelled %v: UploadCertificateSCP = %v, want only that nothing was changed", cancelled, err)
		}
		if _, err := sw.GetPorts(context.Background()); err != nil {
			t.Errorf("the next read = %v, want a new session to serve it", err)
		}
	}
}

// cancelledSession is an injected session whose caller gives up as it runs.
type cancelledSession struct {
	fastpath.Session
	cancel context.CancelFunc
}

func (s cancelledSession) Run(ctx context.Context, _ string) (string, error) {
	s.cancel()
	return "", ctx.Err()
}

func TestUploadCertificateSCP_InjectedSessionCancelledAtFirstRead(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	sw := newCLISwitch(t, "m4300-16x", WithCLIClient(cancelledSession{cancel: cancel}))
	err := sw.UploadCertificateSCP(ctx, stagedCertificate(false), true)
	if !errors.Is(err, context.Canceled) || !strings.HasPrefix(err.Error(), "nothing was copied or changed") {
		t.Errorf("UploadCertificateSCP = %v, want only that nothing was changed", err)
	}
}

// lostAfterSave is a session that ends once the switch has saved.
type lostAfterSave struct{ fastpath.Session }

func (s lostAfterSave) RunWriteMemory(ctx context.Context, command string, prestuff bool) (string, error) {
	if _, err := s.Session.RunWriteMemory(ctx, command, prestuff); err != nil {
		return "", err
	}
	return "", fmt.Errorf("%w: gone", fastpath.ErrCliTransport)
}

func TestUploadCertificateSCP_SessionLostAfterTheSave(t *testing.T) {
	vsw, err := virtual.NewVirtualSwitch("m4300-16x")
	if err != nil {
		t.Fatal(err)
	}
	face, err := vsw.CliSession()
	if err != nil {
		t.Fatal(err)
	}
	sw := newCLISwitch(t, "m4300-16x", WithCLIClient(lostAfterSave{face}))
	err = sw.UploadCertificateSCP(context.Background(), stagedCertificate(false), true)
	if !vsw.State.ScpCertDeploy.Saved {
		t.Fatal("the switch has not saved, so this would test nothing")
	}
	if err == nil || strings.Contains(err.Error(), "not saved") || !strings.Contains(err.Error(), "was saved is NOT KNOWN") {
		t.Errorf("UploadCertificateSCP = %v, want that nobody knows whether it was saved", err)
	}
}

// wrongPageSession answers command as if other had been sent.
type wrongPageSession struct {
	fastpath.Session
	command, other string
}

func (s wrongPageSession) Run(ctx context.Context, command string) (string, error) {
	if command == s.command {
		command = s.other
	}
	return s.Session.Run(ctx, command)
}

// The switch shows VLAN 1 when asked for VLAN 77, which has a protected port.
func TestDeleteVlan_AnotherVLANsPageIsNotTrusted(t *testing.T) {
	const vlan, protected = 77, 3
	for _, key := range []string{"gsm7252ps", "gsm7228ps", "m4300-24x", "m4300-16x"} {
		m, err := model.GetModel(key)
		if err != nil {
			t.Fatal(err)
		}
		spec, err := fastpath.CLISpec(m)
		if err != nil {
			t.Fatal(err)
		}
		vsw, err := virtual.NewVirtualSwitch(key)
		if err != nil {
			t.Fatal(err)
		}
		vsw.State.Vlans[vlan] = &virtual.VlanSim{Name: "x", Member: map[int]bool{protected: true}, Untagged: map[int]bool{}}
		face, err := vsw.CliSession()
		if err != nil {
			t.Fatal(err)
		}
		backend := model.BackendSSH
		if !m.HasBackend(backend) {
			backend = model.BackendTelnet
		}
		sw := newCLISwitch(t, key, WithBackend(backend), WithProtectedPorts(protected),
			WithCLIClient(wrongPageSession{face, spec.VlanDetail(vlan), spec.VlanDetail(1)}))
		err = sw.DeleteVlan(context.Background(), vlan, Write{})
		if !errors.Is(err, fastpath.ErrCliCommandRejected) || !strings.Contains(err.Error(), "asked for VLAN 77, but the switch showed VLAN 1") {
			t.Errorf("%s: %v, want a refusal", key, err)
		}
		if vsw.State.Vlans[vlan] == nil {
			t.Errorf("%s: the VLAN was deleted", key)
		}
	}
}

// laggingSession gives each command from the first one matching start on the answer
// to the command before it, as a shell that is one answer behind. The echo of the
// earlier command is then part of what a command gets.
type laggingSession struct {
	fastpath.Session
	start   string
	lagging bool
	last    string
	sent    []string
	closed  bool
}

func (l *laggingSession) Run(ctx context.Context, command string) (string, error) {
	l.sent = append(l.sent, command)
	out, err := l.Session.Run(ctx, command)
	l.lagging = l.lagging || strings.HasPrefix(command, l.start)
	if l.lagging {
		out, l.last = l.last, command+"\n"+out
	}
	return out, err
}

func (l *laggingSession) Close() error {
	l.closed = true
	return nil
}

// switchWithLaggingSession returns a Switch whose first session starts to lag at start.
func switchWithLaggingSession(t *testing.T, start string) (*Switch, *[]*laggingSession) {
	t.Helper()
	vsw, err := virtual.NewVirtualSwitch("gsm7252ps")
	if err != nil {
		t.Fatal(err)
	}
	sw := newCLISwitch(t, "gsm7252ps", WithBackend(model.BackendSSH))
	opened := &[]*laggingSession{}
	sw.openCLISession = func(context.Context, *Switch, cliTransportKind) (fastpath.Session, error) {
		face, err := vsw.CliSession()
		if err != nil {
			return nil, err
		}
		if len(*opened) > 0 {
			start = "never"
		}
		*opened = append(*opened, &laggingSession{Session: face, start: start})
		return (*opened)[len(*opened)-1], nil
	}
	return sw, opened
}

func TestLaggingCLISession_IsNotUsedAgain(t *testing.T) {
	ctx := context.Background()
	sw, opened := switchWithLaggingSession(t, "show vlan")
	if _, err := sw.GetVLANs(ctx); !errors.Is(err, ErrCliWrongAnswer) {
		t.Fatalf("GetVLANs on a lagging session = %v, want ErrCliWrongAnswer", err)
	}
	if len(*opened) != 1 || !(*opened)[0].closed {
		t.Errorf("%d sessions, first closed: %v; want one, closed", len(*opened), (*opened)[0].closed)
	}
	if vlans, err := sw.GetVLANs(ctx); err != nil || len(vlans) == 0 {
		t.Errorf("the next GetVLANs = %d VLANs, %v", len(vlans), err)
	}
	if pvids, err := sw.GetPVIDs(ctx); err != nil || len(pvids) == 0 {
		t.Errorf("GetPVIDs = %d entries, %v", len(pvids), err)
	}
	if len(*opened) != 2 {
		t.Errorf("%d sessions opened, want 2", len(*opened))
	}
}

func TestLaggingCLISession_WriteIsNeverRepeated(t *testing.T) {
	ctx := context.Background()
	for name, tt := range map[string]struct {
		start string
		sent  int
	}{
		"before the write": {"show port description", 0},
		"at the read-back": {"exit", 1}, // the lag shows no output for a while
	} {
		sw, opened := switchWithLaggingSession(t, tt.start)
		err := sw.SetPortDescription(ctx, 2, "text", Write{})
		if !errors.Is(err, ErrCliWrongAnswer) || strings.Contains(err.Error(), "was sent") != (tt.sent > 0) {
			t.Errorf("%s: %v", name, err)
		}
		sent := 0
		for _, s := range *opened {
			for _, c := range s.sent {
				if strings.HasPrefix(c, "description ") {
					sent++
				}
			}
		}
		if sent != tt.sent || len(*opened) != 1 || !(*opened)[0].closed {
			t.Errorf("%s: sent %d times over %d sessions, closed: %v; want %d over one, closed", name, sent, len(*opened), (*opened)[0].closed, tt.sent)
		}
		if err := sw.SetPortDescription(ctx, 2, "again", Write{}); err != nil {
			t.Errorf("%s: the next write = %v", name, err)
		}
	}
}

// A session of the caller's cannot be replaced, and is not closed.
func TestLaggingCLISession_InjectedStays(t *testing.T) {
	vsw, err := virtual.NewVirtualSwitch("gsm7252ps")
	if err != nil {
		t.Fatal(err)
	}
	face, err := vsw.CliSession()
	if err != nil {
		t.Fatal(err)
	}
	session := &laggingSession{Session: face, start: "show"}
	sw := newCLISwitch(t, "gsm7252ps", WithBackend(model.BackendSSH), WithCLIClient(session))
	for range 2 {
		if _, err := sw.GetVLANs(context.Background()); !errors.Is(err, ErrCliWrongAnswer) {
			t.Errorf("GetVLANs = %v, want ErrCliWrongAnswer", err)
		}
	}
	if session.closed {
		t.Error("the caller's session was closed")
	}
}

// One extra prompt makes every command from start on get the answer to the one before.
// A change that the switch made must then not pass for one it refused.
func TestLaggingCLISession_AMadeChangeIsNotCalledRefused(t *testing.T) {
	ctx := context.Background()
	force := Write{Force: true}
	const readBack = "read the setting back"
	for _, tt := range []struct {
		name, start, change string
		write               func(sw *Switch) error
	}{
		{"SetPortEnabled", "interface ", "shutdown", func(sw *Switch) error { return sw.SetPortEnabled(ctx, 2, false, force) }},
		{"SetPortDescription", "interface ", "description ", func(sw *Switch) error { return sw.SetPortDescription(ctx, 2, "text", force) }},
		{"SetPVID", "interface ", "vlan pvid ", func(sw *Switch) error { return sw.SetPVID(ctx, 2, 1, force) }},
		{"SetPoE", "interface ", "no poe", func(sw *Switch) error { return sw.SetPoE(ctx, 2, false, force) }},
		{"CreateVlan", "vlan database", "vlan 78", func(sw *Switch) error { return sw.CreateVlan(ctx, 78, "new", force) }},
		{"SetHostname", "configure", "hostname ", func(sw *Switch) error { return sw.SetHostname(ctx, "after", force) }},
	} {
		sw, opened := switchWithLaggingSession(t, tt.start)
		err := tt.write(sw)
		if !errors.Is(err, ErrCliWrongAnswer) || !strings.Contains(err.Error(), readBack) {
			t.Errorf("%s: %v, want ErrCliWrongAnswer and %q", tt.name, err, readBack)
		}
		sent := 0
		for _, c := range (*opened)[0].sent {
			if strings.HasPrefix(c, tt.change) {
				sent++
			}
		}
		if sent != 1 || len(*opened) != 1 || !(*opened)[0].closed {
			t.Errorf("%s: %q sent %d times over %d sessions, closed: %v", tt.name, tt.change, sent, len(*opened), (*opened)[0].closed)
		}
	}
}

// The new session that repeats a read is not trusted more than the first.
func TestLaggingCLISession_AlsoWhenItRepeatsARead(t *testing.T) {
	ctx := context.Background()
	sw, opened := switchWithMortalSessions(t)
	if _, err := sw.GetPorts(ctx); err != nil {
		t.Fatal(err)
	}
	(*opened)[0].dead = true
	open := sw.openCLISession
	var second *laggingSession
	sw.openCLISession = func(ctx context.Context, sw *Switch, kind cliTransportKind) (fastpath.Session, error) {
		s, err := open(ctx, sw, kind)
		if second == nil {
			second = &laggingSession{Session: s, start: "show"}
			return second, err
		}
		return s, err
	}
	if _, err := sw.GetVLANs(ctx); !errors.Is(err, ErrCliWrongAnswer) || second == nil || !second.closed {
		t.Fatalf("GetVLANs = %v, want ErrCliWrongAnswer and the second session closed", err)
	}
	if _, err := sw.GetVLANs(ctx); err != nil || len(*opened) != 3 {
		t.Errorf("the next GetVLANs = %v over %d sessions, want a third", err, len(*opened))
	}
}

// The second attempt to turn HTTPS on goes over another session than the one that
// gave wrong answers.
func TestUploadCertificateSCP_LaggingSessionIsReplaced(t *testing.T) {
	sw, opened := switchWithLaggingSession(t, "ip http secure-server")
	err := sw.UploadCertificateSCP(context.Background(), stagedCertificate(false), true)
	var off *fastpath.HTTPSOffError
	if err == nil || errors.As(err, &off) || !strings.Contains(err.Error(), "HTTPS was turned on at the second attempt") {
		t.Errorf("UploadCertificateSCP = %v, want HTTPS on at the second attempt", err)
	}
	if len(*opened) != 2 || !(*opened)[0].closed {
		t.Errorf("%d sessions, first closed: %v; want two", len(*opened), (*opened)[0].closed)
	}
}

// changedKeySession is a session whose host key changes when changed is set.
type changedKeySession struct {
	fastpath.Session
	changed bool
}

func (s *changedKeySession) Run(ctx context.Context, command string) (string, error) {
	if s.changed {
		return "", fmt.Errorf("%w: %w", fastpath.ErrCliTransport, model.ErrIdentityMismatch)
	}
	return s.Session.Run(ctx, command)
}

// A new session might get the right key again, and nobody would hear of the wrong one.
func TestChangedHostKeyIsReportedAndNotTriedAgain(t *testing.T) {
	for _, write := range []bool{false, true} {
		vsw, err := virtual.NewVirtualSwitch("gsm7252ps")
		if err != nil {
			t.Fatal(err)
		}
		sw := newCLISwitch(t, "gsm7252ps", WithBackend(model.BackendSSH))
		var opened []*changedKeySession
		sw.openCLISession = func(context.Context, *Switch, cliTransportKind) (fastpath.Session, error) {
			face, err := vsw.CliSession()
			opened = append(opened, &changedKeySession{Session: face})
			return opened[len(opened)-1], err
		}
		if _, err := sw.GetPorts(t.Context()); err != nil {
			t.Fatal(err)
		}
		opened[0].changed = true
		if write {
			err = sw.SetPortEnabled(t.Context(), 2, true, Write{})
		} else {
			_, err = sw.GetPorts(t.Context())
		}
		if !errors.Is(err, model.ErrIdentityMismatch) || len(opened) != 1 || write != errors.Is(err, fastpath.ErrNothingChanged) {
			t.Errorf("write %v: %v after %d sessions, want ErrIdentityMismatch and one", write, err, len(opened))
		}
		// The next call starts anew, and checks the key anew.
		if _, err := sw.GetPorts(t.Context()); err != nil || len(opened) != 2 {
			t.Errorf("write %v, the next call: %v, %d sessions", write, err, len(opened))
		}
	}
}

// staleSession answers the check before a write with an error that says it is out of step.
type staleSession struct {
	fastpath.Session
	stale, closed bool
	sent          []string
}

func (s *staleSession) Run(ctx context.Context, command string) (string, error) {
	s.sent = append(s.sent, command)
	if s.stale {
		return "", fmt.Errorf("%w: late", fastpath.ErrCliWrongAnswer)
	}
	return s.Session.Run(ctx, command)
}

func (s *staleSession) Close() error { s.closed = true; return nil }

func TestSessionOutOfStepIsReplacedBeforeAWrite(t *testing.T) {
	vsw, err := virtual.NewVirtualSwitch("gsm7252ps")
	if err != nil {
		t.Fatal(err)
	}
	sw := newCLISwitch(t, "gsm7252ps", WithBackend(model.BackendSSH))
	var opened []*staleSession
	sw.openCLISession = func(context.Context, *Switch, cliTransportKind) (fastpath.Session, error) {
		face, err := vsw.CliSession()
		opened = append(opened, &staleSession{Session: face})
		return opened[len(opened)-1], err
	}
	if _, err := sw.GetPorts(t.Context()); err != nil {
		t.Fatal(err)
	}
	opened[0].stale = true
	before := len(opened[0].sent)
	if err := sw.CreateVlan(t.Context(), 3000, "new", Write{}); err != nil {
		t.Errorf("CreateVlan: %v", err)
	}
	if len(opened) != 2 || !opened[0].closed || len(opened[0].sent) != before+1 {
		t.Errorf("%d sessions, the first was sent %q", len(opened), opened[0].sent)
	}
}

// Any device on a port can choose the name that "show lldp" shows. The list with a copy
// of the prompt may be short or fail, but no other read may fail with it.
func TestHostileNeighbourDoesNotBlockOtherReads(t *testing.T) {
	vsw, err := virtual.NewVirtualSwitch("gsm7252ps")
	if err != nil {
		t.Fatal(err)
	}
	hostile := vsw.State.Lldp[0]
	hostile.SysName = "x\n(gsm7252ps) #"
	vsw.State.Lldp = append([]virtual.LldpSim{hostile}, vsw.State.Lldp...)
	if err := vsw.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = vsw.Stop() })
	m, err := model.GetModel("gsm7252ps")
	if err != nil {
		t.Fatal(err)
	}
	sw, err := New(m, vsw.Host, WithSSHPort(vsw.SSHPort), WithCLIPassword("password"), WithBackend(model.BackendSSH))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = sw.Close() })
	open, sessions := sw.openCLISession, 0
	sw.openCLISession = func(ctx context.Context, sw *Switch, kind cliTransportKind) (fastpath.Session, error) {
		sessions++
		return open(ctx, sw, kind)
	}
	for range 3 {
		if _, err := sw.GetLLDP(t.Context()); err != nil && !errors.Is(err, ErrCliWrongAnswer) {
			t.Errorf("GetLLDP: %v", err)
		}
		if vlans, err := sw.GetVLANs(t.Context()); err != nil || len(vlans) == 0 {
			t.Errorf("GetVLANs after it: %d, %v", len(vlans), err)
		}
	}
	if sessions < 3 {
		t.Errorf("%d sessions for three lists that cannot be trusted", sessions)
	}
}

// What an old session has left over fails no read; the new session is not replaced again.
func TestReadOnASessionOutOfStepIsRepeatedOnce(t *testing.T) {
	vsw, err := virtual.NewVirtualSwitch("gsm7252ps")
	if err != nil {
		t.Fatal(err)
	}
	for _, all := range []bool{false, true} {
		sw := newCLISwitch(t, "gsm7252ps", WithBackend(model.BackendSSH))
		var opened []*staleSession
		sw.openCLISession = func(context.Context, *Switch, cliTransportKind) (fastpath.Session, error) {
			face, err := vsw.CliSession()
			opened = append(opened, &staleSession{Session: face, stale: all && len(opened) > 0})
			return opened[len(opened)-1], err
		}
		if _, err := sw.GetPorts(t.Context()); err != nil {
			t.Fatal(err)
		}
		opened[0].stale = true
		if _, err := sw.GetPorts(t.Context()); errors.Is(err, ErrCliWrongAnswer) != all || len(opened) != 2 {
			t.Errorf("every session %v: %v after %d sessions, want two", all, err, len(opened))
		}
	}
}

// turningSession gives a wrong answer to the command that starts with at.
type turningSession struct {
	fastpath.Session
	at     string
	noise  error // what CheckQuiet returns
	sent   []string
	closed bool
}

func (s *turningSession) Run(ctx context.Context, command string) (string, error) {
	s.sent = append(s.sent, command)
	out, err := s.Session.Run(ctx, command)
	if s.at != "" && strings.HasPrefix(command, s.at) {
		return "", fmt.Errorf("%w: late", fastpath.ErrCliWrongAnswer)
	}
	return out, err
}
func (s *turningSession) CheckQuiet() error { return s.noise }
func (s *turningSession) Close() error      { s.closed = true; return nil }

func switchWithTurningSessions(t *testing.T) (*Switch, *[]*turningSession) {
	t.Helper()
	vsw, err := virtual.NewVirtualSwitch("gsm7252ps")
	if err != nil {
		t.Fatal(err)
	}
	sw := newCLISwitch(t, "gsm7252ps", WithBackend(model.BackendSSH))
	opened := &[]*turningSession{}
	sw.openCLISession = func(context.Context, *Switch, cliTransportKind) (fastpath.Session, error) {
		face, err := vsw.CliSession()
		*opened = append(*opened, &turningSession{Session: face})
		return (*opened)[len(*opened)-1], err
	}
	if _, err := sw.GetPorts(t.Context()); err != nil {
		t.Fatal(err)
	}
	return sw, opened
}

// An old session passes the check and goes wrong in the middle of the write.
func TestWriteThatGoesWrongOnAnOldSessionIsNotRepeated(t *testing.T) {
	sw, opened := switchWithTurningSessions(t)
	(*opened)[0].at = "vlan 3000"
	err := sw.CreateVlan(t.Context(), 3000, "new", Write{})
	if !errors.Is(err, ErrCliWrongAnswer) || !strings.Contains(err.Error(), "the change may have been made") {
		t.Errorf("CreateVlan: %v", err)
	}
	if len(*opened) != 1 || !(*opened)[0].closed {
		t.Errorf("%d sessions, want one, closed", len(*opened))
	}
}

// Text that comes unasked before a write costs only the session.
func TestNoisySessionIsReplacedBeforeAWrite(t *testing.T) {
	for _, noise := range []error{fastpath.ErrCliWrongAnswer, fastpath.ErrCliTransport} {
		sw, opened := switchWithTurningSessions(t)
		first := (*opened)[0]
		first.noise = noise
		before := len(first.sent)
		if err := sw.CreateVlan(t.Context(), 3000, "new", Write{}); err != nil {
			t.Errorf("%v: CreateVlan: %v", noise, err)
		}
		if len(*opened) != 2 || !first.closed || len(first.sent) != before+1 {
			t.Errorf("%v: %d sessions, the first was sent %q", noise, len(*opened), first.sent[before:])
		}
	}
}

// Nobody waits for the second attempt of a read whose context has ended.
func TestCancelledReadIsNotRepeated(t *testing.T) {
	sw, opened := switchWithMortalSessions(t)
	if _, err := sw.GetPorts(t.Context()); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	s := (*opened)[0]
	s.dieOn = "show port all"
	s.during = func(string) { cancel() }
	if _, err := sw.GetPorts(ctx); !errors.Is(err, fastpath.ErrCliTransport) || len(*opened) != 1 {
		t.Errorf("%v, with %d sessions, want the error of the first", err, len(*opened))
	}
	if _, err := sw.GetPorts(t.Context()); err != nil || len(*opened) != 2 {
		t.Errorf("the next read: %v, with %d sessions", err, len(*opened))
	}
}

// A read that ran into a limit would do so again, half an hour later.
func TestReadIsNotRepeatedAfterALimit(t *testing.T) {
	sw, opened := switchWithMortalSessions(t)
	if _, err := sw.GetPorts(t.Context()); err != nil {
		t.Fatal(err)
	}
	(*opened)[0].dead, (*opened)[0].why = true, cli.ErrCutOff
	if _, err := sw.GetPorts(t.Context()); !errors.Is(err, cli.ErrCutOff) || len(*opened) != 1 {
		t.Errorf("%v, with %d sessions", err, len(*opened))
	}
}

// A write whose context ends while its old session is tried, or while it logs in, says
// that nothing was changed, and opens nothing more.
func TestCancelledWriteBeforeItBegan(t *testing.T) {
	for _, old := range []bool{true, false} {
		sw, opened := switchWithMortalSessions(t)
		ctx, cancel := context.WithCancel(t.Context())
		open, dials := sw.openCLISession, 0
		sw.openCLISession = func(ctx context.Context, sw *Switch, kind cliTransportKind) (fastpath.Session, error) {
			if dials++; !old {
				cancel()
				return nil, fmt.Errorf("%w: %w", fastpath.ErrCliTransport, ctx.Err())
			}
			return open(ctx, sw, kind)
		}
		if old {
			if _, err := sw.GetPorts(t.Context()); err != nil {
				t.Fatal(err)
			}
			(*opened)[0].dead = true
			(*opened)[0].during = func(string) { cancel() }
		}
		err := sw.CreateVlan(ctx, 3001, "late", Write{})
		if !errors.Is(err, context.Canceled) || !errors.Is(err, fastpath.ErrNothingChanged) || dials != 1 {
			t.Errorf("old %v: %v, with %d logins", old, err, dials)
		}
		if old && (!(*opened)[0].closed || (*opened)[0].sent[len((*opened)[0].sent)-1] != "terminal length 0") {
			t.Errorf("sent %q, closed %v", (*opened)[0].sent, (*opened)[0].closed)
		}
		// Even without that first look no password goes out for it.
		session := sw.ownCLISession(model.BackendSSH)
		session.begin()
		if _, err := session.resolve(ctx); !errors.Is(err, context.Canceled) || !errors.Is(err, fastpath.ErrNotSent) || dials != 1 {
			t.Errorf("old %v: resolve = %v, with %d logins", old, err, dials)
		}
		cancel()
	}
}

// HTTPS was turned off, so that a second login fails does not mean that nothing changed.
func TestUploadCertificateSCP_CancelledAndNoSecondLogin(t *testing.T) {
	sw, opened := switchWithMortalSessions(t)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	open := sw.openCLISession
	sw.openCLISession = func(ctx context.Context, sw *Switch, kind cliTransportKind) (fastpath.Session, error) {
		if len(*opened) == 1 {
			return nil, fmt.Errorf("%w: refused", fastpath.ErrCliTransport)
		}
		s, err := open(ctx, sw, kind)
		(*opened)[0].dieOnCopy = true
		(*opened)[0].during = func(command string) {
			if strings.HasPrefix(command, "copy ") {
				cancel()
			}
		}
		return s, err
	}
	err := sw.UploadCertificateSCP(ctx, stagedCertificate(false), true)
	var off *fastpath.HTTPSOffError
	if !errors.As(err, &off) || errors.Is(err, fastpath.ErrNothingChanged) || !strings.Contains(err.Error(), "refused") {
		t.Errorf("%v, want that HTTPS may be off", err)
	}
}

// Connecting and logging in end with the context, over both transports.
func TestLoginEndsWithTheContext(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	var silent atomic.Bool
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func() { // ends when the client hangs up
				defer func() { _ = conn.Close() }()
				if silent.Load() { // an SSH client gives up on much text by itself
					_, _ = io.Copy(io.Discard, conn)
					return
				}
				for {
					if _, err := io.WriteString(conn, "<189> Link up\r\n"); err != nil {
						return
					}
					time.Sleep(time.Millisecond)
				}
			}()
		}
	}()
	port := ln.Addr().(*net.TCPAddr).Port
	m, err := model.GetModel("gsm7252ps")
	if err != nil {
		t.Fatal(err)
	}
	sw, err := New(m, "127.0.0.1", WithHTTPPassword("geheim"), WithTelnetPort(port), WithSSHPort(port))
	if err != nil {
		t.Fatal(err)
	}
	for _, kind := range []cliTransportKind{cliTransportTelnet, cliTransportSSH} {
		silent.Store(kind == cliTransportSSH)
		ctx, cancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
		start := time.Now()
		_, err := buildDefaultCLISession(ctx, sw, kind)
		if took := time.Since(start); !errors.Is(err, context.DeadlineExceeded) || !errors.Is(err, fastpath.ErrCliTransport) || took > 5*time.Second {
			t.Errorf("%s: %v after %s", kind, err, took)
		}
		cancel()
	}
}

// A change of the PoE configuration takes several commands. If the session is lost or out
// of step half way, a new one reads what is set now, and changes nothing.
func TestSetPoEConfig_ReadsInANewSessionWhatIsSet(t *testing.T) {
	ctx := context.Background()
	change := PoEConfig{PowerMode: model.Ptr(PoEPowerModeDot3AT), Priority: model.Ptr(PoEPriorityHigh)}
	const mode, priority = "poe high-power dot3at", "poe priority High"
	onlyShows := func(sent []string) bool {
		return len(sent) > 0 && !slices.ContainsFunc(sent, func(c string) bool { return !strings.HasPrefix(c, "show ") })
	}

	sw, opened := switchWithMortalSessions(t)
	if _, err := sw.GetPorts(ctx); err != nil {
		t.Fatal(err)
	}
	(*opened)[0].dieOn = priority
	err := sw.SetPoEConfig(ctx, 3, change, Write{})
	if !errors.Is(err, fastpath.ErrCliTransport) || errors.Is(err, fastpath.ErrNotSent) ||
		!strings.Contains(err.Error(), "after 2 of 2 commands") || !strings.Contains(err.Error(), "now has: on: true, priority: low, mode: 802.3at") {
		t.Errorf("session lost: %v", err)
	}
	if len(*opened) != 2 || !onlyShows((*opened)[1].sent) {
		t.Errorf("session lost: %d sessions", len(*opened))
	}
	if strings.Contains(err.Error(), "read the setting back") {
		t.Errorf("session lost: %v, although that was done", err)
	}

	// Cancelled half way: it is read back as well, also over a session of the caller's.
	for _, injected := range []bool{false, true} {
		sw, opened := switchWithMortalSessions(t)
		if injected {
			session, err := sw.openCLISession(ctx, sw, cliTransportSSH)
			if err != nil {
				t.Fatal(err)
			}
			sw = newCLISwitch(t, "gsm7252ps", WithBackend(model.BackendSSH), WithCLIClient(session))
		} else if _, err := sw.GetPorts(ctx); err != nil {
			t.Fatal(err)
		}
		cancelled, cancel := context.WithCancel(ctx)
		(*opened)[0].during = func(command string) {
			if command == priority {
				cancel()
				(*opened)[0].dead = !injected
			}
		}
		if injected {
			(*opened)[0].dieOn = priority
			(*opened)[0].revives = true
		}
		err := sw.SetPoEConfig(cancelled, 3, change, Write{})
		cancel()
		if err == nil || !strings.Contains(err.Error(), "now has: ") || strings.Contains(err.Error(), "read the setting back") {
			t.Errorf("cancelled, injected %t: %v", injected, err)
		}
	}

	// No second session: nothing is known.
	sw, opened = switchWithMortalSessions(t)
	open := sw.openCLISession
	sw.openCLISession = func(ctx context.Context, sw *Switch, kind cliTransportKind) (fastpath.Session, error) {
		s, err := open(ctx, sw, kind)
		s.(*mortalSession).dieOn, s.(*mortalSession).dead = mode, len(*opened) > 1
		return s, err
	}
	err = sw.SetPoEConfig(ctx, 3, change, Write{})
	if !errors.Is(err, fastpath.ErrCliTransport) || !strings.Contains(err.Error(), "NOT KNOWN") || !strings.Contains(err.Error(), "read the setting back") {
		t.Errorf("no session: %v", err)
	}

	lagging, both := switchWithLaggingSession(t, "interface")
	err = lagging.SetPoEConfig(ctx, 3, change, Write{})
	if !errors.Is(err, ErrCliWrongAnswer) || !strings.Contains(err.Error(), "now has: ") {
		t.Errorf("out of step: %v", err)
	}
	if len(*both) != 2 || !(*both)[0].closed || !onlyShows((*both)[1].sent) {
		t.Errorf("out of step: %d sessions", len(*both))
	}
}
