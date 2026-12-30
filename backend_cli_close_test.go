package netgearswitch

// backend_cli_close_test.go: command-line calls that overlap Switch.Close.

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/mithro/go-netgear-switch-library/fastpath"
	"github.com/mithro/go-netgear-switch-library/model"
	"github.com/mithro/go-netgear-switch-library/virtual"
)

// heldSession stops at the command (or copy) in holdOn: it reports reached,
// then fails, as a closed shell does, once it is closed and release is.
type heldSession struct {
	fastpath.Session
	holdOn           string
	reached, release chan struct{}
	closed           chan struct{}
	closeOnce        sync.Once
}

func (h *heldSession) hold(command string) error {
	if h.holdOn != "" && strings.HasPrefix(command, h.holdOn) {
		close(h.reached)
		<-h.closed
		<-h.release
	}
	select {
	case <-h.closed:
		return fmt.Errorf("%w: closed", fastpath.ErrCliTransport)
	default:
		return nil
	}
}

func (h *heldSession) Run(ctx context.Context, command string) (string, error) {
	if err := h.hold(command); err != nil {
		return "", err
	}
	return h.Session.Run(ctx, command)
}

func (h *heldSession) RunSCPCopy(ctx context.Context, command, password string) (string, error) {
	if err := h.hold(command); err != nil {
		return "", err
	}
	return h.Session.RunSCPCopy(ctx, command, password)
}

func (h *heldSession) Close() error {
	h.closeOnce.Do(func() { close(h.closed) })
	return nil
}

// openedSessions records the sessions a Switch opens.
type openedSessions struct {
	mu   sync.Mutex
	list []*heldSession
}

func (o *openedSessions) count() int {
	o.mu.Lock()
	defer o.mu.Unlock()
	return len(o.list)
}

func (o *openedSessions) checkAllClosed(t *testing.T) {
	t.Helper()
	o.mu.Lock()
	defer o.mu.Unlock()
	for i, s := range o.list {
		select {
		case <-s.closed:
		default:
			t.Errorf("session %d was left open", i)
		}
	}
}

// switchHeldOn returns a Switch whose first session stops at holdOn.
func switchHeldOn(t *testing.T, holdOn string) (*Switch, *openedSessions, *heldSession) {
	t.Helper()
	vsw, err := virtual.NewVirtualSwitch("gsm7252ps")
	if err != nil {
		t.Fatal(err)
	}
	first := &heldSession{holdOn: holdOn, reached: make(chan struct{}), release: make(chan struct{}), closed: make(chan struct{})}
	opened := &openedSessions{}
	sw := newCLISwitch(t, "gsm7252ps", WithBackend(model.BackendSSH))
	sw.openCLISession = func(context.Context, *Switch, cliTransportKind) (fastpath.Session, error) {
		face, err := vsw.CliSession()
		if err != nil {
			return nil, err
		}
		opened.mu.Lock()
		defer opened.mu.Unlock()
		s := first
		if len(opened.list) > 0 {
			s = &heldSession{closed: make(chan struct{})}
		}
		s.Session = face
		opened.list = append(opened.list, s)
		return s, nil
	}
	return sw, opened, first
}

func TestCLIReadOverlappingClose_OpensNoSession(t *testing.T) {
	ctx := context.Background()
	for _, reused := range []bool{false, true} { // a read on an older session would otherwise be repeated
		sw, opened, first := switchHeldOn(t, "show port all")
		if reused {
			if _, err := sw.GetPVIDs(ctx); err != nil {
				t.Fatal(err)
			}
		}
		close(first.release)
		done := make(chan error, 1)
		go func() { _, err := sw.GetPorts(ctx); done <- err }()
		<-first.reached
		if err := sw.Close(); err != nil {
			t.Fatal(err)
		}
		if err := <-done; !errors.Is(err, errRetiredSession) || !errors.Is(err, fastpath.ErrCliTransport) {
			t.Errorf("reused %v: GetPorts = %v, want errRetiredSession and ErrCliTransport", reused, err)
		}
		if n := opened.count(); n != 1 {
			t.Errorf("reused %v: %d sessions opened, want 1", reused, n)
		}
		if ports, err := sw.GetPorts(ctx); err != nil || len(ports) == 0 {
			t.Errorf("reused %v: GetPorts after Close = %d ports, %v", reused, len(ports), err)
		}
		if err := sw.Close(); err != nil {
			t.Fatal(err)
		}
		opened.checkAllClosed(t)
	}
}

// The old call and one made after Close must take turns, and a call that was
// waiting when Close came must not go ahead.
func TestCLIWriteOverlappingClose_KeepsTheQueue(t *testing.T) {
	ctx := context.Background()
	sw, opened, first := switchHeldOn(t, "vlan name 3001")
	write := make(chan error, 1)
	go func() { write <- sw.CreateVlan(ctx, 3001, "cut", Write{}) }()
	<-first.reached
	waiting, err := sw.writerFor(model.BackendSSH) // a second write has begun
	if err != nil {
		t.Fatal(err)
	}
	if err := sw.Close(); err != nil {
		t.Fatal(err)
	}
	read := make(chan error, 1)
	go func() { _, err := sw.GetPorts(ctx); read <- err }()
	select {
	case err := <-read:
		t.Errorf("a read ran (%v) before the write that Close cut short had ended", err)
	case <-time.After(50 * time.Millisecond):
	}
	if n := opened.count(); n != 1 {
		t.Errorf("%d sessions open while the old write runs, want 1", n)
	}
	close(first.release)
	if err := <-write; !errors.Is(err, errRetiredSession) || !strings.Contains(err.Error(), "read the setting back") {
		t.Errorf("CreateVlan = %v, want errRetiredSession and that the outcome is unknown", err)
	}
	if err := <-read; err != nil {
		t.Errorf("GetPorts after Close = %v", err)
	}
	err = sw.runCLI(ctx, model.BackendSSH, true, func() error { return waiting.CreateVlan(ctx, 3002, "late") })
	if !errors.Is(err, errRetiredSession) || strings.Contains(err.Error(), "read the setting back") {
		t.Errorf("the waiting write = %v, want errRetiredSession and no doubt that nothing was sent", err)
	}
	if n := opened.count(); n != 2 {
		t.Errorf("%d sessions opened, want 2", n)
	}
	if err := sw.Close(); err != nil {
		t.Fatal(err)
	}
	opened.checkAllClosed(t)
}

func TestUploadCertificateSCPOverlappingClose_ReportsHTTPSOff(t *testing.T) {
	ctx := context.Background()
	sw, opened, first := switchHeldOn(t, "copy scp:")
	close(first.release)
	done := make(chan error, 1)
	go func() { done <- sw.UploadCertificateSCP(ctx, "user@host", "pw", "/staging", false) }()
	<-first.reached
	if err := sw.Close(); err != nil {
		t.Fatal(err)
	}
	err := <-done
	var off *fastpath.HTTPSOffError
	if !errors.As(err, &off) || !errors.Is(err, errRetiredSession) {
		t.Errorf("UploadCertificateSCP = %v, want an HTTPSOffError and errRetiredSession", err)
	}
	if n := opened.count(); n != 1 {
		t.Errorf("%d sessions opened, want 1", n)
	}
	opened.checkAllClosed(t)
}

// Over real SSH connections, calls and Close overlap at random points.
func TestCLICallsAndCloseOverSSH(t *testing.T) {
	vsw, err := virtual.NewVirtualSwitch("gsm7252ps", virtual.WithCLIPassword("password"))
	if err != nil {
		t.Fatal(err)
	}
	if err := vsw.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = vsw.Stop() })
	sw, err := New(newCLISwitch(t, "gsm7252ps").model, "127.0.0.1", WithSSHPort(vsw.SSHPort),
		WithCLIPassword("password"), WithBackend(model.BackendSSH))
	if err != nil {
		t.Fatal(err)
	}
	opened := &openedSessions{}
	sw.openCLISession = func(ctx context.Context, sw *Switch, kind cliTransportKind) (fastpath.Session, error) {
		s, err := buildDefaultCLISession(ctx, sw, kind)
		if err != nil {
			return nil, err
		}
		opened.mu.Lock()
		defer opened.mu.Unlock()
		h := &closeCounter{Session: s, seen: &heldSession{closed: make(chan struct{})}}
		opened.list = append(opened.list, h.seen)
		return h, nil
	}
	ctx := context.Background()
	var wg sync.WaitGroup
	for i := range 3 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := range 6 {
				var err error
				if i == 0 {
					err = sw.CreateVlan(ctx, 3000+j, "race", Write{})
				} else {
					_, err = sw.GetPorts(ctx)
				}
				if err != nil && !errors.Is(err, errRetiredSession) {
					t.Errorf("call %d.%d = %v, want nil or errRetiredSession", i, j, err)
				}
			}
		}()
	}
	for range 8 {
		time.Sleep(7 * time.Millisecond)
		if err := sw.Close(); err != nil {
			t.Error(err)
		}
	}
	wg.Wait()
	if err := sw.Close(); err != nil {
		t.Error(err)
	}
	opened.checkAllClosed(t)
}

// closeCounter notes when a real session is closed.
type closeCounter struct {
	fastpath.Session
	seen *heldSession
}

func (c *closeCounter) Close() error {
	_ = c.seen.Close()
	return c.Session.Close()
}

// Close between two commands of a write: the first may have changed something.
func TestCLISessionClosedBetweenCommandsIsLost(t *testing.T) {
	for _, sent := range []bool{false, true} {
		l := newLazyCLISession(func(context.Context) (fastpath.Session, error) { return &recordingCLISession{}, nil })
		l.begin()
		if sent {
			if _, err := l.Run(context.Background(), "configure"); err != nil {
				t.Fatal(err)
			}
		}
		l.retire()
		if _, err := l.Run(context.Background(), "hostname x"); !errors.Is(err, errRetiredSession) {
			t.Errorf("Run after Close = %v, want errRetiredSession", err)
		}
		if _, again, lostErr := l.outcome(); (lostErr != nil) != sent || again {
			t.Errorf("with a command sent %v: lost %v, replaceable %v; want lost %v, false", sent, lostErr, again, sent)
		}
	}
}
