package netgearswitch

import (
	"context"
	"errors"
	"fmt"
	"testing"

	"github.com/mithro/go-netgear-switch-library/fastpath"
	"github.com/mithro/go-netgear-switch-library/model"
	"github.com/mithro/go-netgear-switch-library/virtual"
	"github.com/mithro/go-netgear-switch-library/webui"
)

// A closed Switch opens new sessions when used again, whether or not it had
// been used before, and closing it again gives them back.
func TestSwitchIsReusableAfterClose(t *testing.T) {
	st := virtual.SeedGS110EMX()
	st.HTTPMaxSessions = 1
	face := virtual.NewHTTPFace(st, webui.HTTPSpecs["gs110emx"], "password", "127.0.0.1")
	port, err := face.Start()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = face.Stop() })
	m, err := model.GetModel("gs110emx")
	if err != nil {
		t.Fatal(err)
	}
	sw, err := New(m, fmt.Sprintf("127.0.0.1:%d", port), WithHTTPPassword("password"))
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if err := sw.Close(); err != nil { // never used
		t.Fatal(err)
	}
	for i := range 3 {
		if _, err := sw.GetPVIDs(ctx, WithReadBackend(model.BackendHTTP)); err != nil {
			t.Fatalf("read %d: %v", i, err)
		}
		if err := sw.SetPVID(ctx, 2, 1, Write{Backend: model.Ptr(model.BackendHTTP)}); err != nil {
			t.Fatalf("write %d: %v", i, err)
		}
		if err := sw.Close(); err != nil {
			t.Fatal(err)
		}
		if n := face.HeldSessions(); n != 0 {
			t.Fatalf("%d sessions held after Close", n)
		}
	}
}

// A call that overlaps Close must not open a session that nothing can close.
func TestCallOverlappingCloseOpensNoSession(t *testing.T) {
	face := virtual.NewHTTPFace(virtual.SeedGS110EMX(), webui.HTTPSpecs["gs110emx"], "password", "127.0.0.1")
	port, err := face.Start()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = face.Stop() })
	m, err := model.GetModel("gs110emx")
	if err != nil {
		t.Fatal(err)
	}
	sw, err := New(m, fmt.Sprintf("127.0.0.1:%d", port), WithHTTPPassword("password"))
	if err != nil {
		t.Fatal(err)
	}
	reader, err := sw.readerFor(model.BackendHTTP) // the call has begun
	if err != nil {
		t.Fatal(err)
	}
	if err := sw.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := reader.GetPVIDs(context.Background()); !errors.Is(err, errRetiredSession) || !errors.Is(err, model.ErrHTTP) {
		t.Errorf("error = %v, want errRetiredSession and ErrHTTP", err)
	}
	if n := face.HeldSessions(); n != 0 {
		t.Errorf("%d sessions held", n)
	}

	cli := newLazyCLISession(func(context.Context) (fastpath.Session, error) {
		t.Error("a retired command-line session was opened")
		return nil, nil
	})
	_ = cli.retire()
	if _, err := cli.Run(context.Background(), "show version"); !errors.Is(err, errRetiredSession) {
		t.Errorf("command line: error = %v, want errRetiredSession", err)
	}
}

// endedSession fails a command, and then closes with an error if it has one.
type endedSession struct {
	fastpath.Session
	closed error
}

func (s endedSession) Run(context.Context, string) (string, error) {
	return "", fmt.Errorf("%w: lost", fastpath.ErrCliTransport)
}
func (s endedSession) Close() error { return s.closed }

// Only the last session on a console says whether it is still logged in there.
func TestLogoutThatFailedIsKeptUntilOneWorks(t *testing.T) {
	left := errors.New("still logged in")
	for _, carrier := range []model.Backend{model.BackendConsole, model.BackendTelnet} {
		for _, second := range []error{nil, left} {
			sessions := []error{left, second}
			l := newLazyCLISession(func(context.Context) (fastpath.Session, error) {
				s := endedSession{closed: sessions[0]}
				sessions = sessions[1:]
				return s, nil
			})
			l.carrier = carrier
			for n, want := range []error{left, second} {
				l.begin()
				if _, err := l.Run(t.Context(), "show vlan"); !errors.Is(err, fastpath.ErrCliTransport) {
					t.Fatal(err)
				}
				if carrier != model.BackendConsole {
					want = nil
				}
				if !errors.Is(l.leftOpen, want) {
					t.Errorf("%s, session %d: %v, want %v", carrier, n, l.leftOpen, want)
				}
			}
			if err := l.retire(); (err != nil) != (carrier == model.BackendConsole && second != nil) {
				t.Errorf("%s: %v", carrier, err)
			}
		}
	}
}
