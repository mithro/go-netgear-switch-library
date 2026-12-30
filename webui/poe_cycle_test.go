package webui_test

// The GS728TPP power cycle is PoE off, then on. These tests break it at every
// step and look at how the port was left.

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/mithro/go-netgear-switch-library/model"
	"github.com/mithro/go-netgear-switch-library/virtual"
	"github.com/mithro/go-netgear-switch-library/webui"
)

// breakAt breaks the nth request, and with rest every one after it.
type breakAt struct {
	webui.Session
	n, count int
	rest     bool
	how      string // "unsent", "lost" (acted on, answer lost) or "cancel" (during it)
	cancel   context.CancelFunc
}

func (s *breakAt) do(send func() (string, error)) (string, error) {
	s.count++
	if s.count < s.n || s.count > s.n && !s.rest {
		return send()
	}
	switch s.how {
	case "unsent":
		return "", errInjected
	case "cancel":
		s.cancel()
	}
	page, err := send()
	if s.how == "lost" {
		return "", errInjected
	}
	return page, err
}

func (s *breakAt) GetPage(ctx context.Context, path string) (string, error) {
	return s.do(func() (string, error) { return s.Session.GetPage(ctx, path) })
}

func (s *breakAt) PostXML(ctx context.Context, path, body string) (string, error) {
	return s.do(func() (string, error) { return s.Session.PostXML(ctx, path, body) })
}

const cyclePort = 17 // nothing attached

// cycle runs a power cycle that sess breaks, and reports whether PoE is on after.
func cycle(t *testing.T, sess *breakAt, wasOn bool) (on bool, err error) {
	t.Helper()
	st := newState(t, "gs728tpp")
	st.Poe[cyclePort] = &virtual.PoeSim{Admin: wasOn, Detect: map[bool]int{true: 2, false: 1}[wasOn]}
	_, addr := startFace(t, "gs728tpp", st)
	sess.Session = webui.NewHTTPClient(addr, "password", webui.HTTPSpecs["gs728tpp"])
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	sess.cancel = cancel
	err = mustNewWriter(t, sess, "gs728tpp").CyclePoE(ctx, cyclePort, false)
	st.LockState()
	defer st.UnlockState()
	return st.Poe[cyclePort].Admin, err
}

// The requests of a cycle: state, state, OFF, state, state, ON, state, state.
const cycleRequests, onRequest = 8, 6

func TestPoECycleLeavesThePortAsItWas(t *testing.T) {
	for _, wasOn := range []bool{true, false} {
		clean := &breakAt{}
		if on, err := cycle(t, clean, wasOn); err != nil || !on || clean.count != cycleRequests {
			t.Fatalf("wasOn=%v, unbroken: on=%v err=%v after %d requests, want on after %d", wasOn, on, err, clean.count, cycleRequests)
		}
		for _, how := range []string{"unsent", "lost", "cancel"} {
			for n := 1; n <= cycleRequests; n++ {
				on, err := cycle(t, &breakAt{n: n, how: how}, wasOn)
				if err == nil || !errors.Is(err, errInjected) && !errors.Is(err, context.Canceled) {
					t.Errorf("wasOn=%v, request %d %s: err = %v, want the cause", wasOn, n, how, err)
					continue
				}
				if on != wasOn {
					t.Errorf("wasOn=%v, request %d %s: PoE left on=%v; err = %v", wasOn, n, how, on, err)
				}
				want := "PoE on port 17 is on, as before this call"
				switch {
				case n == 1:
					want = "" // nothing was sent yet
				case !wasOn && n < onRequest-1: // the ON step starts with a read
					want = "PoE on port 17 was already off before this call and was not turned on"
				case !wasOn:
					want = "PoE on port 17 is off, as before this call"
				}
				if !strings.Contains(err.Error(), want) {
					t.Errorf("wasOn=%v, request %d %s: err = %v, want it to say %q", wasOn, n, how, err, want)
				}
			}
		}
	}
}

func TestPoECycleSaysWhenThePortCouldNotBeRestored(t *testing.T) {
	// Everything from the ON request fails, so the state cannot be read either.
	on, err := cycle(t, &breakAt{n: onRequest, rest: true, how: "unsent"}, true)
	if on || err == nil || !strings.Contains(err.Error(), "PoE ON PORT 17 MAY HAVE BEEN LEFT OFF") {
		t.Errorf("on=%v err = %v, want it to say the port may be off", on, err)
	}
}

// refuseOn refuses every request to turn PoE on; reads work.
type refuseOn struct {
	webui.Session
	posts int
}

func (s *refuseOn) PostXML(ctx context.Context, path, body string) (string, error) {
	s.posts++
	if s.posts > 1 {
		return "", errInjected
	}
	return s.Session.PostXML(ctx, path, body)
}

func TestPoECycleSaysWhenThePortWasLeftOff(t *testing.T) {
	st := newState(t, "gs728tpp")
	_, addr := startFace(t, "gs728tpp", st)
	sess := &refuseOn{Session: webui.NewHTTPClient(addr, "password", webui.HTTPSpecs["gs728tpp"])}
	err := mustNewWriter(t, sess, "gs728tpp").ClearPoEFault(context.Background(), cyclePort, false)
	if err == nil || !strings.Contains(err.Error(), "PoE ON PORT 17 WAS LEFT OFF: turning it back on failed") {
		t.Errorf("err = %v, want it to say the port was left off", err)
	}
}

// A port that delivered before and never does again: the cycle times out, and
// the error keeps its type.
func TestPoECycleTimeoutReportsThePort(t *testing.T) {
	st := newState(t, "gs728tpp")
	st.Poe[cyclePort] = &virtual.PoeSim{Admin: true, Detect: 3, PowerMw: 0}
	_, addr := startFace(t, "gs728tpp", st)
	now := time.Unix(0, 0)
	w := mustNewWriter(t, webui.NewHTTPClient(addr, "password", webui.HTTPSpecs["gs728tpp"]), "gs728tpp",
		webui.WithClock(func() time.Time { return now }, func(_ context.Context, d time.Duration) error {
			now = now.Add(d)
			return nil
		}))
	err := w.CyclePoE(context.Background(), cyclePort, false)
	var failed *model.WriteVerificationError
	if !errors.As(err, &failed) || !strings.Contains(err.Error(), "did not come back") ||
		!strings.Contains(err.Error(), "PoE on port 17 is on, as before this call") {
		t.Errorf("err = %v, want a timeout that says the port is on", err)
	}
}

func TestPoECycleRefusesAPortWithoutPoE(t *testing.T) {
	st := newState(t, "gs728tpp")
	before := settings(t, st)
	err := faceWriter(t, "gs728tpp", st).CyclePoE(context.Background(), 99, false)
	if !errors.Is(err, model.ErrConfig) || settings(t, st) != before {
		t.Errorf("err = %v, want ErrConfig and nothing changed", err)
	}
}

// expireAtSecondPost loses the web session just before the ON request.
type expireAtSecondPost struct {
	webui.Session
	face  *virtual.HTTPFace
	posts int
}

func (s *expireAtSecondPost) PostXML(ctx context.Context, path, body string) (string, error) {
	if s.posts++; s.posts == 2 {
		s.face.SimulateGoAheadSessionExpiry(2) // the ON request, and the next one
	}
	return s.Session.PostXML(ctx, path, body)
}

// Only a read logs in again, so the port is read before it is turned back on.
func TestPoECycleRestoresThePortAfterTheSessionExpires(t *testing.T) {
	st := newState(t, "gs728tpp")
	face, addr := startFace(t, "gs728tpp", st)
	sess := &expireAtSecondPost{face: face, Session: webui.NewHTTPClient(addr, "password", webui.HTTPSpecs["gs728tpp"])}
	err := mustNewWriter(t, sess, "gs728tpp").CyclePoE(context.Background(), cyclePort, false)
	if !errors.Is(err, model.ErrHTTPAuth) || !strings.Contains(err.Error(), "PoE on port 17 is on, as before this call") {
		t.Errorf("err = %v, want the lost session and the port on", err)
	}
}
