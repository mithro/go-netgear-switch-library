package webui_test

// The GS728TPP power cycle is PoE off, then on. These tests break it at every
// step and look at how the port was left.

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"slices"
	"strings"
	"sync"
	"syscall"
	"testing"
	"testing/synctest"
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

// The requests of a cycle: state, OFF, state, ON, state, state.
const cycleRequests, onRequest = 6, 4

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
				case !wasOn && n < onRequest:
					want = "PoE on port 17 was already off before this call and was not turned on"
				case !wasOn:
					want = "PoE on port 17 is off, as before this call"
				}
				if !strings.Contains(err.Error(), want) {
					t.Errorf("wasOn=%v, request %d %s: err = %v, want it to say %q", wasOn, n, how, err, want)
				}
				between := ""
				switch {
				case !wasOn || n == 1:
				case n < onRequest:
					between = "it may have been off in between"
				default: // OFF had been read back
					between = "it was off in between"
				}
				if !strings.Contains(err.Error(), between) || between == "" && strings.Contains(err.Error(), "in between") {
					t.Errorf("wasOn=%v, request %d %s: err = %v, want %q", wasOn, n, how, err, between)
				}
			}
		}
	}
}

// Without a connection for the off request the port was never off.
func TestPoECycleWhoseOffRequestWasNotSent(t *testing.T) {
	st := newState(t, "gs728tpp")
	_, addr := startFace(t, "gs728tpp", st)
	posts := 0
	c := webui.NewHTTPClient(addr, "password", webui.HTTPSpecs["gs728tpp"], webui.WithTransport(roundTripFunc(func(r *http.Request) (*http.Response, error) {
		if r.Method == http.MethodPost {
			if posts++; posts == 1 {
				return nil, &net.OpError{Op: "dial", Net: "tcp", Err: syscall.ECONNREFUSED}
			}
		}
		return http.DefaultTransport.RoundTrip(r)
	})))
	err := mustNewWriter(t, c, "gs728tpp").CyclePoE(context.Background(), cyclePort, false)
	if err == nil || !strings.Contains(err.Error(), "this request was not sent") || !strings.Contains(err.Error(), "is on, as before this call") || strings.Contains(err.Error(), "in between") {
		t.Errorf("err = %v", err)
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

// expireAt lets the switch refuse the given number of requests, from the nth of
// a cycle on. With reader, another goroutine reads through the same client
// before each request after that one.
type expireAt struct {
	webui.Session
	face            *virtual.HTTPFace
	n, times, count int
	reader          bool
}

func (s *expireAt) before() {
	s.count++
	if s.count == s.n {
		s.face.SimulateGoAheadSessionExpiry(s.times)
	}
	if s.reader && s.count > s.n {
		done := make(chan struct{})
		go func() {
			defer close(done)
			_, _ = s.Session.GetPage(context.Background(), webui.HTTPSpecs["gs728tpp"].VlanConfigPath)
		}()
		<-done
	}
}

func (s *expireAt) GetPage(ctx context.Context, path string) (string, error) {
	s.before()
	return s.Session.GetPage(ctx, path)
}

func (s *expireAt) PostXML(ctx context.Context, path, body string) (string, error) {
	s.before()
	return s.Session.PostXML(ctx, path, body)
}

// checkPoEClaim checks that what err says about cyclePort is true.
func checkPoEClaim(t *testing.T, what string, on bool, err error) {
	t.Helper()
	if err == nil {
		if !on {
			t.Errorf("%s: no error, but the port is off", what)
		}
		return
	}
	for claim, states := range map[string][]bool{
		"PoE on port 17 is on, as before this call":                             {true},
		"PoE on port 17 is off, as before this call":                            {false},
		"PoE on port 17 was already off before this call and was not turned on": {false},
		"PoE ON PORT 17 WAS LEFT OFF":                                           {false},
		"PoE ON PORT 17 WAS LEFT ON":                                            {true},
		"PoE ON PORT 17 MAY HAVE BEEN LEFT OFF":                                 {true, false},
		"PoE ON PORT 17 MAY HAVE BEEN LEFT ON":                                  {true, false},
	} {
		if strings.Contains(err.Error(), claim) {
			if !slices.Contains(states, on) {
				t.Errorf("%s: port on=%v, but err = %v", what, on, err)
			}
			return
		}
	}
	t.Errorf("%s: err = %v says nothing about the port", what, err)
}

// The switch loses the session at any request of a cycle, and refuses more after
// it. The client's limit on logins must never leave the port worse than a client
// without one does.
func TestPoECycleRestoresThePortAfterTheSessionExpires(t *testing.T) {
	run := func(t *testing.T, fault, wasOn, reader, limited bool, n, times int) (bool, error) {
		st := newState(t, "gs728tpp")
		st.Poe[cyclePort] = &virtual.PoeSim{Admin: wasOn, Detect: map[bool]int{true: 2, false: 1}[wasOn]}
		face, addr := startFace(t, "gs728tpp", st)
		var mu sync.Mutex
		now := time.Unix(0, 0)
		clock := func() time.Time {
			mu.Lock()
			defer mu.Unlock()
			if !limited { // every pause is over as soon as it starts
				now = now.Add(time.Minute)
			}
			return now
		}
		w := mustNewWriter(t, &expireAt{face: face, n: n, times: times, reader: reader,
			Session: webui.NewHTTPClient(addr, "password", webui.HTTPSpecs["gs728tpp"], webui.WithLoginClock(clock))}, "gs728tpp")
		op := w.CyclePoE
		if fault {
			op = w.ClearPoEFault
		}
		err := op(context.Background(), cyclePort, false)
		st.LockState()
		defer st.UnlockState()
		return st.Poe[cyclePort].Admin, err
	}
	for _, fault := range []bool{false, true} {
		for _, wasOn := range []bool{true, false} {
			for _, reader := range []bool{false, true} {
				t.Run(fmt.Sprintf("fault=%v wasOn=%v reader=%v", fault, wasOn, reader), func(t *testing.T) {
					t.Parallel()
					for n := 2; n <= cycleRequests; n++ { // nothing is sent before request 2
						if fault && n != 3 {
							continue // ClearPoEFault takes the same route; one request shows it
						}
						for times := 1; times <= 9; times++ {
							what := fmt.Sprintf("request %d, %d refused", n, times)
							on, err := run(t, fault, wasOn, reader, true, n, times)
							checkPoEClaim(t, what, on, err)
							freeOn, freeErr := run(t, fault, wasOn, reader, false, n, times)
							checkPoEClaim(t, what+", no limit", freeOn, freeErr)
							worse := err != nil && on != wasOn && (freeErr == nil || freeOn == wasOn)
							if worse || !reader && (on != freeOn || (err == nil) != (freeErr == nil)) {
								t.Errorf("%s: port on=%v (%v), without the limit on=%v (%v)", what, on, err, freeOn, freeErr)
							}
							if !reader && times <= 6 && err != nil && on != wasOn {
								t.Errorf("%s: port left on=%v: %v", what, on, err)
							}
						}
					}
				})
			}
		}
	}
}

// scripted is a GS728TPP PoE port whose requests a test takes over: onPost gets
// the number of each write and says whether it is acted on.
type scripted struct {
	*goAheadPoESession
	posts  int
	onPost func(ctx context.Context, n int) (acted bool, err error)
	onRead func(ctx context.Context) error
}

func (s *scripted) PostXML(ctx context.Context, path, body string) (string, error) {
	s.posts++
	acted, err := s.onPost(ctx, s.posts)
	s.honourWrites = acted
	reply, postErr := s.goAheadPoESession.PostXML(ctx, path, body)
	if err != nil {
		return "", err
	}
	return reply, postErr
}

func (s *scripted) GetPage(ctx context.Context, path string) (string, error) {
	if s.onRead != nil {
		if err := s.onRead(ctx); err != nil {
			return "", err
		}
	}
	return s.goAheadPoESession.GetPage(ctx, path)
}

// The writes are OFF, ON, and then those of the restore.
func TestPoECycleRestoreIsSentOnceMore(t *testing.T) {
	for _, tt := range []struct {
		actsOn, posts int
		want          string
	}{
		{3, 3, "PoE on port 17 is on, as before this call"},
		{4, 4, "PoE on port 17 is on, as before this call"},
		{5, 4, "PoE ON PORT 17 WAS LEFT OFF"},
	} {
		sess := &scripted{goAheadPoESession: &goAheadPoESession{newGoAheadPoEState(cyclePort, true, "2", true)}}
		sess.onPost = func(_ context.Context, n int) (bool, error) {
			if n == 2 {
				return false, errInjected
			}
			return n == 1 || n >= tt.actsOn, nil
		}
		err := mustNewWriter(t, sess, "gs728tpp").CyclePoE(context.Background(), cyclePort, false)
		if !errors.Is(err, errInjected) || !strings.Contains(err.Error(), tt.want) || sess.posts != tt.posts {
			t.Errorf("acts on write %d: err = %v after %d writes, want %q after %d", tt.actsOn, err, sess.posts, tt.want, tt.posts)
		}
	}
}

// The restore's first read-back fails; there is time to send and read again.
func TestPoECycleRestoreTriesAgainAfterAFailedReadBack(t *testing.T) {
	for _, firstActs := range []bool{true, false} {
		sess := &scripted{goAheadPoESession: &goAheadPoESession{newGoAheadPoEState(cyclePort, true, "2", true)}}
		sess.onPost = func(_ context.Context, n int) (bool, error) {
			if n == 2 {
				return false, errInjected
			}
			return n != 3 || firstActs, nil
		}
		reads := 0
		sess.onRead = func(context.Context) error {
			if reads++; reads == 4 { // state, OFF read back, before the restore, after it
				return errors.New("lost read")
			}
			return nil
		}
		err := mustNewWriter(t, sess, "gs728tpp").CyclePoE(context.Background(), cyclePort, false)
		if !errors.Is(err, errInjected) || !strings.Contains(err.Error(), "PoE on port 17 is on, as before this call") || !sess.admin || sess.posts != 4 {
			t.Errorf("first restore acts=%v: err = %v, on=%v after %d writes, want the port on after 4", firstActs, err, sess.admin, sess.posts)
		}
	}
}

// PoE read back as on after the cycle and was off again when a later read failed.
func TestPoECycleRestoresAPortThatWentOffAgain(t *testing.T) {
	sess := &scripted{goAheadPoESession: &goAheadPoESession{newGoAheadPoEState(cyclePort, true, "2", true)}}
	sess.onPost = func(context.Context, int) (bool, error) { return true, nil }
	reads := 0
	sess.onRead = func(context.Context) error {
		if reads++; reads == 4 { // state, OFF read back, ON read back, poll
			sess.admin = false
			return errInjected
		}
		return nil
	}
	err := mustNewWriter(t, sess, "gs728tpp").CyclePoE(context.Background(), cyclePort, false)
	if !errors.Is(err, errInjected) || !strings.Contains(err.Error(), "is on, as before this call") || !sess.admin || sess.posts != 3 {
		t.Errorf("err = %v, on=%v after %d writes, want the port on after 3", err, sess.admin, sess.posts)
	}
	if err != nil && strings.Contains(err.Error(), "could not be read back") {
		t.Errorf("err = %v, but PoE had been read back as on", err)
	}
}

// A switch that stops answering holds the caller for 60 s after the failure and
// no longer, even though the caller's context has no end.
func TestPoECycleRestoreGivesUpAfter60s(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		sess := &scripted{goAheadPoESession: &goAheadPoESession{newGoAheadPoEState(cyclePort, true, "2", true)}}
		silent := false
		hang := func(ctx context.Context) error {
			if !silent {
				return nil
			}
			<-ctx.Done()
			return ctx.Err()
		}
		sess.onPost = func(ctx context.Context, n int) (bool, error) {
			if n == 2 {
				silent = true
				return false, errInjected
			}
			return !silent, hang(ctx)
		}
		sess.onRead = hang
		start := time.Now()
		err := mustNewWriter(t, sess, "gs728tpp").CyclePoE(context.Background(), cyclePort, false)
		if took := time.Since(start); took != 60*time.Second {
			t.Errorf("gave up after %s, want 60s", took)
		}
		if !errors.Is(err, errInjected) || !strings.Contains(err.Error(), "PoE ON PORT 17 MAY HAVE BEEN LEFT OFF") {
			t.Errorf("err = %v, want it to say that the port may be off", err)
		}
	})
}

// The wait for the port to come back is 60 s too, and says so. A cleared fault
// needs only detection, so what a cycle waits for in vain is enough there.
func TestPoERearmWaits60sForThePort(t *testing.T) {
	for _, tt := range []struct {
		name          string
		before, after string
		want          string // "" is success at once
	}{
		{"CyclePoE", "3", "2", "PoE port 17 did not come back after the power cycle within 60s"},
		{"CyclePoE", "2", "4", "PoE port 17 did not come back after the power cycle within 60s"},
		{"ClearPoEFault", "4", "4", "PoE port 17 still in FAULT after clear within 60s"},
		{"ClearPoEFault", "3", "2", ""},
		{"ClearPoEFault", "4", "2", ""},
	} {
		synctest.Test(t, func(t *testing.T) {
			state := newGoAheadPoEState(cyclePort, true, tt.before, true)
			state.afterDetect = tt.after
			w := mustNewWriter(t, &goAheadPoESession{state}, "gs728tpp")
			run := w.CyclePoE
			if tt.name == "ClearPoEFault" {
				run = w.ClearPoEFault
			}
			start := time.Now()
			err := run(context.Background(), cyclePort, false)
			took := time.Since(start)
			if tt.want == "" {
				if err != nil || took != 0 {
					t.Errorf("%s %s to %s: err = %v after %s", tt.name, tt.before, tt.after, err, took)
				}
				return
			}
			var failed *model.WriteVerificationError
			if !errors.As(err, &failed) || !strings.Contains(err.Error(), tt.want) || took != 60*time.Second {
				t.Errorf("%s %s to %s: err = %v after %s, want %q", tt.name, tt.before, tt.after, err, took, tt.want)
			}
		})
	}
}
