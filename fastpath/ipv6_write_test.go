package fastpath_test

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/mithro/go-netgear-switch-library/fastpath"
	"github.com/mithro/go-netgear-switch-library/internal/startfake"
	"github.com/mithro/go-netgear-switch-library/model"
	"github.com/mithro/go-netgear-switch-library/virtual"
)

// ipv6Session is a fake gsm7252ps that is reached as somebody says.
type ipv6Session struct {
	fastpath.Session
	local, remote string
	over          model.Backend
	sent          []string // the commands that change something
	answer        func(command string) (string, error, bool)
	renewed       int
}

func (s *ipv6Session) ConnectedTo() (local, remote netip.Addr) {
	if s.remote == "" {
		return local, remote
	}
	return netip.MustParseAddr(s.local), netip.MustParseAddr(s.remote)
}

func (s *ipv6Session) CarriedBy() model.Backend { return s.over }

func (s *ipv6Session) Renew(error) { s.renewed++ }

func (s *ipv6Session) Run(ctx context.Context, command string) (string, error) {
	if !strings.HasPrefix(command, "show") {
		s.sent = append(s.sent, command)
	}
	if s.answer != nil {
		if text, err, ok := s.answer(command); ok {
			return text, err
		}
	}
	return s.Session.Run(ctx, command)
}

func newIPv6Session(t *testing.T) (*ipv6Session, *virtual.State, *fastpath.Writer) {
	t.Helper()
	m, err := model.GetModel("gsm7252ps")
	if err != nil {
		t.Fatal(err)
	}
	spec, err := fastpath.CLISpec(m)
	if err != nil {
		t.Fatal(err)
	}
	st := startfake.New(t, "gsm7252ps").State
	st.MgmtIPv6.Addresses = []virtual.IPv6AddressSim{{Address: "fe80::7", PrefixLen: 64}, {Address: "2001:db8::7", PrefixLen: 64, Configured: true}, {Address: "2001:db8::9", PrefixLen: 64}}
	st.MgmtIPv6.Gateways, st.MgmtIPv6.Gateway = nil, "fe80::1"
	s := &ipv6Session{Session: virtual.NewCliFace(st, spec), local: "192.0.2.9", remote: "192.0.2.1", over: model.BackendSSH}
	w, err := fastpath.NewWriter(s, m, fastpath.WithClock(nil, func(ctx context.Context, _ time.Duration) error { return ctx.Err() }))
	if err != nil {
		t.Fatal(err)
	}
	return s, st, w
}

type ipv6Call func(*fastpath.Writer, context.Context, bool) (model.IPv6ChangeResult, error)

func addIPv6(address string, length int) ipv6Call {
	return func(w *fastpath.Writer, ctx context.Context, force bool) (model.IPv6ChangeResult, error) {
		return w.SetIPv6Address(ctx, address, length, force)
	}
}

func delIPv6(address string, length int) ipv6Call {
	return func(w *fastpath.Writer, ctx context.Context, force bool) (model.IPv6ChangeResult, error) {
		return w.DeleteIPv6Address(ctx, address, length, force)
	}
}

func turnIPv6(on bool) ipv6Call {
	return func(w *fastpath.Writer, ctx context.Context, force bool) (model.IPv6ChangeResult, error) {
		return w.SetIPv6Enabled(ctx, on, force)
	}
}

func gatewayIPv6(gateway string) ipv6Call {
	return func(w *fastpath.Writer, ctx context.Context, force bool) (model.IPv6ChangeResult, error) {
		if gateway == "" {
			return w.DeleteIPv6Gateway(ctx, force)
		}
		return w.SetIPv6Gateway(ctx, gateway, force)
	}
}

// Each change is one command of the manual, 202-11054-02, page 717 and 718.
func TestIPv6ChangeCommands(t *testing.T) {
	for _, tc := range []struct {
		call ipv6Call
		want string // empty if nothing is to be sent
	}{
		{turnIPv6(false), "no network ipv6 enable"},
		{turnIPv6(true), ""},
		{addIPv6("2001:DB8:0::8", 48), "network ipv6 address 2001:db8::8/48"},
		{addIPv6("2001:db8::7", 64), ""},
		{delIPv6("2001:DB8::7", 64), "no network ipv6 address 2001:db8::7/64"},
		{delIPv6("2001:db8::8", 64), ""},
		{gatewayIPv6("2001:DB8::1"), "network ipv6 gateway 2001:db8::1"},
		{gatewayIPv6("fe80::1"), ""},
		{gatewayIPv6(""), "no network ipv6 gateway"},
	} {
		s, _, w := newIPv6Session(t)
		r, err := tc.call(w, t.Context(), false)
		var want []string
		if tc.want != "" {
			want = []string{tc.want}
		}
		if err != nil || !slices.Equal(s.sent, want) || r.Changed != (want != nil) || r.Before.Enabled == nil || r.After.Enabled == nil {
			t.Errorf("want %q: sent %q, %+v, %v", tc.want, s.sent, r, err)
		}
		if strings.Contains(strings.Join(r.Warnings, " "), "not saved") != r.Changed {
			t.Errorf("%q: warnings %q", tc.want, r.Warnings)
		}
	}
	s, _, w := newIPv6Session(t)
	if _, err := turnIPv6(false)(w, t.Context(), false); err != nil {
		t.Fatal(err)
	}
	if r, err := turnIPv6(true)(w, t.Context(), false); err != nil || !r.Changed || s.sent[1] != "network ipv6 enable" {
		t.Errorf("on again: %q, %+v, %v", s.sent, r, err)
	}
}

func TestIPv6ChangeRefused(t *testing.T) {
	for name, tc := range map[string]struct {
		call ipv6Call
		want error
	}{
		"add link-local":    {addIPv6("fe80::8", 64), model.ErrConfig},
		"remove link-local": {delIPv6("fe80::7", 64), model.ErrConfig},
		"other length":      {delIPv6("2001:db8::7", 48), fastpath.ErrNothingChanged},
		"own address":       {delIPv6("2001:db8::7", 64), model.ErrLockOut},
		"off":               {turnIPv6(false), model.ErrLockOut},
		"gateway":           {gatewayIPv6(""), model.ErrLockOut},
		"other gateway":     {gatewayIPv6("fe80::2"), model.ErrLockOut},
	} {
		s, _, w := newIPv6Session(t)
		s.local, s.remote = "2001:db8:5::1", "2001:db8::7"
		if _, err := tc.call(w, t.Context(), false); !errors.Is(err, tc.want) || len(s.sent) != 0 {
			t.Errorf("%s: %v, sent %q", name, err, s.sent)
		}
		r, err := tc.call(w, t.Context(), true)
		if forced := errors.Is(tc.want, model.ErrLockOut); (err == nil) != forced || r.Changed != forced {
			t.Errorf("%s with force: %+v, %v", name, r, err)
		}
	}
	s, _, w := newIPv6Session(t)
	s.over, s.remote = model.BackendConsole, ""
	if r, err := delIPv6("2001:db8::7", 64)(w, t.Context(), false); err != nil || !strings.Contains(strings.Join(r.Warnings, " "), "serial console") {
		t.Errorf("on the console: %+v, %v", r, err)
	}
	for _, key := range []string{"m4300-24x", "m4300-16x", "gsm7228ps"} {
		m, err := model.GetModel(key)
		if err != nil {
			t.Fatal(err)
		}
		s := &ipv6Session{}
		w, err := fastpath.NewWriter(s, m)
		if err != nil {
			t.Fatal(err)
		}
		for _, call := range []ipv6Call{turnIPv6(true), addIPv6("2001:db8::8", 64), delIPv6("2001:db8::8", 64), gatewayIPv6("fe80::1"), gatewayIPv6("")} {
			_, err := call(w, t.Context(), true)
			if !errors.Is(err, model.ErrUnsupportedCapability) || !strings.Contains(err.Error(), "To add this, record") || strings.Contains(err.Error(), "deletes the one that was there") != (key != "gsm7228ps") {
				t.Errorf("%s: %v", key, err)
			}
		}
	}
}

// What is said when the answer or the look afterwards fails. The command goes once.
func TestIPv6ChangeThatCannotBeConfirmed(t *testing.T) {
	broken := fmt.Errorf("gone: %w", fastpath.ErrCliTransport)
	for name, tc := range map[string]struct {
		force   bool
		command func() (string, error, bool)
		show    func(nth int) (string, error, bool) // of the looks after the command
		is      []error
		isNot   []error
		says    string
		renewed int
	}{
		"not sent": {false, func() (string, error, bool) { return "", fmt.Errorf("%w: %w", broken, fastpath.ErrNotSent), true }, nil,
			[]error{fastpath.ErrNothingChanged}, nil, "", 0},
		"answer lost": {false, func() (string, error, bool) { return "", broken, true }, nil,
			nil, []error{fastpath.ErrNothingChanged, fastpath.ErrNotSent, model.ErrNotReadBack}, "NOT KNOWN", 0},
		"look lost once": {false, nil, func(nth int) (string, error, bool) { return "", broken, nth == 1 }, nil, nil, "", 1},
		"look lost": {false, nil, func(int) (string, error, bool) { return "", broken, true },
			[]error{model.ErrNotReadBack}, []error{fastpath.ErrNothingChanged}, "", 1},
		"look lost, never sent": {false, nil, func(int) (string, error, bool) { return "", fastpath.ErrNotSent, true },
			[]error{model.ErrNotReadBack}, []error{fastpath.ErrNothingChanged, fastpath.ErrNotSent}, "", 1},
		"look lost, cut": {true, nil, func(int) (string, error, bool) { return "", broken, true },
			[]error{model.ErrNotReadBack}, []error{fastpath.ErrNothingChanged}, "", 0},
		"answered, look lost": {false, func() (string, error, bool) { return "Perhaps.", nil, true }, func(int) (string, error, bool) { return "", broken, true },
			nil, []error{fastpath.ErrNothingChanged, model.ErrNotReadBack}, `"Perhaps."`, 1},
		"answered, look never sent": {false, func() (string, error, bool) { return "Perhaps.", nil, true }, func(int) (string, error, bool) { return "", fastpath.ErrNotSent, true },
			nil, []error{fastpath.ErrNothingChanged, fastpath.ErrNotSent}, "NOT KNOWN", 1},
		"refused": {false, func() (string, error, bool) { return "% Invalid input detected at '^' marker.", nil, true }, nil,
			[]error{fastpath.ErrCliCommandRejected}, []error{fastpath.ErrNothingChanged}, "still lists 2001:db8::7/64", 0},
		"ignored": {false, func() (string, error, bool) { return "", nil, true }, nil, nil, []error{fastpath.ErrNothingChanged}, "still lists 2001:db8::7/64", 0},
	} {
		s, _, w := newIPv6Session(t)
		if tc.force {
			s.local, s.remote = "2001:db8::5", "2001:db8::7"
		}
		looks, shows := 0, 0
		s.answer = func(command string) (string, error, bool) {
			if len(s.sent) > 0 && strings.HasPrefix(command, "show") {
				shows++
			}
			switch {
			case !strings.HasPrefix(command, "show"):
				if tc.command != nil {
					return tc.command()
				}
			case len(s.sent) > 0 && tc.show != nil:
				looks++
				return tc.show(looks)
			}
			return "", nil, false
		}
		r, err := delIPv6("2001:db8::7", 64)(w, t.Context(), tc.force)
		if len(s.sent) != 1 || s.renewed != tc.renewed {
			t.Errorf("%s: sent %q, renewed %d", name, s.sent, s.renewed)
		}
		if name == "refused" && shows != 1 {
			t.Errorf("looked %d times after a refusal, which does not change", shows)
		}
		if name == "look lost once" {
			if err != nil || !r.Changed {
				t.Errorf("%s: %+v, %v", name, r, err)
			}
			continue
		}
		if err == nil || r.Changed || !strings.Contains(err.Error(), tc.says) {
			t.Errorf("%s: %+v, %v", name, r, err)
			continue
		}
		for _, want := range tc.is {
			if !errors.Is(err, want) {
				t.Errorf("%s: %v is not %v", name, err, want)
			}
		}
		for _, not := range tc.isNot {
			if errors.Is(err, not) {
				t.Errorf("%s: %v is %v", name, err, not)
			}
		}
	}
	// If the first look fails, nothing is sent.
	s, _, w := newIPv6Session(t)
	s.answer = func(string) (string, error, bool) { return "", broken, true }
	if _, err := turnIPv6(false)(w, t.Context(), true); !errors.Is(err, fastpath.ErrNothingChanged) || len(s.sent) != 0 {
		t.Errorf("not read before: %v, %q", err, s.sent)
	}
}

// A switch first checks whether another device has the address.
func TestIPv6AddressThatTakesTime(t *testing.T) {
	for name, tc := range map[string]struct {
		old, new string // in the answers
		until    int    // the look that has the real one
		looks    int
		want     string // in the warnings, or the error
		good     bool
	}{
		"later":     {"IPv6 Prefix is ................................ 2001:DB8::8/64\n", "", 3, 3, "", true},
		"never":     {"IPv6 Prefix is ................................ 2001:DB8::8/64\n", "", 99, 5, "looked for 5 times", false},
		"tentative": {"2001:DB8::8/64", "2001:DB8::8/64 [TENT]", 3, 3, "", true},
		"stays":     {"2001:DB8::8/64", "2001:DB8::8/64 [TENT]", 99, 5, "[TENT]", true},
		"known":     {"2001:DB8::8/64", "2001:DB8::8/64 [DHCP]", 99, 1, "", true},
	} {
		s, _, w := newIPv6Session(t)
		looks := 0
		s.answer = func(command string) (string, error, bool) {
			if len(s.sent) == 0 || !strings.HasPrefix(command, "show") {
				return "", nil, false
			}
			text, err := s.Session.Run(t.Context(), command)
			if looks++; looks < tc.until {
				if !strings.Contains(text, tc.old) {
					t.Errorf("%s: no %q in %q", name, tc.old, text)
				}
				text = strings.Replace(text, tc.old, tc.new, 1)
			}
			return text, err, true
		}
		r, err := addIPv6("2001:db8::8", 64)(w, t.Context(), false)
		text := strings.Join(r.Warnings, " ")
		if err != nil {
			text = err.Error()
		}
		if (err == nil) != tc.good || !strings.Contains(text, tc.want) || tc.want == "" && strings.Contains(text, "[") || looks != tc.looks || len(s.sent) != 1 || strings.Contains(text, "0x") {
			t.Errorf("%s: %+v, %v, sent %q", name, r, err, s.sent)
		}
	}
}

// What was read before the wait was cancelled is still true, and the error is both.
func TestIPv6ChangeCancelledWhileWaiting(t *testing.T) {
	for name, change := range map[string]ipv6Call{
		"add": addIPv6("2001:db8::8", 64), "delete": delIPv6("2001:db8::7", 64),
	} {
		s, _, _ := newIPv6Session(t)
		s.answer = func(command string) (string, error, bool) { return "", nil, !strings.HasPrefix(command, "show") }
		ctx, cancel := context.WithCancel(t.Context())
		m, err := model.GetModel("gsm7252ps")
		if err != nil {
			t.Fatal(err)
		}
		w, err := fastpath.NewWriter(s, m, fastpath.WithClock(nil, func(ctx context.Context, _ time.Duration) error {
			cancel()
			return ctx.Err()
		}))
		if err != nil {
			t.Fatal(err)
		}
		_, err = change(w, ctx, false)
		if !errors.Is(err, context.Canceled) || !errors.As(err, new(*model.WriteVerificationError)) || errors.Is(err, fastpath.ErrNothingChanged) ||
			strings.Contains(err.Error(), "times") || strings.Contains(err.Error(), "router") || len(s.sent) != 1 {
			t.Errorf("%s: %v, sent %q", name, err, s.sent)
		}
		cancel()
	}
}

// The manual does not say that a second gateway replaces the first.
func TestIPv6GatewayThatStays(t *testing.T) {
	s, st, w := newIPv6Session(t)
	s.answer = func(command string) (string, error, bool) {
		if strings.HasPrefix(command, "network ipv6 gateway") {
			st.LockState()
			st.MgmtIPv6.Gateways = []string{"fe80::1"}
			st.UnlockState()
		}
		return "", nil, false
	}
	if r, err := gatewayIPv6("fe80::2")(w, t.Context(), false); err != nil || !strings.Contains(strings.Join(r.Warnings, " "), "still be configured") {
		t.Errorf("%+v, %v", r, err)
	}
}

// One new login is enough after a change, however often it looks.
func TestIPv6ChangeLogsInAgainOnce(t *testing.T) {
	s, _, w := newIPv6Session(t)
	looks := 0
	s.answer = func(command string) (string, error, bool) {
		if !strings.HasPrefix(command, "show") {
			return "", nil, true // it is ignored, so the library looks again
		}
		if len(s.sent) > 0 {
			looks++
		}
		return "", fastpath.ErrCliTransport, looks%2 == 1
	}
	if _, err := addIPv6("2001:db8::8", 64)(w, t.Context(), false); !errors.Is(err, model.ErrNotReadBack) || s.renewed != 1 || looks != 3 {
		t.Errorf("%v, renewed %d times in %d looks", err, s.renewed, looks)
	}
}
