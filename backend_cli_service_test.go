package netgearswitch

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/mithro/go-netgear-switch-library/fastpath"
	"github.com/mithro/go-netgear-switch-library/model"
	"github.com/mithro/go-netgear-switch-library/virtual"
)

func countCommand(sessions []*mortalSession, command string) (n int) {
	for _, s := range sessions {
		for _, c := range s.sent {
			if c == command {
				n++
			}
		}
	}
	return n
}

func TestSetService_KnowsTheTransport(t *testing.T) {
	sw, opened := switchWithMortalSessions(t)
	ctx := context.Background()
	_, err := sw.SetService(ctx, ServiceSSH, false, Write{})
	if !errors.Is(err, ErrLockOut) || !strings.Contains(err.Error(), "this call itself goes over ssh") {
		t.Errorf("SSH off over SSH = %v", err)
	}
	// The same over telnet leaves the call alone.
	if got, err := sw.SetService(ctx, ServiceSSH, false, Write{Backend: model.Ptr(model.BackendTelnet)}); err != nil || got.After.Enabled {
		t.Errorf("SSH off over telnet = %+v, %v", got, err)
	}
	if n := countCommand(*opened, "no ip ssh server enable"); n != 1 {
		t.Errorf("sent %d times, want 1", n)
	}
}

// The switch may have acted on a command whose session died, so it is not repeated
// on a new session, and what a new session says is not taken for the outcome.
func TestSetService_IsSentOnceWhenTheSessionDies(t *testing.T) {
	const off = "no ip ssh server enable"
	for name, during := range map[string]func(s *mortalSession, command string){
		"at the command":    func(s *mortalSession, c string) { s.dead = s.dead || c == off },
		"at the first read": func(s *mortalSession, _ string) { s.dead = s.dead || slices.Contains(s.sent[:len(s.sent)-1], off) },
	} {
		for _, reused := range []bool{false, true} {
			sw, opened := switchWithMortalSessions(t)
			open := sw.openCLISession
			sw.openCLISession = func(ctx context.Context, sw *Switch, kind cliTransportKind) (fastpath.Session, error) {
				s, err := open(ctx, sw, kind)
				if m, ok := s.(*mortalSession); ok && len(*opened) == 1 {
					m.during = func(c string) { during(m, c) }
				}
				return s, err
			}
			if reused {
				if _, err := sw.GetPorts(context.Background()); err != nil {
					t.Fatal(err)
				}
			}
			got, err := sw.SetService(context.Background(), ServiceSSH, false, Write{Force: true})
			if !errors.Is(err, fastpath.ErrCliTransport) || !strings.Contains(err.Error(), "NOT KNOWN") || got.Changed {
				t.Errorf("%s, reused %v: %+v, %v", name, reused, got, err)
			}
			if n := countCommand(*opened, off); n != 1 || len(*opened) != 1 {
				t.Errorf("%s, reused %v: sent %d times over %d sessions, want once over one", name, reused, n, len(*opened))
			}
		}
	}
}

func TestSetService_InjectedSessionNeedsForce(t *testing.T) {
	vsw, err := virtual.NewVirtualSwitch("m4300-24x")
	if err != nil {
		t.Fatal(err)
	}
	session, err := vsw.CliSession()
	if err != nil {
		t.Fatal(err)
	}
	sw := newCLISwitch(t, "m4300-24x", WithBackend(model.BackendSSH), WithCLIClient(session))
	for _, service := range []Service{ServiceSSH, ServiceTelnet} {
		if _, err := sw.SetService(context.Background(), service, false, Write{}); !errors.Is(err, ErrLockOut) || !strings.Contains(err.Error(), "not known whether this session") {
			t.Errorf("%s off = %v", service, err)
		}
	}
}

func TestSetService_Unsupported(t *testing.T) {
	for key, backends := range map[string][]Backend{
		"gsm7252ps": {BackendSNMP, BackendHTTP},
		"gsm7228ps": {BackendSNMP, BackendHTTP, BackendTelnet},
		"gs110emx":  {BackendNSDP, BackendHTTP},
	} {
		for _, b := range backends {
			sw := newCLISwitch(t, key, WithSNMPWriteCommunityResolver(func() (*string, error) { return model.Ptr("public"), nil }),
				WithNSDPPassword("p"), WithHTTPPassword("p"))
			if _, err := sw.SetService(context.Background(), ServiceHTTP, true, Write{Backend: &b}); !errors.Is(err, ErrUnsupportedCapability) {
				t.Errorf("%s over %s = %v, want ErrUnsupportedCapability", key, b, err)
			}
		}
	}
	sw := newCLISwitch(t, "gsm7252ps")
	if _, err := sw.SetService(context.Background(), ServiceSNMP, false, Write{Force: true}); !errors.Is(err, ErrUnsupportedCapability) || !strings.Contains(err.Error(), "turns SNMP on or off") {
		t.Errorf("SNMP off = %v", err)
	}
}

// Asking for NSDP says where a person finds the setting, on each model that has it, and is
// refused before anything is sent.
func TestSetService_NSDPSaysWhereTheSettingIs(t *testing.T) {
	for _, m := range model.Models() {
		sw := newCLISwitch(t, m.Key)
		for _, on := range []bool{false, true} {
			_, err := sw.SetService(t.Context(), ServiceNSDP, on, Write{Force: true})
			if !errors.Is(err, ErrUnsupportedCapability) || strings.Contains(err.Error(), "web UI under") != m.HasBackend(BackendNSDP) {
				t.Errorf("%s: %v", m.Key, err)
			}
		}
	}
}

func TestSetService_NamesABackendThatWorks(t *testing.T) {
	for key, want := range map[string]string{
		"gsm7252ps": "request backend ssh or telnet",
		"m4300-24x": "request backend ssh or telnet",
		"gsm7228ps": "nobody has recorded",
	} {
		_, err := newCLISwitch(t, key).SetService(context.Background(), ServiceHTTP, false, Write{})
		if !errors.Is(err, ErrUnsupportedCapability) || !strings.Contains(err.Error(), want) || strings.Contains(err.Error(), "request another backend") {
			t.Errorf("%s: %v, want %q", key, err, want)
		}
	}
}

// A write that ended while it was still reading says that nothing was changed.
func TestCLIWrite_ThatOnlyReadChangedNothing(t *testing.T) {
	writes := map[string]func(ctx context.Context, sw *Switch) error{
		"service": func(ctx context.Context, sw *Switch) error {
			_, err := sw.SetService(ctx, ServiceHTTP, false, Write{})
			return err
		},
		"PVID": func(ctx context.Context, sw *Switch) error { return sw.SetPVID(ctx, 1, 90, Write{Force: true}) },
	}
	for name, write := range writes {
		for _, how := range []string{"cancelled", "session lost"} {
			for _, reading := range []bool{true, false} {
				sw, opened := switchWithMortalSessions(t)
				// An earlier write that did change something does not count.
				if _, err := sw.SetService(context.Background(), ServiceTelnet, false, Write{Force: true}); err != nil {
					t.Fatal(err)
				}
				ctx, cancel := context.WithCancel(context.Background())
				fail := func(m *mortalSession) {
					m.during = func(c string) {
						if strings.HasPrefix(c, "terminal ") || strings.HasPrefix(c, "show ") != reading {
							return // the first only tests the session
						}
						if how == "cancelled" {
							cancel()
						} else {
							m.dead = true
						}
					}
				}
				fail((*opened)[0])
				open := sw.openCLISession
				sw.openCLISession = func(ctx context.Context, sw *Switch, kind cliTransportKind) (fastpath.Session, error) {
					s, err := open(ctx, sw, kind)
					fail((*opened)[len(*opened)-1])
					return s, err
				}
				err := write(ctx, sw)
				cancel()
				if err == nil || errors.Is(err, fastpath.ErrNothingChanged) != reading {
					t.Errorf("%s, %s, while reading: %v: %v", name, how, reading, err)
				}
				if reading && (strings.Contains(err.Error(), "may have") || strings.Contains(err.Error(), "NOT KNOWN")) {
					t.Errorf("%s, %s: %v", name, how, err)
				}
			}
		}
	}
}

// A session that is one answer behind, from before, at or after the command.
func TestSetService_OnALaggingSession(t *testing.T) {
	const off = "no ip http server"
	for _, tt := range []struct {
		start   string
		sent    int
		nothing bool
		says    string
	}{
		{"show ip http", 0, true, "the services could not be read"},
		{off, 1, false, "NOT KNOWN"},
	} {
		sw, opened := switchWithLaggingSession(t, tt.start)
		got, err := sw.SetService(context.Background(), ServiceHTTP, false, Write{})
		if !errors.Is(err, ErrCliWrongAnswer) || errors.Is(err, fastpath.ErrNothingChanged) != tt.nothing || !strings.Contains(err.Error(), tt.says) || got.Changed {
			t.Errorf("lag from %q: %+v, %v", tt.start, got, err)
		}
		sent := 0
		for _, c := range (*opened)[0].sent {
			if c == off {
				sent++
			}
		}
		if sent != tt.sent || len(*opened) != 1 || !(*opened)[0].closed {
			t.Errorf("lag from %q: sent %d times over %d sessions, closed: %v", tt.start, sent, len(*opened), (*opened)[0].closed)
		}
	}
}
