package fastpath

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/mithro/go-netgear-switch-library/model"
)

// serviceSwitch is a command line with four services, as Session.
type serviceSwitch struct {
	scriptedSession
	carrier model.Backend
	on      map[model.Service]bool
	lines   map[string]string // more lines, by the command that shows them
	logins  string            // "Allow New Telnet Sessions", or "" for no such line
	inert   bool              // commands are accepted and do nothing
	after   func(s *serviceSwitch) (string, error)
	broken  error // what every command after that one gives
}

func (s *serviceSwitch) CarriedBy() model.Backend { return s.carrier }

func (s *serviceSwitch) Run(_ context.Context, command string) (string, error) {
	s.calls = append(s.calls, command)
	if s.broken != nil {
		return "", s.broken
	}
	word := func(service model.Service) string {
		if s.on[service] {
			return "Enabled"
		}
		return "Disabled"
	}
	switch command {
	case "show ip http":
		return "HTTP Mode (Unsecure)........ " + word("http") + "\nHTTP Mode (Secure).......... " + word("https") + "\nSecure Port................. 443" + s.lines[command], nil
	case "show telnetcon":
		out := "Telnet Server Admin Mode.... " + word("telnet")
		if s.logins != "" {
			out += "\nAllow New Telnet Sessions... " + s.logins
		}
		return out + s.lines[command], nil
	case "show ip ssh":
		return "Administrative Mode: ....... " + word("ssh") + s.lines[command], nil
	}
	for _, service := range model.SwitchableServices {
		for _, on := range []bool{true, false} {
			if command == serviceCmd(service, on) {
				if !s.inert {
					s.on[service] = on
				}
				if s.after != nil {
					return s.after(s)
				}
				return "", nil
			}
		}
	}
	return "% Invalid input detected at '^' marker.", nil
}

// changes are the commands that are not "show".
func (s *serviceSwitch) changes() []string {
	return slices.DeleteFunc(slices.Clone(s.calls), func(c string) bool { return strings.HasPrefix(c, "show ") })
}

func servicesOn(names ...model.Service) map[model.Service]bool {
	on := map[model.Service]bool{}
	for _, n := range names {
		on[n] = true
	}
	return on
}

func TestServiceCommandsAreThoseOfTheManual(t *testing.T) {
	for service, want := range map[model.Service][2]string{
		"http":   {"ip http server", "no ip http server"},
		"https":  {"ip http secure-server", "no ip http secure-server"},
		"ssh":    {"ip ssh server enable", "no ip ssh server enable"},
		"telnet": {"ip telnet server enable", "no ip telnet server enable"},
	} {
		if got := [2]string{serviceCmd(service, true), serviceCmd(service, false)}; got != want {
			t.Errorf("%s: %q, want %q", service, got, want)
		}
	}
}

func TestTurningAServiceOffIsRefusedWhereItCouldLockOut(t *testing.T) {
	const ssh, telnet, console, own = model.BackendSSH, model.BackendTelnet, model.BackendConsole, model.Backend("")
	for _, tc := range []struct {
		name    string
		carrier model.Backend
		service model.Service
		on      []model.Service
		logins  string
		refusal []string // nil if it goes ahead
	}{
		{"ssh over ssh", ssh, "ssh", []model.Service{"ssh", "https"}, "", []string{"this call itself goes over ssh", "it would leave on: https (port 443)"}},
		{"telnet over telnet", telnet, "telnet", []model.Service{"ssh", "telnet"}, "", []string{"this call itself goes over telnet", "it would leave on: ssh"}},
		{"ssh over telnet", telnet, "ssh", []model.Service{"ssh", "telnet"}, "Yes", nil},
		{"telnet over ssh", ssh, "telnet", []model.Service{"ssh", "telnet"}, "", nil},
		{"ssh over a console", console, "ssh", []model.Service{"ssh", "http"}, "", nil},
		{"telnet over a console", console, "telnet", []model.Service{"ssh", "telnet"}, "", nil},
		{"last one over a console", console, "ssh", []model.Service{"ssh"}, "", []string{"nothing else would be left", "except a serial console", "whether SNMP is on cannot be read"}},
		{"ssh over a session of one's own", own, "ssh", []model.Service{"ssh", "https"}, "", []string{"it is not known whether this session goes over ssh"}},
		{"telnet over a session of one's own", own, "telnet", []model.Service{"ssh", "telnet"}, "", []string{"it is not known whether this session goes over telnet"}},
		{"http over a session of one's own", own, "http", []model.Service{"http", "https"}, "", nil},
		{"last way over ssh", ssh, "ssh", []model.Service{"ssh"}, "", []string{"this call itself goes over ssh", "nothing else would be left"}},
		{"only telnet left, which may let one in", console, "https", []model.Service{"https", "telnet"}, "", nil},
		{"only telnet left, which lets one in", console, "https", []model.Service{"https", "telnet"}, "Yes", nil},
		{"only telnet left, which lets nobody in", console, "https", []model.Service{"https", "telnet"}, "No", []string{"nothing else would be left", `"Allow New Telnet Sessions" is "No"`}},
		{"only telnet left, with an unknown word", console, "https", []model.Service{"https", "telnet"}, "Maybe", []string{`is "Maybe"`}},
	} {
		for _, key := range []string{"gsm7252ps", "m4300-24x", "m4300-16x"} {
			sess := &serviceSwitch{carrier: tc.carrier, on: servicesOn(tc.on...), logins: tc.logins}
			w := mustNewWriter(t, sess, mustGetModel(t, key))
			_, err := w.SetService(context.Background(), tc.service, false, false)
			if tc.refusal == nil {
				if err != nil || !slices.Equal(sess.changes(), []string{serviceCmd(tc.service, false)}) {
					t.Errorf("%s on %s: %v, sent %q", tc.name, key, err, sess.calls)
				}
				continue
			}
			if !errors.Is(err, model.ErrLockOut) || !errors.Is(err, model.ErrProtectedPort) || len(sess.changes()) > 0 {
				t.Errorf("%s on %s: %v, sent %q; want a refusal", tc.name, key, err, sess.calls)
				continue
			}
			for _, want := range append(tc.refusal, "Nothing was changed", "force=true") {
				if !strings.Contains(err.Error(), want) {
					t.Errorf("%s: %q does not say %q", tc.name, err, want)
				}
			}
			if strings.Contains(err.Error(), "protected port") {
				t.Errorf("%s speaks of a port: %v", tc.name, err)
			}
			// With force it is sent, once.
			if _, err := w.SetService(context.Background(), tc.service, false, true); err != nil || !slices.Equal(sess.changes(), []string{serviceCmd(tc.service, false)}) {
				t.Errorf("%s on %s with force: %v, sent %q", tc.name, key, err, sess.changes())
			}
		}
	}
}

func TestCarriedByIsTheTransport(t *testing.T) {
	for want, transport := range map[model.Backend]Transport{
		model.BackendSSH: &sshTransport{}, model.BackendTelnet: &telnetTransport{}, model.BackendConsole: &serialTransport{}, "": brokenTransport{},
	} {
		if got := CarriedBy(NewShellDriver(transport, ShellDriverConfig{})); got != want {
			t.Errorf("CarriedBy(%T) = %q, want %q", transport, got, want)
		}
	}
	if got := CarriedBy(&scriptedSession{}); got != "" {
		t.Errorf("CarriedBy(a session of another kind) = %q", got)
	}
}

func TestSetServiceResultSaysWhatIsNotKnown(t *testing.T) {
	const notSaved = "the change is not saved"
	for _, tc := range []struct {
		name     string
		service  model.Service
		turnOn   bool
		on       []model.Service
		logins   string
		force    bool
		warnings []string
		not      string
	}{
		{"https", "https", true, []model.Service{"ssh"}, "", false, []string{"needs a certificate", "every user", notSaved}, "telnet"},
		{"ssh", "ssh", true, []model.Service{"https"}, "", false, []string{"needs host keys", "every user", notSaved}, "unencrypted"},
		{"http", "http", true, []model.Service{"ssh"}, "", false, []string{"HTTP sends passwords unencrypted", notSaved}, "certificate"},
		{"telnet", "telnet", true, []model.Service{"ssh"}, "", false, []string{"telnet sends passwords unencrypted", "whether telnet lets anybody in is not known"}, ""},
		{"telnet that lets nobody in", "telnet", true, []model.Service{"ssh"}, "No", false, []string{"telnet is on but lets nobody in"}, "not known"},
		{"off", "http", false, []model.Service{"http", "https"}, "", false, []string{"left on: https (port 443); that they are on is all that is known", notSaved}, "nothing is left"},
		{"the last one off", "ssh", false, []model.Service{"ssh"}, "", true, []string{"this call itself goes over ssh", "nothing is left to manage the switch with"}, "left on"},
	} {
		sess := &serviceSwitch{carrier: model.BackendSSH, on: servicesOn(tc.on...), logins: tc.logins}
		got, err := mustNewWriter(t, sess, mustGetModel(t, "m4300-24x")).SetService(context.Background(), tc.service, tc.turnOn, tc.force)
		if err != nil || !got.Changed || got.Before.Enabled == tc.turnOn || got.After.Enabled != tc.turnOn {
			t.Errorf("%s: %+v, %v", tc.name, got, err)
		}
		text := strings.Join(got.Warnings, "\n")
		for _, want := range tc.warnings {
			if !strings.Contains(text, want) {
				t.Errorf("%s: the warnings do not say %q:\n%s", tc.name, want, text)
			}
		}
		if tc.not != "" && strings.Contains(text, tc.not) {
			t.Errorf("%s: the warnings say %q:\n%s", tc.name, tc.not, text)
		}
	}
}

func TestSetServiceReportsAnotherServiceThatChanged(t *testing.T) {
	sess := &serviceSwitch{carrier: model.BackendSSH, on: servicesOn("http", "https", "ssh")}
	sess.after = func(s *serviceSwitch) (string, error) { s.on["https"] = false; return "", nil }
	got, err := mustNewWriter(t, sess, mustGetModel(t, "m4300-24x")).SetService(context.Background(), "http", false, false)
	if err != nil || !slices.Contains(got.Warnings, "https also changed, from on to off") || !slices.Equal(got.StillOn, []model.Service{"ssh"}) {
		t.Errorf("%+v, %v", got, err)
	}
}

func TestSetServiceSendsNothingIfItIsSoAlready(t *testing.T) {
	sess := &serviceSwitch{carrier: model.BackendSSH, on: servicesOn("ssh")}
	w := mustNewWriter(t, sess, mustGetModel(t, "gsm7252ps"))
	for service, on := range map[model.Service]bool{"ssh": true, "telnet": false} {
		got, err := w.SetService(context.Background(), service, on, false)
		if err != nil || got.Changed || got.After != got.Before || got.After.Enabled != on || len(sess.changes()) > 0 {
			t.Errorf("%s: %+v, %v, sent %q", service, got, err, sess.changes())
		}
	}
}

func TestSetServiceNeverReportsSuccessItDidNotRead(t *testing.T) {
	gone := fmt.Errorf("%w: gone", ErrCliTransport)
	unsent := fmt.Errorf("%w: gone", ErrNotSent)
	var mismatch *model.WriteVerificationError
	for _, tc := range []struct {
		name  string
		setup func(s *serviceSwitch)
		says  string
		is    func(error) bool
	}{
		{"accepted without effect", func(s *serviceSwitch) { s.inert = true }, "ssh did not read back as off", func(err error) bool { return errors.As(err, &mismatch) }},
		{"refused", func(s *serviceSwitch) {
			s.inert = true
			s.after = func(*serviceSwitch) (string, error) { return "% Unrecognized command", nil }
		}, "% Unrecognized command; ssh now reads as on", func(err error) bool {
			return errors.Is(err, ErrCliCommandRejected) && !errors.Is(err, ErrCliWrongAnswer)
		}},
		{"done, with a notice", func(s *serviceSwitch) {
			s.after = func(*serviceSwitch) (string, error) { return "Sessions may be closed.", nil }
		}, "Sessions may be closed.; ssh now reads as off", func(err error) bool { return errors.Is(err, ErrCliWrongAnswer) }},
		{"session ended by the command", func(s *serviceSwitch) {
			s.after = func(s *serviceSwitch) (string, error) { s.broken = unsent; return "", gone }
		}, "NOT KNOWN", func(err error) bool { return errors.Is(err, ErrCliTransport) && !errors.Is(err, ErrNothingChanged) }},
		{"session ended after the command", func(s *serviceSwitch) {
			s.after = func(s *serviceSwitch) (string, error) { s.broken = gone; return "", nil }
		}, "NOT KNOWN", func(err error) bool { return errors.Is(err, ErrCliTransport) && !errors.Is(err, ErrNothingChanged) }},
		{"refused, then unread", func(s *serviceSwitch) {
			s.inert = true
			s.after = func(s *serviceSwitch) (string, error) { s.broken = gone; return "% Unrecognized command", nil }
		}, `answered with "% Unrecognized command", but`, func(err error) bool { return errors.Is(err, ErrCliTransport) && !errors.Is(err, model.ErrNotReadBack) }},
		{"command not sent", func(s *serviceSwitch) {
			s.inert = true
			s.after = func(*serviceSwitch) (string, error) { return "", unsent }
		}, "nothing was copied or changed", func(err error) bool { return errors.Is(err, ErrNothingChanged) }},
		{"services not readable", func(s *serviceSwitch) { s.broken = gone }, "the services could not be read", func(err error) bool { return errors.Is(err, ErrNothingChanged) }},
	} {
		sess := &serviceSwitch{carrier: model.BackendSSH, on: servicesOn("ssh", "https")}
		tc.setup(sess)
		got, err := mustNewWriter(t, sess, mustGetModel(t, "gsm7252ps")).SetService(context.Background(), "ssh", false, true)
		if err == nil || !tc.is(err) || !strings.Contains(err.Error(), tc.says) || got.Changed {
			t.Errorf("%s: %+v, %v; want %q", tc.name, got, err, tc.says)
		}
		if n := len(sess.changes()); n > 1 {
			t.Errorf("%s: sent %q", tc.name, sess.changes())
		}
	}
}

func TestSetServiceUnsupported(t *testing.T) {
	for _, tc := range []struct {
		model   string
		service model.Service
		is      error
		says    string
	}{
		{"gsm7228ps", "http", model.ErrUnsupportedCapability, "S3300 firmware"},
		{"m4300-24x", "snmp", model.ErrUnsupportedCapability, "none that turns SNMP on or off"},
		{"gsm7228ps", "snmp", model.ErrUnsupportedCapability, "none that turns SNMP on or off"},
		{"m4300-24x", "ftp", model.ErrConfig, `unknown service "ftp"`},
	} {
		sess := &serviceSwitch{on: servicesOn("http", "ssh")}
		_, err := mustNewWriter(t, sess, mustGetModel(t, tc.model)).SetService(context.Background(), tc.service, false, true)
		if !errors.Is(err, tc.is) || !strings.Contains(err.Error(), tc.says) || len(sess.calls) > 0 {
			t.Errorf("%s on %s: %v, sent %q", tc.service, tc.model, err, sess.calls)
		}
	}
}

// A service that is on is no way in if the switch says that nobody gets in.
func TestTheLastWayInIsWhatTheSwitchSaysItIs(t *testing.T) {
	const http, telnet, ssh = "show ip http", "show telnetcon", "show ip ssh"
	for _, tc := range []struct {
		left          model.Service // the only other service that is on
		command, line string
		refusal       string // "" if it goes ahead
		warning       string
	}{
		{"ssh", ssh, "Max SSH Sessions Allowed: ..... 0", `ssh is on but lets nobody in ("Max SSH Sessions Allowed" is "0")`, `ssh is on but lets nobody in: "Max SSH Sessions Allowed" is "0"`},
		{"ssh", ssh, "Max SSH Sessions Allowed: ..... 5", "", "left on: ssh"},
		{"ssh", ssh, "Max SSH Sessions Allowed: ..... many", "", `whether ssh lets anybody in is not known: "Max SSH Sessions Allowed" is "many"`},
		{"ssh", ssh, "Keys Present: ..... None", `"Keys Present" is "None"`, "ssh is on but lets nobody in"},
		{"ssh", ssh, "Keys Present: .....", `ssh is on but may let nobody in ("Keys Present" is empty`, `whether ssh lets anybody in is not known: "Keys Present" is empty`},
		{"ssh", ssh, "Keys Present: ..... No", `"Keys Present" is "No"`, "ssh is on but lets nobody in"},
		{"ssh", ssh, "Keys Present: ..... Both", "", "left on: ssh"},
		{"ssh", ssh, "Keys Present: ..... Perhaps", "", `"Keys Present" is "Perhaps", which this library does not know`},
		{"https", http, "Certificate Present..... False", `"Certificate Present" is "False"`, "https is on but lets nobody in"},
		{"https", http, "Certificate Present..... True", "", "left on: https"},
		{"https", http, "Maximum Allowable HTTPS Sessions..... 0", `"Maximum Allowable HTTPS Sessions" is "0"`, "https is on but lets nobody in"},
		{"https", http, "Maximum Allowable HTTP Sessions..... 0", "", "left on: https"},
		{"http", http, "Maximum Allowable HTTP Sessions..... 0", `"Maximum Allowable HTTP Sessions" is "0"`, "http is on but lets nobody in"},
		{"telnet", telnet, "Maximum Number of Remote Connection Sessions..... 0", `"Maximum Number of Remote Connection Sessions" is "0"`, "telnet is on but lets nobody in"},
		{"telnet", telnet, "Maximum Number of Remote Connection Sessions..... 5", "", "left on: telnet"},
	} {
		off := model.ServiceHTTP
		if tc.left == off {
			off = model.ServiceHTTPS
		}
		sess := &serviceSwitch{carrier: model.BackendConsole, on: servicesOn(off, tc.left), lines: map[string]string{tc.command: "\n" + tc.line}}
		w := mustNewWriter(t, sess, mustGetModel(t, "m4300-24x"))
		_, err := w.SetService(context.Background(), off, false, false)
		if tc.refusal != "" && (!errors.Is(err, model.ErrLockOut) || !strings.Contains(err.Error(), tc.refusal) || len(sess.changes()) > 0) {
			t.Errorf("%s: %v, sent %q; want a refusal with %q", tc.line, err, sess.changes(), tc.refusal)
		}
		if tc.refusal == "" && err != nil {
			t.Errorf("%s: %v", tc.line, err)
		}
		sess.on[off] = true
		got, err := w.SetService(context.Background(), off, false, true)
		if text := strings.Join(got.Warnings, "\n"); err != nil || !strings.Contains(text, tc.warning) {
			t.Errorf("%s: %v, warnings:\n%s\nwant %q", tc.line, err, text, tc.warning)
		}
	}
}

// The service that the session goes over did let somebody in, whatever the page says.
func TestTheServiceInUseIsAWayIn(t *testing.T) {
	const http, telnet, ssh = "show ip http", "show telnetcon", "show ip ssh"
	for _, tc := range []struct {
		left          model.Service // the only other service that is on
		carrier       model.Backend
		command, line string
		refused       bool
	}{
		{"ssh", model.BackendSSH, ssh, "Keys Present: ..... None", false},
		{"ssh", model.BackendSSH, ssh, "Keys Present: ..... Perhaps", false},
		{"ssh", model.BackendSSH, ssh, "Max SSH Sessions Allowed: ..... 0", true},
		{"ssh", model.BackendTelnet, ssh, "Keys Present: ..... None", true},
		{"ssh", "", ssh, "Keys Present: ..... None", true},
		{"telnet", model.BackendTelnet, telnet, "Maximum Number of Remote Connection Sessions..... 0", true},
		{"telnet", model.BackendTelnet, telnet, "Allow New Telnet Sessions..... No", true},
		{"https", model.BackendSSH, http, "Certificate Present..... False", true},
	} {
		logins := "Yes"
		if strings.HasPrefix(tc.line, "Allow New Telnet") {
			logins = "" // the line is in tc
		}
		sess := &serviceSwitch{carrier: tc.carrier, on: servicesOn("http", tc.left), logins: logins, lines: map[string]string{tc.command: "\n" + tc.line}}
		got, err := mustNewWriter(t, sess, mustGetModel(t, "m4300-24x")).SetService(context.Background(), "http", false, false)
		if errors.Is(err, model.ErrLockOut) != tc.refused || !tc.refused && err != nil {
			t.Errorf("%s over %q: %v, want refused %v", tc.line, tc.carrier, err, tc.refused)
		}
		if text := strings.Join(got.Warnings, "\n"); strings.Contains(text, "lets nobody in") || strings.Contains(text, "not known:") ||
			!tc.refused && !strings.Contains(text, "although this session goes over ssh; a new login may fail") {
			t.Errorf("%s over %q: warnings:\n%s", tc.line, tc.carrier, text)
		}
	}
}

// "Every user can now log in" would contradict that a new login may fail.
func TestTurningOnSSHOverSSHWithoutAKnownHostKey(t *testing.T) {
	for line, all := range map[string]bool{"Keys Present: ..... None": false, "Keys Present: ..... Both": true} {
		sess := &serviceSwitch{carrier: model.BackendSSH, on: servicesOn("http"), lines: map[string]string{"show ip ssh": "\n" + line}}
		got, err := mustNewWriter(t, sess, mustGetModel(t, "m4300-24x")).SetService(context.Background(), "ssh", true, false)
		text := strings.Join(got.Warnings, "\n")
		if err != nil || strings.Contains(text, "every user") != all || strings.Contains(text, "a new login may fail") == all {
			t.Errorf("%s: %v, warnings:\n%s", line, err, text)
		}
	}
}

func TestTurningOnQuotesWhatTheSwitchHas(t *testing.T) {
	for _, tc := range []struct {
		service       model.Service
		command, line string
		says, not     string
	}{
		{"https", "show ip http", "Certificate Present..... True", `HTTPS needs a certificate; the switch says that "Certificate Present" is "True"`, "nobody in"},
		{"https", "show ip http", "Certificate Present..... No", "https is on but lets nobody in", "every user"},
		{"ssh", "show ip ssh", "Keys Present: ..... Both", `SSH needs host keys; the switch says that "Keys Present" is "Both"`, "nobody in"},
		{"ssh", "show ip ssh", "SSH Port: ..... 22", "SSH needs host keys; the switch does not say whether it has any", "nobody in"},
	} {
		sess := &serviceSwitch{carrier: model.BackendConsole, on: servicesOn("http"), lines: map[string]string{tc.command: "\n" + tc.line}}
		got, err := mustNewWriter(t, sess, mustGetModel(t, "m4300-24x")).SetService(context.Background(), tc.service, true, false)
		if text := strings.Join(got.Warnings, "\n"); err != nil || !strings.Contains(text, tc.says) || strings.Contains(text, tc.not) {
			t.Errorf("%s: %v, warnings:\n%s\nwant %q and not %q", tc.line, err, text, tc.says, tc.not)
		}
	}
}

// cancelSession cancels a context while the switch answers command.
type cancelSession struct {
	*serviceSwitch
	command string
	cancel  context.CancelFunc
}

func (s cancelSession) Run(ctx context.Context, command string) (string, error) {
	if ctx.Err() != nil {
		return "", ctx.Err() // as a session of the caller's may
	}
	if command == s.command {
		s.cancel()
	}
	return s.serviceSwitch.Run(ctx, command)
}

func TestSetServiceCancelledBeforeTheCommandChangedNothing(t *testing.T) {
	for _, command := range []string{"show ip http", "show ip ssh"} {
		ctx, cancel := context.WithCancel(context.Background())
		sess := cancelSession{&serviceSwitch{carrier: model.BackendConsole, on: servicesOn("http", "ssh")}, command, cancel}
		_, err := mustNewWriter(t, sess, mustGetModel(t, "m4300-24x")).SetService(ctx, "http", false, false)
		if !errors.Is(err, ErrNothingChanged) || !errors.Is(err, context.Canceled) || strings.Contains(err.Error(), "NOT KNOWN") || len(sess.changes()) > 0 {
			t.Errorf("cancelled during %q: %v, sent %q", command, err, sess.changes())
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	sess := cancelSession{&serviceSwitch{carrier: model.BackendConsole, on: servicesOn("http", "ssh")}, "no ip http server", cancel}
	_, err := mustNewWriter(t, sess, mustGetModel(t, "m4300-24x")).SetService(ctx, "http", false, false)
	if errors.Is(err, ErrNothingChanged) || err == nil || !strings.Contains(err.Error(), "NOT KNOWN") {
		t.Errorf("cancelled during the command itself: %v", err)
	}
}

func TestRunRefusedByAnEndedContextIsNotATransportError(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err := NewShellDriver(brokenTransport{}, ShellDriverConfig{}).Run(ctx, "no ip http server")
	if !notSent(err) || !errors.Is(err, context.Canceled) || errors.Is(err, ErrCliTransport) {
		t.Errorf("Run = %v", err)
	}
}
