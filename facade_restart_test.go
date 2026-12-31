package netgearswitch_test

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	netgearswitch "github.com/mithro/go-netgear-switch-library"
	"github.com/mithro/go-netgear-switch-library/fastpath"
	"github.com/mithro/go-netgear-switch-library/virtual"
	"github.com/mithro/go-netgear-switch-library/webui"
)

// These tests ask of a fake that really restarts what this library says about restarts.
// They show that the texts, the code and the fake agree, not what a real switch does.

func startRestarting(t *testing.T, key string, down time.Duration) *virtual.VirtualSwitch {
	t.Helper()
	return startWith(t, key, virtual.WithRestart(down), virtual.WithConsole(), virtual.WithCLIPassword(recordPassword), virtual.WithHTTPPassword(recordPassword))
}

func overSNMP(t *testing.T, vsw *virtual.VirtualSwitch, key string) *netgearswitch.Switch {
	t.Helper()
	return newSwitchAt(t, key, fmt.Sprintf("127.0.0.1:%d", vsw.SnmpPort), netgearswitch.WithSNMPCommunity("public"),
		netgearswitch.WithSNMPWriteCommunityResolver(func() (*string, error) { c := "public"; return &c, nil }))
}

// overCLI is a Switch for the command line over backend.
func overCLI(t *testing.T, vsw *virtual.VirtualSwitch, key string, backend netgearswitch.Backend) *netgearswitch.Switch {
	t.Helper()
	options := []netgearswitch.SwitchOption{
		netgearswitch.WithBackend(backend), netgearswitch.WithCLIPassword(recordPassword),
		netgearswitch.WithTelnetPort(vsw.TelnetPort), netgearswitch.WithHTTPSPort(max(vsw.HTTPSPort, 1)), netgearswitch.WithConsole(consolesOf(vsw)[0], 0),
	}
	if vsw.SSHPort != 0 {
		options = append(options, netgearswitch.WithSSHPort(vsw.SSHPort))
	}
	return newSwitchAt(t, key, "127.0.0.1", options...)
}

func overTheWeb(t *testing.T, vsw *virtual.VirtualSwitch, key string) *netgearswitch.Switch {
	t.Helper()
	return newSwitchAt(t, key, fmt.Sprintf("127.0.0.1:%d", vsw.HTTPPort), netgearswitch.WithHTTPPassword(recordPassword), netgearswitch.WithBackend(netgearswitch.BackendHTTP))
}

// rebootNow reboots vsw with the library, over telnet or on the web page of a model
// without a command line.
func rebootNow(t *testing.T, vsw *virtual.VirtualSwitch, key string) {
	t.Helper()
	m, err := netgearswitch.GetModel(key)
	if err != nil {
		t.Fatal(err)
	}
	if vsw.TelnetPort == 0 {
		w, err := webui.NewWriter(webui.NewHTTPClient(fmt.Sprintf("127.0.0.1:%d", vsw.HTTPPort), recordPassword, webui.HTTPSpecs[key]), m)
		if err != nil {
			t.Fatal(err)
		}
		if err := w.Reboot(t.Context(), true); !errors.Is(err, netgearswitch.ErrHTTPUnexpectedPage) {
			t.Fatalf("Reboot = %v, want the fake's made-up reply", err)
		}
	} else {
		transport, err := fastpath.NewTelnetTransport(fastpath.TelnetConfig{Host: "127.0.0.1", Port: vsw.TelnetPort, Username: "admin", Password: recordPassword, Timeout: 20 * time.Second})
		if err != nil {
			t.Fatal(err)
		}
		driver := fastpath.NewShellDriver(transport, fastpath.ShellDriverConfig{})
		defer func() { _ = driver.Close() }()
		if err := driver.Setup(t.Context()); err != nil {
			t.Fatal(err)
		}
		w, err := fastpath.NewWriter(driver, m)
		if err != nil {
			t.Fatal(err)
		}
		if err := w.Reboot(t.Context(), true); err != nil {
			t.Fatal(err)
		}
	}
	vsw.State.LockState()
	defer vsw.State.UnlockState()
	if vsw.State.Reboots != 1 {
		t.Fatalf("%d reboots", vsw.State.Reboots)
	}
}

func descriptionOf(t *testing.T, sw *netgearswitch.Switch, port int) string {
	t.Helper()
	ports, err := sw.GetPorts(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range ports {
		if p.Port == port && p.Description != nil {
			return *p.Description
		}
	}
	return ""
}

// Whatever saves, a restart keeps what was changed before it and loses what was changed
// after it.
func TestARestartKeepsWhatWasSaved(t *testing.T) {
	t.Parallel()
	save := func(backend netgearswitch.Backend) func(*testing.T, *virtual.VirtualSwitch, string) error {
		return func(t *testing.T, vsw *virtual.VirtualSwitch, key string) error {
			t.Helper()
			sw := overSNMP(t, vsw, key)
			if backend != netgearswitch.BackendSNMP {
				sw = overCLI(t, vsw, key, backend)
			}
			_, err := sw.SaveConfig(t.Context(), netgearswitch.Write{})
			return errors.Join(err, sw.Close())
		}
	}
	webLogin := func(t *testing.T, vsw *virtual.VirtualSwitch, key string) error {
		t.Helper()
		_, err := overTheWeb(t, vsw, key).GetPorts(t.Context())
		return err
	}
	certificate := func(t *testing.T, vsw *virtual.VirtualSwitch, key string) error {
		t.Helper()
		sw := overCLI(t, vsw, key, netgearswitch.BackendSSH)
		defer func() { _ = sw.Close() }()
		return sw.UploadCertificateSCP(t.Context(), netgearswitch.SCPCertificate{Source: "user@host", Password: "pw", RemoteDir: "/staging"}, true)
	}
	for _, tc := range []struct {
		key, how string
		save     func(*testing.T, *virtual.VirtualSwitch, string) error
		kept     bool
	}{
		{"gsm7252ps", "snmp", save(netgearswitch.BackendSNMP), true},
		{"gsm7252ps", "ssh", save(netgearswitch.BackendSSH), true},
		{"gsm7252ps", "telnet", save(netgearswitch.BackendTelnet), true},
		{"gsm7252ps", "console", save(netgearswitch.BackendConsole), true},
		{"gsm7252ps", "a certificate over SCP", certificate, true},
		{"gsm7252ps", "a web login", webLogin, false},
		{"gsm7228ps", "snmp", save(netgearswitch.BackendSNMP), true},
		{"gsm7228ps", "telnet", save(netgearswitch.BackendTelnet), true},
		{"gsm7228ps", "a web login", webLogin, true}, // as LoginWarning says
		{"m4300-24x", "ssh", save(netgearswitch.BackendSSH), true},
		{"m4300-24x", "console", save(netgearswitch.BackendConsole), true},
		{"m4300-24x", "a web login", webLogin, false},
		{"m4300-16x", "telnet", save(netgearswitch.BackendTelnet), true},
		{"m4300-16x", "a certificate over SCP", certificate, true},
	} {
		t.Run(tc.key+" "+tc.how, func(t *testing.T) {
			t.Parallel()
			vsw := startRestarting(t, tc.key, 0)
			sw := overSNMP(t, vsw, tc.key)
			before := descriptionOf(t, sw, 5)
			if warned := sw.LoginWarning(netgearswitch.BackendHTTP) != ""; tc.how == "a web login" && warned != tc.kept {
				t.Errorf("LoginWarning is there: %v", warned)
			}
			if err := sw.SetPortDescription(t.Context(), 3, "first", netgearswitch.Write{}); err != nil {
				t.Fatal(err)
			}
			if err := tc.save(t, vsw, tc.key); err != nil {
				t.Fatal(err)
			}
			if err := sw.SetPortDescription(t.Context(), 5, "second", netgearswitch.Write{}); err != nil {
				t.Fatal(err)
			}
			rebootNow(t, vsw, tc.key)
			if got := descriptionOf(t, sw, 3); (got == "first") != tc.kept {
				t.Errorf("after the restart port 3 has %q, want it kept: %v", got, tc.kept)
			}
			if got := descriptionOf(t, sw, 5); got != before {
				t.Errorf("after the restart port 5 has %q, want %q", got, before)
			}
		})
	}
}

// A save over SNMP takes effect when the switch says that it is complete, so SaveConfig
// must wait for that.
func TestARestartDuringASaveLosesIt(t *testing.T) {
	t.Parallel()
	vsw := startRestarting(t, "gsm7252ps", 0)
	vsw.State.LockState()
	vsw.State.SaveConfig.InProcess = time.Hour
	vsw.State.UnlockState()
	sw := overSNMP(t, vsw, "gsm7252ps")
	if err := sw.SetPortDescription(t.Context(), 3, "first", netgearswitch.Write{}); err != nil {
		t.Fatal(err)
	}
	timeouts := netgearswitch.DefaultSaveConfigTimeouts()
	timeouts.Timeout = 300 * time.Millisecond
	if _, err := sw.SaveConfig(t.Context(), netgearswitch.Write{}, netgearswitch.WithSaveConfigTimeouts(timeouts)); err == nil {
		t.Error("SaveConfig reported a save that was still in process")
	}
	rebootNow(t, vsw, "gsm7252ps")
	if got := descriptionOf(t, sw, 3); got == "first" {
		t.Error("the change is still there")
	}
}

// What the results of these writes say: a restart undoes them unless they are saved.
func TestARestartUndoesWhatWritesCallNotSaved(t *testing.T) {
	t.Parallel()
	const name = "test-new"
	// has reports whether the switch has a community that is as is says.
	has := func(is func(netgearswitch.SNMPCommunity) bool) func(*testing.T, *netgearswitch.Switch) bool {
		return func(t *testing.T, sw *netgearswitch.Switch) bool {
			t.Helper()
			access, err := sw.GetSNMPAccess(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			return slices.ContainsFunc(access.Communities, is)
		}
	}
	named := func(name string) func(netgearswitch.SNMPCommunity) bool {
		return func(c netgearswitch.SNMPCommunity) bool { return c.Name.Is(netgearswitch.NewSNMPCommunityName(name)) }
	}
	add := func(t *testing.T, sw *netgearswitch.Switch) []string {
		t.Helper()
		got, err := sw.AddSNMPCommunity(t.Context(), netgearswitch.NewSNMPCommunityName(name), netgearswitch.SNMPCommunitySettings{Access: netgearswitch.SNMPReadOnly, AllowFrom: "any"}, netgearswitch.Write{Force: true})
		if err != nil {
			t.Fatal(err)
		}
		return got.Warnings
	}
	sshOn := func(t *testing.T, sw *netgearswitch.Switch) bool {
		t.Helper()
		services, err := sw.GetServices(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		i := slices.IndexFunc(services, func(s netgearswitch.ServiceStatus) bool { return s.Name == "ssh" })
		return services[i].Enabled
	}
	sshOff := func(t *testing.T, sw *netgearswitch.Switch) []string {
		t.Helper()
		got, err := sw.SetService(t.Context(), "ssh", false, netgearswitch.Write{Force: true})
		if err != nil {
			t.Fatal(err)
		}
		return got.Warnings
	}
	position := 1 // the community that the fakes have from the start
	one := netgearswitch.SNMPCommunityRef{Position: &position}
	const from = "192.0.2.7"
	restrict := func(t *testing.T, sw *netgearswitch.Switch) []string {
		t.Helper()
		got, err := sw.ChangeSNMPCommunity(t.Context(), one, netgearswitch.SNMPCommunitySettings{AllowFrom: from}, netgearswitch.Write{Force: true})
		if err != nil {
			t.Fatal(err)
		}
		return got.Warnings
	}
	remove := func(t *testing.T, sw *netgearswitch.Switch) []string {
		t.Helper()
		got, err := sw.RemoveSNMPCommunity(t.Context(), one, netgearswitch.Write{Force: true})
		if err != nil {
			t.Fatal(err)
		}
		return got.Warnings
	}
	over := func(backend netgearswitch.Backend) func(*testing.T, *virtual.VirtualSwitch, string) *netgearswitch.Switch {
		return func(t *testing.T, vsw *virtual.VirtualSwitch, key string) *netgearswitch.Switch {
			t.Helper()
			return overCLI(t, vsw, key, backend)
		}
	}
	overTelnet := func(t *testing.T, vsw *virtual.VirtualSwitch, key string) *netgearswitch.Switch {
		t.Helper()
		return overCLI(t, vsw, key, netgearswitch.BackendTelnet)
	}
	for _, key := range []string{"gsm7252ps", "gsm7228ps", "m4300-24x", "m4300-16x"} {
		for what, write := range map[string]struct {
			over func(*testing.T, *virtual.VirtualSwitch, string) *netgearswitch.Switch
			do   func(*testing.T, *netgearswitch.Switch) []string
			done func(*testing.T, *netgearswitch.Switch) bool
		}{
			"a community":                          {overSNMP, add, has(named(name))},
			"a community over ssh":                 {over(netgearswitch.BackendSSH), add, has(named(name))},
			"a changed community over telnet":      {overTelnet, restrict, has(func(c netgearswitch.SNMPCommunity) bool { return c.AllowFrom == from })},
			"a removed community over the console": {over(netgearswitch.BackendConsole), remove, func(t *testing.T, sw *netgearswitch.Switch) bool { t.Helper(); return !has(named("public"))(t, sw) }},
			"a service":                            {overTelnet, sshOff, func(t *testing.T, sw *netgearswitch.Switch) bool { t.Helper(); return !sshOn(t, sw) }},
		} {
			if key == "gsm7228ps" && what != "a community" {
				continue // its command line has no list of services or communities here
			}
			for _, how := range []string{"not saved", "saved"} {
				t.Run(key+" "+what+" "+how, func(t *testing.T) {
					t.Parallel()
					vsw := startRestarting(t, key, 0)
					sw := write.over(t, vsw, key)
					if warnings := strings.Join(write.do(t, sw), " "); !strings.Contains(warnings, "the change is not saved") {
						t.Errorf("the warnings are %q", warnings)
					}
					if !write.done(t, sw) {
						t.Fatal("the change was not made")
					}
					if how == "saved" {
						if _, err := overTelnet(t, vsw, key).SaveConfig(t.Context(), netgearswitch.Write{}); err != nil {
							t.Fatal(err)
						}
					}
					_ = sw.Close() // the console takes one at a time
					rebootNow(t, vsw, key)
					if got := write.done(t, write.over(t, vsw, key)); got != (how == "saved") {
						t.Errorf("after the restart the change is there: %v", got)
					}
				})
			}
		}
	}
}

// LogoutWarning agrees with the fake for both meanings of "Any unsaved changes are lost": that the
// logout itself takes a change back, and that only a restart does. Without a warning
// neither does.
func TestLogoutWarningAgreesWithTheFake(t *testing.T) {
	t.Parallel()
	for _, saves := range []bool{false, true} {
		for _, logoutLoses := range []bool{false, true} {
			t.Run(fmt.Sprintf("saved %v, logout loses %v", saves, logoutLoses), func(t *testing.T) {
				t.Parallel()
				const key = "m4300-24x"
				vsw := startRestarting(t, key, 0)
				vsw.State.LockState()
				vsw.State.Shell.LogoutLosesUnsaved = logoutLoses
				vsw.State.UnlockState()
				sw := overCLI(t, vsw, key, netgearswitch.BackendConsole)
				if err := sw.CreateVlan(t.Context(), 100, "x", netgearswitch.Write{}); err != nil {
					t.Fatal(err)
				}
				if saves {
					if _, err := sw.SaveConfig(t.Context(), netgearswitch.Write{}); err != nil {
						t.Fatal(err)
					}
				}
				if warned := sw.LogoutWarning() != ""; warned == saves {
					t.Errorf("LogoutWarning is there: %v", warned)
				}
				if err := sw.Close(); err != nil {
					t.Fatal(err)
				}
				there := func() bool {
					vsw.State.LockState()
					defer vsw.State.UnlockState()
					return vsw.State.Vlans[100] != nil
				}
				if got := there(); got != (saves || !logoutLoses) {
					t.Errorf("after the logout the VLAN is there: %v", got)
				}
				rebootNow(t, vsw, key)
				if got := there(); got != saves {
					t.Errorf("after the restart the VLAN is there: %v", got)
				}
			})
		}
	}
}

// Over every backend: no answer while the switch is down, and answers afterwards.
func TestNothingAnswersDuringARestart(t *testing.T) {
	t.Parallel()
	const down = 4 * time.Second
	for _, tc := range []struct {
		key      string
		backends []netgearswitch.Backend
	}{
		{"m4300-24x", []netgearswitch.Backend{netgearswitch.BackendSNMP, netgearswitch.BackendSSH, netgearswitch.BackendTelnet, netgearswitch.BackendConsole, netgearswitch.BackendHTTP}},
		{"gs105pe", []netgearswitch.Backend{netgearswitch.BackendNSDP, netgearswitch.BackendHTTP}},
	} {
		for _, backend := range tc.backends {
			t.Run(tc.key+" "+string(backend), func(t *testing.T) {
				t.Parallel()
				vsw := startRestarting(t, tc.key, down)
				read := func(within time.Duration) error {
					ctx, cancel := context.WithTimeout(t.Context(), within)
					defer cancel()
					var sw *netgearswitch.Switch
					switch backend {
					case netgearswitch.BackendHTTP:
						sw = overTheWeb(t, vsw, tc.key)
					case netgearswitch.BackendSNMP:
						sw = overSNMP(t, vsw, tc.key)
					case netgearswitch.BackendNSDP:
						sw = nsdpFacadeFor(t, vsw, tc.key)
					default:
						sw = overCLI(t, vsw, tc.key, backend)
					}
					defer func() { _ = sw.Close() }()
					_, err := sw.GetPorts(ctx, netgearswitch.WithReadBackend(backend))
					return err
				}
				if err := read(30 * time.Second); err != nil {
					t.Fatalf("before: %v", err)
				}
				rebootNow(t, vsw, tc.key)
				until := time.Now().Add(down)
				if err := read(time.Second); err == nil {
					t.Error("a read worked during the restart")
				}
				time.Sleep(time.Until(until))
				if err := read(30 * time.Second); err != nil {
					t.Errorf("after: %v", err)
				}
			})
		}
	}
}

// The counters and the event log start again, and a Switch from before goes on.
func TestARestartClearsWhatIsCounted(t *testing.T) {
	t.Parallel()
	const key = "gsm7252ps"
	vsw := startRestarting(t, key, 0)
	sw := overSNMP(t, vsw, key)
	if log, err := sw.GetEventLog(t.Context()); err != nil || log.Total == 0 {
		t.Fatalf("%d events, %v", log.Total, err)
	}
	sum := func() (n uint64) {
		stats, err := sw.GetStats(t.Context())
		if err != nil || len(stats) == 0 {
			t.Fatalf("%d ports, %v", len(stats), err)
		}
		for _, s := range stats {
			if s.RxBytes == nil {
				t.Fatalf("port %d has no counter", s.Port)
			}
			n += *s.RxBytes
		}
		return n
	}
	if sum() == 0 {
		t.Error("nothing was received before the restart")
	}
	rebootNow(t, vsw, key)
	if n := sum(); n != 0 {
		t.Errorf("%d bytes received after the restart", n)
	}
	if log, err := sw.GetEventLog(t.Context()); err != nil || log.Total != 0 || len(log.Events) != 0 {
		t.Errorf("after the restart: %+v, %v", log, err)
	}
}
