package virtual

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/mithro/go-netgear-switch-library/fastpath"
	"github.com/mithro/go-netgear-switch-library/model"
	"github.com/mithro/go-netgear-switch-library/nsdp"
	"github.com/mithro/go-netgear-switch-library/webui"
)

// scramble changes every setting that a save stores, straight in st.
func scramble(st *State) {
	for port, p := range st.Ports {
		text := "scrambled"
		p.Description, p.FlowControl = &text, !p.FlowControl
		p.setPhysicalMode("100 Full")
		p.AutonegAdmin, p.SpeedAdmin, p.DuplexAdminMode = "2", "100", "2"
		p.setAdmin(!p.Admin)
		st.Pvids[port] = 77
		st.SwitchportMode[port] = 2
		st.SwitchportAccessVlan[port], st.SwitchportNativeVlan[port] = 77, 77
		st.SwitchportAllowedVlans[port] = []byte{1, 2, 3}
		st.SwitchportGeneralUntagged[port] = map[int]bool{77: true}
		st.SwitchportGeneralTagged[port] = map[int]bool{78: true}
	}
	for port, p := range st.Poe {
		st.ApplyPoeAdmin(port, !p.Admin)
	}
	for port, c := range st.PoeConfig {
		c.Priority, c.LimitMw, c.LimitType, c.PowerMode, c.DetectionType = "Critical", 1234, "x", "x", "x"
		st.PoeConfig[port] = c
	}
	st.Vlans[77] = &VlanSim{Name: "scrambled", Member: map[int]bool{1: true}, Untagged: map[int]bool{1: true}}
	st.Hostname, st.Mgmt.Address, st.Syslog.AdminMode = "scrambled", "192.0.2.99", 1
	st.Syslog.Collectors = append(st.Syslog.Collectors, SyslogCollectorSim{Host: "192.0.2.9", Index: 9})
	st.Users = append(st.Users, UserSim{Name: "scrambled"})
	for name, s := range st.Services {
		s.Enabled = !s.Enabled
		st.Services[name] = s
	}
	st.SNMPCommunities = append(st.SNMPCommunities, SNMPCommunitySim{Name: "scrambled"})
	st.SNMPv3Users = append(st.SNMPv3Users, SNMPv3UserSim{Name: "scrambled"})
}

// Nothing is left of a change to any setting on any model, and nothing that is measured is
// lost. The saved copy can be restored again and again.
func TestARestartRestoresEverySetting(t *testing.T) {
	for _, m := range model.Models() {
		sw, err := NewVirtualSwitch(m.Key, WithRestart(0))
		if err != nil {
			t.Fatal(err)
		}
		st := sw.State
		st.SaveConfig.SavesAtOnce = false
		before := st.runningConfig()
		links := func() (n int) {
			for _, p := range st.Ports {
				if p.Link {
					n++
				}
			}
			return n
		}
		linked := links()
		for range 2 {
			scramble(st)
			if !st.Unsaved() {
				t.Errorf("%s: a change to everything counts as saved", m.Key)
			}
			st.reboot()()
			if got := st.runningConfig(); got != before {
				t.Errorf("%s: after the restart\n%s\nwant\n%s", m.Key, got, before)
			}
			if got := links(); got != linked {
				t.Errorf("%s: %d links after the restart, want %d", m.Key, got, linked)
			}
		}
	}
}

// PoE that is turned off takes the link with it, and a restart gives both back. The device
// on the port is still the one that is there now.
func TestARestartAfterPoEWasTurnedOff(t *testing.T) {
	sw, err := NewVirtualSwitch("gsm7252ps", WithRestart(0))
	if err != nil {
		t.Fatal(err)
	}
	st := sw.State
	port := 1
	for !st.Ports[port].Link || !st.Poe[port].Admin {
		port++
	}
	config := st.PoeConfig[port]
	config.Class, config.Priority = config.Class+1, "Critical"
	st.PoeConfig[port] = config
	if !st.Unsaved() {
		t.Error("another PoE priority counts as saved")
	}
	st.ApplyPoeAdmin(port, false)
	st.reboot()()
	if got := st.PoeConfig[port]; !st.Ports[port].Link || !st.Poe[port].Admin || got.Class != config.Class || got.Priority == "Critical" {
		t.Errorf("port %d after the restart: link %v, PoE %+v, %+v", port, st.Ports[port].Link, st.Poe[port], got)
	}
}

// A request on a connection from before the restart gets no answer either.
func TestAWebRequestDuringARestart(t *testing.T) {
	sw, err := NewVirtualSwitch("gs105pe", WithRestart(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	face := NewHTTPFace(sw.State, webui.HTTPSpecs["gs105pe"], "password", "127.0.0.1")
	sw.State.reboot()()
	defer func() {
		if got := recover(); got != http.ErrAbortHandler { //nolint:errorlint // what net/http looks for
			t.Errorf("the handler ended with %v", got)
		}
	}()
	face.serveHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/login.cgi", nil))
}

func TestSavesAtOnce(t *testing.T) {
	for _, m := range model.Models() {
		sw, err := NewVirtualSwitch(m.Key, WithRestart(0))
		if err != nil {
			t.Fatal(err)
		}
		sw.State.Hostname = "changed"
		sw.State.reboot()()
		want := m.Key == "gs105pe" || m.Key == "gs110emx" || m.Key == "gs305ep" || m.Key == "gs728tpp"
		if kept := sw.State.Hostname == "changed"; kept != want {
			t.Errorf("%s: an unsaved change is kept: %v", m.Key, kept)
		}
	}
}

// By default a reboot is only counted.
func TestARebootOnlyCountsUnlessToldToRestart(t *testing.T) {
	sw, err := NewVirtualSwitch("gsm7252ps")
	if err != nil {
		t.Fatal(err)
	}
	st := sw.State
	st.Hostname = "changed"
	ended := st.boot.ended
	st.reboot()()
	if st.Reboots != 1 || st.Hostname != "changed" || !st.Unsaved() || st.EventLog.Total == 0 || ended.Err() != nil {
		t.Errorf("%d reboots, host name %q, unsaved %v, %d events, connections ended: %v", st.Reboots, st.Hostname, st.Unsaved(), st.EventLog.Total, ended.Err())
	}
}

// The dialogues of reload_test.go, on a switch that restarts: what the client reports is
// the same, and a change is lost exactly if the switch rebooted.
func TestReloadOfASwitchThatRestarts(t *testing.T) {
	for kind, open := range socketShells {
		for name, c := range reloadCases {
			t.Run(kind+"/"+name, func(t *testing.T) {
				t.Parallel()
				if c.sim.AfterYes == ReloadSilent {
					c.sim.Pause = 0
				}
				checkReloadRestarts(t, open, c)
			})
		}
	}
}

func checkReloadRestarts(t *testing.T, open openShell, c reloadCase) {
	t.Helper()
	const key = "m4300-24x"
	sw, err := NewVirtualSwitch(key, WithRestart(3*time.Second))
	if err != nil {
		t.Fatal(err)
	}
	st := sw.State
	st.Hostname, st.Reload = "unsaved", c.sim
	m, err := model.GetModel(key)
	if err != nil {
		t.Fatal(err)
	}
	timeout := 20 * time.Second
	if c.silent {
		timeout = 2 * time.Second // less than the restart takes
	}
	w, err := fastpath.NewWriter(open(t, st, m, timeout), m)
	if err != nil {
		t.Fatal(err)
	}
	err = w.Reboot(t.Context(), true)
	if !errors.Is(err, c.kind) || err != nil && !strings.Contains(err.Error(), c.says) {
		t.Errorf("Reboot = %v, want %v and %q", err, c.kind, c.says)
	}
	st.LockState()
	defer st.UnlockState()
	if kept := st.Hostname == "unsaved"; st.Reboots != c.reboots || kept != (c.reboots == 0) {
		t.Errorf("%d reboots, the change is kept: %v; want %d reboots", st.Reboots, kept, c.reboots)
	}
}

// An idle SSH or telnet session ends although nobody types anything, and so does an open
// connection to the web server.
func TestARestartEndsIdleConnections(t *testing.T) {
	sw, err := NewVirtualSwitch("m4300-24x", WithRestart(0))
	if err != nil {
		t.Fatal(err)
	}
	if err := sw.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = sw.Stop() }()
	for name, port := range map[string]int{"ssh": sw.SSHPort, "telnet": sw.TelnetPort, "http": sw.HTTPPort, "https": sw.HTTPSPort} {
		conn, err := net.Dial("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
		if err != nil {
			t.Fatal(err)
		}
		if name == "http" { // one that is kept for the next request
			_, _ = io.WriteString(conn, "GET / HTTP/1.1\r\nHost: x\r\n\r\n")
		}
		r := bufio.NewReader(conn)
		if name != "https" { // where the client speaks first
			if _, err := r.ReadByte(); err != nil {
				t.Fatalf("%s: %v", name, err)
			}
		} else {
			time.Sleep(200 * time.Millisecond) // until it was accepted
		}
		sw.State.LockState()
		hangUp := sw.State.reboot()
		sw.State.UnlockState()
		hangUp()
		_ = conn.SetReadDeadline(time.Now().Add(10 * time.Second))
		if _, err := io.Copy(io.Discard, r); errors.Is(err, context.DeadlineExceeded) || isTimeout(err) {
			t.Errorf("%s: still connected after the restart", name)
		}
		_ = conn.Close()
	}
}

func isTimeout(err error) bool {
	var timeout net.Error
	return errors.As(err, &timeout) && timeout.Timeout()
}

// typeInto types into a command line and returns what it prints, which ends with until.
func typeInto(t *testing.T, keys net.Conn, lines *bufio.Reader, typed, until string) string {
	t.Helper()
	_ = keys.SetDeadline(time.Now().Add(30 * time.Second))
	if _, err := io.WriteString(keys, typed); err != nil {
		t.Fatal(err)
	}
	var got strings.Builder
	for !strings.HasSuffix(got.String(), until) {
		b, err := lines.ReadByte()
		if err != nil {
			t.Fatalf("%q, then %v", got.String(), err)
		}
		got.WriteByte(b)
	}
	return got.String()
}

// The console is silent while the switch is down, forgets what is typed then, and asks for
// the login afterwards. Another way of rebooting ends its session too.
func TestTheConsoleAcrossARestart(t *testing.T) {
	const down = 1500 * time.Millisecond
	for _, own := range []bool{true, false} {
		sw, err := NewVirtualSwitch("m4300-24x", WithRestart(down), WithConsole())
		if err != nil {
			t.Fatal(err)
		}
		st := sw.State
		if err := sw.Start(); err != nil {
			t.Fatal(err)
		}
		keys, err := net.Dial("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(sw.ConsolePort)))
		if err != nil {
			t.Fatal(err)
		}
		lines := bufio.NewReader(keys)
		say := func(typed, until string) string { t.Helper(); return typeInto(t, keys, lines, typed, until) }
		say("\r", "User:")
		say("admin\r", "Password:")
		say("password\r", ">")
		if own {
			say("reload\r", "(y/n) ")
			say("y", "y\r\n")
		} else {
			st.LockState()
			hangUp := st.reboot()
			st.UnlockState()
			hangUp()
		}
		var upAt time.Time
		for upAt.IsZero() { // it echoes the "y" before it reboots
			st.LockState()
			upAt = st.boot.upAt
			st.UnlockState()
		}
		if _, err := io.WriteString(keys, "typed too early\r"); err != nil {
			t.Fatal(err)
		}
		_ = keys.SetReadDeadline(upAt)
		if b, err := lines.ReadByte(); !isTimeout(err) {
			t.Errorf("own %v: the console shows %q while the switch is down, %v", own, b, err)
		}
		time.Sleep(time.Until(upAt))
		if got := say("\r", ":"); got != "\r\nUser:" {
			t.Errorf("own %v: after the restart the console shows %q", own, got)
		}
		say("admin\r", "Password:")
		say("password\r", ">")
		_ = keys.Close()
		if err := sw.Stop(); err != nil {
			t.Error(err)
		}
	}
}

// Web logins from before a restart are no longer good, on the models that check.
func TestARestartEndsWebSessions(t *testing.T) {
	for _, key := range []string{"gs110emx", "gs728tpp"} {
		sw, err := NewVirtualSwitch(key, WithRestart(0))
		if err != nil {
			t.Fatal(err)
		}
		if err := sw.Start(); err != nil {
			t.Fatal(err)
		}
		held := func() int {
			if key == "gs110emx" {
				return sw.httpFace.HeldSessions()
			}
			sw.State.LockState()
			defer sw.State.UnlockState()
			return len(sw.httpFace.cookies)
		}
		c := webui.NewHTTPClient(net.JoinHostPort("127.0.0.1", strconv.Itoa(sw.HTTPPort)), "password", webui.HTTPSpecs[key])
		r, err := webui.NewReader(c, sw.modelInfo)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := r.GetPorts(t.Context()); err != nil || held() != 1 {
			t.Fatalf("%s: %d sessions, %v", key, held(), err)
		}
		sw.State.LockState()
		logins := sw.httpFace.logins
		hangUp := sw.State.reboot()
		sw.httpFace.endOldSessions()
		left := len(sw.httpFace.cookies) + len(sw.httpFace.sessions)
		sw.State.UnlockState()
		hangUp()
		if left != 0 {
			t.Errorf("%s: %d sessions after the restart", key, left)
		}
		// The first call after it says that the session is lost; only the gs728tpp's client
		// logs in again at once.
		if _, err := r.GetPorts(t.Context()); key == "gs110emx" && !errors.Is(err, model.ErrHTTPAuth) || key != "gs110emx" && err != nil {
			t.Errorf("%s: right after the restart: %v", key, err)
		}
		if _, err := r.GetPorts(t.Context()); err != nil {
			t.Errorf("%s: the client did not log in again: %v", key, err)
		}
		if key == "gs110emx" && sw.httpFace.logins != logins+1 {
			t.Errorf("%d logins, want one more than %d", sw.httpFace.logins, logins)
		}
		_ = c.Logout(t.Context())
		if err := sw.Stop(); err != nil {
			t.Error(err)
		}
	}
}

// The gs728tpp shows its uptime on a web page.
func TestARestartSetsTheUptimeOfTheWebPage(t *testing.T) {
	sw, err := NewVirtualSwitch("gs728tpp", WithRestart(0))
	if err != nil {
		t.Fatal(err)
	}
	if page := RenderGS728TPPDeviceInfoAndSensors(sw.State); !strings.Contains(page, "<systemUpTime>1366421600<") {
		t.Errorf("before: %s", page)
	}
	sw.State.reboot()()
	if page := RenderGS728TPPDeviceInfoAndSensors(sw.State); !strings.Contains(page, "<systemUpTime>0<") || !strings.Contains(page, "<upTime>0<") {
		t.Errorf("after: %s", page)
	}
}

// The lock after wrong NSDP passwords ends with a restart, and so does the last salt.
func TestARestartEndsTheLockoutOverNSDP(t *testing.T) {
	sw, err := NewVirtualSwitch("gs110emx", WithRestart(0))
	if err != nil {
		t.Fatal(err)
	}
	face := NewNsdpFace(sw.State, "127.0.0.1")
	face.authFailures = v2SilenceAt
	face.nextSalt()
	read := nsdp.Packet{Op: nsdp.OpReadRequest}
	if reply, err := face.handle(read); err != nil || reply == nil || face.authFailures != v2SilenceAt || !face.saltIssued() {
		t.Errorf("before: %v, %v, %d failures", reply, err, face.authFailures)
	}
	sw.State.reboot()()
	if reply, err := face.handle(read); err != nil || reply == nil || face.authFailures != 0 || face.saltIssued() {
		t.Errorf("after: %v, %v, %d failures", reply, err, face.authFailures)
	}
}

// rebootBy reboots st as somebody else does, and leaves the closing of connections for later.
func rebootBy(st *State) (hangUp func()) {
	st.LockState()
	defer st.UnlockState()
	return st.reboot()
}

// A question that is open when somebody else reboots the switch is gone: the key that
// would have answered it does nothing, and Enter shows the login.
func TestAQuestionDoesNotSurviveARestart(t *testing.T) {
	for name, tc := range map[string]struct{ command, question, answer string }{
		"save before a reload": {"reload", "save them now? (y/n) ", "y\r"},
		"reload":               {"reload", "reload the stack? (y/n) ", "y\r"},
		"write memory":         {"write memory", "to save? (y/n) ", "y\r"},
		"logout":               {"logout", "save them now? (y/n) ", "y\r"},
		"half a command":       {"", "", "ad\r"},
		"password":             {"", "Password:", "password\r"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			sw, err := NewVirtualSwitch("m4300-24x", WithRestart(0), WithConsole())
			if err != nil {
				t.Fatal(err)
			}
			st := sw.State
			st.Shell.LogoutAsks, st.Reload.AfterYes = true, ReloadSilent
			if name != "reload" {
				st.Hostname = "unsaved"
			}
			if err := sw.Start(); err != nil {
				t.Fatal(err)
			}
			defer func() { _ = sw.Stop() }()
			keys, err := net.Dial("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(sw.ConsolePort)))
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = keys.Close() }()
			lines := bufio.NewReader(keys)
			say := func(typed, until string) string { t.Helper(); return typeInto(t, keys, lines, typed, until) }
			say("\r", "User:")
			say("admin\r", "Password:")
			if name != "password" {
				say("password\r", ">")
				if name == "half a command" {
					if _, err := io.WriteString(keys, "relo"); err != nil {
						t.Fatal(err)
					}
				} else {
					say(tc.command+"\r", tc.question)
				}
			}
			rebootBy(st)()
			if got := say(tc.answer, ":"); !strings.HasSuffix(got, "\r\nUser:") || strings.Contains(got, ">") {
				t.Errorf("the console shows %q", got)
			}
			st.LockState()
			defer st.UnlockState()
			if st.Reboots != 1 || st.Unsaved() || st.ScpCertDeploy != nil {
				t.Errorf("%d reboots, unsaved %v, saved over the command line %v; want 1 and nothing else", st.Reboots, st.Unsaved(), st.ScpCertDeploy != nil)
			}
		})
	}
}

// ReloadSilent on the console, which has no connection to close: Enter shows the login once
// the switch is back.
func TestASilentReloadOnTheConsole(t *testing.T) {
	const down = 500 * time.Millisecond
	sw, err := NewVirtualSwitch("m4300-24x", WithRestart(down), WithConsole())
	if err != nil {
		t.Fatal(err)
	}
	sw.State.Reload.AfterYes = ReloadSilent
	if err := sw.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = sw.Stop() }()
	keys, err := net.Dial("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(sw.ConsolePort)))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = keys.Close() }()
	lines := bufio.NewReader(keys)
	typeInto(t, keys, lines, "\r", "User:")
	typeInto(t, keys, lines, "admin\r", "Password:")
	typeInto(t, keys, lines, "password\r", ">")
	typeInto(t, keys, lines, "reload\r", "(y/n) ")
	typeInto(t, keys, lines, "y", "y\r\n")
	time.Sleep(3 * down)
	if got := typeInto(t, keys, lines, "\r", ":"); got != "\r\nUser:" {
		t.Errorf("the console shows %q", got)
	}
}

// A command that was on its way when somebody else rebooted the switch does nothing, also
// before the connection closes.
func TestACommandFromBeforeARestartDoesNothing(t *testing.T) {
	for kind, open := range socketShells {
		t.Run(kind, func(t *testing.T) {
			t.Parallel()
			sw, err := NewVirtualSwitch("m4300-24x", WithRestart(0))
			if err != nil {
				t.Fatal(err)
			}
			shell := open(t, sw.State, sw.modelInfo, 10*time.Second)
			if _, err := shell.Run(t.Context(), "show version"); err != nil {
				t.Fatal(err)
			}
			hangUp := rebootBy(sw.State)
			defer hangUp()
			if out, err := shell.Run(t.Context(), "configure terminal"); err == nil {
				t.Errorf("the switch answered %q", out)
			}
		})
	}
	// The check and the change are one step: nothing can come between them.
	st := SeedM4300_24X()
	st.Restart.Restarts = true
	st.saveNow()
	face := NewCliFace(st, fastpath.CLISpecs["m4300-24x"])
	face.boot = st.bootNow()
	st.reboot()()
	st.Hostname = "changed since"
	_, ran := face.Run(t.Context(), "configure terminal")
	_, saved := face.RunWriteMemory(t.Context(), "write memory", false)
	_, copied := face.RunSCPCopy(t.Context(), "copy scp://u@h/a.pem nvram:sslpem-server", "")
	_, keyed := face.RunSCPCopy(t.Context(), "copy scp://u@h/a.key "+hostKeyDest, "")
	for what, err := range map[string]error{"a command": ran, "write memory": saved, "a copy": copied, "a copy of a host key": keyed} {
		if !errors.Is(err, errSessionEnded) {
			t.Errorf("%s: %v", what, err)
		}
	}
	in := func(keys string) *cliInput { return &cliInput{r: bufio.NewReader(strings.NewReader(keys))} }
	write := func(string) bool { return true }
	silent := func(text string) bool { t.Errorf("reload printed %q", text); return true }
	if _, err := cliReload(t.Context(), silent, in("yy"), face); !errors.Is(err, errSessionEnded) {
		t.Errorf("reload: %v", err)
	}
	if err := cliLogout(t.Context(), write, in("y"), face); !errors.Is(err, errSessionEnded) {
		t.Errorf("logout: %v", err)
	}
	if face.Mode() != "exec" || !st.Unsaved() || st.Reboots != 1 || st.ScpCertDeploy != nil {
		t.Errorf("mode %s, unsaved %v, %d reboots, %+v", face.Mode(), st.Unsaved(), st.Reboots, st.ScpCertDeploy)
	}
	// Somebody reboots between a question and the "y", or before a logout takes effect.
	reload := func(f *CliFace, write func(string) bool) error {
		_, err := cliReload(t.Context(), write, in("yy"), f)
		return err
	}
	for _, tc := range []struct {
		name, question string
		act            func(*CliFace, func(string) bool) error
	}{
		{"the first question of reload", cliSaveQuestion, reload},
		{"the last question of reload", cliReloadQuestion, reload},
		{"logout", cliSaveQuestion, func(f *CliFace, write func(string) bool) error { return cliLogout(t.Context(), write, in("n"), f) }},
	} {
		st.Hostname, st.Shell = "unsaved before "+tc.name, ShellSim{LogoutAsks: true, LogoutLosesUnsaved: true}
		face.boot = st.bootNow()
		reboots := st.Reboots
		err := tc.act(face, func(text string) bool {
			if strings.Contains(text, tc.question) {
				st.reboot()()
				st.Hostname = "changed since"
			}
			return true
		})
		if !errors.Is(err, errSessionEnded) || st.Reboots != reboots+1 || st.Hostname != "changed since" || !st.Unsaved() {
			t.Errorf("%s: %v, %d reboots, host name %q, unsaved %v", tc.name, err, st.Reboots-reboots, st.Hostname, st.Unsaved())
		}
	}
}

// rebootsAt is a serial line on which somebody else reboots the switch once it has shown at, if that is not "".
type rebootsAt struct {
	io.Reader
	shown bytes.Buffer
	at    string
	state *State
}

func (l *rebootsAt) Write(p []byte) (int, error) {
	n, err := l.shown.Write(p)
	if l.at != "" && bytes.HasSuffix(l.shown.Bytes(), []byte(l.at)) {
		rebootBy(l.state)()
	}
	return n, err
}

// serveTyped has a console, at a command prompt, read chunks, one at a time. Somebody else
// reboots the switch once the console has shown at, if that is not "".
func serveTyped(t *testing.T, st *State, at string, chunks ...string) (shown string) {
	t.Helper()
	st.Restart.Restarts = true
	face := NewConsoleFace(st, fastpath.CLISpecs["m4300-24x"], "admin", "x")
	face.LoggedIn = true
	var typed []io.Reader
	for _, chunk := range chunks {
		typed = append(typed, strings.NewReader(chunk))
	}
	line := &rebootsAt{Reader: io.MultiReader(typed...), at: at, state: st}
	if err := face.Serve(t.Context(), line); !errors.Is(err, io.EOF) {
		t.Error(err)
	}
	return line.shown.String()
}

// What was typed before a restart, also ahead, does nothing after it: not the command, and
// not the login behind it.
func TestTypedBeforeARestartDoesNothingOnTheConsole(t *testing.T) {
	const command, login = "configure terminal\r\n", "XX\radmin\rx\r"
	for name, tc := range map[string]struct {
		at     string // when somebody else reboots
		chunks []string
		ends   string
	}{
		"a command":              {command, []string{"\rconfigure terminal\r"}, command},
		"a login typed ahead":    {command, []string{"\rconfigure terminal\r" + login}, command},
		"behind the y of reload": {"", []string{"\rreload\ryy" + login}, "y\r\n"},
		"and then an LF":         {command, []string{"\rconfigure terminal\r", "\n"}, command + "\r\nUser:"},
	} {
		st := SeedM4300_24X()
		if shown := serveTyped(t, st, tc.at, tc.chunks...); st.Reboots != 1 || !strings.HasSuffix(shown, tc.ends) {
			t.Errorf("%s: %d reboots, and the console showed %q", name, st.Reboots, shown)
		}
	}
}

// A line keeps what came after a restart, but not over the next one.
func TestWhatALineKeepsIsLostAtTheNextRestart(t *testing.T) {
	st := SeedM4300_24X()
	st.Restart.Restarts = true
	line := &bootLine{Reader: io.MultiReader(strings.NewReader("ab"), strings.NewReader("cd")), state: st, boot: st.bootNow()}
	p := make([]byte, 8)
	for range 2 {
		rebootBy(st)()
		if n, err := line.Read(p); n != 0 || !errors.Is(err, errRestarted) {
			t.Fatalf("%q, %v", p[:n], err)
		}
		line.next()
	}
	if n, err := line.Read(p); string(p[:n]) != "cd" || err != nil {
		t.Errorf("%q, %v; want what came after the second restart", p[:n], err)
	}
}

// Between a restart and the end of its connections the web servers do not answer on one
// from before it.
func TestAWebConnectionFromBeforeARestart(t *testing.T) {
	sw, err := NewVirtualSwitch("m4300-24x", WithRestart(0))
	if err != nil {
		t.Fatal(err)
	}
	sw.State.Services["http"], sw.State.Services["https"] = ServiceSim{Enabled: true}, ServiceSim{Enabled: true}
	sw.State.saveNow()
	if err := sw.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = sw.Stop() }()
	address := func(port int) string { return net.JoinHostPort("127.0.0.1", strconv.Itoa(port)) }
	for name, dial := range map[string]func() (net.Conn, error){
		"http": func() (net.Conn, error) { return net.Dial("tcp", address(sw.HTTPPort)) },
		"https": func() (net.Conn, error) {
			return tls.Dial("tcp", address(sw.HTTPSPort), &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS10, CipherSuites: allCiphers()}) //nolint:gosec // the fake's own
		},
	} {
		conn, err := dial()
		if err != nil {
			t.Fatal(name, err)
		}
		_ = conn.SetDeadline(time.Now().Add(30 * time.Second))
		answers := bufio.NewReader(conn)
		get := func() error {
			if _, err := io.WriteString(conn, "GET /no-such-page HTTP/1.1\r\nHost: x\r\n\r\n"); err != nil {
				return err
			}
			resp, err := http.ReadResponse(answers, nil)
			if err != nil {
				return err
			}
			defer func() { _ = resp.Body.Close() }()
			_, err = io.Copy(io.Discard, resp.Body)
			return err
		}
		if err := get(); err != nil {
			t.Errorf("%s before the restart: %v", name, err)
		}
		hangUp := rebootBy(sw.State)
		if err := get(); err == nil {
			t.Errorf("%s: an answer after the restart", name)
		}
		hangUp()
		_ = conn.Close()
	}
}

// readFunc is a function as a Reader.
type readFunc func([]byte) (int, error)

func (f readFunc) Read(p []byte) (int, error) { return f(p) }

// The first half of a command, typed before the restart, is not even echoed after it.
func TestHalfAConsoleCommandFromBeforeARestartIsLost(t *testing.T) {
	st := SeedM4300_24X()
	st.Restart.Restarts = true
	face := NewConsoleFace(st, fastpath.CLISpecs["m4300-24x"], "admin", "x")
	face.LoggedIn = true
	restart := readFunc(func([]byte) (int, error) { rebootBy(st)(); return 0, io.EOF })
	var shown bytes.Buffer
	line := struct {
		io.Reader
		io.Writer
	}{io.MultiReader(strings.NewReader("\rconfig"), restart, strings.NewReader("ure\r")), &shown}
	if err := face.Serve(t.Context(), line); !errors.Is(err, io.EOF) {
		t.Error(err)
	}
	if text := shown.String(); st.Reboots != 1 || strings.Contains(text, "config") || !strings.HasSuffix(text, "\r\nUser:") {
		t.Errorf("%d reboots, and the console showed %q", st.Reboots, text)
	}
}

// A client that connects while the switch goes down is turned away or belongs to the boot
// that ends, so that its connection closes. It never belongs to a boot that is still down.
func TestAcceptingDuringARestart(t *testing.T) {
	st := NewState("gsm7252ps")
	var clients sync.WaitGroup
	for range 4 {
		clients.Go(func() {
			listener := &serviceListener{state: st, service: "ssh"}
			for range 20000 {
				client, server := net.Pipe()
				conn := listener.serve(server)
				if conn != nil && time.Until(bootOf(conn).upAt) > 0 {
					t.Error("a client was accepted while the switch was down")
				}
				_, _ = client.Close(), server.Close()
			}
		})
	}
	done := make(chan struct{})
	go func() { clients.Wait(); close(done) }()
	for down := time.Hour; ; down = time.Hour - down { // down, up, down, ...
		select {
		case <-done:
			return
		default:
		}
		st.LockState()
		st.Restart = RestartSim{Restarts: true, Down: down}
		hangUp := st.reboot()
		st.UnlockState()
		hangUp()
	}
}

// A reboot that says nothing more still ends the session, once the switch is back.
func TestASilentReloadHangsUpInTheEnd(t *testing.T) {
	for kind, open := range socketShells {
		t.Run(kind, func(t *testing.T) {
			t.Parallel()
			sw, err := NewVirtualSwitch("m4300-24x", WithRestart(500*time.Millisecond))
			if err != nil {
				t.Fatal(err)
			}
			sw.State.Reload.AfterYes = ReloadSilent
			w, err := fastpath.NewWriter(open(t, sw.State, sw.modelInfo, 20*time.Second), sw.modelInfo)
			if err != nil {
				t.Fatal(err)
			}
			if err := w.Reboot(t.Context(), true); err != nil {
				t.Errorf("the session did not end: %v", err)
			}
		})
	}
}

// What was asked for before a restart and is not done yet is never done.
func TestDelayedWorkIsLostInARestart(t *testing.T) {
	const delay = 100 * time.Millisecond
	sw, err := NewVirtualSwitch("gsm7252ps", WithRestart(0))
	if err != nil {
		t.Fatal(err)
	}
	st := sw.State
	oid := colKey(st.portTableOids().PortFlowControl, 1)
	for _, restarts := range []bool{false, true} {
		st.LockState()
		st.PortTableDelay = delay
		st.Ports[1].FlowControl = false
		st.saveNow()
		if !st.applyPortTableWrite(oid, 1) {
			t.Fatal("no such port")
		}
		if restarts {
			st.reboot()()
		}
		st.UnlockState()
		time.Sleep(5 * delay)
		st.LockState()
		if done := st.Ports[1].FlowControl; done == restarts {
			t.Errorf("restarted %v: the change was made: %v", restarts, done)
		}
		st.UnlockState()
	}

	nsdpState := SeedGS105PE()
	nsdpState.Restart.Restarts = true
	port, face := startNsdpFace(t, nsdpState)
	asked := make(chan bool, 1)
	face.SetReplies(func(_, reply nsdp.Packet) []NsdpReply {
		asked <- true
		return []NsdpReply{{Packet: reply, After: delay}}
	})
	conn, err := net.DialUDP("udp4", nil, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: port})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	wire, err := nsdp.BuildReadRequest([]byte{2, 0, 0, 0, 0, 1}, nil, 1, []nsdp.Tag{nsdp.TagHostname}).Encode()
	if err != nil {
		t.Fatal(err)
	}
	for _, restarts := range []bool{false, true} {
		if _, err := conn.Write(wire); err != nil {
			t.Fatal(err)
		}
		<-asked
		if restarts {
			rebootBy(nsdpState)()
		}
		_ = conn.SetReadDeadline(time.Now().Add(5 * delay))
		if _, err := conn.Read(make([]byte, 65535)); isTimeout(err) != restarts {
			t.Errorf("restarted %v: reading the late reply: %v", restarts, err)
		}
	}
}

// A save that was in process never ends, not even at a later restart, and the lines about
// earlier saves are gone from the log.
func TestARestartEndsASaveForGood(t *testing.T) {
	sw, err := NewVirtualSwitch("gsm7228ps", WithRestart(0))
	if err != nil {
		t.Fatal(err)
	}
	st := sw.State
	now, before := time.Now(), st.Hostname
	st.SaveConfig.Clock = func() time.Time { return now }
	st.saveAndLog()
	if !strings.Contains(st.renderLogBuffer(), "propagation successful") {
		t.Error("the save is not in the log")
	}
	st.Hostname = "in process"
	st.applySaveRequest(1)
	st.reboot()()
	if strings.Contains(st.renderLogBuffer(), "propagation successful") {
		t.Error("the save is still in the log")
	}
	now = now.Add(time.Hour)
	st.reboot()()
	if st.Hostname != before {
		t.Errorf("host name %q after a second restart, want %q", st.Hostname, before)
	}
}

// A counter that the switch does not have does not appear.
func TestARestartMakesNoCounters(t *testing.T) {
	st := SeedGSM7252PS()
	st.Restart.Restarts = true
	st.Ports[1].RxJabbers = nil
	st.reboot()()
	if got := st.Ports[1].RxJabbers; got != nil {
		t.Errorf("RxJabbers is %d", *got)
	}
}

// flushed records whether the answer was sent before the connections were closed.
type flushed struct {
	*httptest.ResponseRecorder
	ended context.Context //nolint:containedctx // the boot's, to look at
	first bool
}

func (f *flushed) Flush() { f.first = f.ended.Err() == nil }

// The answer to a reboot on a web page is sent first. A request on a connection from before
// a restart is not answered, although the switch is up again.
func TestAWebRebootAnswersBeforeItHangsUp(t *testing.T) {
	sw, err := NewVirtualSwitch("gs105pe", WithRestart(0))
	if err != nil {
		t.Fatal(err)
	}
	spec := webui.HTTPSpecs["gs105pe"]
	face := NewHTTPFace(sw.State, spec, "password", "127.0.0.1")
	first := sw.State.bootNow()
	answer := &flushed{httptest.NewRecorder(), first.ended, false}
	request := func() *http.Request {
		r := httptest.NewRequest(http.MethodPost, spec.RebootPath, strings.NewReader("hash="+gs105peVirtualCSRFHash))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		r.AddCookie(&http.Cookie{Name: spec.CookieName, Value: face.newCookie()})
		return r.WithContext(context.WithValue(r.Context(), bootKey{}, first))
	}
	face.serveHTTP(answer, request())
	if !answer.first || first.ended.Err() == nil || !strings.Contains(answer.Body.String(), "made up") {
		t.Errorf("sent first: %v, connections closed: %v, answer %q", answer.first, first.ended.Err() != nil, answer.Body)
	}
	defer func() {
		if got := recover(); got != http.ErrAbortHandler { //nolint:errorlint // what net/http looks for
			t.Errorf("the handler ended with %v", got)
		}
	}()
	face.serveHTTP(httptest.NewRecorder(), request())
}

// A State that was not made by NewState has no boot yet.
func TestAStateWithoutABoot(t *testing.T) {
	st := &State{ModelKey: "gs728tpp"}
	if page := RenderGS728TPPDeviceInfoAndSensors(st); !strings.Contains(page, "<systemUpTime>1366421600<") {
		t.Errorf("%s", page)
	}
	if st = (&State{ModelKey: "gs728tpp", Restart: RestartSim{Restarts: true}}); st.down() {
		t.Error("it is down")
	}
	st.reboot()()
	if st.currentBoot().number != 1 {
		t.Error("it did not restart")
	}
}

// The library says NOT KNOWN if the switch restarts while it generates a host key. The key
// is gone then in this fake, which is one of the two things that could be true.
func TestARestartDuringTheGenerationOfAHostKey(t *testing.T) {
	sw, err := NewVirtualSwitch("m4300-24x", WithRestart(0))
	if err != nil {
		t.Fatal(err)
	}
	st := sw.State
	ssh := st.Services["ssh"]
	ssh.Enabled, ssh.Present, ssh.GeneratingShows = false, "None", 1000
	st.Services["ssh"] = ssh
	st.saveNow()
	w, err := fastpath.NewWriter(socketShells["telnet"](t, st, sw.modelInfo, 10*time.Second), sw.modelInfo)
	if err != nil {
		t.Fatal(err)
	}
	restarted := make(chan bool)
	go func() {
		defer close(restarted)
		for range 2000 {
			st.LockState()
			if st.Services["ssh"].Generating != "" {
				st.reboot()()
				st.UnlockState()
				return
			}
			st.UnlockState()
			time.Sleep(5 * time.Millisecond)
		}
	}()
	_, err = w.GenerateSSHHostKey(t.Context(), model.SSHKeyRSA, true)
	<-restarted
	if err == nil || !strings.Contains(err.Error(), "NOT KNOWN") {
		t.Errorf("GenerateSSHHostKey = %v, want NOT KNOWN", err)
	}
	st.LockState()
	defer st.UnlockState()
	if got := st.Services["ssh"]; st.Reboots != 1 || got.Present != "None" || got.Generating != "" {
		t.Errorf("%d reboots, %+v", st.Reboots, got)
	}
}
