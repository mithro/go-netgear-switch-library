package virtual

import (
	"bufio"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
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
		want := m.Key == "gs105pe" || m.Key == "gs110emx" || m.Key == "gs305ep"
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
		say := func(keysTyped, until string) string {
			t.Helper()
			_ = keys.SetDeadline(time.Now().Add(30 * time.Second))
			if _, err := io.WriteString(keys, keysTyped); err != nil {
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
