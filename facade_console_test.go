package netgearswitch_test

import (
	"context"
	"errors"
	"fmt"
	"net"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	netgearswitch "github.com/mithro/go-netgear-switch-library"
	"github.com/mithro/go-netgear-switch-library/fastpath"
	"github.com/mithro/go-netgear-switch-library/model"
	"github.com/mithro/go-netgear-switch-library/virtual"
)

var consoleModels = []string{"gsm7252ps", "gsm7228ps", "m4300-24x", "m4300-16x"}

func startWithConsole(t *testing.T, key string) *virtual.VirtualSwitch {
	t.Helper()
	vsw, err := virtual.NewVirtualSwitch(key, virtual.WithConsole(), virtual.WithCLIPassword(recordPassword))
	if err != nil {
		t.Fatal(err)
	}
	if err := vsw.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = vsw.Stop() })
	return vsw
}

// consolesOf returns the ways to the fake's consoles.
func consolesOf(vsw *virtual.VirtualSwitch) []string {
	devices := []string{"tcp://127.0.0.1:" + strconv.Itoa(vsw.ConsolePort)}
	if vsw.ConsolePath != "" {
		devices = append(devices, vsw.ConsolePath)
	}
	return devices
}

func consoleSwitch(t *testing.T, key, device string, options ...netgearswitch.SwitchOption) *netgearswitch.Switch {
	t.Helper()
	return newSwitchAt(t, key, "192.0.2.1", append([]netgearswitch.SwitchOption{
		netgearswitch.WithHTTPPassword(recordPassword), netgearswitch.WithCLIPassword(recordPassword), netgearswitch.WithConsole(device, 0), netgearswitch.WithBackend(netgearswitch.BackendConsole),
	}, options...)...)
}

// The same commands work as over SSH and telnet, and the console is logged out afterwards.
func TestConsoleOnEveryModelWithACommandLine(t *testing.T) {
	t.Parallel()
	for _, key := range consoleModels {
		t.Run(key, func(t *testing.T) {
			t.Parallel()
			vsw := startWithConsole(t, key)
			for i, device := range consolesOf(vsw) {
				sw := consoleSwitch(t, key, device)
				ports, err := sw.GetPorts(t.Context())
				if err != nil || len(ports) == 0 {
					t.Fatalf("%s: %d ports, %v", device, len(ports), err)
				}
				if err := sw.CreateVlan(t.Context(), 100+i, "console", netgearswitch.Write{}); err != nil {
					t.Errorf("%s: %v", device, err)
				}
				other := consoleSwitch(t, key, device)
				if _, err := other.GetPorts(t.Context()); err == nil || !strings.Contains(err.Error(), "in use") {
					t.Errorf("%s: another Switch got %v while the first has the console", device, err)
				}
				if err := sw.Close(); err != nil {
					t.Errorf("%s: Close = %v", device, err)
				}
				if vlans, err := other.GetVLANs(t.Context()); err != nil || len(vlans) == 0 { // only if it was logged out
					t.Errorf("%s: afterwards: %v", device, err)
				}
				if err := other.Close(); err != nil {
					t.Errorf("%s: Close = %v", device, err)
				}
			}
		})
	}
}

func TestConsoleIsNeverChosen(t *testing.T) {
	for _, m := range netgearswitch.Models() {
		_, err := netgearswitch.New(m, "192.0.2.1", netgearswitch.WithConsole("/dev/none", 0))
		if hasOne := m.HasCommandLine(); (err == nil) != hasOne || err != nil && !errors.Is(err, model.ErrConfig) {
			t.Errorf("%s: %v", m.Key, err)
			continue
		} else if !hasOne {
			if _, err := newSwitchAt(t, m.Key, "192.0.2.1").ResolveBackend(netgearswitch.BackendConsole); !errors.Is(err, model.ErrUnsupportedCapability) {
				t.Errorf("%s: %v", m.Key, err)
			}
			continue
		}
		sw := newSwitchAt(t, m.Key, "192.0.2.1", netgearswitch.WithConsole("/dev/none", 0))
		if backend, err := sw.ResolveBackend(); err != nil || backend == netgearswitch.BackendConsole {
			t.Errorf("%s: %s, %v", m.Key, backend, err)
		}
		none := newSwitchAt(t, m.Key, "192.0.2.1", netgearswitch.WithBackend(netgearswitch.BackendConsole), netgearswitch.WithCLIPassword("x"))
		if _, err := none.GetPorts(t.Context()); !errors.Is(err, model.ErrConfig) {
			t.Errorf("%s without a console: %v", m.Key, err)
		}
		if err := none.CreateVlan(t.Context(), 5, "x", netgearswitch.Write{}); !errors.Is(err, model.ErrConfig) {
			t.Errorf("%s without a console: %v", m.Key, err)
		}
	}
	m, err := netgearswitch.GetModel("gsm7252ps")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := netgearswitch.New(m, "192.0.2.1", netgearswitch.WithConsole("tcp://192.0.2.1", 0)); !errors.Is(err, model.ErrConfig) {
		t.Errorf("a console server without a port: %v", err)
	}
}

// Whoever is logged in stays so, unless their session may be used.
func TestConsoleWhereSomebodyIsLoggedIn(t *testing.T) {
	t.Parallel()
	vsw := startWithConsole(t, "m4300-24x")
	device := consolesOf(vsw)[0]
	leave := func() { // log in, and go without logging out
		conn, err := fastpath.NewSerialTransport(fastpath.SerialConfig{Device: device, Username: "admin", Password: recordPassword})
		if err != nil {
			t.Fatal(err)
		}
		driver := fastpath.NewShellDriver(conn, fastpath.ShellDriverConfig{})
		if err := driver.Setup(t.Context()); err != nil {
			t.Fatal(err)
		}
		if err := driver.RunReload(t.Context(), "reload"); !errors.Is(err, fastpath.ErrCliTransport) { // after which it types nothing
			t.Fatal(err)
		}
		_ = driver.Close()
	}
	vsw.State.LockState()
	vsw.State.Reload.AfterYes = virtual.ReloadPrompts // it does not reboot after all
	vsw.State.UnlockState()
	leave()
	sw := consoleSwitch(t, "m4300-24x", device)
	for range 2 {
		if _, err := sw.GetPorts(t.Context()); !errors.Is(err, fastpath.ErrConsoleInUse) {
			t.Errorf("GetPorts = %v, want ErrConsoleInUse", err)
		}
		if err := sw.Close(); err != nil {
			t.Error(err)
		}
	}
	allowed := consoleSwitch(t, "m4300-24x", device, netgearswitch.WithOpenConsoleSession())
	if _, err := allowed.GetPorts(t.Context()); err != nil {
		t.Error(err)
	}
	if err := allowed.Close(); err != nil {
		t.Error(err)
	}
	if _, err := sw.GetPorts(t.Context()); err != nil { // logged out now
		t.Error(err)
	}
	if err := sw.Close(); err != nil {
		t.Error(err)
	}
}

func TestConsoleRefusesAWrongPasswordOnce(t *testing.T) {
	t.Parallel()
	vsw := startWithConsole(t, "gsm7252ps")
	sw := consoleSwitch(t, "gsm7252ps", consolesOf(vsw)[0], netgearswitch.WithCLIPassword("not-this-one"))
	_, err := sw.GetPorts(t.Context())
	if err == nil || !strings.Contains(err.Error(), "refused the user name or the password") || strings.Contains(err.Error(), "not-this-one") {
		t.Errorf("GetPorts = %v", err)
	}
	if err := sw.Close(); err != nil {
		t.Error(err)
	}
	right := consoleSwitch(t, "gsm7252ps", consolesOf(vsw)[0])
	if _, err := right.GetPorts(t.Context()); err != nil {
		t.Error(err)
	}
	if err := right.Close(); err != nil {
		t.Error(err)
	}
}

func TestConsoleCancelled(t *testing.T) {
	t.Parallel()
	vsw := startWithConsole(t, "gsm7252ps")
	device := consolesOf(vsw)[0]
	for _, after := range []time.Duration{100 * time.Millisecond, 1400 * time.Millisecond, 2 * time.Second} {
		ctx, cancel := context.WithTimeout(t.Context(), after)
		sw := consoleSwitch(t, "gsm7252ps", device)
		_, err := sw.GetPorts(ctx)
		cancel()
		if err != nil && !errors.Is(err, context.DeadlineExceeded) {
			t.Errorf("after %s: %v", after, err)
		}
		if err := sw.Close(); err != nil {
			t.Errorf("after %s: Close = %v", after, err)
		}
		next := consoleSwitch(t, "gsm7252ps", device)
		if _, err := next.GetPorts(t.Context()); err != nil {
			t.Errorf("after %s the console was left so: %v", after, err)
		}
		if err := next.Close(); err != nil {
			t.Error(err)
		}
	}
}

func TestCertificateOverAConsoleNeedsTheHost(t *testing.T) {
	sw, err := netgearswitch.New(mustModel(t, "gsm7252ps"), "/dev/ttyUSB0", netgearswitch.WithConsole("/dev/none", 0), netgearswitch.WithBackend(netgearswitch.BackendConsole))
	if err != nil {
		t.Fatal(err)
	}
	err = sw.UploadCertificateSCP(t.Context(), netgearswitch.SCPCertificate{Source: "a@192.0.2.2", Password: "x", RemoteDir: "/d"}, true)
	if !errors.Is(err, model.ErrConfig) || !strings.Contains(err.Error(), "host of the switch") {
		t.Errorf("err = %v", err)
	}
}

func TestPinWarningOverAConsole(t *testing.T) {
	key := netgearswitch.WithSSHHostKey("SHA256:" + strings.Repeat("A", 43))
	for device, warns := range map[string]bool{"/dev/ttyUSB0": false, "tcp://192.0.2.9:2001": true} {
		sw := newSwitchAt(t, "gsm7252ps", "192.0.2.1", key, netgearswitch.WithConsole(device, 0))
		if got := sw.PinWarning(netgearswitch.BackendConsole); strings.Contains(got, "console server") != warns || !warns && got != "" {
			t.Errorf("%s: %q", device, got)
		}
	}
}

func TestRecordOverAConsole(t *testing.T) {
	t.Parallel()
	for _, key := range consoleModels {
		t.Run(key, func(t *testing.T) {
			t.Parallel()
			vsw := startWithConsole(t, key)
			for i, device := range consolesOf(vsw) {
				sw := consoleSwitch(t, key, device, netgearswitch.WithSSHPort(1))
				plan, err := sw.PlanRecording(quickRecording)
				if err != nil {
					t.Fatal(err)
				}
				lines := strings.Join(plan.Interfaces[0].Lines, "\n")
				if len(plan.Interfaces) != 1 || len(plan.Identities) != 0 || !strings.Contains(lines, "press Ctrl-U") || !strings.Contains(lines, `"logout"`) || !strings.Contains(lines, device) {
					t.Errorf("the plan is %+v", plan)
				}
				directory := filepath.Join(t.TempDir(), strconv.Itoa(i))
				summary, err := sw.Record(t.Context(), directory, quickRecording)
				if err != nil || !strings.Contains(summary, "console: complete") {
					t.Fatalf("%s: %v\n%s", device, err, summary)
				}
				all := summary
				for _, text := range recordedFiles(t, directory) {
					all += text
				}
				if strings.Contains(all, recordPassword) {
					t.Errorf("%s: the password was written", device)
				}
				for _, want := range []string{"User:", "Password:", "logout", "show vlan"} {
					if !strings.Contains(all, want) {
						t.Errorf("%s: %q is not in the recording", device, want)
					}
				}
			}
		})
	}
	sw := newSwitchAt(t, "gsm7252ps", "192.0.2.1", netgearswitch.WithConsole("/dev/none", 0))
	plan, err := sw.PlanRecording(quickRecording)
	if err != nil || !strings.Contains(strings.Join(plan.LeftOut, "\n"), "console: somebody may be using it") {
		t.Errorf("%q, %v", plan.LeftOut, err)
	}
}

func TestInventoryConsole(t *testing.T) {
	const head = "[switches.a]\nmodel = \"gsm7252ps\"\nhost = \"192.0.2.1\"\n"
	for text, says := range map[string]string{
		"console.device = \"/dev/ttyUSB0\"\nconsole.baud = 9600\n": "",
		"console.device = \"tcp://192.0.2.9:2001\"\n":              "",
		"console = \"/dev/ttyUSB0\"\n":                             "must be a table",
		"console.device = 3\n":                                     "console.device",
		"console.device = \"/dev/x\"\nconsole.baud = \"9600\"\n":   "console.baud",
		"console.device = \"/dev/x\"\nconsole.baud = 0\n":          "console.baud",
		"console.device = \"/dev/x\"\nconsole.speed = 9600\n":      "console.speed",
		"console.baud = 9600\n":                                    "no console",
		"console.device = \"tcp://h:1\"\nconsole.baud = 9600\n":    "sets the speed",
	} {
		inventory, err := netgearswitch.LoadInventory(writeInventory(t, head+text, 0o644))
		if (err == nil) != (says == "") || err != nil && (!errors.Is(err, model.ErrConfig) || !strings.Contains(err.Error(), says)) {
			t.Errorf("%q: %v, want %q", text, err, says)
			continue
		}
		if err != nil {
			continue
		}
		cfg := inventory["a"]
		if !strings.Contains(text, cfg.ConsoleDevice) || cfg.ConsoleBaud != 0 != strings.Contains(text, "baud") {
			t.Errorf("%q: %q at %d", text, cfg.ConsoleDevice, cfg.ConsoleBaud)
		}
		sw, err := netgearswitch.FromConfig(cfg, netgearswitch.WithBackend(netgearswitch.BackendConsole))
		if err != nil {
			t.Error(err)
			continue
		}
		plan, err := sw.PlanRecording(netgearswitch.RecordOptions{})
		if err != nil || !strings.Contains(strings.Join(plan.Interfaces[0].Lines, "\n"), cfg.ConsoleDevice) {
			t.Errorf("%q does not reach the switch: %v", text, err)
		}
	}
	plus := strings.Replace(head, "gsm7252ps", "gs305ep", 1) + "console.device = \"/dev/x\"\n"
	if _, err := netgearswitch.LoadInventory(writeInventory(t, plus, 0o644)); !errors.Is(err, model.ErrConfig) || !strings.Contains(err.Error(), "no command line") {
		t.Errorf("a model without a command line: %v", err)
	}
}

// silentProxy passes on what goes to and from a console, until it falls silent as a cable
// that is pulled out does: it takes everything and gives nothing. It does so once a client
// types trigger, or is told to. It returns its address.
func silentProxy(t *testing.T, console, trigger string) (device string, fallSilent func()) {
	t.Helper()
	listener, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	var silent atomic.Bool
	pass := func(to, from net.Conn, trigger string) {
		defer func() { _, _ = to.Close(), from.Close() }()
		typed, buf := "", make([]byte, 1000)
		for {
			n, err := from.Read(buf)
			if err != nil {
				return
			}
			if typed += string(buf[:n]); trigger != "" && strings.Contains(typed, trigger) {
				silent.Store(true)
			}
			if !silent.Load() {
				_, _ = to.Write(buf[:n])
			}
		}
	}
	go func() {
		for {
			client, err := listener.Accept()
			if err != nil {
				return
			}
			server, err := (&net.Dialer{}).DialContext(context.Background(), "tcp", strings.TrimPrefix(console, "tcp://"))
			if err != nil {
				_ = client.Close()
				return
			}
			go pass(server, client, trigger)
			go pass(client, server, "")
		}
	}()
	return "tcp://" + listener.Addr().String(), func() { silent.Store(true) }
}

// If the logout fails, somebody is told, whenever it was.
func TestConsoleThatFallsSilent(t *testing.T) {
	const left = "the console may still be logged in"
	for name, tt := range map[string]struct {
		trigger string
		inCall  bool // the call has the error of the logout too
	}{
		"at the end":      {"", false},
		"in the set-up":   {"enable\r", true},
		"during a change": {"vlan database\r", false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			vsw := startWithConsole(t, "gsm7252ps")
			device, fallSilent := silentProxy(t, consolesOf(vsw)[0], tt.trigger)
			sw := consoleSwitch(t, "gsm7252ps", device)
			err := sw.CreateVlan(t.Context(), 100, "x", netgearswitch.Write{})
			if (err != nil) != (tt.trigger != "") || err != nil && strings.Contains(err.Error(), left) != tt.inCall {
				t.Errorf("CreateVlan = %v", err)
			}
			fallSilent()
			if err := sw.Close(); (err == nil) != tt.inCall || err != nil && !strings.Contains(err.Error(), left) {
				t.Errorf("Close = %v", err)
			}
			if err := sw.Close(); err != nil {
				t.Errorf("the second Close = %v", err)
			}
		})
	}
}

// The warning is there after a change, until it is saved or the console is logged out.
func TestLogoutWarning(t *testing.T) {
	t.Parallel()
	vsw := startWithConsole(t, "gsm7252ps")
	sw := consoleSwitch(t, "gsm7252ps", consolesOf(vsw)[0])
	defer func() { _ = sw.Close() }()
	check := func(after string, want bool) {
		t.Helper()
		if got := sw.LogoutWarning(); strings.Contains(got, "Any unsaved changes are lost") != want || !want && got != "" {
			t.Errorf("after %s: %q", after, got)
		}
	}
	check("nothing", false)
	if _, err := sw.GetVLANs(t.Context()); err != nil {
		t.Fatal(err)
	}
	check("a read", false)
	if err := sw.SetVlanMembership(t.Context(), 1, 999, netgearswitch.VlanTagged, netgearswitch.Write{}); err == nil {
		t.Error("port 999 was accepted")
	}
	check("a change refused before it is sent", false)
	if err := sw.CreateVlan(t.Context(), 100, "x", netgearswitch.Write{}); err != nil {
		t.Fatal(err)
	}
	check("a change", true)
	if _, err := sw.GetVLANs(t.Context()); err != nil {
		t.Fatal(err)
	}
	check("a change and a read", true)
	const saved, trouble = "Configuration Saved!", "Flash write failed on unit 2"
	for _, tc := range []struct {
		answer string
		refuse bool
		known  bool
	}{{answer: "Something else"}, {answer: "."}, {refuse: true}, {answer: saved + "\n" + trouble, known: true}, {answer: trouble + "\n" + saved, known: true}} {
		vsw.State.LockState()
		vsw.State.SaveConfig.Answer, vsw.State.SaveConfig.Refuse = tc.answer, tc.refuse
		vsw.State.UnlockState()
		if _, err := sw.SaveConfig(t.Context(), netgearswitch.Write{}); (err == nil) != tc.known {
			t.Errorf("%+v: %v", tc, err)
		}
		check(fmt.Sprintf("a save with %+v", tc), true)
	}
	vsw.State.LockState()
	vsw.State.SaveConfig.Answer = ""
	vsw.State.UnlockState()
	if _, err := sw.SaveConfig(t.Context(), netgearswitch.Write{}); err != nil {
		t.Fatal(err)
	}
	check("a save", false)
	if err := sw.CreateVlan(t.Context(), 101, "x", netgearswitch.Write{}); err != nil {
		t.Fatal(err)
	}
	if err := sw.Close(); err != nil {
		t.Error(err)
	}
	check("the logout", false)
}
