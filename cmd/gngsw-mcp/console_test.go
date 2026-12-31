package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	netgearswitch "github.com/mithro/go-netgear-switch-library"
	"github.com/mithro/go-netgear-switch-library/model"
	"github.com/mithro/go-netgear-switch-library/virtual"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// Only the inventory names a console: neither an argument nor the environment does.
func TestConsoleOfTheInventoryOnly(t *testing.T) {
	vsw := startVirtualSwitch(t, "gsm7252ps", virtual.WithConsole())
	vsw.State.LockState()
	vsw.State.SNMPCommunities = append(vsw.State.SNMPCommunities, virtual.SNMPCommunitySim{Index: 2, Name: "test-ro", Address: "0.0.0.0", Mask: "0.0.0.0", Access: 1, Status: 1})
	vsw.State.UnlockState()
	device := fmt.Sprintf("tcp://127.0.0.1:%d", vsw.ConsolePort)
	inventory := filepath.Join(t.TempDir(), "switches.toml")
	const entry = "[switches.%s]\nmodel = \"gsm7252ps\"\nhost = \"192.0.2.1\"\nhttp.password = \"${PASSWORD}\"\n"
	text := fmt.Sprintf(entry, "with") + fmt.Sprintf("console.device = %q\n", device) + fmt.Sprintf(entry, "without")
	if err := os.WriteFile(inventory, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PASSWORD", "password")
	session := newTestSession(t, BuildServer(mapEnv(map[string]string{inventoryEnvVar: inventory, "NGSW_CONSOLE": device, "PASSWORD": "password", writeEnvVar: "1"})))
	for range 2 { // the second only if the first logged out
		if res := callTool(t, session, "get_vlans", map[string]any{"switch": "with", "backend": "console"}); res.IsError || strings.Contains(textOf(t, res), `"error"`) {
			t.Errorf("get_vlans: %s", textOf(t, res))
		}
	}
	for tool, args := range map[string]map[string]any{
		"set_port_description": {"port": 3, "description": "x"}, "set_pvid": {"port": 3, "vlan": 1}, "set_service": {"service": "http", "enabled": false},
		"change_snmp_community": {"position": 1, "access": "read-only", "force": true}, "remove_snmp_community": {"position": 2, "expect_name_length": 7, "force": true},
		"set_ipv6_address": {"address": "2001:db8::2", "prefix_len": 64}, "set_ipv6_enabled": {"enabled": true},
		"get_snmp_access": nil, "save_config": nil, "get_ports": nil,
	} {
		all := map[string]any{"switch": "with", "backend": "console"}
		maps.Copy(all, args)
		got := textOf(t, callTool(t, session, tool, all))
		warned := strings.Contains(got, `"warnings"`) && strings.Contains(got, "Any unsaved changes are lost")
		if strings.Contains(got, `"error"`) || warned != (strings.HasPrefix(tool, "set_") || strings.HasSuffix(tool, "_community")) {
			t.Errorf("%s: %s", tool, got)
		}
	}
	// A warning of the tool's own comes first, and also with an error.
	backend := "console"
	env := mapEnv(map[string]string{inventoryEnvVar: inventory, "PASSWORD": "password", writeEnvVar: "1"})
	for _, port := range []int{3, 999} {
		warn := func(_ *netgearswitch.Switch, _ *model.Backend, err error) []string {
			return []string{fmt.Sprintf("its own, failed %v", err != nil)}
		}
		res, _, err := runWarnedWrite(t.Context(), env, selectorFields{Switch: "with"}, &backend, "set_port_description", warn, func(ctx context.Context, sw *netgearswitch.Switch, backend *model.Backend) error {
			return errors.Join(sw.SetPortDescription(ctx, 3, "x", netgearswitch.Write{Backend: backend}), sw.SetPortDescription(ctx, port, "x", netgearswitch.Write{Backend: backend}))
		})
		if err != nil {
			t.Fatal(err)
		}
		got := jsonObjectOf(t, res)
		warnings, _ := got["warnings"].([]any)
		if len(warnings) != 2 || warnings[0] != fmt.Sprintf("its own, failed %v", port == 999) || !strings.Contains(fmt.Sprint(warnings[1]), "Any unsaved changes are lost") || (got["ok"] == true) != (port == 3) {
			t.Errorf("port %d: %v", port, got)
		}
	}
	before := vsw.Received().Passwords
	for name, args := range map[string]map[string]any{
		"another switch": {"switch": "without", "backend": "console"},
		"its own file":   {"switch": "with", "config": inventory, "backend": "console"},
		"no inventory":   {"host": "192.0.2.1", "model": "gsm7252ps", "http_password": "password", "backend": "console"},
	} {
		if res := callTool(t, session, "get_vlans", args); !strings.Contains(textOf(t, res), "no serial console is given") {
			t.Errorf("%s: %s", name, textOf(t, res))
		}
	}
	if got := vsw.Received().Passwords; got != before {
		t.Errorf("%d passwords were typed", got-before)
	}
}

// A server that has to stop in the middle of a read logs the console out first.
func TestStoppingServerLogsOutOfTheConsole(t *testing.T) {
	vsw := startVirtualSwitch(t, "gsm7252ps", virtual.WithConsole())
	inventory := filepath.Join(t.TempDir(), "switches.toml")
	text := fmt.Sprintf("[switches.a]\nmodel = \"gsm7252ps\"\nhost = \"192.0.2.1\"\nhttp.password = \"${PASSWORD}\"\nconsole.device = \"tcp://127.0.0.1:%d\"\n", vsw.ConsolePort)
	if err := os.WriteFile(inventory, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PASSWORD", "password")
	env := mapEnv(map[string]string{inventoryEnvVar: inventory, "PASSWORD": "password"})
	args := map[string]any{"switch": "a", "backend": "console"}
	tracker := newWriteTracker()
	tracker.brief = 0
	ctx, stop := context.WithCancel(t.Context())
	client, server := mcp.NewInMemoryTransports()
	served := make(chan error, 1)
	var said bytes.Buffer // read after served
	go func() { served <- serveStdio(ctx, server, tracker, env, &said) }()
	session, err := mcp.NewClient(&mcp.Implementation{Name: "test"}, nil).Connect(t.Context(), client, nil)
	if err != nil {
		t.Fatal(err)
	}
	complete := make(chan bool, 1)
	go func() {
		res, err := session.CallTool(t.Context(), &mcp.CallToolParams{Name: "get_ports", Arguments: args})
		complete <- err == nil && !strings.Contains(textOf(t, res), "context canceled")
	}()
	for deadline := time.Now().Add(30 * time.Second); vsw.Received().Passwords == 0; time.Sleep(5 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("no login")
		}
	}
	stop()
	if err := <-served; err != nil && !errors.Is(err, context.Canceled) {
		t.Error(err)
	}
	if !strings.Contains(said.String(), "finishing 1 write(s)") {
		t.Errorf("the server did not wait for the read: %q", said.String())
	}
	if <-complete {
		t.Error("the server waited for the whole read")
	}
	if res := callTool(t, newTestSession(t, BuildServer(env)), "get_vlans", args); res.IsError || strings.Contains(textOf(t, res), `"error"`) {
		t.Errorf("the console was left so: %s", textOf(t, res))
	}
}

// The user is told if the logout after a change fails, not only the log.
func TestFailedLogoutOfTheConsoleIsInTheWarnings(t *testing.T) {
	vsw := startVirtualSwitch(t, "gsm7252ps", virtual.WithConsole())
	m, err := netgearswitch.GetModel("gsm7252ps")
	if err != nil {
		t.Fatal(err)
	}
	backend := netgearswitch.BackendConsole
	sw, err := netgearswitch.New(m, "192.0.2.1", netgearswitch.WithCLIPassword("password"), netgearswitch.WithConsole(fmt.Sprintf("tcp://127.0.0.1:%d", vsw.ConsolePort), 0))
	if err != nil {
		t.Fatal(err)
	}
	if err := sw.SetPortDescription(t.Context(), 3, "x", netgearswitch.Write{Backend: &backend}); err != nil {
		t.Fatal(err)
	}
	if err := vsw.Stop(); err != nil {
		t.Fatal(err)
	}
	got := endConsole(sw, &backend)
	if len(got) != 2 || !strings.Contains(got[0], "Any unsaved changes are lost") || !strings.Contains(got[1], "may still be logged in") {
		t.Errorf("warnings %q", got)
	}
}

// cutAtLogout passes on what goes to and from a console, and hangs up instead of the logout.
func cutAtLogout(t *testing.T, console string) (device string) {
	t.Helper()
	listener, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	go func() {
		for {
			client, err := listener.Accept()
			if err != nil {
				return
			}
			server, err := (&net.Dialer{}).DialContext(context.Background(), "tcp", console)
			if err != nil {
				_ = client.Close()
				return
			}
			go func() { _, _ = io.Copy(client, server) }()
			go func() {
				defer func() { _, _ = client.Close(), server.Close() }()
				buf := make([]byte, 4096)
				for {
					n, err := client.Read(buf)
					if err != nil || strings.Contains(string(buf[:n]), "logout") {
						return
					}
					if _, err := server.Write(buf[:n]); err != nil {
						return
					}
				}
			}()
		}
	}()
	return "tcp://" + listener.Addr().String()
}

// So is it after a save that went well.
func TestFailedLogoutAfterASaveIsInTheWarnings(t *testing.T) {
	vsw := startVirtualSwitch(t, "gsm7228ps", virtual.WithConsole()) // whose log confirms a save
	inventory := filepath.Join(t.TempDir(), "switches.toml")
	const entry = "[switches.a]\nmodel = \"gsm7228ps\"\nhost = \"192.0.2.1\"\nhttp.password = \"${PASSWORD}\"\nconsole.device = %q\n"
	if err := os.WriteFile(inventory, fmt.Appendf(nil, entry, cutAtLogout(t, fmt.Sprintf("127.0.0.1:%d", vsw.ConsolePort))), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PASSWORD", "password")
	session := newTestSession(t, BuildServer(mapEnv(map[string]string{inventoryEnvVar: inventory, "PASSWORD": "password", writeEnvVar: "1"})))
	got := jsonObjectOf(t, callTool(t, session, "save_config", map[string]any{"switch": "a", "backend": "console"}))
	warnings, _ := got["warnings"].([]any)
	if got["ok"] != true || len(warnings) != 1 || !strings.Contains(fmt.Sprint(warnings), "may still be logged in") {
		t.Errorf("%v", got)
	}
}
