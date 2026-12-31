package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/mithro/go-netgear-switch-library/virtual"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// Only the inventory names a console: neither an argument nor the environment does.
func TestConsoleOfTheInventoryOnly(t *testing.T) {
	vsw := startVirtualSwitch(t, "gsm7252ps", virtual.WithConsole())
	device := fmt.Sprintf("tcp://127.0.0.1:%d", vsw.ConsolePort)
	inventory := filepath.Join(t.TempDir(), "switches.toml")
	const entry = "[switches.%s]\nmodel = \"gsm7252ps\"\nhost = \"192.0.2.1\"\nhttp.password = \"${PASSWORD}\"\n"
	text := fmt.Sprintf(entry, "with") + fmt.Sprintf("console.device = %q\n", device) + fmt.Sprintf(entry, "without")
	if err := os.WriteFile(inventory, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PASSWORD", "password")
	session := newTestSession(t, BuildServer(mapEnv(map[string]string{inventoryEnvVar: inventory, "NGSW_CONSOLE": device, "PASSWORD": "password"})))
	for range 2 { // the second only if the first logged out
		if res := callTool(t, session, "get_vlans", map[string]any{"switch": "with", "backend": "console"}); res.IsError || strings.Contains(textOf(t, res), `"error"`) {
			t.Errorf("get_vlans: %s", textOf(t, res))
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
