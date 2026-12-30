package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mithro/go-netgear-switch-library/virtual"
)

// The server checks the pins of its inventory, and has no argument to set or skip one.
func TestInventoryPinsAreChecked(t *testing.T) {
	vsw := startVirtualSwitch(t, "m4300-16x")
	path := filepath.Join(t.TempDir(), "inventory.toml")
	text := fmt.Sprintf("[switches.x]\nmodel = \"m4300-16x\"\nhost = \"%s:%d\"\nhttp.password = \"password\"\nhttps.certificate_sha256 = %q\n",
		vsw.Host, vsw.HTTPSPort, strings.Repeat("0", 64))
	if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	session := newTestSession(t, BuildServer(writeEnabledEnv(map[string]string{"NGSW_INVENTORY": path})))
	read := textOf(t, callTool(t, session, "get_ports", map[string]any{"switch": "x", "backend": "http"}))
	write := textOf(t, callTool(t, session, "set_port_enabled", map[string]any{"switch": "x", "backend": "http", "port": 2, "enabled": true}))
	for _, got := range []string{read, write} {
		if !strings.Contains(got, "does not have the pinned identity") {
			t.Errorf("%s, want that the identity is another", got)
		}
	}
	if got := vsw.Received(); got != (virtual.Received{}) {
		t.Errorf("the switch got %+v, want nothing", got)
	}
	for tool, def := range listToolDefs(t, session) {
		if text := fmt.Sprint(def.InputSchema); strings.Contains(text, "sha256") || strings.Contains(text, "fingerprint") {
			t.Errorf("%s has an argument for a pin", tool)
		}
	}
}
