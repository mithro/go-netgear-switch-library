package main

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestAHostWithAPasswordIsNeitherUsedNorShown(t *testing.T) {
	const host = "admin:hunter2@192.0.2.1"
	inventory := filepath.Join(t.TempDir(), "inventory.toml")
	if err := os.WriteFile(inventory, []byte("[switches.a]\nmodel = \"gsm7252ps\"\nhost = \""+host+"\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	session := newTestSession(t, BuildServer(mapEnv(map[string]string{writeEnvVar: "1"})))
	direct := map[string]any{"host": host, "model": "gsm7252ps", "community": "c"}
	named := map[string]any{"switch": "a", "config": inventory, "community": "c"}
	rename := map[string]any{"host": host, "model": "gsm7252ps", "community": "c", "name": "x"}
	for _, call := range []struct {
		tool string
		args map[string]any
	}{
		{"identify", direct}, {"identify", named},
		{"get_ports", direct}, {"get_ports", named},
		{"set_hostname", rename},
	} {
		text := textOf(t, callTool(t, session, call.tool, call.args))
		if strings.Contains(text, "hunter2") || !strings.Contains(text, "a host cannot have a user name or password in it") {
			t.Errorf("%s: %s", call.tool, text)
		}
	}
}

// One bad host neither shows its password nor hides the other switches.
func TestListSwitchesShowsNoPasswordInAHost(t *testing.T) {
	inventory := filepath.Join(t.TempDir(), "inventory.toml")
	if err := os.WriteFile(inventory, []byte(`
[switches.a]
host = "admin:hunter2@192.0.2.1"
[switches.b]
host = ["admin:hunter2@192.0.2.2"]
[switches.c]
host = { url = "admin:hunter2@192.0.2.3" }
[switches.d]
host = "192.0.2.4"
[switches.e]
model = "gs305ep"
`), 0o600); err != nil {
		t.Fatal(err)
	}
	entries, err := listInventorySwitches(inventory, mapEnv(nil))
	if err != nil {
		t.Fatal(err)
	}
	want := []inventoryEntry{
		{Name: "a", Host: "192.0.2.1"},
		{Name: "b", Host: "(not a string)"},
		{Name: "c", Host: "(not a string)"},
		{Name: "d", Host: "192.0.2.4"},
		{Name: "e", Model: "gs305ep"},
	}
	if !slices.Equal(entries, want) {
		t.Errorf("entries = %v, want %v", entries, want)
	}
}
