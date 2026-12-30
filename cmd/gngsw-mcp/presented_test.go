package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	netgearswitch "github.com/mithro/go-netgear-switch-library"
	"github.com/mithro/go-netgear-switch-library/cmd/internal/resolve"
)

func inventoryWith(t *testing.T, host string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "inventory.toml")
	if err := os.WriteFile(path, []byte("[switches.core]\nmodel = \"gsm7252ps\"\nhost = \""+host+"\"\nhttp_password = \"prompt\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestPresentedTools(t *testing.T) {
	vsw := startVirtualSwitch(t, "gsm7252ps")
	before := newSwitch
	t.Cleanup(func() { newSwitch = before })
	newSwitch = func(p resolve.Params, opts ...resolve.Option) (*netgearswitch.Switch, error) {
		sw, err := before(p, opts...) // the inventory cannot name the fake's ports
		if err != nil {
			return nil, err
		}
		netgearswitch.WithHTTPSPort(vsw.HTTPSPort)(sw)
		netgearswitch.WithSSHPort(vsw.SSHPort)(sw)
		return sw, nil
	}
	session := newTestSession(t, BuildServer(mapEnv(map[string]string{inventoryEnvVar: inventoryWith(t, vsw.Host)})))
	for _, tool := range presentedToolNames {
		res := callTool(t, session, tool, map[string]any{"switch": "core"})
		if res.IsError {
			t.Errorf("%s: %s", tool, textOf(t, res))
			continue
		}
		if got := jsonObjectOf(t, res); got["sha256"] == nil || !strings.HasPrefix(got["address"].(string), vsw.Host+":") {
			t.Errorf("%s = %v", tool, got)
		}
		if res := callTool(t, session, tool, map[string]any{"switch": "other"}); !res.IsError || !strings.Contains(textOf(t, res), "not found") {
			t.Errorf("%s of an unknown switch: %s", tool, textOf(t, res))
		}
	}
}

// The tools connect without a login, so a client must not choose the address.
func TestPresentedToolsTakeNoAddress(t *testing.T) {
	inventory := inventoryWith(t, "192.0.2.1")
	with := newTestSession(t, BuildServer(mapEnv(map[string]string{inventoryEnvVar: inventory})))
	without := newTestSession(t, BuildServer(mapEnv(nil)))
	defs := listToolDefs(t, with)
	for _, tool := range presentedToolNames {
		properties := defs[tool].InputSchema.(map[string]any)["properties"].(map[string]any)
		if len(properties) != 1 || properties["switch"] == nil {
			t.Errorf("%s takes %v, want only switch", tool, properties)
		}
		for name, args := range map[string]map[string]any{
			"host":   {"switch": "core", "host": "192.0.2.9"},
			"config": {"switch": "core", "config": inventory},
			"empty":  {"switch": ""},
			"none":   {},
		} {
			if res := callTool(t, with, tool, args); !res.IsError || strings.Contains(textOf(t, res), "could not be read") {
				t.Errorf("%s with %s: %s", tool, name, textOf(t, res))
			}
		}
		if res := callTool(t, without, tool, map[string]any{"switch": "core"}); !res.IsError || !strings.Contains(textOf(t, res), "own inventory") {
			t.Errorf("%s without an inventory: %s", tool, textOf(t, res))
		}
	}
}
