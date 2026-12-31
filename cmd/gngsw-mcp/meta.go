// meta.go: the tools that are no operation of a Switch: `list_switches` and
// `identify`, as in server.py, and `get_support`, which only Go has.

package main

import (
	"context"
	"fmt"
	"os"
	"slices"

	"github.com/BurntSushi/toml"
	"github.com/mithro/go-netgear-switch-library/cmd/internal/fmtx"
	"github.com/mithro/go-netgear-switch-library/model"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// listSwitchesIn is list_switches' input, mirroring server.py's
// `list_switches(config: str | None = None)`.
type listSwitchesIn struct {
	Config string `json:"config,omitempty" jsonschema:"path to a TOML inventory file; omits to $NGSW_INVENTORY"`
}

// inventoryEntry is one [switches.NAME] entry as list_switches reports it,
// mirroring server.py's `{"name": name, "model": spec.get("model"), "host":
// spec.get("host")}` dict exactly -- Model/Host are `any` (not `string`) so
// a switch entry missing either key serializes as JSON null (Python's
// Mapping.get default). A model that is not a string is shown as it is; for
// the host see shownHost.
type inventoryEntry struct {
	Name  string `json:"name"`
	Model any    `json:"model"`
	Host  any    `json:"host"`
}

// registerMetaTools registers list_switches, get_support and identify, the tools
// registered regardless of the write gate, mirroring server.py's
// `build_server` registering both unconditionally before the
// writes_enabled(env) check.
func registerMetaTools(s *mcp.Server, env EnvFunc) {
	addTool(s, &mcp.Tool{
		Name:        "list_switches",
		Description: "List the named switches in the TOML inventory.",
	}, func(_ context.Context, _ *mcp.CallToolRequest, in listSwitchesIn) (*mcp.CallToolResult, any, error) {
		entries, err := listInventorySwitches(in.Config, env)
		if err != nil {
			return nil, nil, err
		}
		return jsonResult(entries)
	})

	addTool(s, &mcp.Tool{
		Name: "get_support",
		Description: "Show which operations a switch model supports over each backend, why not where it does not, " +
			"and what is known about the others (caveat). Needs no switch. " +
			"\"supported\" means that this library does it, not that it was tried on a real switch; " +
			"\"unverified\" that it refuses, because nothing captured from a switch shows that it would be right.",
	}, func(_ context.Context, _ *mcp.CallToolRequest, in supportIn) (*mcp.CallToolResult, any, error) {
		only, err := parseBackendName(in.Backend)
		if err != nil {
			return nil, nil, err
		}
		rows, opErr := fmtx.SupportRows(in.Model, only)
		return jsonResult(readResult("get_support", rows, opErr))
	})

	addTool(s, &mcp.Tool{
		Name:        "identify",
		Description: "Detect a switch's actual model over SNMP, from its sysDescr and sysObjectID, whatever model was given.",
	}, func(ctx context.Context, _ *mcp.CallToolRequest, in identifyIn) (*mcp.CallToolResult, any, error) {
		sel := selectorFields{Switch: in.Switch, Host: in.Host, Model: in.Model, Config: in.Config, Community: in.Community}
		sw, err := resolveSwitch(env, sel)
		if err != nil {
			return nil, nil, err
		}
		defer closeSwitch(sw)

		v, opErr := sw.Identify(ctx)
		return jsonResult(readResult("identify", v, opErr))
	})
}

// supportIn is get_support's input.
type supportIn struct {
	Model   string  `json:"model"             jsonschema:"switch model key"`
	Backend *string `json:"backend,omitempty" jsonschema:"only this backend: snmp, nsdp, http, ssh, telnet or console"`
}

// identifyIn is identify's input: an inventory switch name, or host and model.
// It is narrower than the read tools' because identify runs over SNMP only, so
// it takes no other credential and no backend.
type identifyIn struct {
	Host      string `json:"host,omitempty"      jsonschema:"switch host or IP address (with model); a port in it is for SNMP and the web UI only, and SSH and telnet are refused with one unless the inventory says their port"`
	Model     string `json:"model,omitempty"     jsonschema:"switch model key (with host)"`
	Config    string `json:"config,omitempty"    jsonschema:"path to a TOML inventory file"`
	Community string `json:"community,omitempty" jsonschema:"SNMP read community"`
	Switch    string `json:"switch,omitempty"    jsonschema:"inventory switch name (with config or $NGSW_INVENTORY)"`
}

// shownHost is an inventory entry's host without what may be a password in it.
func shownHost(host any) any {
	switch host := host.(type) {
	case nil:
		return nil
	case string:
		return model.HostForDisplay(host)
	}
	return "(not a string)"
}

// listInventorySwitches reads path's [switches.*] table entries directly
// (name/model/host only, in that order), mirroring server.py's
// `list_inventory_switches` exactly: NO model-key validation (an entry
// naming an unregistered model key is still listed, its raw string value
// unchanged) and NO permission/secure-file check -- deliberately NOT the
// same code path as netgearswitch.LoadInventory (used by the read/write
// tools' own resolveSwitch), which performs both and would abort listing
// the ENTIRE inventory over one bad entry. A host may wrongly hold a password,
// so it is listed as shownHost gives it. path falls back to
// $NGSW_INVENTORY when empty, mirroring `config or env.get(_INVENTORY_ENV)`.
//
// Entries keep the order of the file, as in Python. A decoded map has none, so
// it is taken from the decoder's list of keys.
func listInventorySwitches(configArg string, env EnvFunc) ([]inventoryEntry, error) {
	path := configArg
	if path == "" {
		if v, ok := env(inventoryEnvVar); ok {
			path = v
		}
	}
	if path == "" {
		return nil, fmt.Errorf("no inventory: pass `config` or set $NGSW_INVENTORY: %w", model.ErrConfig)
	}
	if fi, err := os.Stat(path); err != nil || fi.IsDir() {
		return nil, fmt.Errorf("inventory file not found: %s: %w", path, model.ErrConfig)
	}

	var data map[string]any
	meta, err := toml.DecodeFile(path, &data)
	if err != nil {
		return nil, err
	}

	switchesRaw, _ := data["switches"].(map[string]any)
	names := make([]string, 0, len(switchesRaw))
	for _, key := range meta.Keys() {
		if len(key) < 2 || key[0] != "switches" || slices.Contains(names, key[1]) {
			continue
		}
		names = append(names, key[1])
	}

	entries := make([]inventoryEntry, 0, len(names))
	for _, name := range names {
		spec, _ := switchesRaw[name].(map[string]any)
		entries = append(entries, inventoryEntry{
			Name:  name,
			Model: spec["model"],
			Host:  shownHost(spec["host"]),
		})
	}
	return entries, nil
}
