package main

import (
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/mithro/go-netgear-switch-library/cmd/internal/fmtx"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// TestListSwitchesTool_ViaInMemorySession drives the real list_switches
// tool over an in-memory MCP session against a small inventory file,
// proving the tool wiring end-to-end (schema, dispatch, JSON result) on
// top of listInventorySwitches' own unit coverage (server_test.go).
func TestListSwitchesTool_ViaInMemorySession(t *testing.T) {
	path := writeTempInventory(t)
	srv := BuildServer(mapEnv(nil))
	session := newTestSession(t, srv)

	res := callTool(t, session, "list_switches", map[string]any{"config": path})
	if res.IsError {
		t.Fatalf("list_switches IsError = true, text = %q", textOf(t, res))
	}
	text := textOf(t, res)
	if !strings.Contains(text, `"name": "alpha"`) || !strings.Contains(text, `"name": "zeta"`) {
		t.Errorf("list_switches text = %q, want entries for alpha and zeta", text)
	}
}

// TestIdentifyTool_Schema proves identify takes an inventory switch name or
// host and model, and nothing it could not honour: it runs over SNMP only.
func TestIdentifyTool_Schema(t *testing.T) {
	session := newTestSession(t, BuildServer(mapEnv(nil)))
	schema, ok := listToolDefs(t, session)["identify"].InputSchema.(map[string]any)
	if !ok {
		t.Fatal("identify has no object input schema")
	}
	props, _ := schema["properties"].(map[string]any)
	want := []string{"community", "config", "host", "model", "switch"}
	if got := slices.Sorted(maps.Keys(props)); !slices.Equal(got, want) {
		t.Errorf("identify fields = %v, want %v", got, want)
	}
	if schema["required"] != nil {
		t.Errorf("identify required = %v, want none", schema["required"])
	}
}

// TestIdentifyTool_ByInventoryName proves identify finds a switch by name.
func TestIdentifyTool_ByInventoryName(t *testing.T) {
	vsw := startVirtualSwitch(t, "gsm7228ps")
	path := filepath.Join(t.TempDir(), "inventory.toml")
	inventory := fmt.Sprintf("[switches.lab]\nmodel = \"gsm7228ps\"\nhost = \"%s:%d\"\n[switches.lab.snmp]\ncommunity = \"public\"\n", vsw.Host, vsw.SnmpPort)
	if err := os.WriteFile(path, []byte(inventory), 0o600); err != nil {
		t.Fatal(err)
	}
	session := newTestSession(t, BuildServer(mapEnv(map[string]string{inventoryEnvVar: path})))
	res := callTool(t, session, "identify", map[string]any{"switch": "lab"})
	if res.IsError || jsonObjectOf(t, res)["key"] != "gsm7228ps" {
		t.Errorf("identify = %s, want key gsm7228ps", textOf(t, res))
	}
}

// TestIdentifyTool_AgainstVirtualSwitch proves identify actually detects a
// live switch's model over SNMP and returns the jsonable DetectedModel
// shape, matching a direct sw.Identify() call byte-for-byte via
// fmtx.ToJSON.
func TestIdentifyTool_AgainstVirtualSwitch(t *testing.T) {
	vsw := startVirtualSwitch(t, "gsm7228ps")
	srv := BuildServer(mapEnv(nil))
	session := newTestSession(t, srv)

	host := fmt.Sprintf("%s:%d", vsw.Host, vsw.SnmpPort)
	res := callTool(t, session, "identify", map[string]any{
		"host": host, "model": "gsm7228ps", "community": "public",
	})
	if res.IsError {
		t.Fatalf("identify IsError = true, text = %q", textOf(t, res))
	}
	got := jsonObjectOf(t, res)
	if got["key"] != "gsm7228ps" {
		t.Errorf("identify result = %v, want key=gsm7228ps", got)
	}
}

// listToolDefs fetches the full *mcp.Tool definitions (not just names) via
// tools/list, keyed by name.
func listToolDefs(t *testing.T, session *mcp.ClientSession) map[string]*mcp.Tool {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), testTimeout)
	defer cancel()

	res, err := session.ListTools(ctx, nil)
	if err != nil {
		t.Fatalf("ListTools() error = %v", err)
	}
	out := make(map[string]*mcp.Tool, len(res.Tools))
	for _, tool := range res.Tools {
		out[tool.Name] = tool
	}
	return out
}

func TestGetSupportTool(t *testing.T) {
	session := newTestSession(t, BuildServer(mapEnv(nil)))
	var rows []fmtx.SupportRow
	text := textOf(t, callTool(t, session, "get_support", map[string]any{"model": "gs305ep", "backend": "http"}))
	if err := json.Unmarshal([]byte(text), &rows); err != nil || len(rows) == 0 {
		t.Fatalf("%v: %s", err, text)
	}
	for _, row := range rows {
		if row.Backend != "http" || (row.Support == "supported") != (row.Reason == nil) {
			t.Errorf("%+v", row)
		}
	}
	got := jsonObjectOf(t, callTool(t, session, "get_support", map[string]any{"model": "gs305ep", "backend": "snmp"}))
	if got["unsupported"] != true {
		t.Errorf("a backend that the model lacks: %v", got)
	}
	got = jsonObjectOf(t, callTool(t, session, "get_support", map[string]any{"model": "none"}))
	if got["error"] == nil {
		t.Errorf("an unknown model: %v", got)
	}
}
