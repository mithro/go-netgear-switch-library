package main

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// property returns one argument of a tool's schema as a client sees it.
func property(t *testing.T, tools []*mcp.Tool, tool, name string) string {
	t.Helper()
	for _, candidate := range tools {
		if candidate.Name != tool {
			continue
		}
		schema, ok := candidate.InputSchema.(map[string]any)
		if !ok {
			t.Fatalf("%s input schema is a %T", tool, candidate.InputSchema)
		}
		props, _ := schema["properties"].(map[string]any)
		prop, ok := props[name].(map[string]any)
		if !ok {
			return "absent"
		}
		text, err := json.Marshal([]any{prop["type"], prop["default"]})
		if err != nil {
			t.Fatal(err)
		}
		return string(text)
	}
	t.Fatalf("no tool %s", tool)
	return ""
}

func TestInputSchema_DefaultsAndNulls(t *testing.T) {
	session := newTestSession(t, BuildServer(mapEnv(map[string]string{writeEnvVar: "1"})))
	ctx, cancel := context.WithTimeout(context.Background(), testTimeout)
	defer cancel()
	list, err := session.ListTools(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct{ tool, name, want string }{
		{"set_pvid", "force", `["boolean",false]`},
		{"set_pvid", "port", `["integer",null]`},
		{"set_pvid", "host", `[["null","string"],null]`},
		{"set_port_speed", "duplex", `["string","full"]`},
		{"add_syslog_collector", "port", `["integer",514]`},
		{"add_syslog_collector", "severity", `["integer",6]`},
		{"upload_certificate_scp", "chain", `["boolean",false]`},
		{"get_event_log", "limit", `["integer",50]`},
		{"get_event_log", "port", `[["null","integer"],null]`},
		{"get_device", "backend", "absent"},
	} {
		if got := property(t, list.Tools, c.tool, c.name); got != c.want {
			t.Errorf("%s %s = %s, want %s", c.tool, c.name, got, c.want)
		}
	}
}

// An MCP client may send null for an argument it leaves out, as the Python
// server's schema allows.
func TestNullArgumentsAreAbsentArguments(t *testing.T) {
	vsw := startVirtualSwitch(t, "gs305ep")
	session := newTestSession(t, BuildServer(mapEnv(nil)))
	res := callTool(t, session, "list_switches", map[string]any{"config": nil})
	if !res.IsError {
		t.Errorf("list_switches without an inventory = %s, want an error", textOf(t, res))
	}
	res = callTool(t, session, "get_device", map[string]any{"host": vsw.Host, "model": "gsm7252ps", "switch": nil, "config": nil})
	if res.IsError || jsonObjectOf(t, res)["unsupported"] != true {
		t.Errorf("get_device on a model without NSDP = %s, want unsupported", textOf(t, res))
	}
}
