package main

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// Numbers no switch can have. The host is a test address, so the tool would fail
// differently if it sent anything.
func TestNumbersOutOfRangeAreRefused(t *testing.T) {
	session := newTestSession(t, BuildServer(writeEnabledEnv(nil)))
	for _, tt := range []struct{ tool, args, want string }{
		{"set_pvid", `"port":1,"vlan":4095`, "VLAN id must be 1-4094"},
		{"set_pvid", `"port":1,"vlan":-1`, "VLAN id must be 1-4094"},
		{"set_pvid", `"port":1,"vlan":4294967297`, "VLAN id must be 1-4094"},
		{"set_pvid", `"port":1,"vlan":18446744073709551617`, "vlan"}, // 1 if it wrapped round
		{"set_pvid", `"port":1,"vlan":1.5`, "vlan"},
		{"set_pvid", `"port":53,"vlan":1`, "port 53 is outside 1-52"},
		{"set_port_speed", `"port":1,"rate":"2305843009213693962G"`, "not a port rate"}, // 10000 if it wrapped round
		{"set_port_speed", `"port":1,"rate":"0"`, "not a port rate"},
	} {
		args := json.RawMessage(`{"host":"192.0.2.1","model":"gsm7252ps","http_password":"p","backend":"ssh",` + tt.args + `}`)
		res, err := session.CallTool(context.Background(), &mcp.CallToolParams{Name: tt.tool, Arguments: args})
		got := ""
		if err != nil {
			got = err.Error()
		} else {
			got = textOf(t, res)
		}
		if !strings.Contains(got, tt.want) || strings.Contains(got, `"ok": true`) {
			t.Errorf("%s %s: %s, want %q", tt.tool, tt.args, got, tt.want)
		}
	}
}
