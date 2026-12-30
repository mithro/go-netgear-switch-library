package main

import (
	"fmt"
	"strings"
	"testing"
)

func TestVlanToolsOverTheWebUI(t *testing.T) {
	vsw := startVirtualSwitch(t, "gsm7252ps")
	session := newTestSession(t, BuildServer(mapEnv(map[string]string{"NGSW_MCP_ALLOW_WRITES": "1"})))
	args := map[string]any{
		"host": fmt.Sprintf("%s:%d", vsw.Host, vsw.HTTPPort), "model": "gsm7252ps", "http_password": "password",
		"backend": "http", "vlan": 4007,
	}
	if res := callTool(t, session, "delete_vlan", args); !strings.Contains(textOf(t, res), "not present to delete") {
		t.Errorf("deleting a VLAN that is not there: %s", textOf(t, res))
	}
	args["name"] = "web made"
	if res := callTool(t, session, "create_vlan", args); res.IsError || vsw.State.Vlans[4007] == nil {
		t.Errorf("create_vlan: %s", textOf(t, res))
	}
	delete(args, "name")
	if res := callTool(t, session, "delete_vlan", args); res.IsError || vsw.State.Vlans[4007] != nil {
		t.Errorf("delete_vlan: %s", textOf(t, res))
	}
}
