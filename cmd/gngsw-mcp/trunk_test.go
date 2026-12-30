package main

import (
	"strings"
	"testing"
)

func TestWriteToolsRefuseATrunkPort(t *testing.T) {
	vsw := startVirtualSwitch(t, "m4300-24x")
	useCommandLineOf(t, vsw, "m4300-24x")
	session := newTestSession(t, BuildServer(writeEnabledEnv(nil)))
	for tool, args := range map[string]map[string]any{
		"set_pvid":            {"port": 1, "vlan": 5},
		"set_vlan_membership": {"port": 2, "vlan": 5, "mode": "untagged"},
	} {
		args["host"], args["model"], args["backend"] = "192.0.2.1", "m4300-24x", "ssh"
		got := jsonObjectOf(t, callTool(t, session, tool, args))
		if text, _ := got["error"].(string); !strings.Contains(text, "looks like a trunk") || !strings.Contains(text, "force=true") {
			t.Errorf("%s = %v, want a refusal", tool, got)
		}
		if mode := vsw.State.SwitchportMode[args["port"].(int)]; mode != 2 {
			t.Errorf("%s left the port in mode %d, want 2, trunk", tool, mode)
		}
		args["force"] = true
		if got := jsonObjectOf(t, callTool(t, session, tool, args)); got["ok"] != true {
			t.Errorf("%s with force = %v", tool, got)
		}
	}
}
