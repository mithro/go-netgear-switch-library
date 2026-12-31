package main

import (
	"strings"
	"testing"
)

func TestSetServiceTool(t *testing.T) {
	vsw := startVirtualSwitch(t, "m4300-24x")
	useCommandLineOf(t, vsw, "m4300-24x")
	call := func(args map[string]any) map[string]any {
		args["host"], args["model"] = "192.0.2.1", "m4300-24x"
		return jsonObjectOf(t, callTool(t, newTestSession(t, BuildServer(writeEnabledEnv(nil))), "set_service", args))
	}
	got := call(map[string]any{"service": "http", "enabled": false})
	if got["ok"] != true || got["op"] != "set_service" || got["changed"] != true || len(got["warnings"].([]any)) == 0 {
		t.Errorf("http off = %v", got)
	}
	got = call(map[string]any{"service": "ssh", "enabled": false})
	if text, _ := got["error"].(string); !strings.Contains(text, "could lock you out") || got["ok"] != nil {
		t.Errorf("ssh off = %v, want a refusal", got)
	}
	if got = call(map[string]any{"service": "ssh", "enabled": false, "force": true}); got["ok"] != true {
		t.Errorf("ssh off with force = %v", got)
	}
	if got = call(map[string]any{"service": "snmp", "enabled": false}); got["unsupported"] != true {
		t.Errorf("snmp off = %v, want unsupported", got)
	}
	if got = call(map[string]any{"service": "nsdp", "enabled": true}); got["unsupported"] != true {
		t.Errorf("nsdp on = %v, want unsupported", got)
	}
}
