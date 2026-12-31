package main

import (
	"strings"
	"testing"

	"github.com/mithro/go-netgear-switch-library/virtual"
)

func TestHostKeyTools(t *testing.T) {
	vsw := startVirtualSwitch(t, "m4300-24x")
	vsw.State.LockState()
	vsw.State.Services["ssh"] = virtual.ServiceSim{Present: "RSA"}
	vsw.State.UnlockState()
	useCommandLineOf(t, vsw, "m4300-24x")
	call := func(tool string, args map[string]any) map[string]any {
		args["host"], args["model"] = "192.0.2.1", "m4300-24x"
		return jsonObjectOf(t, callTool(t, newTestSession(t, BuildServer(writeEnabledEnv(nil))), tool, args))
	}
	if text, _ := call("delete_ssh_host_key", map[string]any{"type": "rsa"})["error"].(string); !strings.Contains(text, "could lock you out") {
		t.Errorf("delete = %q, want a refusal", text)
	}
	got := call("delete_ssh_host_key", map[string]any{"type": "rsa", "force": true})
	if got["ok"] != true || got["op"] != "delete_ssh_host_key" || got["changed"] != true || len(got["warnings"].([]any)) == 0 {
		t.Errorf("delete = %v", got)
	}
	got = call("generate_ssh_host_key", map[string]any{"type": "rsa"})
	if got["ok"] != true || got["op"] != "generate_ssh_host_key" || got["changed"] != true {
		t.Errorf("generate = %v", got)
	}
	got = call("get_ssh_host_key_status", map[string]any{})
	if present, _ := got["present"].([]any); got["ssh_enabled"] != false || len(present) != 1 || present[0] != "rsa" {
		t.Errorf("status = %v", got)
	}
	if text, _ := call("generate_ssh_host_key", map[string]any{"type": "ecdsa"})["error"].(string); !strings.Contains(text, "must be rsa or dsa") {
		t.Errorf("ecdsa = %q", text)
	}
}
