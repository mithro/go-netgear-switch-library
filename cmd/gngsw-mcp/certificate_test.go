package main

import (
	"strings"
	"testing"

	"github.com/mithro/go-netgear-switch-library/virtual"
)

func TestCertificateTools(t *testing.T) {
	vsw := startVirtualSwitch(t, "m4300-24x")
	vsw.State.LockState()
	vsw.State.Services["https"] = virtual.ServiceSim{Enabled: true, Present: "Yes"}
	vsw.State.UnlockState()
	useCommandLineOf(t, vsw, "m4300-24x")
	call := func(tool string, args map[string]any) map[string]any {
		args["host"], args["model"] = "192.0.2.1", "m4300-24x"
		return jsonObjectOf(t, callTool(t, newTestSession(t, BuildServer(writeEnabledEnv(nil))), tool, args))
	}
	for tool, says := range map[string]string{"delete_https_certificate": "HTTPS is on", "generate_https_certificate": "REPLACED"} {
		if text, _ := call(tool, map[string]any{})["error"].(string); !strings.Contains(text, "could lock you out") || !strings.Contains(text, says) {
			t.Errorf("%s = %q, want a refusal", tool, text)
		}
	}
	for _, tool := range []string{"delete_https_certificate", "generate_https_certificate"} {
		got := call(tool, map[string]any{"force": true})
		if got["ok"] != true || got["op"] != tool || got["changed"] != true || len(got["warnings"].([]any)) == 0 {
			t.Errorf("%s = %v", tool, got)
		}
	}
	if got := call("get_https_certificate_status", map[string]any{}); got["https_enabled"] != true || got["present"] != true || got["generating"] != false {
		t.Errorf("status = %v", got)
	}
}
