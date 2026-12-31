package main

import (
	"fmt"
	"reflect"
	"strings"
	"testing"
	"time"

	netgearswitch "github.com/mithro/go-netgear-switch-library"
	"github.com/mithro/go-netgear-switch-library/cmd/internal/resolve"
	"github.com/mithro/go-netgear-switch-library/virtual"
)

func TestSaveConfigTool(t *testing.T) {
	save := func(t *testing.T, modelKey string, prepare func(*virtual.SaveConfigSim), extra map[string]any) map[string]any {
		t.Helper()
		vsw := startVirtualSwitch(t, modelKey)
		vsw.State.LockState()
		prepare(&vsw.State.SaveConfig)
		vsw.State.UnlockState()
		args := map[string]any{"host": fmt.Sprintf("%s:%d", vsw.Host, vsw.SnmpPort), "model": modelKey, "community": "public"}
		for k, v := range extra {
			args[k] = v
		}
		return jsonObjectOf(t, callTool(t, newTestSession(t, BuildServer(writeEnabledEnv(nil))), "save_config", args))
	}
	short := func(c *virtual.SaveConfigSim) { c.InProcess = 2 * time.Second }

	got := save(t, "gsm7252ps", short, nil)
	if got["ok"] != true || got["op"] != "save_config" || got["confirmed"] != true || got["in_process_seen"] != true {
		t.Errorf("confirmed save = %v", got)
	}

	// Nothing showed that this one ran, so it is not ok, and not an error.
	got = save(t, "gsm7252ps", func(c *virtual.SaveConfigSim) { c.InProcess = 0 }, nil)
	want := map[string]any{
		"ok": false, "op": "save_config", "model": "gsm7252ps", "status_before": "SAVING_COMPLETE",
		"statuses_after": []any{"SAVING_COMPLETE"}, "in_process_seen": false, "confirmed": false, "write_verified": false, "outcome": "not_confirmed",
		"unconfirmed": "the status read complete before the request and at every poll after it, as on an idle switch",
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("unconfirmed save = %v, want %v", got, want)
	}

	got = save(t, "gsm7252ps", func(c *virtual.SaveConfigSim) { c.StatusOnSave = netgearswitch.SaveFailed }, nil)
	if got["error"] == nil || got["op"] != "save_config" || got["ok"] != nil {
		t.Errorf("failed save = %v, want an error", got)
	}
	for name, got := range map[string]map[string]any{
		"another model":   save(t, "gs728tpp", short, nil),
		"another backend": save(t, "gsm7252ps", short, map[string]any{"backend": "http"}),
	} {
		if got["unsupported"] != true || got["op"] != "save_config" || got["detail"] == nil {
			t.Errorf("%s = %v, want unsupported", name, got)
		}
	}
}

func TestSaveDescriptions(t *testing.T) {
	tools, err := newTestSession(t, BuildServer(writeEnabledEnv(nil))).ListTools(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string][]string{
		"save_config":            {"said nothing at all, AND its log has a new line", "Nor on the S3300 over telnet", "it may have FAILED, so show that text to the user"},
		"upload_certificate_scp": {"do not upload it again", "whether the new certificate is in use"},
	}
	for _, tool := range tools.Tools {
		for _, text := range want[tool.Name] {
			if !strings.Contains(tool.Description, text) {
				t.Errorf("%s does not say %q: %s", tool.Name, text, tool.Description)
			}
		}
		delete(want, tool.Name)
	}
	if len(want) != 0 {
		t.Errorf("not listed: %v", want)
	}
}

// Over the command line the switch's answer is shown, and only its log makes it ok.
func TestSaveConfigToolOverTheCommandLine(t *testing.T) {
	vsw := startVirtualSwitch(t, "m4300-24x")
	before := newSwitch
	t.Cleanup(func() { newSwitch = before })
	newSwitch = func(p resolve.Params, opts ...resolve.Option) (*netgearswitch.Switch, error) {
		sw, err := before(p, opts...) // no argument can name the fake's port
		if err == nil {
			netgearswitch.WithSSHPort(vsw.SSHPort)(sw)
			netgearswitch.WithCLIPassword("password")(sw)
		}
		return sw, err
	}
	session := newTestSession(t, BuildServer(writeEnabledEnv(nil)))
	args := map[string]any{"host": vsw.Host, "model": "m4300-24x", "community": "public", "backend": "ssh"}
	for _, logs := range []bool{false, true} {
		vsw.State.LockState()
		vsw.State.SaveConfig.Logs = logs
		vsw.State.UnlockState()
		got := jsonObjectOf(t, callTool(t, session, "save_config", args))
		if got["ok"] != logs || got["confirmed"] != logs || got["said"] != "Configuration Saved!" || got["status_before"] != nil || got["also_said"] != nil ||
			got["error"] != nil || got["outcome"] != map[bool]string{true: "confirmed", false: "not_confirmed"}[logs] || (got["unconfirmed"] == nil) != logs {
			t.Errorf("with a line in the log %v: %v", logs, got)
		}
	}
	const trouble = "Flash write failed on unit 2"
	vsw.State.LockState()
	vsw.State.SaveConfig.Answer = "Configuration Saved!\n" + trouble
	vsw.State.UnlockState()
	if got := jsonObjectOf(t, callTool(t, session, "save_config", args)); got["also_said"] != trouble || got["ok"] != false || got["outcome"] != "not_confirmed" {
		t.Errorf("trouble after \"saved\": %v", got)
	}
	vsw.State.LockState()
	vsw.State.SaveConfig.Answer, vsw.State.SaveConfig.Refuse = "", true
	vsw.State.UnlockState()
	if got := jsonObjectOf(t, callTool(t, session, "save_config", args)); got["outcome"] != nil || !strings.Contains(fmt.Sprint(got["error"]), "NOT saved") {
		t.Errorf("a failure: %v", got)
	}
	delete(args, "backend")
	if got := jsonObjectOf(t, callTool(t, session, "save_config", args)); got["unsupported"] != true || !strings.Contains(fmt.Sprint(got["detail"]), "ssh or telnet") {
		t.Errorf("without a backend: %v", got)
	}
}
