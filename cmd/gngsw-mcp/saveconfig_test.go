package main

import (
	"fmt"
	"reflect"
	"testing"
	"time"

	netgearswitch "github.com/mithro/go-netgear-switch-library"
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
	short := func(c *virtual.SaveConfigSim) { c.InProcess = 400 * time.Millisecond }

	got := save(t, "gsm7252ps", short, nil)
	if got["ok"] != true || got["op"] != "save_config" || got["confirmed"] != true || got["in_process_seen"] != true {
		t.Errorf("confirmed save = %v", got)
	}

	// Nothing showed that this one ran, so it is not ok, and not an error.
	got = save(t, "gsm7252ps", func(c *virtual.SaveConfigSim) { c.InProcess = 0 }, nil)
	want := map[string]any{
		"ok": false, "op": "save_config", "model": "gsm7252ps", "status_before": "SAVING_COMPLETE",
		"statuses_after": []any{"SAVING_COMPLETE"}, "in_process_seen": false, "confirmed": false, "write_verified": false,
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
