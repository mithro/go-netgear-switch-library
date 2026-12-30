package main

import (
	"context"
	"strings"
	"testing"

	netgearswitch "github.com/mithro/go-netgear-switch-library"
	"github.com/mithro/go-netgear-switch-library/fastpath"
)

// cliWriter is the SSH writer, with only what this test calls.
type cliWriter struct {
	netgearswitch.BackendWriter
	w *fastpath.Writer
}

func (c cliWriter) SetPVID(ctx context.Context, port, vlan int, force bool) error {
	return c.w.SetPVID(ctx, port, vlan, force)
}

func (c cliWriter) SetVlanMembership(ctx context.Context, vlan, port int, mode netgearswitch.VlanMode, force bool) error {
	return c.w.SetVLANMembership(ctx, vlan, port, mode, force)
}

// The tools have no port argument for SSH, so the fake's session is registered
// as the SSH backend. No other test of this package writes over SSH.
func TestWriteToolsRefuseATrunkPort(t *testing.T) {
	vsw := startVirtualSwitch(t, "m4300-24x")
	netgearswitch.RegisterWriteBackend(netgearswitch.BackendSSH, func(sw *netgearswitch.Switch) (netgearswitch.BackendWriter, error) {
		session, err := vsw.CliSession()
		if err != nil {
			return nil, err
		}
		w, err := fastpath.NewWriter(session, sw.Model())
		return cliWriter{w: w}, err
	})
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
