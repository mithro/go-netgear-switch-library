package netgearswitch_test

import (
	"context"
	"errors"
	"strings"
	"testing"

	netgearswitch "github.com/mithro/go-netgear-switch-library"
	"github.com/mithro/go-netgear-switch-library/capabilities"
	"github.com/mithro/go-netgear-switch-library/virtual"
)

// Nobody has tried a change of a port's speed or flow control over SNMP, the default
// backend of these models. So it is sent only if SNMP is named.
func TestPortSettingsOverTheDefaultBackendAreRefused(t *testing.T) {
	snmp := netgearswitch.BackendSNMP
	for _, tc := range []struct{ key, speed, flow string }{
		{"gsm7252ps", "http, snmp, ssh, telnet", "snmp, ssh, telnet"},
		{"gsm7228ps", "http, snmp, telnet", "http, snmp, telnet"},
		{"m4300-24x", "http, snmp, ssh, telnet", "http, snmp, ssh, telnet"},
		{"m4300-16x", "http, snmp, ssh, telnet", "http, snmp, ssh, telnet"},
	} {
		vsw := startVirtualSwitch(t, tc.key)
		plain, pinned := writableFacadeFor(t, vsw, tc.key), writableFacadeFor(t, vsw, tc.key, netgearswitch.WithBackend(snmp))
		for op, c := range map[string]struct {
			can   string
			write func(sw *netgearswitch.Switch, o netgearswitch.Write) error
			done  func(p *virtual.PortSim) bool
		}{
			"set_port_speed": {tc.speed, func(sw *netgearswitch.Switch, o netgearswitch.Write) error {
				return sw.SetPortSpeed(context.Background(), 5, netgearswitch.ForcedPortSpeed(100, true), o)
			}, func(p *virtual.PortSim) bool { return p.PhysicalMode == "100 Full" }},
			"set_flow_control": {tc.flow, func(sw *netgearswitch.Switch, o netgearswitch.Write) error {
				return sw.SetFlowControl(context.Background(), 5, true, o)
			}, func(p *virtual.PortSim) bool { return p.FlowControl }},
		} {
			prepare := func() (done func() bool) {
				vsw.State.LockState()
				defer vsw.State.UnlockState()
				vsw.State.Ports[5].PhysicalMode, vsw.State.Ports[5].FlowControl = "Auto", false
				return func() bool {
					vsw.State.LockState()
					defer vsw.State.UnlockState()
					return c.done(vsw.State.Ports[5])
				}
			}
			done := prepare()
			err := c.write(plain, netgearswitch.Write{Force: true})
			if !errors.Is(err, netgearswitch.ErrUnsupportedCapability) || !strings.Contains(err.Error(), "nobody has tried") ||
				!strings.HasSuffix(err.Error(), "; request a backend ("+c.can+")") || done() {
				t.Errorf("%s of %s without a backend: %v, changed %v", op, tc.key, err, done())
			}
			if err := c.write(plain, netgearswitch.Write{Force: true, Backend: &snmp}); err != nil || !done() {
				t.Errorf("%s of %s with SNMP in the call: %v, changed %v", op, tc.key, err, done())
			}
			done = prepare()
			if err := c.write(pinned, netgearswitch.Write{Force: true}); err != nil || !done() {
				t.Errorf("%s of %s with WithBackend: %v, changed %v", op, tc.key, err, done())
			}
			if plain.RequireNamedBackend(op) == nil || plain.RequireNamedBackend(op, snmp) != nil || pinned.RequireNamedBackend(op) != nil {
				t.Errorf("RequireNamedBackend of %s on %s", op, tc.key)
			}
			if can, err := netgearswitch.ForKey(tc.key, snmp, op); err != nil || !strings.Contains(can.Caveat, "SNMP has to be named") {
				t.Errorf("%s on %s: %q %v", op, tc.key, can.Caveat, err)
			}
		}
	}
}

func TestRequireNamedBackendOfNoOperation(t *testing.T) {
	m, err := netgearswitch.GetModel("gsm7252ps")
	if err != nil {
		t.Fatal(err)
	}
	for _, opts := range [][]netgearswitch.SwitchOption{nil, {netgearswitch.WithBackend(netgearswitch.BackendSSH)}} {
		sw, err := netgearswitch.New(m, "192.0.2.1", opts...)
		if err != nil {
			t.Fatal(err)
		}
		for _, requested := range [][]netgearswitch.Backend{nil, {netgearswitch.BackendSNMP}} {
			if err := sw.RequireNamedBackend("set_prot_speed", requested...); !errors.Is(err, capabilities.ErrUnknownOperation) {
				t.Errorf("%d options, %v requested: %v", len(opts), requested, err)
			}
		}
	}
}

// Which values the flow control of these two has is not known, and what that means differs.
func TestCaveatsOfFlowControlOverSNMP(t *testing.T) {
	for key, want := range map[string]string{"gsm7252ps": "turning flow control off is refused", "gsm7228ps": "sets asymmetric and reads back as off"} {
		if can, err := netgearswitch.ForKey(key, netgearswitch.BackendSNMP, "set_flow_control"); err != nil || !strings.Contains(can.Caveat, want) {
			t.Errorf("%s: %q, %v; want %q", key, can.Caveat, err, want)
		}
	}
}

// Everything else goes over the default backend as before.
func TestWhichChangesNeedANamedBackend(t *testing.T) {
	n := 0
	for _, m := range netgearswitch.Models() {
		sw, err := netgearswitch.New(m, "192.0.2.1")
		if err != nil {
			t.Fatal(err)
		}
		for _, op := range capabilities.Operations {
			err := sw.RequireNamedBackend(op.Name)
			if err == nil {
				continue
			}
			n++
			if op.Name != "set_port_speed" && op.Name != "set_flow_control" {
				t.Errorf("%s on %s: %v", op.Name, m.Key, err)
			}
		}
	}
	if n != 8 {
		t.Errorf("%d changes need a name, want 2 on each of 4 models", n)
	}
}
