package fastpath

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/mithro/go-netgear-switch-library/model"
)

// A number no switch can have is refused before any command is sent, with force
// or without.
func TestWriterRefusesNumbersOutOfRange(t *testing.T) {
	ctx := context.Background()
	check := func(what, want string, op func(*Writer) error) {
		t.Helper()
		sess := &fakeCliSession{}
		err := op(mustNewWriter(t, sess, mustGetModel(t, "gsm7252ps")))
		if !errors.Is(err, ErrCliCommandRejected) || !strings.Contains(err.Error(), want) || len(sess.commands) != 0 {
			t.Errorf("%s: err = %v after %q, want %q and nothing sent", what, err, sess.commands, want)
		}
	}
	for _, vlan := range []int{-1, 0, 4095, 65537} {
		for name, op := range map[string]func(*Writer) error{
			"CreateVLAN":        func(w *Writer) error { return w.CreateVLAN(ctx, vlan, "x") },
			"DeleteVLAN":        func(w *Writer) error { return w.DeleteVLAN(ctx, vlan, true) },
			"SetVLANMembership": func(w *Writer) error { return w.SetVLANMembership(ctx, vlan, 1, model.VlanTagged, true) },
			"SetPVID":           func(w *Writer) error { return w.SetPVID(ctx, 1, vlan, true) },
		} {
			check(fmt.Sprintf("%s(vlan %d)", name, vlan), "VLAN id must be 1-4094", op)
		}
	}
	for _, port := range []int{-1, 0, 53, 65537} {
		for name, op := range map[string]func(*Writer, bool) error{
			"SetVLANMembership":  func(w *Writer, _ bool) error { return w.SetVLANMembership(ctx, 1, port, model.VlanTagged, true) },
			"SetPVID":            func(w *Writer, _ bool) error { return w.SetPVID(ctx, port, 1, true) },
			"SetPortDescription": func(w *Writer, _ bool) error { return w.SetPortDescription(ctx, port, "x", true) },
			"SetPortSpeed":       func(w *Writer, _ bool) error { return w.SetPortSpeed(ctx, port, model.AutoPortSpeed(), true) },
			"SetFlowControl":     func(w *Writer, on bool) error { return w.SetFlowControl(ctx, port, on, true) },
			"SetPoE":             func(w *Writer, on bool) error { return w.SetPoE(ctx, port, on, true) },
			"SetPoEConfig": func(w *Writer, _ bool) error {
				return w.SetPoEConfig(ctx, port, model.PoEConfig{Priority: model.Ptr(model.PoEPriorityHigh)}, true)
			},
			"SetPortEnabled": func(w *Writer, on bool) error { return w.SetPortEnabled(ctx, port, on, true) },
			"CyclePoE":       func(w *Writer, _ bool) error { return w.CyclePoE(ctx, port, PoeCycleTimeouts{}, true) },
			"ClearPoEFault":  func(w *Writer, _ bool) error { return w.ClearPoEFault(ctx, port, PoeCycleTimeouts{}, true) },
		} {
			for _, on := range []bool{true, false} {
				check(fmt.Sprintf("%s(port %d, %v)", name, port, on), "outside 1-52", func(w *Writer) error { return op(w, on) })
			}
		}
	}
	for _, port := range []int{-1, 0, 65536} {
		check(fmt.Sprintf("syslog port %d", port), "syslog port must be 1-65535", func(w *Writer) error {
			return w.AddSyslogCollector(ctx, "192.0.2.1", port, 6, false)
		})
	}
	for _, speed := range []int{-10, 0} {
		check(fmt.Sprintf("speed %d", speed), "must be positive", func(w *Writer) error {
			return w.SetPortSpeed(ctx, 1, model.ForcedPortSpeed(speed, true), false)
		})
	}
}
