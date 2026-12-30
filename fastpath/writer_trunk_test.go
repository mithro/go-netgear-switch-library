package fastpath

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/mithro/go-netgear-switch-library/model"
)

// The modes were read over SNMP on 2026-07-30, a day after these captures.
func TestIngressFilteringTellsGeneralPortsApart(t *testing.T) {
	for _, tc := range []struct {
		file    string
		ports   int
		general int // ports 1 to general are in general mode
	}{
		{"m4300_24x_show_vlan_port_all.txt", 24, 0},
		{"m4300_16x_show_vlan_port_all.txt", 16, 8},
		{"gsm7228ps_vlan_port_all.txt", 52, 52},
	} {
		text := readCLIFixture(t, tc.file)
		for port := 1; port <= tc.ports; port++ {
			got, err := parseIngressFiltering(text, port)
			if err != nil || got != (port > tc.general) {
				t.Errorf("%s port %d = %v, %v", tc.file, port, got, err)
			}
		}
	}
}

// trunkSession answers for port 1, tagged in VLAN 90, with pvids as the output of
// "show vlan port all". Everything else is an accepted command.
func trunkSession(spec *CliModelSpec, pvids string) *scriptedSession {
	sess := &scriptedSession{}
	sess.runFn = func(_ context.Context, command string) (string, error) {
		switch command {
		case spec.VlanBriefCmd:
			return vlanBriefFixture([2]string{"90", "iot"}), nil
		case spec.VlanDetail(90):
			return vlanDetailFixture(90, "iot", vlanDetailRow(1, "Include", "Include", "Tagged")), nil
		case spec.PvidCmd:
			return pvids, nil
		}
		return "", nil
	}
	return sess
}

func TestTrunkGuardNeedsAReadableTable(t *testing.T) {
	m := mustGetModel(t, "m4300-24x")
	spec := mustCLISpec(t, m)
	capture := readCLIFixture(t, "m4300_24x_show_vlan_port_all.txt")
	for name, pvids := range map[string]string{
		"refused":       "% Invalid input detected at '^' marker.",
		"unknown value": strings.ReplaceAll(capture, "Enable ", "Maybe  "),
		"other columns": pvidFixture(pvidRow(1, 1)),
		"no such port":  strings.ReplaceAll(capture, "1/0/1 ", "1/0/99"),
	} {
		t.Run(name, func(t *testing.T) {
			for _, write := range []func(*Writer, bool) error{
				func(w *Writer, force bool) error { return w.SetPVID(context.Background(), 1, 90, force) },
				func(w *Writer, force bool) error {
					return w.SetVLANMembership(context.Background(), 90, 1, model.VlanTagged, force)
				},
			} {
				sess := trunkSession(spec, pvids)
				err := write(mustNewWriter(t, sess, m), false)
				if !errors.Is(err, ErrCliCommandRejected) || errors.Is(err, model.ErrProtectedPort) ||
					!strings.Contains(err.Error(), "cannot tell whether port 1 is a trunk") {
					t.Errorf("error = %v", err)
				}
				if slices.Contains(sess.calls, spec.ConfigureCmd) {
					t.Errorf("sent %q", sess.calls)
				}
			}
			// With force the table is not needed.
			sess := trunkSession(spec, pvids)
			if err := mustNewWriter(t, sess, m).SetVLANMembership(context.Background(), 90, 1, model.VlanTagged, true); err != nil {
				t.Errorf("with force: %v", err)
			}
			if slices.Contains(sess.calls, spec.PvidCmd) {
				t.Errorf("with force, sent %q", sess.calls)
			}
		})
	}
}

func TestTrunkIsRefusedBeforeAnythingIsChanged(t *testing.T) {
	m := mustGetModel(t, "m4300-24x")
	spec := mustCLISpec(t, m)
	sess := trunkSession(spec, readCLIFixture(t, "m4300_24x_show_vlan_port_all.txt"))
	err := mustNewWriter(t, sess, m).SetPVID(context.Background(), 1, 90, false)
	const want = "port 1 looks like a trunk (tagged in VLANs [90], with ingress filtering on). " +
		"This write would put it in switchport mode general, which can take it out of its other VLANs and cut off what is behind it. " +
		"Nothing was changed; pass force=true to do it anyway: protected port"
	if !errors.Is(err, model.ErrProtectedPort) || err.Error() != want {
		t.Errorf("error = %v\nwant    %s", err, want)
	}
	assertCommands(t, sess, []string{spec.VlanBriefCmd, spec.VlanDetail(90), spec.PvidCmd})
}
