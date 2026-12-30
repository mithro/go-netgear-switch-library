package fastpath

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"slices"
	"strconv"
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

// Configured and current can differ; what the port does now is what counts.
func TestIngressFilteringIsTheCurrentOne(t *testing.T) {
	text := readCLIFixture(t, "m4300_24x_show_vlan_port_all.txt")
	changed := strings.Replace(text, "Enable     Enable ", "Enable     Disable", 1) // port 1
	if changed == text {
		t.Fatal("the capture has another layout")
	}
	if got, err := parseIngressFiltering(changed, 1); err != nil || got {
		t.Errorf("filtering = %v, %v, want off", got, err)
	}
}

// The uplinks of the captured S3300 are tagged in two VLANs and do not filter, and
// two of them lead to other switches.
func TestS3300UplinksNeedForce(t *testing.T) {
	m := mustGetModel(t, "gsm7228ps")
	spec := mustCLISpec(t, m)
	raw, err := os.ReadFile("../virtual/testdata/captures/gsm7228ps.json")
	if err != nil {
		t.Fatal(err)
	}
	var capture struct {
		Snapshot struct {
			Vlans []struct {
				ID       int   `json:"vlan_id"`
				Tagged   []int `json:"tagged_ports"`
				Untagged []int `json:"untagged_ports"`
			}
		}
	}
	if err := json.Unmarshal(raw, &capture); err != nil {
		t.Fatal(err)
	}
	// Only the membership commands are not in the captured text.
	answers := map[string]string{
		spec.VlanBriefCmd: readCLIFixture(t, "gsm7228ps_vlan.txt"),
		spec.PvidCmd:      readCLIFixture(t, "gsm7228ps_vlan_port_all.txt"),
	}
	for _, v := range capture.Snapshot.Vlans {
		var rows []string
		for tagging, ports := range map[string][]int{"Tagged": v.Tagged, "Untagged": v.Untagged} {
			for _, p := range ports {
				if p <= m.PortCount {
					rows = append(rows, strings.Replace(vlanDetailRow(p, "Include", "Include", tagging), "1/0/", spec.Iface(p)[:len(spec.Iface(p))-len(strconv.Itoa(p))], 1))
				}
			}
		}
		answers[spec.VlanDetail(v.ID)] = vlanDetailFixture(v.ID, "x", rows...)
	}
	for port := 49; port <= 52; port++ {
		if filters, err := parseIngressFiltering(answers[spec.PvidCmd], port); err != nil || filters {
			t.Errorf("port %d filters = %v, %v; the capture has it off", port, filters, err)
		}
		for _, write := range []func(*Writer) error{
			func(w *Writer) error { return w.SetPVID(context.Background(), port, 5, false) },
			func(w *Writer) error {
				return w.SetVLANMembership(context.Background(), 21, port, model.VlanTagged, false)
			},
		} {
			sess := &scriptedSession{runFn: func(_ context.Context, command string) (string, error) { return answers[command], nil }}
			err := write(mustNewWriter(t, sess, m))
			want := fmt.Sprintf("port %d is tagged in VLANs [5, 121] and may be a trunk; this library cannot tell on this model. "+
				"This write would put it in switchport mode general, which can take it out of its other VLANs and cut off what is behind it. "+
				"Nothing was changed; pass force=true to do it anyway: protected port", port)
			if !errors.Is(err, model.ErrProtectedPort) || err.Error() != want {
				t.Errorf("error = %v\nwant    %s", err, want)
			}
			if slices.Contains(sess.calls, spec.ConfigureCmd) {
				t.Errorf("sent %q", sess.calls)
			}
		}
	}
}

// The GSM7252PS has no switchport modes, so nothing is asked and nothing refused.
func TestNoTrunkGuardOnGSM7252PS(t *testing.T) {
	m := mustGetModel(t, "gsm7252ps")
	spec := mustCLISpec(t, m)
	sess := trunkSession(spec, "")
	if err := mustNewWriter(t, sess, m).SetVLANMembership(context.Background(), 90, 1, model.VlanTagged, false); err != nil {
		t.Error(err)
	}
	if slices.Contains(sess.calls, spec.PvidCmd) || !slices.Contains(sess.calls, spec.ConfigureCmd) {
		t.Errorf("sent %q", sess.calls)
	}
}
