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
			got, err := parseIngressFiltering(text, "1/0/"+strconv.Itoa(port))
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
	if got, err := parseIngressFiltering(changed, "1/0/1"); err != nil || got {
		t.Errorf("filtering = %v, %v, want off", got, err)
	}
}

// portRow is vlanDetailRow with the port name of the model.
func portRow(spec *CliModelSpec, port int, current, configured, tagging string) string {
	return fmt.Sprintf("%-12s%-10s%-13s%s\n", spec.Iface(port), current, configured, tagging)
}

// cutAfter returns text up to and including the first end.
func cutAfter(text, end string) string { return text[:strings.Index(text, end)+len(end)] }

// Port 1 is a trunk, tagged in VLAN 90 only. Output that hides this must not let a
// write to VLAN 5 pass.
func TestDamagedVLANOutputIsNotTrusted(t *testing.T) {
	const cannotTell = "cannot tell whether port 1 is a trunk, so nothing was changed; pass force=true to write anyway: "
	for _, key := range []string{"m4300-24x", "gsm7228ps"} {
		m := mustGetModel(t, key)
		spec := mustCLISpec(t, m)
		trunk := portRow(spec, 1, "Include", "Include", "Tagged")
		other := portRow(spec, 2, "Exclude", "Autodetect", "Untagged")
		excluded := portRow(spec, 1, "Exclude", "Autodetect", "Untagged")
		list := "VLAN Entries Currently in Use.................. 2\n\n" +
			vlanBriefFixture([2]string{"5", "net"}, [2]string{"90", "iot"})
		page := func(vlan int, rows ...string) string { return vlanDetailFixture(vlan, "x", rows...) }
		page5 := page(5, excluded, other)

		for _, tc := range []struct {
			name, list, page90 string
			// After cannotTell, or all of it for a page that is not VLAN 90's, which no
			// read accepts. Empty if port 1 is refused as a trunk.
			want string
		}{
			{"nothing wrong", list, page(90, trunk, other), ""},
			{"configured but not current", list, page(90, portRow(spec, 1, "Exclude", "Include", "Tagged"), other), ""},
			{"current but not configured", list, page(90, portRow(spec, 1, "Include", "Autodetect", "Tagged"), other), ""},
			{"no in-use line", strings.SplitAfterN(list, "\n", 3)[2], page(90, trunk, other), ""},
			{"no row for the port", list, page(90, other), "port " + spec.Iface(1) + " has 0 rows on the page of VLAN 90, not 1"},
			{"no rows", list, page(90), "port " + spec.Iface(1) + " has 0 rows on the page of VLAN 90, not 1"},
			{"two rows for the port", list, page(90, excluded, trunk), "port " + spec.Iface(1) + " has 2 rows on the page of VLAN 90, not 1"},
			{"blank line before the row", list, page(90, other, "\n", trunk), ""},
			{"blank line between two rows for the port", list, page(90, excluded, "\n", trunk), "port " + spec.Iface(1) + " has 2 rows on the page of VLAN 90, not 1"},
			{"ruler between two rows for the port", list, page(90, excluded, "----------  --------  -----------  --------\n", trunk), "port " + spec.Iface(1) + " has 2 rows on the page of VLAN 90, not 1"},
			{"header text in the name", list, vlanDetailFixture(90, "VLAN ID: 7", trunk, other), ""},
			{"port of another stack unit", list, page(90, "2"+excluded[1:], trunk, other), ""},
			{"only the port of another stack unit", list, page(90, "2"+excluded[1:], other), "port " + spec.Iface(1) + " has 0 rows on the page of VLAN 90, not 1"},
			{"row one character to the left", list, page(90, trunk[1:], other), "port " + spec.Iface(1) + " has 0 rows on the page of VLAN 90, not 1"},
			{"cells one character to the left", list, page(90, strings.Replace(trunk, "  Include", " Include", 1), other), "port " + spec.Iface(1) + " has 0 rows on the page of VLAN 90, not 1"},
			{"cells six characters to the right", list, page(90, strings.Replace(trunk, "  Include", "        Include", 1), other), "the row of port " + spec.Iface(1) + " on the page of VLAN 90 is not understood: "},
			{"pager text before the row", list, page(90, "--More-- or (q)uit"+trunk, other), "port " + spec.Iface(1) + " has 0 rows on the page of VLAN 90, not 1"},
			{"pager text after the row", list, page(90, strings.TrimSuffix(trunk, "\n")+"--More-- or (q)uit\n", other), "the row of port " + spec.Iface(1) + " on the page of VLAN 90 is not understood: "},
			{"unknown current state", list, page(90, portRow(spec, 1, "Dynamic", "Autodetect", "Tagged"), other), "the row of port " + spec.Iface(1) + " on the page of VLAN 90 is not understood: "},
			{"unknown configured state", list, page(90, portRow(spec, 1, "Exclude", "Static", "Tagged"), other), "the row of port " + spec.Iface(1) + " on the page of VLAN 90 is not understood: "},
			{"cut off row", list, page(90, trunk[:len(trunk)-3], other), "the row of port " + spec.Iface(1) + " on the page of VLAN 90 is not understood: "},
			{"page of another VLAN", list, page5, "asked for VLAN 90, but the switch showed VLAN 5"},
			{"two pages", list, page(90, excluded, other) + page(90, trunk, other), "asked for VLAN 90, but the switch showed VLAN 90 and 90"},
			{"second page glued to a line", list, strings.TrimSuffix(page(90, other), "\n") + strings.TrimPrefix(page5, "\n"), "asked for VLAN 90, but the switch showed VLAN 90 and 5"},
			{"second page glued to the ID", list, cutAfter(page(90, trunk), "VLAN ID: 90") + strings.TrimPrefix(page5, "\n"), "asked for VLAN 90, but the switch showed VLAN 90 and 5"},
			{"second page glued to the name", list, cutAfter(page(90, trunk), "VLAN Name: ") + strings.TrimPrefix(page5, "\n"), "the page of VLAN 90 has 2 name lines, not 1"},
			{"VLAN not in the list", strings.Replace(list, "90 ", "xx ", 1), page(90, trunk, other), "the VLAN list has 1 VLANs, but its in-use line says \"2\""},
			{"VLAN twice in the list", strings.Replace(list, "90 ", "5  ", 1), page(90, trunk, other), "the VLAN list has 1 VLANs, but its in-use line says \"2\""},
			{"blank line in the list", strings.Replace(list, "90 ", "\n90 ", 1), page(90, trunk, other), "the VLAN list has 1 VLANs, but its in-use line says \"2\""},
			{"in-use line without a number", strings.Replace(list, ". 2", ".", 1), page(90, trunk, other), "the VLAN list has 2 VLANs, but its in-use line says \"\""},
		} {
			for name, write := range map[string]func(*Writer, bool) error{
				"pvid": func(w *Writer, force bool) error { return w.SetPVID(context.Background(), 1, 5, force) },
				"membership": func(w *Writer, force bool) error {
					return w.SetVLANMembership(context.Background(), 5, 1, model.VlanTagged, force)
				},
			} {
				t.Run(key+"/"+tc.name+"/"+name, func(t *testing.T) {
					answers := map[string]string{
						spec.VlanBriefCmd:   tc.list,
						spec.VlanDetail(5):  page5,
						spec.VlanDetail(90): tc.page90,
						spec.PvidCmd:        readCLIFixture(t, "m4300_24x_show_vlan_port_all.txt"),
					}
					sess := &scriptedSession{runFn: func(_ context.Context, command string) (string, error) { return answers[command], nil }}
					wrongPage := strings.HasPrefix(tc.want, "asked for VLAN 90") || strings.HasPrefix(tc.want, "the page of VLAN 90 has")
					err := write(mustNewWriter(t, sess, m), false)
					if tc.want == "" {
						if !errors.Is(err, model.ErrProtectedPort) || !strings.Contains(err.Error(), "tagged in VLANs [90]") {
							t.Errorf("error = %v, want a refusal", err)
						}
					} else if !errors.Is(err, ErrCliCommandRejected) || errors.Is(err, model.ErrProtectedPort) ||
						strings.HasPrefix(err.Error(), cannotTell) == wrongPage || !strings.Contains(err.Error(), tc.want) {
						t.Errorf("error = %v\nwant    %s... %s", err, cannotTell, tc.want)
					}
					if slices.Contains(sess.calls, spec.ConfigureCmd) {
						t.Errorf("sent %q", sess.calls)
					}

					// With force it is sent. The answers do not change, so the check
					// after the write may fail.
					sess.calls = nil
					err = write(mustNewWriter(t, sess, m), true)
					if wrongPage {
						if !errors.Is(err, ErrCliCommandRejected) || !strings.Contains(err.Error(), tc.want) || slices.Contains(sess.calls, spec.ConfigureCmd) {
							t.Errorf("with force: %v, sent %q, want a refusal", err, sess.calls)
						}
						return
					}
					if errors.Is(err, model.ErrProtectedPort) || !slices.Contains(sess.calls, spec.SwitchportGeneralCmd) {
						t.Errorf("with force: %v, sent %q", err, sess.calls)
					}
				})
			}
		}
	}
}

// The strict checks accept every capture and find the same tagged ports.
func TestVLANCapturesPassTheTrunkChecks(t *testing.T) {
	for _, file := range []string{"m4300_24x_show_vlan.txt", "m4300_16x_show_vlan.txt", "gsm7228ps_vlan.txt", "gsm7252ps_show_vlan_brief.txt"} {
		if err := checkVLANCount(readCLIFixture(t, file)); err != nil {
			t.Errorf("%s: %v", file, err)
		}
	}
	for _, tc := range []struct {
		file        string
		vlan, ports int
	}{
		{"m4300_24x_show_vlan_5.txt", 5, 24},
		{"m4300_24x_show_vlan_90.txt", 90, 24},
		{"m4300_16x_show_vlan_1.txt", 1, 16},
		{"m4300_16x_show_vlan_4.txt", 4, 16},
		{"m4300_16x_show_vlan_5.txt", 5, 16},
		{"gsm7252ps_show_vlan_90.txt", 90, 52},
	} {
		text := readCLIFixture(t, tc.file)
		want := parseVLANDetail(text, nil).TaggedPorts
		for port := 1; port <= tc.ports; port++ {
			got, err := taggedInVLAN(text, tc.vlan, "1/0/"+strconv.Itoa(port))
			if err != nil || got != slices.Contains(want, port) {
				t.Errorf("%s port %d = %v, %v", tc.file, port, got, err)
			}
		}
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
		row := func(port int, state, configured, tagging string) {
			rows = append(rows, portRow(spec, port, state, configured, tagging))
		}
		for p := 1; p <= m.PortCount; p++ {
			if !slices.Contains(v.Tagged, p) && !slices.Contains(v.Untagged, p) {
				row(p, "Exclude", "Autodetect", "Untagged")
			}
		}
		for tagging, ports := range map[string][]int{"Tagged": v.Tagged, "Untagged": v.Untagged} {
			for _, p := range ports {
				if p <= m.PortCount {
					row(p, "Include", "Include", tagging)
				}
			}
		}
		answers[spec.VlanDetail(v.ID)] = vlanDetailFixture(v.ID, "x", rows...)
	}
	for port := 49; port <= 52; port++ {
		if filters, err := parseIngressFiltering(answers[spec.PvidCmd], spec.Iface(port)); err != nil || filters {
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

// Assumed layout: no stack was captured. Port 5 of unit 1 is an access port and may
// be written, though port 5 of unit 2 is a trunk.
func TestTrunkGuardLooksAtTheUnit(t *testing.T) {
	m := mustGetModel(t, "m4300-24x")
	spec := mustCLISpec(t, m)
	excluded := vlanDetailRow(5, "Exclude", "Autodetect", "Untagged")
	unit2 := "2" + vlanDetailRow(5, "Include", "Include", "Tagged")[1:]
	sess := &scriptedSession{runFn: func(_ context.Context, command string) (string, error) {
		switch command {
		case spec.VlanBriefCmd:
			return vlanBriefFixture([2]string{"90", "iot"}), nil
		case spec.VlanDetail(90):
			return vlanDetailFixture(90, "iot", excluded, unit2), nil
		case spec.PvidCmd:
			return pvidFixture(pvidRow(5, 90)), nil
		}
		return "", nil
	}}
	err := mustNewWriter(t, sess, m).SetPVID(context.Background(), 5, 90, false)
	if err != nil || !slices.Contains(sess.calls, spec.SwitchportGeneralCmd) {
		t.Errorf("error = %v, sent %q", err, sess.calls)
	}

	table := readCLIFixture(t, "m4300_24x_show_vlan_port_all.txt")
	other := strings.ReplaceAll(table, "1/0/", "2/0/")
	if _, err := parseIngressFiltering(other, "1/0/5"); !errors.Is(err, ErrCliCommandRejected) {
		t.Errorf("filtering of unit 2 taken for unit 1: %v", err)
	}
}
