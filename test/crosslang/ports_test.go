//go:build crosslang

package crosslang

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/mithro/go-netgear-switch-library/model"
)

// TestFieldsOnlyInGo keeps onlyInGo true: the comparisons leave these fields out.
func TestFieldsOnlyInGo(t *testing.T) {
	m, err := model.GetModel("gs728tpp")
	if err != nil {
		t.Fatal(err)
	}
	f := startGoFake(t, m, model.BackendSNMP)
	defer f.close()
	for _, c := range []struct {
		read, known string
		row         any
	}{
		{"get_ports", "link_up", model.PortStatus{AdminText: "NA"}},
		{"get_lldp", "remote_chassis_id", model.LLDPNeighbor{}},
	} {
		var python []map[string]any
		reply := askPython(t, workers.borrow(t), f, c.read, nil, nil)
		if err := json.Unmarshal(reply.Value, &python); err != nil || len(python) == 0 {
			t.Fatalf("Python's %s has %d rows, %v (%s)", c.read, len(python), err, reply.Text)
		}
		text, err := json.Marshal(c.row)
		if err != nil {
			t.Fatal(err)
		}
		var row map[string]any
		if err := json.Unmarshal(text, &row); err != nil {
			t.Fatal(err)
		}
		for _, field := range onlyInGo[c.known] {
			if _, ok := row[field]; !ok {
				t.Errorf("Go's %s has no %s; remove it from onlyInGo", c.read, field)
			}
			if _, ok := python[0][field]; ok {
				t.Errorf("Python's %s has %s now; remove it from onlyInGo", c.read, field)
			}
		}
	}
}

// TestCountAsPython guards what the comparisons change in Go's counters.
func TestCountAsPython(t *testing.T) {
	const (
		stats = `[
  {
    "port": 1,
    "rx_bytes": 9,
    "rx_packets": 6,
    "rx_errors": null,
    "tx_errors": null,
    "rx_unicast": 5,
    "rx_fcs_errors": 7
  }
]`
		table = "Port  RxBytes  RxErrors  RxFCSErrors  TxErrors\n1     9        -         1234567890   -       \n\n## Next"
	)
	emx, gsm := &model.SwitchModel{Key: "gs110emx", Backends: []model.Backend{model.BackendNSDP}}, &model.SwitchModel{Key: "gsm7252ps"}
	for _, tt := range []struct {
		f                   *fake
		packets, errs, cell string
	}{
		{&fake{model: emx, backend: model.BackendNSDP}, "6", "7", "1234567890"},
		{&fake{model: gsm, backend: model.BackendSNMP}, "5", "null", "-         "},
		{&fake{model: gsm, backend: model.BackendHTTP}, "6", "null", "-         "},
	} {
		want := strings.Replace(strings.Replace(`[
  {
    "port": 1,
    "rx_bytes": 9,
    "rx_packets": P,
    "rx_errors": E,
    "tx_errors": null
  }
]`, "P", tt.packets, 1), "E", tt.errs, 1)
		if got := tt.f.withoutOnlyGo(stats, false); got != want {
			t.Errorf("%s: %s", tt.f.backend, got)
		}
		if got := tt.f.withoutOnlyGo(stats, true); got != stats {
			t.Errorf("%s: Python's answer was changed to %s", tt.f.backend, got)
		}
		plain, err := fromJSON([]byte(stats))
		if err != nil {
			t.Fatal(err)
		}
		if canonical, err := canonicalJSON([]byte(want)); err != nil || tt.f.canonicalWithoutOnlyGo(plain, false) != canonical {
			t.Errorf("%s: want %s, %v", tt.f.backend, canonical, err)
		}
		header, end := "Port  RxBytes  RxErrors  TxErrors\n", "  -       \n\n## Next"
		if tt.cell[0] != '-' {
			header = "Port  RxBytes  RxErrors    TxErrors\n"
		} else {
			tt.cell = tt.cell[:8]
		}
		if got := tt.f.withoutOnlyGo(table, false); got != header+"1     9        "+tt.cell+end {
			t.Errorf("%s: %q", tt.f.backend, got)
		}
	}
}

// TestWithoutOnlyGo guards what the comparisons leave out.
func TestWithoutOnlyGo(t *testing.T) {
	f := &fake{model: &model.SwitchModel{Key: "gs110emx"}, backend: model.BackendHTTP}
	const rest = `"link_up": true, "speed_mbps": 100}`
	for _, text := range []string{
		`{"flow_control": true, "full_duplex": null, "speed_config": {"autonegotiate": true, "full_duplex": null}, ` + rest,
		`{"flow_control": null, "full_duplex": null, "speed_config": null, ` + rest,
	} {
		if got := f.withoutOnlyGo(text, false); got != "{"+rest {
			t.Errorf("Go's %s became %s", text, got)
		}
	}
	const known = `{"flow_control": true, `
	if got := f.withoutOnlyGo(known+`"full_duplex": null, `+rest, true); got != known+rest {
		t.Errorf("Python's flow control must stay, but this is left: %s", got)
	}
	f.backend = model.BackendSNMP
	if got := f.withoutOnlyGo(known+rest, false); got != known+rest {
		t.Errorf("over SNMP both read the same, but this is left: %s", got)
	}
}

// Rows are sorted after the fields are gone: here they would change the order.
func TestCanonicalWithoutOnlyGo(t *testing.T) {
	f := &fake{model: &model.SwitchModel{Key: "gs110emx"}, backend: model.BackendHTTP}
	read := func(text string, python bool) string {
		v, err := fromJSON([]byte(text))
		if err != nil {
			t.Fatal(err)
		}
		return f.canonicalWithoutOnlyGo(v, python)
	}
	got := read(`[{"flow_control": true, "link_up": true, "port": 1}, {"flow_control": false, "link_up": true, "port": 2}]`, false)
	want := read(`[{"flow_control": null, "link_up": true, "port": 1}, {"flow_control": null, "link_up": true, "port": 2}]`, true)
	if got != want {
		t.Errorf("Go's %s is not Python's %s", got, want)
	}
	if got := read(`[{"flow_control": true, "link_up": true, "port": 1}]`, true); got == read(`[{"link_up": true, "port": 1}]`, true) {
		t.Error("Python's flow control must stay")
	}
}
