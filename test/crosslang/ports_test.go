//go:build crosslang

package crosslang

import (
	"encoding/json"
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
	var python []map[string]any
	reply := askPython(t, workers.borrow(t), f, "get_ports", nil, nil)
	if err := json.Unmarshal(reply.Value, &python); err != nil || len(python) == 0 {
		t.Fatalf("Python read %d ports, %v (%s)", len(python), err, reply.Text)
	}
	text, err := json.Marshal(model.PortStatus{AdminText: "NA"})
	if err != nil {
		t.Fatal(err)
	}
	var row map[string]any
	if err := json.Unmarshal(text, &row); err != nil {
		t.Fatal(err)
	}
	for _, field := range onlyInGo["link_up"] {
		if _, ok := row[field]; !ok {
			t.Errorf("Go's PortStatus has no %s; remove it from onlyInGo", field)
		}
		if _, ok := python[0][field]; ok {
			t.Errorf("Python has %s now; remove it from onlyInGo", field)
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
