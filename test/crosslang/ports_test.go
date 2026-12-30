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
