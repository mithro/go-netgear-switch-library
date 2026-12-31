package capabilities

// matrix_parity_test.go: the capstone faithfulness gate. Pins Matrix(nil,
// nil)'s verdicts against a golden fixture generated directly from the
// pinned Python library: its parity/capabilities.json at the commit named in
// test/crosslang/PYTHON_COMMIT. TestCapabilityFixture there fails when the copy
// is not that commit's.
//
// Deliberately does NOT compare reason text byte-for-byte -- this plan's
// Global Constraints document why (Go and Python's reason prose has already
// diverged in confirmed, legitimate ways, e.g. nsdpSweepEvidence's wording).
// What this DOES pin, per (model_key, backend, operation) triple: the
// Support verdict itself, and whether a reason and a caveat are present at all.

import (
	"encoding/json"
	"os"
	"testing"
)

type pythonMatrixRow struct {
	ModelKey       string `json:"model_key"`
	Backend        string `json:"backend"`
	Operation      string `json:"operation"`
	Support        string `json:"support"`
	ReasonNonEmpty bool   `json:"reason_nonempty"`
	CaveatNonEmpty bool   `json:"caveat_nonempty"`
}

func loadPythonMatrixFixture(t *testing.T) []pythonMatrixRow {
	t.Helper()
	data, err := os.ReadFile("testdata/python_matrix.json")
	if err != nil {
		t.Fatalf("reading golden fixture: %v", err)
	}
	var rows []pythonMatrixRow
	if err := json.Unmarshal(data, &rows); err != nil {
		t.Fatalf("parsing golden fixture: %v", err)
	}
	return rows
}

type matrixKey struct{ modelKey, backend, operation string }

// deliberateDifferences are the verdicts where Go differs from Python on
// purpose, with Go's value. Python says "supported" for each; the evidence that
// it is wrong is with each group, and in docs/cross-language-divergences.md.
var deliberateDifferences = map[matrixKey]Support{
	// Python's write cannot be verified: "SNMP and NSDP writes" there.
	{"m4300-16x", "snmp", "set_mgmt_ip"}: SupportUnsupported,
	{"gsm7252ps", "snmp", "set_mgmt_ip"}: SupportUnsupported,
	{"gsm7228ps", "snmp", "set_mgmt_ip"}: SupportUnsupported,
	{"m7300", "snmp", "set_mgmt_ip"}:     SupportUnverified,
	{"xs748t", "snmp", "set_mgmt_ip"}:    SupportUnverified,

	// Python's writer (http_write.py:972) scrapes a CSRF hash that
	// *_portPvidConfiguration.html in webui/testdata/http does not carry, so it
	// always fails: "HTTP writes" there. Its #48, not merged, has the verdicts of Go.
	{"gsm7228ps", "http", "set_pvid"}: SupportUnverified,
	{"m4300-16x", "http", "set_pvid"}: SupportUnsupported,
	{"m4300-24x", "http", "set_pvid"}: SupportUnverified,
}

// onlyGoReads are the reads that Go has and Python does not, from pages that Python has
// captured too: "HTTP reads" there.
var onlyGoReads = map[matrixKey]bool{
	{"gsm7228ps", "http", "get_hostname"}: true,
	{"gsm7252ps", "http", "get_hostname"}: true,
	{"m4300-24x", "http", "get_hostname"}: true,
}

// pendingVerdicts are the operations that Python's table has as unsupported, until a
// branch of it is merged or for good, with Go's value.
var pendingVerdicts = map[matrixKey]Support{
	// Python's branch s3300-http-vlan (0222c93), not in its main branch, has the page
	// and says "unverified" too.
	{"gsm7228ps", "http", "create_vlan"}: SupportUnverified,
	{"gsm7228ps", "http", "delete_vlan"}: SupportUnverified,

	// Python sets neither over SNMP on any model.
	{"m7300", "snmp", "set_port_speed"}:    SupportUnverified,
	{"m7300", "snmp", "set_flow_control"}:  SupportUnverified,
	{"xs748t", "snmp", "set_port_speed"}:   SupportUnverified,
	{"xs748t", "snmp", "set_flow_control"}: SupportUnverified,
}

// onlyInGo are what Go has and Python does not: "Speed, flow control and description
// of a port", "PoE configuration and power budget" and "HTTP writes" there. They have a caveat too.
var onlyInGo = map[matrixKey]bool{
	{"gs105pe", "http", "set_flow_control"}:       true,
	{"gs105pe", "http", "set_port_speed"}:         true,
	{"gs110emx", "http", "set_flow_control"}:      true,
	{"gs110emx", "http", "set_port_speed"}:        true,
	{"gs110emx", "http", "set_mgmt_ip"}:           true,
	{"gs305ep", "http", "set_flow_control"}:       true,
	{"gs305ep", "http", "set_port_speed"}:         true,
	{"gsm7228ps", "http", "set_flow_control"}:     true,
	{"gsm7228ps", "http", "set_port_speed"}:       true,
	{"gsm7252ps", "http", "set_port_speed"}:       true,
	{"gsm7228ps", "snmp", "set_flow_control"}:     true,
	{"gsm7228ps", "snmp", "set_port_speed"}:       true,
	{"gsm7252ps", "snmp", "set_flow_control"}:     true,
	{"gsm7252ps", "snmp", "set_port_speed"}:       true,
	{"m4300-16x", "snmp", "set_flow_control"}:     true,
	{"m4300-16x", "snmp", "set_port_speed"}:       true,
	{"m4300-24x", "snmp", "set_flow_control"}:     true,
	{"m4300-24x", "snmp", "set_port_speed"}:       true,
	{"m4300-16x", "http", "set_flow_control"}:     true,
	{"m4300-16x", "http", "set_port_speed"}:       true,
	{"m4300-16x", "ssh", "get_poe_budget"}:        true,
	{"m4300-16x", "telnet", "get_poe_budget"}:     true,
	{"m4300-24x", "http", "set_flow_control"}:     true,
	{"m4300-24x", "http", "set_port_speed"}:       true,
	{"gs110emx", "http", "set_port_description"}:  true,
	{"gs305ep", "http", "set_port_description"}:   true,
	{"gsm7228ps", "http", "set_port_description"}: true,
}

// caveatsOnlyInGo are where Go says more of what an answer rests on. Python has
// no caveat for them: "HTTP writes" there. The models from data sheets, which Python
// marks nowhere in its table, are not listed.
var caveatsOnlyInGo = map[matrixKey]bool{
	{"gs728tpp", "http", "set_port_speed"}:     true,
	{"gs305ep", "http", "get_ports"}:           true,
	{"gs305ep", "http", "get_stats"}:           true,
	{"gs305ep", "http", "get_pvids"}:           true,
	{"gs305ep", "http", "get_vlans"}:           true,
	{"gs305ep", "http", "get_poe"}:             true,
	{"gs305ep", "http", "set_poe"}:             true,
	{"gs305ep", "http", "cycle_poe"}:           true,
	{"gs305ep", "http", "clear_poe_fault"}:     true,
	{"gs305ep", "http", "set_pvid"}:            true,
	{"gs305ep", "http", "set_vlan_membership"}: true,
	{"gs305ep", "http", "create_vlan"}:         true,
	{"gs305ep", "http", "delete_vlan"}:         true,
}

func TestGoMatrixMatchesPinnedPythonMatrix(t *testing.T) {
	pythonRows := loadPythonMatrixFixture(t)

	inPython := make(map[string]bool)
	for _, r := range pythonRows {
		inPython[r.Operation] = true
	}
	for op, pr := range pendingInPython {
		if inPython[op] {
			t.Errorf("%s is in the pinned Python fixture: Python %s is in; remove it from pendingInPython", op, pr)
		}
		if _, err := OperationByName(op); err != nil {
			t.Errorf("pendingInPython names an operation Go does not have: %v", err)
		}
	}

	var ops []Operation
	for _, op := range Operations {
		if _, pending := pendingInPython[op.Name]; !pending {
			ops = append(ops, op)
		}
	}
	goCaps, err := Matrix(nil, ops)
	if err != nil {
		t.Fatalf("Matrix(nil, ops): %v", err)
	}
	if len(goCaps) != len(pythonRows) {
		t.Fatalf("len(Matrix()) = %d, want %d (pinned Python row count) -- "+
			"if the difference is a multiple of 33 (the Python op count), check "+
			"model/registry.go's per-model backend counts against the pinned "+
			"registry.py first",
			len(goCaps), len(pythonRows))
	}

	byKey := make(map[matrixKey]pythonMatrixRow, len(pythonRows))
	for _, r := range pythonRows {
		byKey[matrixKey{r.ModelKey, r.Backend, r.Operation}] = r
	}

	seen := make(map[matrixKey]bool, len(goCaps))
	for _, c := range goCaps {
		k := matrixKey{c.ModelKey, string(c.Backend), c.Operation.Name}
		want, ok := byKey[k]
		if !ok {
			t.Errorf("Go Matrix() has row %s/%s/%s with no counterpart in the pinned Python fixture",
				c.ModelKey, c.Backend, c.Operation.Name)
			continue
		}
		seen[k] = true
		if goSupport, ok := deliberateDifferences[k]; ok {
			if want.Support != string(SupportSupported) {
				t.Errorf("%v: Python no longer says supported, so remove it from deliberateDifferences", k)
			}
			want.Support, want.ReasonNonEmpty = string(goSupport), true
		}
		if onlyGoReads[k] {
			if want.Support == string(SupportSupported) {
				t.Errorf("%v: Python supports it too, so remove it from onlyGoReads", k)
			}
			want.Support, want.ReasonNonEmpty = string(SupportSupported), false
		}
		if goSupport, ok := pendingVerdicts[k]; ok {
			if want.Support != string(SupportUnsupported) {
				t.Errorf("%v: Python no longer says unsupported, so remove it from pendingVerdicts", k)
			}
			want.Support = string(goSupport)
		}
		if onlyInGo[k] {
			if want.Support == string(SupportSupported) {
				t.Errorf("%v: Python supports it too, so remove it from onlyInGo", k)
			}
			want.Support, want.ReasonNonEmpty, want.CaveatNonEmpty = string(SupportSupported), false, true
		}
		if string(c.Support) != want.Support {
			t.Errorf("%s/%s/%s: Go Support = %q, want %q",
				c.ModelKey, c.Backend, c.Operation.Name, c.Support, want.Support)
		}
		if (c.Reason != "") != want.ReasonNonEmpty {
			t.Errorf("%s/%s/%s: Go reason-non-empty = %v, want %v",
				c.ModelKey, c.Backend, c.Operation.Name, c.Reason != "", want.ReasonNonEmpty)
		}
		if caveatsOnlyInGo[k] || c.Caveat == dataSheetCaveat {
			if want.CaveatNonEmpty {
				t.Errorf("%v: Python has a caveat too, so remove it from caveatsOnlyInGo", k)
			}
			want.CaveatNonEmpty = true
		}
		if (c.Caveat != "") != want.CaveatNonEmpty {
			t.Errorf("%s/%s/%s: Go caveat-non-empty = %v, want %v",
				c.ModelKey, c.Backend, c.Operation.Name, c.Caveat != "", want.CaveatNonEmpty)
		}
	}
	for k := range deliberateDifferences {
		if !seen[k] {
			t.Errorf("deliberateDifferences has %v, which matches no row", k)
		}
	}
	for k := range onlyGoReads {
		if !seen[k] {
			t.Errorf("onlyGoReads has %v, which matches no row", k)
		}
	}
	for k := range pendingVerdicts {
		if !seen[k] {
			t.Errorf("pendingVerdicts has %v, which matches no row", k)
		}
	}
	for k := range onlyInGo {
		if !seen[k] {
			t.Errorf("onlyInGo has %v, which matches no row", k)
		}
	}
	for k := range byKey {
		if !seen[k] {
			t.Errorf("pinned Python fixture has row %s/%s/%s with no counterpart in Go Matrix()",
				k.modelKey, k.backend, k.operation)
		}
	}
}
