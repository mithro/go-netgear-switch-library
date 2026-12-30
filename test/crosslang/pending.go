//go:build crosslang

package crosslang

// pendingInPython lists reads that differ only because the pinned Python
// library lacks a fix, keyed "model/backend/operation", with the Python pull
// request that has it. Each must still differ: once the fix is in PYTHON_COMMIT
// the suites fail until the entry is removed.
var pendingInPython = map[string]string{
	// Python main selects a VLAN in a way the switch answers with nothing, and
	// its fake accepts that and always claims to show VLAN 1.
	"gs110emx/http/get_vlans": "#17",
}
