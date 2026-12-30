//go:build crosslang

package crosslang

// pendingRead is a read that differs only because the pinned Python library
// lacks a fix. goError and pythonError are what each side must report, so that
// a crash or a failed login does not pass for the expected difference.
type pendingRead struct {
	pr          string // the Python pull request that has the fix
	goError     string // this library reading Python's fake
	pythonError string // Python's library reading this fake
}

// pendingInPython is keyed "model/backend/operation". Once the fix is in
// PYTHON_COMMIT the suites fail until the entry is removed.
var pendingInPython = map[string]pendingRead{
	// Python main selects a VLAN in a way the switch answers with nothing, and
	// its fake accepts that and always claims to show VLAN 1.
	"gs110emx/http/get_vlans": {
		pr:          "#17",
		goError:     "asked for VLAN 90 but the page shows VLAN 1",
		pythonError: "expected a hiddenMem input with the per-port wire codes, found none",
	},
}
