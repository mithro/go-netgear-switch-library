package capabilities

// pendingInPython lists the operations that are not in the pinned Python
// library yet, with the Python pull request that adds each. It is the
// operation-level twin of test/crosslang/pending.go. An entry fails
// TestGoMatrixMatchesPinnedPythonMatrix once the fixture contains it, and must
// then be removed so that its rows are compared.
var pendingInPython = map[string]string{
	"save_config":    "#35",
	"get_poe_budget": "#44",
}
