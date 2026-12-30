//go:build crosslang

package crosslang

// pendingRead is a read that differs only because the pinned Python library
// lacks a fix. goError and pythonError are what each side must report, so that
// a crash or a failed login does not pass for the expected difference. With no
// pythonError, Python's library reads this fake as it reads its own.
type pendingRead struct {
	pr          string // the Python pull request that has the fix
	goError     string // this library reading Python's fake
	pythonError string // Python's library reading this fake
}

// pendingInPython is keyed "model/backend/operation". Once the fix is in
// PYTHON_COMMIT the suites fail until the entry is removed.
var pendingInPython = map[string]pendingRead{}
