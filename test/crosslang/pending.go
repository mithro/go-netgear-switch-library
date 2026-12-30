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

var (
	budgetSNMP   = pendingRead{"#44", "no PSE group in pethMainPseTable", "no attribute 'get_poe_budget'"}
	budgetHTTP   = pendingRead{"#44", "GET /poeConfiguration.html returned HTTP 404", "no attribute 'get_poe_budget'"}
	budgetTelnet = pendingRead{"#44", "Python's fake has no telnet server", "no attribute 'get_poe_budget'"}

	// Python's fake leaves out what the switches do report.
	poeSNMP = pendingRead{pr: "#39", goError: "PoE port 1 missing priority"}
)

// pendingInPython is keyed "model/backend/operation". Once the fix is in
// PYTHON_COMMIT the suites fail until the entry is removed.
var pendingInPython = map[string]pendingRead{
	"m4300-16x/snmp/get_poe": poeSNMP,
	"gsm7252ps/snmp/get_poe": poeSNMP,
	"gsm7228ps/snmp/get_poe": poeSNMP,
	"gs728tpp/snmp/get_poe":  poeSNMP,
	"gsm7252ps/http/get_poe": {pr: "#39", goError: `column 1_2_4 is headed "", want "Max Power (mW)"`},
	"gsm7228ps/http/get_poe": {pr: "#39", goError: `column 1_2_2 is headed "Admin Mode", want "Port Power"`},

	"m4300-16x/snmp/get_poe_budget":   budgetSNMP,
	"gsm7252ps/snmp/get_poe_budget":   budgetSNMP,
	"gsm7228ps/snmp/get_poe_budget":   budgetSNMP,
	"gs728tpp/snmp/get_poe_budget":    budgetSNMP,
	"gsm7252ps/http/get_poe_budget":   budgetHTTP,
	"gsm7228ps/http/get_poe_budget":   budgetHTTP,
	"gsm7252ps/telnet/get_poe_budget": budgetTelnet,
	"gsm7228ps/telnet/get_poe_budget": budgetTelnet,
}
