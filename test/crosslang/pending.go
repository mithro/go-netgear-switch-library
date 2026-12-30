//go:build crosslang

package crosslang

import (
	"context"

	netgearswitch "github.com/mithro/go-netgear-switch-library"
)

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

// pendingCalls has the reads named in pendingInPython.
var pendingCalls = map[string]func(context.Context, *netgearswitch.Switch) error{
	"get_vlans":      func(ctx context.Context, sw *netgearswitch.Switch) error { _, err := sw.GetVLANs(ctx); return err },
	"get_poe":        func(ctx context.Context, sw *netgearswitch.Switch) error { _, err := sw.GetPoE(ctx); return err },
	"get_poe_budget": func(ctx context.Context, sw *netgearswitch.Switch) error { _, err := sw.GetPoEBudget(ctx); return err },
}

// pendingOutput names the Python pull request for each read whose output from
// the command line differs until that is in PYTHON_COMMIT.
var pendingOutput = map[string]string{"get_poe": "#39", "get_poe_budget": "#44"}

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
