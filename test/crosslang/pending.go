//go:build crosslang

package crosslang

// pendingRead is a read that differs only because the pinned Python library
// lacks a fix. goError and pythonError are what each side must report, so that
// a crash or a failed login does not pass for the expected difference. With no
// goError, this library reads Python's fake as it reads its own; with no
// pythonError, Python's library reads this fake as it reads its own.
type pendingRead struct {
	pr          string // the Python pull request that has the fix
	goError     string // this library reading Python's fake
	pythonError string // Python's library reading this fake
}

const (
	gs305epPages = "support for the GS305EP's captured pages (no pull request yet)"
	webHostname  = "get_hostname over HTTP for the managed models (no pull request yet)"
	noHostname   = "web UI does not expose a host name field"
	noPortRow    = `expected <tr class="portID"> rows, found none`
)

// pendingInPython is keyed "model/backend/operation". Once the fix is in
// PYTHON_COMMIT the suites fail until the entry is removed.
var pendingInPython = map[string]pendingRead{
	"gs305ep/http/get_ports": {pr: gs305epPages, goError: "dashboard.cgi: no port", pythonError: noPortRow},
	"gs305ep/http/get_stats": {pr: gs305epPages, goError: "portStatistics.cgi: no port", pythonError: noPortRow},
	"gs305ep/http/get_poe":   {pr: gs305epPages, goError: "getPoePortStatus.cgi: no port", pythonError: noPortRow},
	"gs305ep/http/get_vlans": {pr: gs305epPages, goError: "GET /vlan.cgi returned HTTP 404", pythonError: "GET /8021qCf.cgi returned HTTP 404"},
	"gs305ep/http/get_pvids": {pr: gs305epPages, goError: "GET /vlan.cgi returned HTTP 404", pythonError: noPortRow},

	// Python's fakes of the last two leave the name out of the page.
	"gsm7252ps/http/get_hostname": {pr: webHostname, pythonError: noHostname},
	"gsm7228ps/http/get_hostname": {pr: webHostname, goError: "0 inputs with the name", pythonError: noHostname},
	"m4300-24x/http/get_hostname": {pr: webHostname, goError: "0 inputs with the name", pythonError: noHostname},
}

// notInPythonFake are the reads whose command Python's fake does not have, with
// what this library then says. Go's fake has them, in the form that Python's own
// parsers document and read (see renderUsers in virtual/cliface_render.go and
// referenceUnavailableInPythonFake). get_services also needs "show telnetcon" and
// "show ip ssh", which are missing there too; it stops at the first.
var notInPythonFake = map[string]string{
	"get_users":    `"show users" did not return the expected output`,
	"get_services": `"show ip http" did not return the expected output`,
}

// noCountersInPythonFake is where get_stats finds nothing: Python's seed of this model
// has no counters, and Go's has invented ones.
const noCountersInPythonFake = "gs728tpp/snmp/get_stats"
