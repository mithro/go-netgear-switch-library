package capabilities

// pendingInPython lists the operations that are not in the pinned Python
// library yet, with the Python pull request that adds each, if there is one. It is the
// operation-level twin of test/crosslang/pending.go. An entry fails
// TestGoMatrixMatchesPinnedPythonMatrix once the fixture contains it, and must
// then be removed so that its rows are compared.
var pendingInPython = map[string]string{
	"save_config":    "#35, over SNMP only",
	"set_poe_config": "no pull request yet",
	"set_service":    "none: Python deliberately has no service writes",

	"get_ipv6_config":       "none yet: Python's issue #28 and its plan, #29",
	"get_snmp_access":       "none yet: Python has nothing for SNMP access",
	"add_snmp_community":    "none yet: Python has nothing for SNMP access",
	"change_snmp_community": "none yet: Python has nothing for SNMP access",
	"remove_snmp_community": "none yet: Python has nothing for SNMP access",

	"set_ipv6_address":    "none yet: Python's issue #28 and its plan, #29",
	"delete_ipv6_address": "none yet: Python's issue #28 and its plan, #29",
	"set_ipv6_gateway":    "none yet: Python's issue #28 and its plan, #29",
	"set_ipv6_enabled":    "none: not even in Python's plan, #29",
	"delete_ipv6_gateway": "none: not even in Python's plan, #29",

	"generate_ssh_host_key":   "none: Python does nothing with host keys",
	"upload_ssh_host_key_scp": "none: Python does nothing with host keys",
	"delete_ssh_host_key":     "none: Python does nothing with host keys",
	"get_ssh_host_key_status": "none: Python does nothing with host keys",

	"get_https_certificate_status": "none: Python only uploads certificates",
	"generate_https_certificate":   "none: Python only uploads certificates",
	"delete_https_certificate":     "none: Python only uploads certificates",
}
