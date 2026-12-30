package webui

// Ported field-for-field from src/netgear_switch/protocols/http/forms.py at
// pin b26eb1f in python-netgear-switch-library (frozen snapshot worktree
// go-port-pin-b26eb1f). Any discrepancy between this file and that pin is a
// bug in this file, not a deliberate deviation, unless called out in a
// comment.
//
// Every write-form encoder here is pure (no I/O): it builds the POST body a
// browser would submit, given the page state a caller (the eventual
// http_write.go Writer, Part 2) already scraped. Each Plus-CGI form requires
// the page's CSRF `hash` field (scraped by the caller via ParseCSRFHash just
// before POSTing) -- forms.go never scrapes, only encodes, mirroring the
// Python source's module docstring.
//
// Covers (dossier D-HTTP-P §3):
//   - §3.1 Plus-CGI PoE (gs305ep): PoeApplyForm, PoeResetForm
//   - §3.2 Plus-CGI PVID/VLAN (gs305ep, gs105pe): PvidForm,
//     MembershipHiddenMem, MembershipForm, VlanAddForm, VlanDeleteForm,
//     RebootForm
//   - §3.3 FASTPATH VLAN Membership (NEW at 1841111): FastpathMembershipForm
//   - §3.4 FASTPATH XUI generic apply (NEW at 1841111): XuiRowApplyForm,
//     XuiFormApplyForm
//   - §3.5 GS110EMX port-admin (NEW at 1841111): GS110EMXPortAdminForm

import (
	"fmt"
	"strconv"
	"strings"

	"github.com/mithro/go-netgear-switch-library/model"
)

// plusVlanWireCode mirrors Python forms._WIRE: the Plus-CGI (8021qMembe.cgi)
// per-port hiddenMem wire code MembershipHiddenMem encodes,
// 1=Untagged/2=Tagged/3=Excluded -- the same map parse_standard.go's
// wireToMode decodes. NEVER share this with the FASTPATH VLAN-membership
// page's codes (modeToFastpathMem, parse_xe.go), which are the INVERSE.
var plusVlanWireCode = map[model.VlanMode]string{
	model.VlanUntagged: "1",
	model.VlanTagged:   "2",
	model.VlanExcluded: "3",
}

// PoeApplyForm returns the gs305ep request that switches PoE on or off for
// port, counted from 1. isEPX is [HTTPModelSpec].IsEPXPoE and csrfHash comes
// from [ParseCSRFHash].
//
// The form also carries priority, power mode, limit type, detection type and
// disconnect type. They are sent as fixed values, not the port's current ones.
func PoeApplyForm(port int, on, isEPX bool, csrfHash string) map[string]string {
	admin := "0"
	if on {
		admin = "1"
	}
	limitType := "0"
	if isEPX {
		limitType = "2"
	}
	return map[string]string{
		"ACTION":         "Apply",
		"portID":         strconv.Itoa(port - 1),
		"ADMIN_MODE":     admin,
		"PORT_PRIO":      "0",
		"POW_MOD":        "3",
		"POW_LIMT_TYP":   limitType,
		"DETEC_TYP":      "2",
		"DISCONNECT_TYP": "2",
		"hash":           csrfHash,
	}
}

// PoeResetForm returns the gs305ep request that power-cycles port, counted from
// 1.
func PoeResetForm(port int, csrfHash string) map[string]string {
	return map[string]string{
		"ACTION":                      "Reset",
		fmt.Sprintf("port%d", port-1): "checked",
		"hash":                        csrfHash,
	}
}

// PvidForm returns the gs305ep and gs105pe request that sets the PVID of port,
// counted from 1.
func PvidForm(port, vlan int, csrfHash string) map[string]string {
	return map[string]string{
		fmt.Sprintf("port%d", port-1): "checked",
		"pvid":                        strconv.Itoa(vlan),
		"hash":                        csrfHash,
	}
}

// MembershipHiddenMem encodes the mode of ports 1 to portCount the way the Plus
// switches do, one digit per port: 1 untagged, 2 tagged, 3 excluded. A port
// missing from states is encoded as excluded, so pass the state of every port.
// [ParseMembership] is the reverse.
func MembershipHiddenMem(states map[int]model.VlanMode, portCount int) string {
	var b strings.Builder
	b.Grow(portCount)
	for p := 1; p <= portCount; p++ {
		mode, ok := states[p]
		if !ok {
			mode = model.VlanExcluded
		}
		b.WriteString(plusVlanWireCode[mode])
	}
	return b.String()
}

// MembershipForm returns the gs305ep and gs105pe request that sets the
// membership of all ports in vlan. hiddenMem comes from [MembershipHiddenMem].
func MembershipForm(vlan int, hiddenMem, csrfHash string) map[string]string {
	return map[string]string{
		"VLAN_ID":   strconv.Itoa(vlan),
		"hiddenMem": hiddenMem,
		"hash":      csrfHash,
	}
}

// VlanAddForm returns the gs305ep and gs105pe request that creates vlan. The
// form has no field for a name.
func VlanAddForm(vlan int, csrfHash string) map[string]string {
	return map[string]string{
		"ACTION":     "Add",
		"ADD_VLANID": strconv.Itoa(vlan),
		"status":     "Enable",
		"hash":       csrfHash,
	}
}

// VlanDeleteForm returns the gs305ep and gs105pe request that deletes vlan.
// checkboxIndex is the N of the "vlanckN" checkbox whose value is vlan on the
// current page.
func VlanDeleteForm(vlan, checkboxIndex int, csrfHash string) map[string]string {
	return map[string]string{
		"ACTION":                               "Delete",
		fmt.Sprintf("vlanck%d", checkboxIndex): strconv.Itoa(vlan),
		"status":                               "Enable",
		"hash":                                 csrfHash,
	}
}

// RebootForm returns the gs305ep and gs105pe request that reboots the switch.
// ASSUMED: the page was never captured. netgear-smp-reboot (rcfiles), written for
// the GS105PE, also posts the page's confirmation checkbox, CBox=1.
func RebootForm(csrfHash string) map[string]string {
	return map[string]string{"hash": csrfHash}
}

// fastpathMemApply/fastpathMemNoop mirror Python forms._FASTPATH_MEM_APPLY/
// _FASTPATH_MEM_NOOP: the FASTPATH VLAN-Membership page's own rollover.js
// sets submt from JavaScript as `elements['submt'].value = 0x10` then
// submits -- i.e. the DECIMAL string "16" on the wire (JS stringifies the
// hex literal to its decimal text). Leaving it at "0" is what the VLAN
// <select>'s onChange handler (screen_refresh()) posts, and that is a pure
// re-render -- which is exactly why the same endpoint can be used to READ
// another VLAN's membership without applying anything.
const (
	fastpathMemApply = "16"
	fastpathMemNoop  = "0"
)

// FastpathMembershipForm returns the VLAN membership request of the managed
// models. It starts from every field that page rendered, so a CSRFToken is
// carried along.
//
// With apply false the switch only shows vlan and changes nothing; pass nil for
// hiddenMem. With apply true it sets the membership of all ports to hiddenMem,
// which comes from [FastpathHiddenMemWith]; nil keeps the codes of page, which
// belong to the VLAN that page shows.
func FastpathMembershipForm(page FastpathMembership, vlan int, hiddenMem *string, apply bool) map[string]string {
	body := make(map[string]string, len(page.Fields)+4)
	for k, v := range page.Fields {
		body[k] = v
	}
	body["vlanId"] = strconv.Itoa(vlan)
	body["hiddenTagged"] = ""
	body["hiddenUnTagged"] = ""
	if apply {
		body["submt"] = fastpathMemApply
	} else {
		body["submt"] = fastpathMemNoop
	}
	if hiddenMem != nil {
		body["hiddenMem"] = *hiddenMem
	}
	return body
}

// Values of the submit_flag field on the pages of the managed models.
const (
	// XUIOperationSubmit asks the switch to apply the form.
	XUIOperationSubmit = "8"
	// XUIOperationReload asks the switch to show the page again.
	XUIOperationReload = "1"
)

// XuiRowApplyForm returns the request that changes one row of a table page. The
// body goes to page.Action.
//
// changes maps a bare column ("v_1_2_6") to its new value. button is the name
// of the button to press. omit lists columns to leave out, for buttons that
// must not send them; a name the row does not have is ignored there. No other
// row is mentioned in the request, so no other row can change.
//
// It returns an error wrapping [model.ErrHTTP] if the row has no such column or
// the page no such button.
func XuiRowApplyForm(page XuiListPage, row XuiRow, changes map[string]string, button string, omit []string) (map[string]string, error) {
	body := make(map[string]string, len(page.Tokens)+len(page.Nav)+len(row.Fields)+len(page.Hidden)+4)
	for k, v := range page.Tokens {
		body[k] = v
	}
	for k, v := range page.Nav {
		body[k] = v
	}
	dropped := make(map[string]bool, len(omit))
	for _, column := range omit {
		dropped[row.Prefix+column] = true
	}
	for k, v := range row.Fields {
		if !dropped[k] {
			body[k] = v
		}
	}
	for column, value := range changes {
		name := row.Prefix + column
		if _, ok := row.Fields[name]; !ok {
			return nil, errHTTP("xui_row_apply_form: row %q does not render column %q", row.Prefix, column)
		}
		body[name] = value
	}
	if row.Checkbox != nil {
		body[*row.Checkbox] = "on"
	}
	for k, v := range page.Hidden {
		body[k] = v
	}
	body["submit_flag"] = XUIOperationSubmit
	body["err_flag"] = "0"
	body["err_msg"] = ""
	buttonValue, ok := page.Buttons[button]
	if !ok {
		return nil, errHTTP("xui_row_apply_form: page %q has no button %q", page.Action, button)
	}
	body[button] = buttonValue
	return body, nil
}

// XuiFormApplyForm returns the request that changes fields of a page without a
// table. The body goes to page.Action. changes maps an input name to its new
// value, button is the name of the button to press, and every other field is
// sent back as it was.
//
// It returns an error wrapping [model.ErrHTTP] if the page has no such field or
// button.
func XuiFormApplyForm(page XuiFormPage, changes map[string]string, button string) (map[string]string, error) {
	body := make(map[string]string, len(page.Fields)+len(page.Hidden)+4)
	for k, v := range page.Fields {
		body[k] = v
	}
	for name, value := range changes {
		if _, ok := page.Fields[name]; !ok {
			return nil, errHTTP("xui_form_apply_form: page %q does not render field %q", page.Action, name)
		}
		body[name] = value
	}
	for k, v := range page.Hidden {
		body[k] = v
	}
	body["submit_flag"] = XUIOperationSubmit
	body["err_flag"] = "0"
	body["err_msg"] = ""
	buttonValue, ok := page.Buttons[button]
	if !ok {
		return nil, errHTTP("xui_form_apply_form: page %q has no button %q", page.Action, button)
	}
	body[button] = buttonValue
	return body, nil
}

// emxCtrlModeAuto/emxCtrlModeDisable mirror Python forms.
// _EMX_CTRL_MODE_AUTO/_EMX_CTRL_MODE_DISABLE: the GS110EMX port_settings.html
// page has no separate enable/disable control -- its "Physical Mode" select
// is `0=(blank) 1=Auto 6=Disable`, and its own sendPortStatusForm()
// translates that selection into the triple actually POSTed:
// PHYSICAL_MODE 1 -> PORT_CTRL_MODE=1 (enabled/auto), PHYSICAL_MODE 6 ->
// PORT_CTRL_MODE=3 (disabled). Harvested from the firmware's own
// /function.js on a live GS110EMX (10.1.5.25, 2026-07-31).
const (
	emxCtrlModeAuto    = "1"
	emxCtrlModeDisable = "3"
)

// emxDHCPOn/emxDHCPOff mirror Python forms.EMX_DHCP_ON/EMX_DHCP_OFF: the
// GS110EMX sysInfo page's dhcp_mode select value -- 1 = Enable (DHCP), 2 =
// Disable (static). Read off the live page's own `<select name="dhcp_mode">`,
// whose current value the page carries as `<tr data-select-value="N">` -- the
// options themselves have no `selected` attribute, so it is the row
// attribute that says which one is in force (see webui.ParseSysInfo's
// dhcpSelectValueRE, the read-side twin of this encoding).
const (
	emxDHCPOn  = "1"
	emxDHCPOff = "2"
)

// GS110EMXSwitchInfoForm returns the gs110emx request that sets the host name.
// The same form sets the management address, so the other arguments must be the
// current values from the page ([ParseSysInfo]). A wrong one moves the switch
// to another address. dhcpMode is "1" for DHCP and "2" for static.
//
// The session token is added by [HTTPClient].
func GS110EMXSwitchInfoForm(switchName, dhcpMode, ipAddress, subnetMask, gatewayAddress string) map[string]string {
	return map[string]string{
		"switch_name": switchName,
		"dhcp_mode":   dhcpMode,
		// The page's checkbox, disabled unless DHCP is being turned on; "0"
		// is its value in the served markup and means "do not re-request a
		// lease". Sending "1" would make the switch renew and possibly move.
		"refresh":         "0",
		"IP_ADDRESS":      ipAddress,
		"SUBNET_MASK":     subnetMask,
		"GATEWAY_ADDRESS": gatewayAddress,
		"refreshFlag":     "0",
		"errMsg":          "",
		"ACTION":          "Apply",
	}
}

// GS110EMXPortAdminForm returns the gs110emx request that enables or disables
// port. Enabling sets the port to auto-negotiation. flowControlMode must be the
// port's current FLOW_CONTROL_MODE from [ParseGS110EMXPortFormFields], or the
// request changes flow control as well.
//
// The session token is added by [HTTPClient].
func GS110EMXPortAdminForm(port int, enabled bool, flowControlMode string) map[string]string {
	ctrlMode := emxCtrlModeDisable
	if enabled {
		ctrlMode = emxCtrlModeAuto
	}
	return map[string]string{
		// SEMICOLON-TERMINATED, not a bare number: the page's own
		// saveSelectedPorts() builds "selectedPorts" as "<n>;" per checked
		// row and POSTs that string as PORT_NO. A bare "3" is accepted with
		// HTTP 200 and applies NOTHING -- caught live on 10.1.5.25 by the
		// verify-after-write, which is exactly what that check is for.
		"PORT_NO":           fmt.Sprintf("%d;", port),
		"PORT_CTRL_MODE":    ctrlMode,
		"PORT_CTRL_DUPLEX":  "0",
		"PORT_CTRL_SPEED":   "0",
		"FLOW_CONTROL_MODE": flowControlMode,
		"ACTION":            "apply",
	}
}
