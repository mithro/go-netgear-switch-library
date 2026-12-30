package webui

import (
	"cmp"
	"context"
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/mithro/go-netgear-switch-library/internal/adminmode"
	"github.com/mithro/go-netgear-switch-library/model"
)

// Setting the speed and the flow control of a port, but for the gs728tpp, whose
// requests are in goahead_write.go. None of this was tried on a real switch. What
// each request rests on is in PORT-2 in docs/hardware-findings.md.

// forcedSpeed is a fixed speed and duplex.
type forcedSpeed struct {
	mbps int
	full bool
}

// plusSpeedCodes are the places in the list that the pages of the gs105pe and the
// gs305ep offer. Only the codes of Auto and Disable were seen in use.
var plusSpeedCodes = map[forcedSpeed]string{{10, false}: "3", {10, true}: "4", {100, false}: "5", {100, true}: "6"}

const (
	plusSpeedAuto    = "1"
	plusSpeedDisable = "2"
	plusFlowOn       = "1"
	plusFlowOff      = "2"
)

// webForcedSpeeds are the fixed speeds that each web UI can set, with its word for
// each. The gs110emx is not here, since its codes are not known.
var webForcedSpeeds = map[HTMLDialect]map[forcedSpeed]string{
	// The words are from the manuals. Of these, only 10G was seen on a page.
	HTMLDialectM4300: {{100, false}: "100", {100, true}: "100", {10000, true}: "10G"},
	HTMLDialectS3300: {{10, false}: "10", {10, true}: "10", {100, false}: "100", {100, true}: "100", {10000, true}: "10G"},
	// The list of this page was never captured, only this value of it, which has a
	// space at the end.
	HTMLDialectXEFastpath: {{10000, true}: "10G Full "},
	HTMLDialectStandard:   plusSpeedCodes,
	HTMLDialectGS105PE:    plusSpeedCodes,
}

// portColumns are the columns of a managed switch's port page.
type portColumns struct {
	autoneg, speed, duplex string
	flow, flowOn           string
}

var portColumnsOf = map[HTMLDialect]portColumns{
	HTMLDialectM4300: {autoneg: "v_1_2_8", speed: "v_1_2_14", duplex: "v_1_2_15", flow: "v_1_2_20", flowOn: "Symmetric"},
	HTMLDialectS3300: {autoneg: "v_1_2_7", speed: "v_1_2_17", duplex: "v_1_2_18", flow: "v_1_2_20", flowOn: xuiEnableValue},
}

// xePhysicalMode is the one column for speed and duplex on the gsm7252ps.
const xePhysicalMode = "v_1_2_8"

// gs305epPortSettingsPath takes the changes that dashboard.cgi's edit form makes.
const gs305epPortSettingsPath = "/port_status.cgi"

// FlowControlRefusal says why flow control cannot be set over the web UI of spec,
// or returns "" if it can. Package capabilities reports the same text.
func FlowControlRefusal(spec *HTTPModelSpec) string {
	switch spec.HTMLDialect {
	case HTMLDialectGoAheadXML:
		return fmt.Sprintf("model %q: this web UI's ports page reports flow control but carries no control to change it", spec.ModelKey)
	case HTMLDialectXEFastpath:
		return fmt.Sprintf("model %q: this web UI's ports page has no flow control", spec.ModelKey)
	}
	return ""
}

// webSpeedRefusal says why spec's web UI cannot set speed, or returns "".
func webSpeedRefusal(spec *HTTPModelSpec, speed model.PortSpeed) string {
	if speed.Autonegotiate {
		return ""
	}
	if speed.SpeedMbps == nil || speed.FullDuplex == nil {
		return "a fixed speed needs a rate and a duplex"
	}
	offers := webForcedSpeeds[spec.HTMLDialect]
	if _, ok := offers[forcedSpeed{*speed.SpeedMbps, *speed.FullDuplex}]; ok {
		return ""
	}
	if len(offers) == 0 {
		return fmt.Sprintf("model %q: over the web UI this library can only set auto, not %s. The page offers fixed speeds, but the codes for them are in a script that was not recorded",
			spec.ModelKey, speed)
	}
	known := slices.SortedFunc(maps.Keys(offers), func(a, b forcedSpeed) int {
		return cmp.Or(cmp.Compare(a.mbps, b.mbps), strings.Compare(strconv.FormatBool(a.full), strconv.FormatBool(b.full)))
	})
	words := []string{"auto"}
	for _, k := range known {
		words = append(words, model.ForcedPortSpeed(k.mbps, k.full).String())
	}
	return fmt.Sprintf("model %q: over the web UI this library can set %s, not %s", spec.ModelKey, strings.Join(words, ", "), speed)
}

// portChange is one change of a port. One of its fields is nil.
type portChange struct {
	speed *model.PortSpeed
	flow  *bool
}

func (c portChange) String() string {
	if c.speed != nil {
		return "speed -> " + c.speed.String()
	}
	return fmt.Sprintf("flow control -> %v", *c.flow)
}

// isIn reports whether p shows the setting.
func (c portChange) isIn(p model.PortStatus) bool {
	if c.speed != nil {
		return p.SpeedConfig != nil && p.SpeedConfig.Equal(*c.speed)
	}
	return p.FlowControl != nil && *p.FlowControl == *c.flow
}

// needless reports whether p plainly has the setting, so that it need not be sent. Auto
// does not say that: a port that is limited to some speeds may show it too.
func (c portChange) needless(p model.PortStatus) bool {
	auto := c.speed != nil && c.speed.Autonegotiate
	return !auto && c.isIn(p)
}

// check compares a port before and after the change, which must be in it, and
// nothing else changed.
func (c portChange) check(before, after model.PortStatus) error {
	what := fmt.Sprintf("port %d %s", before.Port, c)
	if !c.isIn(after) {
		if c.speed != nil {
			return &model.WriteVerificationError{Msg: what + " did not read back", Before: before.SpeedConfig, After: after.SpeedConfig}
		}
		return &model.WriteVerificationError{Msg: what + " did not read back", Before: before.FlowControl, After: after.FlowControl}
	}
	other := func(name string, before, after any) error {
		return &model.WriteVerificationError{Msg: what + " was made, but the port's " + name + " changed too", Before: before, After: after}
	}
	switch {
	case c.flow == nil && !ptrEqual(before.FlowControl, after.FlowControl):
		return other("flow control", before.FlowControl, after.FlowControl)
	case c.speed == nil && !speedEqual(before.SpeedConfig, after.SpeedConfig):
		return other("speed setting", before.SpeedConfig, after.SpeedConfig)
	case !ptrEqual(before.Description, after.Description):
		return other("description", before.Description, after.Description)
	case before.AdminEnabled != after.AdminEnabled || before.AdminUnknown != after.AdminUnknown:
		return other("admin mode", adminmode.Seen(&before), adminmode.Seen(&after))
	}
	return nil
}

func ptrEqual[T comparable](a, b *T) bool {
	return a == b || a != nil && b != nil && *a == *b
}

func speedEqual(a, b *model.PortSpeed) bool {
	return a == b || a != nil && b != nil && a.Equal(*b)
}

// portPage is what the web UI shows of one port.
type portPage struct {
	port model.PortStatus
	// request is what the page would send to make the change, and where.
	request func(portChange) (path string, form map[string]string, err error)
}

// changePort makes one change of a port. It sends nothing if that is needless.
func (w *Writer) changePort(ctx context.Context, port int, change portChange) error {
	before, err := w.readPortPage(ctx, port)
	if err != nil {
		return err
	}
	if change.needless(before.port) {
		return nil
	}
	path, form, err := before.request(change)
	if err != nil {
		return err
	}
	what := fmt.Sprintf("port %d %s", port, change)
	if err := w.sendPortChange(ctx, path, form, what); err != nil {
		return err
	}
	var after portPage
	err = w.readAfterLinkDrop(ctx, func() (err error) {
		after, err = w.readPortPage(ctx, port)
		return err
	})
	if err != nil {
		return errUnverified(what, err)
	}
	return change.check(before.port, after.port)
}

func (w *Writer) sendPortChange(ctx context.Context, path string, form map[string]string, what string) error {
	switch w.spec.HTMLDialect {
	case HTMLDialectGS110EMX:
		return w.applyGS110EMXPort(ctx, path, form, what)
	case HTMLDialectStandard:
		return w.applyGS305EP(ctx, path, form, what)
	case HTMLDialectGS105PE:
		return w.applyGS105PEPort(ctx, path, form, what)
	default:
		return w.apply(ctx, path, form, what)
	}
}

func (w *Writer) readPortPage(ctx context.Context, port int) (portPage, error) {
	path := w.spec.DashboardPath // which is PortConfigPath too, where there is one
	html, err := w.session.GetPage(ctx, path)
	if err != nil {
		return portPage{}, err
	}
	hash := ""
	if DialectHasCSRFHash(w.spec.HTMLDialect) {
		if hash, err = requireCSRF(w.spec, html); err != nil {
			return portPage{}, err
		}
	}
	ports, err := parsePorts(w.spec, html)
	if err != nil {
		return portPage{}, err
	}
	at := slices.IndexFunc(ports, func(p model.PortStatus) bool { return p.Port == port })
	if at < 0 {
		numbers := make([]int, len(ports))
		for i, p := range ports {
			numbers[i] = p.Port
		}
		return portPage{}, errNoPort(fmt.Sprintf("%q port configuration", w.model.Key), port, numbers)
	}
	page := portPage{port: ports[at]}
	page.request = func(change portChange) (string, map[string]string, error) {
		if isFastpathDialect(w.spec) {
			return w.managedPortRequest(html, page.port, change)
		}
		// On these switches a port is turned off by its speed setting.
		if !adminmode.Confirms(&page.port, true) && change.speed != nil {
			return "", nil, fmt.Errorf("%q port %d is turned off, or it is not known whether it is, and setting a speed would turn it on. Turn it on first: %w", w.model.Key, port, model.ErrConfig)
		}
		switch w.spec.HTMLDialect {
		case HTMLDialectGS110EMX:
			form, err := gs110emxPortRequest(html, page.port, change)
			return path, form, err
		case HTMLDialectStandard:
			form, err := gs305epPortRequest(html, hash, page.port, change)
			return gs305epPortSettingsPath, form, err
		default:
			form, err := gs105pePortRequest(html, hash, page.port, change)
			return path, form, err
		}
	}
	return page, nil
}

// managedPortRequest is the request that turns a port on or off, with other
// columns changed.
func (w *Writer) managedPortRequest(html string, port model.PortStatus, change portChange) (string, map[string]string, error) {
	page, err := ParseXUIListPage(html, w.spec.DashboardPath)
	if err != nil {
		return "", nil, err
	}
	row, err := findXUIRow(page, port.Port, xuiPortIfname, fmt.Sprintf("%q port configuration", w.model.Key))
	if err != nil {
		return "", nil, err
	}
	columns := portColumnsOf[w.spec.HTMLDialect]
	var changes map[string]string
	switch {
	case change.flow != nil && *change.flow:
		changes = map[string]string{columns.flow: columns.flowOn}
	case change.flow != nil:
		changes = map[string]string{columns.flow: xuiDisableValue}
	default:
		autoneg, speed, duplex := xuiEnableValue, "Auto", "Auto"
		if !change.speed.Autonegotiate {
			autoneg, speed, duplex = xuiDisableValue, w.forcedWord(*change.speed), "Half"
			if *change.speed.FullDuplex {
				duplex = "Full"
			}
		}
		changes = map[string]string{columns.autoneg: autoneg, columns.speed: speed, columns.duplex: duplex}
		if w.spec.HTMLDialect == HTMLDialectXEFastpath {
			changes = map[string]string{xePhysicalMode: speed}
		}
	}
	form, err := XuiRowApplyForm(page, row, changes, "v_2_1_2", nil)
	return page.Action, form, err
}

// forcedWord is the web UI's word for a speed that webSpeedRefusal let through.
func (w *Writer) forcedWord(speed model.PortSpeed) string {
	return webForcedSpeeds[w.spec.HTMLDialect][forcedSpeed{*speed.SpeedMbps, *speed.FullDuplex}]
}

// gs110emxPortRequest is the request that turns a port on or off. The page shows a
// fixed speed under another code than the one it sends, so a port with one cannot
// keep it.
func gs110emxPortRequest(html string, port model.PortStatus, change portChange) (map[string]string, error) {
	rows, err := ParseGS110EMXPortFormFields(html)
	if err != nil {
		return nil, err
	}
	flow := rows[port.Port]["FLOW_CONTROL_MODE"]
	if flow != emxFlowOn && flow != emxFlowOff {
		return nil, errUnexpectedPage("port_settings.html: port %d has the flow control code %q, want %s or %s", port.Port, flow, emxFlowOff, emxFlowOn)
	}
	off := adminmode.Confirms(&port, false)
	if change.flow != nil {
		auto := port.SpeedConfig != nil && port.SpeedConfig.Autonegotiate
		if !off && !auto {
			return nil, fmt.Errorf("the gs110emx takes the speed with the flow control, and the code that keeps port %d as it is, %s, is not known; set the port to auto first: %w",
				port.Port, speedText(port.SpeedConfig), model.ErrUnsupportedCapability)
		}
		flow = emxFlowOff
		if *change.flow {
			flow = emxFlowOn
		}
	}
	form := GS110EMXPortAdminForm(port.Port, !off, flow)
	// The py-netgear-plus project sends it, and says that the page's script does.
	form["PORT_DESCRIPTION"] = textOf(port.Description)
	return form, nil
}

func speedText(speed *model.PortSpeed) string {
	if speed == nil {
		return "a speed that is not known"
	}
	return speed.String()
}

func textOf(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}

// plusPortCodes are the codes for the speed and the flow control that port has, with
// the change made.
func plusPortCodes(port model.PortStatus, change portChange) (speed, flow string, err error) {
	want, on := port.SpeedConfig, port.FlowControl
	if change.speed != nil {
		want = change.speed
	}
	if change.flow != nil {
		on = change.flow
	}
	switch {
	case adminmode.Confirms(&port, false):
		speed = plusSpeedDisable
	case want == nil:
	case want.Autonegotiate:
		speed = plusSpeedAuto
	default:
		speed = plusSpeedCodes[forcedSpeed{*want.SpeedMbps, *want.FullDuplex}]
	}
	switch {
	case on == nil:
	case *on:
		flow = plusFlowOn
	default:
		flow = plusFlowOff
	}
	if speed == "" || flow == "" {
		return "", "", errUnexpectedPage("port %d shows a speed or flow control that is not known, and the request must send both; nothing was changed", port.Port)
	}
	return speed, flow, nil
}

// gs105pePortRequest is the request that the py-netgear-plus project sends to turn a
// port on or off, with the values of the page's own lists. It does the same for this
// model.
func gs105pePortRequest(html, hash string, port model.PortStatus, change portChange) (map[string]string, error) {
	speed, flow, err := plusPortCodes(port, change)
	if err != nil {
		return nil, err
	}
	form := map[string]string{
		fmt.Sprintf("port%d", port.Port): "checked",
		"SPEED":                          speed,
		"FLOW_CONTROL":                   flow,
		"hash":                           hash,
	}
	if gs105peDescribedRE.MatchString(html) {
		form["DESCRIPTION"] = textOf(port.Description)
	}
	return form, nil
}

// gs305epPortRequest is the request that the ntgrrc and py-netgear-plus projects both
// send to a GS305EP. They send the priority 0 always. No captured page shows a
// priority, so what the port had is lost.
func gs305epPortRequest(html, hash string, port model.PortStatus, change portChange) (map[string]string, error) {
	if strings.Contains(strings.ToLower(html), "priority") {
		return nil, errUnexpectedPage("dashboard.cgi mentions a priority, which no known page does, and the request would set that to 0; nothing was changed")
	}
	items, err := gs305epItems("dashboard.cgi", html, gs305epDashboardItem)
	if err != nil {
		return nil, err
	}
	item := items[slices.IndexFunc(items, func(i gs305epItem) bool { return i.port == port.Port })]
	if err := item.needs("Speed", "flowCtr", "ingressRate", "egressRate"); err != nil {
		return nil, err
	}
	speed, flow, err := plusPortCodes(port, portChange{})
	if err != nil {
		return nil, err
	}
	if speed != item.values["Speed"] || flow != item.values["flowCtr"] {
		return nil, errUnexpectedPage("dashboard.cgi: port %d has the codes %q for its speed and %q for flow control, want %q and %q; nothing was changed",
			port.Port, item.values["Speed"], item.values["flowCtr"], speed, flow)
	}
	if speed, flow, err = plusPortCodes(port, change); err != nil {
		return nil, err
	}
	return map[string]string{
		fmt.Sprintf("port%d", port.Port): "checked",
		"SPEED":                          speed,
		"FLOW_CONTROL":                   flow,
		"DESCRIPTION":                    textOf(port.Description),
		"IngressRate":                    item.values["ingressRate"],
		"EgressRate":                     item.values["egressRate"],
		"priority":                       "0",
		"hash":                           hash,
	}, nil
}

var plusRefreshRE = regexp.MustCompile(`(?i)http-equiv=["']?refresh["']?\s+content\s*=\s*["']?\s*(\d+)`)

// maxPlusWait is more than the 4 s that the py-netgear-plus project has as an example.
const maxPlusWait = 30 * time.Second

// applyGS105PEPort sends a change to status.cgi. The py-netgear-plus project knows two
// good answers: SUCCESS, and a page that says to wait, with the seconds. Nothing is
// known of others, so they are left to the reading back.
func (w *Writer) applyGS105PEPort(ctx context.Context, path string, form map[string]string, what string) error {
	reply, err := w.session.PostForm(ctx, path, form)
	if err != nil {
		return errWrite(what, err)
	}
	if isLoginPage(w.spec, reply) {
		return errLoginReply(what)
	}
	if m := plusRefreshRE.FindStringSubmatch(reply); m != nil && strings.Contains(reply, "Please wait...") {
		seconds, err := strconv.Atoi(m[1])
		if err != nil {
			return errUnknownReply(what)
		}
		if err := w.sleep(ctx, min(time.Duration(seconds)*time.Second, maxPlusWait)); err != nil {
			return errUnverified(what, err)
		}
	}
	return nil
}
