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

// Setting the speed, the flow control and the description of a port, but for the
// gs728tpp, whose requests are in goahead_write.go. None of this was tried on a real
// switch. What each request rests on is in PORT-2 and PORT-3 in
// docs/hardware-findings.md.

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
	// The words are from the manuals. Of these, 10G was seen on the pages of both.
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

// webDescription is what the port page of a model takes as a port's description.
type webDescription struct {
	longest int
	column  string // on a managed switch
}

var webDescriptions = map[HTMLDialect]webDescription{
	// The page's own script, which checks the text, was not captured. The length is
	// from the manual.
	HTMLDialectS3300: {longest: 64, column: "v_1_2_2"},
	// The lengths are the maxlength of the field, for the gs305ep on the page of a
	// gs308ep.
	HTMLDialectGS110EMX: {longest: 20},
	HTMLDialectStandard: {longest: 16},
}

// PortDescriptionRefusal says why a port's description cannot be set over the web UI of
// spec, or returns "" if it can. Package capabilities reports the same text.
func PortDescriptionRefusal(spec *HTTPModelSpec) string {
	if _, ok := webDescriptions[spec.HTMLDialect]; ok || isGoAheadDialect(spec) {
		return ""
	}
	if spec.HTMLDialect == HTMLDialectGS105PE {
		return fmt.Sprintf("model %q: setting a description over the web UI is not implemented. Its ports page has none with firmware V1.6.0.4, "+
			"and with V1.6.0.17 no request that changes one is known. Use NSDP", spec.ModelKey)
	}
	return fmt.Sprintf("model %q: this web UI's ports page has no description. Use SNMP or the CLI", spec.ModelKey)
}

// CheckPortDescription returns the error that [Writer.SetPortDescription] would give for
// text without asking the switch, or nil.
func CheckPortDescription(spec *HTTPModelSpec, text string) error {
	if reason := PortDescriptionRefusal(spec); reason != "" {
		return fmt.Errorf("%s: %w", reason, model.ErrUnsupportedCapability)
	}
	if isGoAheadDialect(spec) {
		return nil
	}
	return checkWebDescription(spec, text)
}

// CheckPortSpeed returns the error that [Writer.SetPortSpeed] would give for speed without
// asking the switch, or nil.
func CheckPortSpeed(spec *HTTPModelSpec, speed model.PortSpeed) error {
	err := checkOfferedSpeed(spec, speed)
	if err != nil && speed.Check() != nil {
		return model.ArgumentError(err)
	}
	return err
}

func checkOfferedSpeed(spec *HTTPModelSpec, speed model.PortSpeed) error {
	if !isGoAheadDialect(spec) {
		if reason := webSpeedRefusal(spec, speed); reason != "" {
			return fmt.Errorf("%s: %w", reason, model.ErrUnsupportedCapability)
		}
		return nil
	}
	if speed.Autonegotiate || speed.SpeedMbps != nil && speed.FullDuplex != nil && isGoAheadForcedSpeed(*speed.SpeedMbps, *speed.FullDuplex) {
		return nil
	}
	return fmt.Errorf("model %q: this web UI offers no %s choice (its Speed control lists 10/100 half or full, 1000 full, and Auto): %w", spec.ModelKey, speed, model.ErrUnsupportedCapability)
}

// checkWebDescription refuses a text that could come out as another. How the pages write
// the characters that mean something in HTML or in a form was never captured.
func checkWebDescription(spec *HTTPModelSpec, text string) error {
	refuse := func(format string, args ...any) error {
		return fmt.Errorf("model %q: the description %q %s; nothing was sent: %w", spec.ModelKey, text, fmt.Sprintf(format, args...), model.ErrConfig)
	}
	for _, r := range text {
		switch {
		case r < ' ' || r > '~':
			return refuse("has the character %q, and over the web UI only printable ASCII can be set", r)
		case strings.ContainsRune("&<>\"'\\%", r):
			return refuse("has the character %q, and no captured page shows what this web UI makes of it", r)
		}
	}
	if longest := webDescriptions[spec.HTMLDialect].longest; len(text) > longest {
		return refuse("has %d characters, and this web UI takes %d", len(text), longest)
	}
	if strings.TrimSpace(text) != text || strings.Contains(text, "  ") {
		return refuse("has a space at an end, or two together, which a web page does not show")
	}
	return nil
}

// portChange is one change of a port. All of its fields but one are nil.
type portChange struct {
	speed       *model.PortSpeed
	flow        *bool
	description *string // "" for none
}

func (c portChange) String() string {
	switch {
	case c.speed != nil:
		return "speed -> " + c.speed.String()
	case c.description != nil:
		return fmt.Sprintf("description -> %q", *c.description)
	}
	return fmt.Sprintf("flow control -> %v", *c.flow)
}

// isIn reports whether p shows the setting.
func (c portChange) isIn(p model.PortStatus) bool {
	if c.speed != nil {
		return p.SpeedConfig != nil && p.SpeedConfig.Equal(*c.speed)
	}
	if c.description != nil {
		return textOf(p.Description) == *c.description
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
func (c portChange) check(beforePage, afterPage portPage) error {
	before, after := beforePage.port, afterPage.port
	what := fmt.Sprintf("port %d %s", before.Port, c)
	if !c.isIn(after) {
		if c.description != nil {
			return &model.WriteVerificationError{Msg: what + " did not read back", Before: before.Description, After: after.Description}
		}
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
	case c.description == nil && !ptrEqual(before.Description, after.Description):
		return other("description", before.Description, after.Description)
	case before.AdminEnabled != after.AdminEnabled || before.AdminUnknown != after.AdminUnknown:
		return other("admin mode", adminmode.Seen(&before), adminmode.Seen(&after))
	}
	for _, name := range slices.Sorted(maps.Keys(beforePage.others)) {
		if was, is := beforePage.others[name], afterPage.others[name]; was != is {
			return other(name, was, is)
		}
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
	// inLAG is only known on the managed switches.
	inLAG bool
	// others are the settings that port does not have and the change is not to touch,
	// as the page writes them.
	others map[string]string
	// request is what the page would send to make the change, and where.
	request func() (path string, form map[string]string, err error)
}

// changePort makes one change of a port. It sends nothing if that is needless. The
// ports of a LAG must be alike in all but the description, so one that is not can drop
// out of it.
func (w *Writer) changePort(ctx context.Context, port int, change portChange, force bool) error {
	before, err := w.readPortPage(ctx, port, change)
	if err != nil {
		return err
	}
	if before.inLAG && !force && change.description == nil {
		return fmt.Errorf("port %d is a member of a LAG, and the change may take it out of it. "+
			"Nothing was changed; pass force=true to do it anyway: %w", port, model.ErrProtectedPort)
	}
	if change.needless(before.port) {
		return nil
	}
	path, form, err := before.request()
	if err != nil {
		return err
	}
	what := fmt.Sprintf("port %d %s", port, change)
	if err := w.sendPortChange(ctx, path, form, what); err != nil {
		return err
	}
	var after portPage
	err = w.readAfterLinkDrop(ctx, func() (err error) {
		after, err = w.readPortPage(ctx, port, change)
		return err
	})
	if err != nil {
		return errUnverified(what, err)
	}
	return change.check(before, after)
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

// readPortPage reads a port for a change of it.
func (w *Writer) readPortPage(ctx context.Context, port int, change portChange) (portPage, error) {
	var others map[string]string
	if w.spec.HTMLDialect == HTMLDialectStandard {
		// Before the port page, whose hash the change must send back.
		priority, err := w.gs305epPriority(ctx, port)
		if err != nil {
			return portPage{}, fmt.Errorf("the PoE priority of port %d, which the change sets to low: %w", port, err)
		}
		others = map[string]string{poePriority: priority}
	}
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
	page := portPage{port: ports[at], others: others}
	switch {
	case isFastpathDialect(w.spec):
		err := w.addManagedRow(&page, html, change)
		return page, err
	case w.spec.HTMLDialect == HTMLDialectStandard:
		if err := addGS305EPLimits(&page, html); err != nil {
			return portPage{}, err
		}
	}
	page.request = func() (string, map[string]string, error) {
		// On these switches a port is turned off by its speed setting.
		if !adminmode.Confirms(&page.port, true) && change.speed != nil {
			return "", nil, fmt.Errorf("%q port %d is turned off, or it is not known whether it is, and setting a speed would turn it on. Turn it on first: %w", w.model.Key, port, model.ErrConfig)
		}
		switch w.spec.HTMLDialect {
		case HTMLDialectGS110EMX:
			form, err := gs110emxPortRequest(html, page.port, change)
			return path, form, err
		case HTMLDialectStandard:
			form, err := gs305epPortRequest(html, hash, page, change)
			return gs305epPortSettingsPath, form, err
		default:
			form, err := gs105pePortRequest(html, hash, page.port, change)
			return path, form, err
		}
	}
	return page, nil
}

// managedStatus are the columns that are no settings. The media type is empty on a port
// that is down.
var managedStatus = map[string]bool{"v_1_2_3": true, "v_1_2_9": true, "v_1_2_10": true}

// managedPortType is the column that says whether a port is in a LAG.
const managedPortType = "v_1_2_4"

// addManagedRow adds what the table of a managed switch has of the port. The request is
// the one that turns a port on or off, with other columns changed.
func (w *Writer) addManagedRow(page *portPage, html string, change portChange) error {
	list, err := ParseXUIListPage(html, w.spec.DashboardPath)
	if err != nil {
		return err
	}
	row, err := findXUIRow(list, page.port.Port, xuiPortIfname, fmt.Sprintf("%q port configuration", w.model.Key))
	if err != nil {
		return err
	}
	kind, _ := row.Field(managedPortType)
	page.inLAG = strings.EqualFold(strings.TrimSpace(kind), "Trunk Member") // as captured
	page.others = map[string]string{}
	if change.description != nil {
		column := webDescriptions[w.spec.HTMLDialect].column
		if title := columnHead(html, column); title != "Description" {
			return errUnexpectedPage("%s: column %s is called %q, not Description, so the description cannot be set there; nothing was changed", w.spec.DashboardPath, column, title)
		}
	}
	changes := w.managedChanges(change)
	for name, value := range row.Fields {
		column := strings.TrimPrefix(name, row.Prefix)
		if _, set := changes[column]; !set && !managedStatus[column] {
			page.others[columnTitle(html, column)] = value
		}
	}
	page.request = func() (string, map[string]string, error) {
		form, err := XuiRowApplyForm(list, row, changes, "v_2_1_2", nil)
		return list.Action, form, err
	}
	return nil
}

// columnTitle is a column with its name in the head of the table, for an error. The
// GSM7252PS makes the head in a script, so there it is the column alone.
func columnTitle(html, column string) string {
	id := strings.TrimPrefix(column, "v_")
	head := columnHead(html, column)
	if head == "" {
		return "column " + id
	}
	return fmt.Sprintf("%s (column %s)", head, id)
}

// columnHead is what the head of the table calls a column, or "".
func columnHead(html, column string) string {
	head := regexp.MustCompile(`\bid=` + regexp.QuoteMeta(strings.TrimPrefix(column, "v_")) + `>\s*([^<]*[^<\s])`).FindStringSubmatch(html)
	if head == nil {
		return ""
	}
	return head[1]
}

// managedChanges are the columns that a change sets, with their values.
func (w *Writer) managedChanges(change portChange) map[string]string {
	if change.description != nil {
		return map[string]string{webDescriptions[w.spec.HTMLDialect].column: *change.description}
	}
	columns := portColumnsOf[w.spec.HTMLDialect]
	if change.flow != nil {
		if *change.flow {
			return map[string]string{columns.flow: columns.flowOn}
		}
		return map[string]string{columns.flow: xuiDisableValue}
	}
	autoneg, speed, duplex := xuiEnableValue, "Auto", "Auto"
	if !change.speed.Autonegotiate {
		autoneg, speed, duplex = xuiDisableValue, w.forcedWord(*change.speed), "Half"
		if *change.speed.FullDuplex {
			duplex = "Full"
		}
	}
	if w.spec.HTMLDialect == HTMLDialectXEFastpath {
		return map[string]string{xePhysicalMode: speed}
	}
	return map[string]string{columns.autoneg: autoneg, columns.speed: speed, columns.duplex: duplex}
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
	if change.speed == nil {
		auto := port.SpeedConfig != nil && port.SpeedConfig.Autonegotiate
		if !off && !auto {
			return nil, fmt.Errorf("the gs110emx takes the speed with every change of a port, and the code that keeps port %d as it is, %s, is not known; set the port to auto first: %w",
				port.Port, speedText(port.SpeedConfig), model.ErrUnsupportedCapability)
		}
	}
	if change.flow != nil {
		flow = emxFlowOff
		if *change.flow {
			flow = emxFlowOn
		}
	}
	form := GS110EMXPortAdminForm(port.Port, !off, flow)
	// The py-netgear-plus project sends it, and says that the page's script does.
	form["PORT_DESCRIPTION"] = change.text(port)
	return form, nil
}

// text is the description that the port has after the change.
func (c portChange) text(port model.PortStatus) string {
	if c.description != nil {
		return *c.description
	}
	return textOf(port.Description)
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

// The names of what [gs305epPortRequest] sends beside the port's own settings.
const (
	poePriority  = "PoE priority"
	ingressLimit = "ingress rate limit"
	egressLimit  = "egress rate limit"
)

// gs305epPriority is the PoE priority of port as PoEPortConfig.cgi has it, or "" for a
// port without PoE, which that page does not list.
func (w *Writer) gs305epPriority(ctx context.Context, port int) (string, error) {
	path, err := requirePath(w.model.Key, w.spec.PoEConfigPath, "web PoE config")
	if err != nil {
		return "", err
	}
	html, err := w.session.GetPage(ctx, path)
	if err != nil {
		return "", err
	}
	if _, err := requireCSRF(w.spec, html); err != nil { // which knows the login page
		return "", err
	}
	configs, err := parseGS305EPPoEConfig(html)
	if err != nil {
		return "", err
	}
	at := slices.IndexFunc(configs, func(c gs305epPoEConfig) bool { return c.item.port == port })
	if at < 0 {
		return "", nil
	}
	config := configs[at]
	if err := config.item.needs("portPrio", "portPrioShow", "detecTypeShow"); err != nil {
		return "", err
	}
	code, word := config.item.values["portPrio"], config.item.values["portPrioShow"]
	if config.unread() || code == "" || word == "" {
		return "", errUnexpectedPage("PoEPortConfig.cgi: the switch could not read the settings of PoE port %d itself", port)
	}
	if code == gs305epPriorityLow && strings.EqualFold(word, "low") {
		return "Low", nil
	}
	return fmt.Sprintf("%s (code %s)", word, code), nil
}

// gs305epPriorityLow is what the request sends.
const gs305epPriorityLow = "0"

func addGS305EPLimits(page *portPage, html string) error {
	item, err := gs305epDashboardPort(html, page.port.Port)
	page.others[ingressLimit] = item.values["ingressRate"]
	page.others[egressLimit] = item.values["egressRate"]
	return err
}

// gs305epDashboardPort is a port that dashboard.cgi is known to have.
func gs305epDashboardPort(html string, port int) (gs305epItem, error) {
	items, err := gs305epItems("dashboard.cgi", html, gs305epDashboardItem)
	if err != nil {
		return gs305epItem{}, err
	}
	return items[slices.IndexFunc(items, func(i gs305epItem) bool { return i.port == port })], nil
}

// mentionsPriority reports whether a tag of the page has the name, class or id of a
// priority. The text does not count, since it can be what somebody called a port.
func mentionsPriority(html string) bool {
	return slices.ContainsFunc(htmlTags(html), func(tag htmlTag) bool {
		return strings.Contains(strings.ToLower(tag.attrs["name"]+" "+tag.attrs["class"]+" "+tag.attrs["id"]), "prio")
	})
}

// gs305epPortRequest is the request that the ntgrrc and py-netgear-plus projects both
// send to a GS305EP. They send the priority 0 always, and do not say of what. The PoE
// page has a priority for each port, where 0 is low, so any other is refused.
func gs305epPortRequest(html, hash string, page portPage, change portChange) (map[string]string, error) {
	port := page.port
	if p := page.others[poePriority]; p != "" && p != "Low" {
		return nil, fmt.Errorf("the PoE priority of port %d is %s, and the request sends the priority 0, which may set it to low. "+
			"Nothing was changed; set the priority to low first if that is good: %w", port.Port, p, model.ErrConfig)
	}
	if mentionsPriority(html) {
		return nil, errUnexpectedPage("dashboard.cgi has a priority, which no known page of it does, and the request would set that to 0; nothing was changed")
	}
	item, err := gs305epDashboardPort(html, port.Port)
	if err != nil {
		return nil, err
	}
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
		"DESCRIPTION":                    change.text(port),
		"IngressRate":                    item.values["ingressRate"],
		"EgressRate":                     item.values["egressRate"],
		"priority":                       gs305epPriorityLow,
		"hash":                           hash,
	}, nil
}

var plusRefreshRE = regexp.MustCompile(`(?i)http-equiv=["']?refresh["']?\s+content\s*=\s*["']?\s*(\d+)`)

// The py-netgear-plus project has a page that says 4 s as its example, and waits 4 s if
// a page names no time.
const (
	plusWait    = 4 * time.Second
	maxPlusWait = 30 * time.Second
)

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
	if strings.Contains(reply, "Please wait...") {
		wait := plusWait
		if m := plusRefreshRE.FindStringSubmatch(reply); m != nil {
			seconds, err := strconv.Atoi(m[1])
			if err != nil {
				return errUnknownReply(what)
			}
			wait = min(time.Duration(seconds)*time.Second, maxPlusWait)
		}
		if err := w.sleep(ctx, wait); err != nil {
			return errUnverified(what, err)
		}
	}
	return nil
}
