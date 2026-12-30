package webui

import (
	"context"
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/mithro/go-netgear-switch-library/internal/poe"
	"github.com/mithro/go-netgear-switch-library/model"
)

// The columns of poeInterfaceConfiguration.html that ParseXEPoE reads. The page
// has the same numbers on all three models that serve it.
const (
	xePoePort      = "1_2_1"
	xePoeAdmin     = "1_2_2"
	xePoeMax       = "1_2_4"
	xePoePriority  = "1_2_5"
	xePoeMode      = "1_2_6"
	xePoeLimitType = "1_2_7"
	xePoeLimit     = "1_2_8"
	xePoeDetection = "1_2_9"
	xePoeClass     = "1_2_12"
	xePoeOutput    = "1_2_15"
	xePoeStatus    = "1_2_17"
)

// xePoEPage is what differs between models on that page.
type xePoEPage struct {
	// headings are the column headings of the capture. A page with others may
	// number its columns differently, so it is refused.
	headings map[string]string
	// labels is what the page shows for a value it carries, by column and value.
	// The browser takes it from a script, _xe_poeInterfaceConfiguration.js, which
	// this library does not fetch. The M4300 has it in the page itself.
	labels map[[2]string]string
	// offers are the values that the page lets a user choose, by column.
	offers map[string][]string
}

// xePoEOffers are the choices of the three captured pages, which differ only in
// the priorities.
func xePoEOffers(priorities ...string) map[string][]string {
	return map[string][]string{
		xePoePriority:  priorities,
		xePoeMode:      {"Disable", "Legacy", "Pre-802.3at", "802.3at"},
		xePoeLimitType: {"None", "Dot3AF", "User"},
		xePoeDetection: {"Legacy Only", "802.3af 4point Only", "802.3af 4point and Legacy"},
	}
}

func xePoEHeadings(admin, mode, output, unit string) map[string]string {
	return map[string]string{
		xePoePort: "Port", xePoeAdmin: admin, xePoeMax: "Max Power " + unit, xePoePriority: "Port Priority",
		xePoeMode: mode, xePoeLimitType: "Power Limit Type", xePoeLimit: "Power Limit " + unit,
		xePoeDetection: "Detection Type", xePoeClass: "Class", xePoeOutput: output + " " + unit, xePoeStatus: "Status",
	}
}

var (
	gsm7252psPoEPage = &xePoEPage{
		headings: xePoEHeadings("Admin Mode", "High Power Mode", "Ouput Power", "(mW)"), //nolint:misspell // the page spells it so
		labels:   map[[2]string]string{{xePoeLimitType, "Dot3AF"}: "Class"},
		offers:   xePoEOffers("Low", "High", "Critical"),
	}
	gsm7228psPoEPage = &xePoEPage{
		headings: xePoEHeadings("Port Power", "Power Mode", "Output Power", "(mW)"),
		labels:   map[[2]string]string{{xePoeLimitType, "Dot3AF"}: "Class", {xePoeMode, "Disable"}: "802.3af"},
		offers:   xePoEOffers("Low", "Medium", "High", "Critical"),
	}
	m430016xPoEPage = &xePoEPage{
		headings: xePoEHeadings("Port Power", "Power Mode", "Output Power", "(W)"),
		offers:   xePoEOffers("Low", "Medium", "High", "Critical")}
)

// xePoEPages has the page of each model that serves it, by [HTTPModelSpec]
// ModelKey.
var xePoEPages = map[string]*xePoEPage{
	"gsm7252ps": gsm7252psPoEPage, "gsm7228ps": gsm7228psPoEPage, "m4300-16x": m430016xPoEPage,
}

// The columns that a write needs, and those that only GetPoE reads.
var (
	xePoEStateColumns = []string{xePoePort, xePoeAdmin, xePoeStatus}
	xePoEOtherColumns = []string{xePoeOutput, xePoeMax, xePoePriority, xePoeMode, xePoeLimitType, xePoeLimit, xePoeDetection, xePoeClass}
)

var (
	xeHeadingRE = regexp.MustCompile(`(?s)<TD class="def_TH[^"]*" id=(\d+_\d+_\d+)>(.*?)</T[DH]>`)
	xeLabelRE   = regexp.MustCompile(`xeData\["xew_(\d+_\d+_\d+)_([^"]+)"\]\s*=\s*"([^"]*)"`)
)

// xeHeadings returns the column headings of a page, on one line each.
func xeHeadings(html string) map[string]string {
	out := map[string]string{}
	for _, m := range xeHeadingRE.FindAllStringSubmatch(html, -1) {
		out[m[1]] = strings.Join(strings.Fields(unescapeHTML(tagRE.ReplaceAllString(m[2], " "))), " ")
	}
	return out
}

// ParseXEPoE parses the PoE page (poeInterfaceConfiguration.html) of the model
// that spec.ModelKey names: gsm7252ps, gsm7228ps or m4300-16x. Powers are in
// milliwatts, although the m4300-16x shows watts: the unit is taken from the
// column heading. A state that is not known becomes [model.PoEDetectUnknown].
//
// A page whose headings are not the ones of the model's capture, or a port
// without one of the values, is an error. A value that is there and empty is nil,
// and so is a power that is not a number on a port with PoE off.
func ParseXEPoE(spec *HTTPModelSpec, html string) ([]model.PoEStatus, error) {
	rows, err := xePoERows(spec, html)
	if err != nil {
		return nil, err
	}
	return poe.Statuses(rows)
}

func xePoERows(spec *HTTPModelSpec, html string) ([]poe.Row, error) {
	page, ok := xePoEPages[spec.ModelKey]
	if !ok {
		return nil, fmt.Errorf("model %q has no known PoE page: %w", spec.ModelKey, model.ErrUnsupportedCapability)
	}
	headings := xeHeadings(html)
	if err := page.checkHeadings(headings, xePoEStateColumns); err != nil {
		return nil, err
	}
	labels := page.allLabels(html)
	var out []poe.Row
	for _, cells := range ParseXERows(html) {
		if port, ok := xePortFromIface(cells[xePoePort]); ok {
			r := xePoERow{port: port, cells: cells, headings: headings, labels: labels}
			out = append(out, poe.Row{Port: port, State: r.state, Others: func(s *model.PoEStatus) error {
				if err := page.checkHeadings(headings, xePoEOtherColumns); err != nil {
					return err
				}
				return r.addOthers(s)
			}})
		}
	}
	if len(out) == 0 {
		return nil, errUnexpectedPage("poeInterfaceConfiguration.html: no PoE port row (v_%s)", xePoePort)
	}
	return out, nil
}

// allLabels adds the labels that the page itself has.
func (page *xePoEPage) allLabels(html string) map[[2]string]string {
	labels := maps.Clone(page.labels)
	if labels == nil {
		labels = map[[2]string]string{}
	}
	for _, m := range xeLabelRE.FindAllStringSubmatch(html, -1) {
		labels[[2]string{m[1], m[2]}] = m[3]
	}
	return labels
}

func (page *xePoEPage) checkHeadings(headings map[string]string, columns []string) error {
	for _, column := range columns {
		if want := page.headings[column]; headings[column] != want {
			return errUnexpectedPage("poeInterfaceConfiguration.html: column %s is headed %q, want %q", column, headings[column], want)
		}
	}
	return nil
}

// xePoERow is one port of the page.
type xePoERow struct {
	port     int
	cells    map[string]string // by column
	headings map[string]string // by column
	labels   map[[2]string]string
}

func (r *xePoERow) state() (model.PoEStatus, error) {
	if err := r.needs(xePoEStateColumns); err != nil {
		return model.PoEStatus{}, err
	}
	// The page's two values. Another one read as off made turning PoE off
	// look verified.
	admin := strings.ToLower(r.cells[xePoeAdmin])
	if admin != "enable" && admin != "disable" {
		return model.PoEStatus{}, errUnexpectedPage("poeInterfaceConfiguration.html: PoE port %d admin mode is %q, want Enable or Disable", r.port, r.cells[xePoeAdmin])
	}
	return model.PoEStatus{Port: r.port, AdminEnabled: admin == "enable", Detect: poeDetect(r.cells[xePoeStatus])}, nil
}

func (r *xePoERow) addOthers(s *model.PoEStatus) error {
	if err := r.needs(xePoEOtherColumns); err != nil {
		return err
	}
	s.PowerMode = poe.PowerMode(r.shown(xePoeMode))
	s.Priority = poe.Priority(r.cells[xePoePriority])
	s.LimitType = poe.LimitType(r.shown(xePoeLimitType))
	s.DetectionType = poe.DetectionType(r.cells[xePoeDetection])
	s.PdClass = poe.Class(r.cells[xePoeClass])
	var err error
	if s.PowerMw, err = r.power(xePoeOutput, s.AdminEnabled); err != nil {
		return err
	}
	if s.PowerLimitMw, err = r.power(xePoeLimit, s.AdminEnabled); err != nil {
		return err
	}
	s.MaxPowerMw, err = r.power(xePoeMax, s.AdminEnabled)
	return err
}

func (r *xePoERow) needs(columns []string) error {
	for _, column := range columns {
		if _, ok := r.cells[column]; !ok {
			return errUnexpectedPage("poeInterfaceConfiguration.html: PoE port %d has no %q (v_%s)", r.port, r.headings[column], column)
		}
	}
	return nil
}

// shown is the word that the page shows, not the one it carries, for the two
// columns where they differ in meaning. A GSM7252PS carries and shows "Disable" as
// its mode, an S3300 shows 802.3af for the same word.
func (r *xePoERow) shown(column string) string {
	if label, ok := r.labels[[2]string{column, r.cells[column]}]; ok {
		return label
	}
	return r.cells[column]
}

func (r *xePoERow) power(column string, on bool) (*int, error) {
	heading := r.headings[column]
	unit := strings.TrimSuffix(heading[strings.LastIndex(heading, "(")+1:], ")")
	mw, err := poe.PortPower(on, r.cells[column], unit)
	if err != nil {
		return nil, errUnexpectedPage("poeInterfaceConfiguration.html: PoE port %d, %q: %v", r.port, heading, err)
	}
	return mw, nil
}

// poeDetect finds a known state in the text of a status cell.
func poeDetect(status string) model.PoEDetect {
	for text, detect := range detectText { // no two of them occur in one status
		if strings.Contains(strings.ToLower(status), text) {
			return detect
		}
	}
	return model.PoEDetectUnknown
}

// The codes of the gs728tpp. Its page lists the names of the first two maps.
var (
	goaheadPoEPriority = map[string]model.PoEPriority{
		"1": model.PoEPriorityHigh, "2": model.PoEPriorityMedium, "3": model.PoEPriorityLow,
	}
	goaheadPoEClass = map[string]model.PoEClass{
		"1": model.PoEClass0, "2": model.PoEClass1, "3": model.PoEClass2, "4": model.PoEClass3, "5": model.PoEClass4,
	}
	// goaheadPoeDetect has no code 5 (Test), which no [model.PoEDetect] matches.
	goaheadPoeDetect = map[string]model.PoEDetect{
		"1": model.PoEDetectDisabled,
		"2": model.PoEDetectSearching,
		"3": model.PoEDetectDelivering,
		"4": model.PoEDetectFault,
		"6": model.PoEDetectFault, // OtherFault
	}
)

// ParseGoAheadPoE parses the gs728tpp PoE data (PoEPSEInterfaceList). PowerMw is
// the power being drawn. The page names no unit for the power limit. That it is
// milliwatts is inferred: the page accepts 0 to 30000, for ports of 30 W.
//
// A port without one of the values is an error. A value that is there and empty
// is nil, and so is a power that is not a number on a port with PoE off.
func ParseGoAheadPoE(body string) ([]model.PoEStatus, error) {
	rows, err := goaheadPoERows(body)
	if err != nil {
		return nil, err
	}
	return poe.Statuses(rows)
}

func goaheadPoERows(body string) ([]poe.Row, error) {
	sec, err := goaheadSection(body, "PoEPSEInterfaceList")
	if err != nil {
		return nil, err
	}
	var out []poe.Row
	for _, iface := range sec.findAll("Interface") {
		if port, ok := goaheadPortNum(gtext(iface, "interfaceName")); ok {
			out = append(out, poe.Row{
				Port:   port,
				State:  func() (model.PoEStatus, error) { return goaheadPoEState(iface, port) },
				Others: func(s *model.PoEStatus) error { return addGoaheadPoEOthers(iface, s) },
			})
		}
	}
	if len(out) == 0 {
		return nil, errUnexpectedPage("PoEPSEInterfaceList: no PoE port row could be parsed")
	}
	return out, nil
}

func goaheadPoEState(iface *xmlNode, port int) (model.PoEStatus, error) {
	s := model.PoEStatus{Port: port, Detect: model.PoEDetectUnknown}
	where := fmt.Sprintf("PoE port %d", port)
	if err := goaheadNeeds(iface, where, "detectionStatus"); err != nil {
		return s, err
	}
	if detect, ok := goaheadPoeDetect[gtext(iface, "detectionStatus")]; ok {
		s.Detect = detect
	}
	var err error
	s.AdminEnabled, err = goaheadOnOff(iface, "adminEnable", where)
	return s, err
}

func addGoaheadPoEOthers(iface *xmlNode, s *model.PoEStatus) error {
	where := fmt.Sprintf("PoE port %d", s.Port)
	if err := goaheadNeeds(iface, where, "powerPriority", "powerClassification"); err != nil {
		return err
	}
	var err error
	if s.PowerMw, err = goaheadPower(iface, "outputPower", where, s.AdminEnabled); err != nil {
		return err
	}
	if s.PowerLimitMw, err = goaheadPower(iface, "powerLimit", where, s.AdminEnabled); err != nil {
		return err
	}
	if s.Priority, err = goaheadCode(iface, "powerPriority", where, goaheadPoEPriority); err != nil {
		return err
	}
	s.PdClass, err = goaheadCode(iface, "powerClassification", where, goaheadPoEClass)
	return err
}

func goaheadNeeds(e *xmlNode, where string, tags ...string) error {
	for _, tag := range tags {
		if len(e.findAll(tag)) == 0 {
			return errUnexpectedPage("%s has no %s", where, tag)
		}
	}
	return nil
}

func goaheadPower(e *xmlNode, tag, where string, on bool) (*int, error) {
	if err := goaheadNeeds(e, where, tag); err != nil {
		return nil, err
	}
	mw, err := poe.PortPower(on, gtext(e, tag), "mW")
	if err != nil {
		return nil, errUnexpectedPage("%s, %s: %v", where, tag, err)
	}
	return mw, nil
}

// goaheadCode returns what the code in field means, or nil if field is empty.
func goaheadCode[T any](e *xmlNode, field, where string, codes map[string]T) (*T, error) {
	code := gtext(e, field)
	if code == "" {
		return nil, nil
	}
	v, ok := codes[code]
	if !ok {
		return nil, errUnexpectedPage("%s: %s is %q, a code the page does not list", where, field, code)
	}
	return &v, nil
}

// poeRowOf finds port among rows. A port that is not there is an error: reported
// as "off", it made SetPoE(off) succeed on no port at all.
func poeRowOf(rows []poe.Row, port int) (poe.Row, error) {
	ports := make([]int, 0, len(rows))
	for _, row := range rows {
		if row.Port == port {
			return row, nil
		}
		ports = append(ports, row.Port)
	}
	return poe.Row{}, errNoPort("PoE", port, ports)
}

// poeRows finds the ports on the PoE page of the model that spec describes.
func poeRows(spec *HTTPModelSpec, html string) ([]poe.Row, error) {
	switch {
	case isGoAheadDialect(spec):
		return goaheadPoERows(html)
	case xePoEPages[spec.ModelKey] != nil:
		return xePoERows(spec, html)
	}
	return nil, fmt.Errorf("model %q has no known PoE page: %w", spec.ModelKey, model.ErrUnsupportedCapability)
}

// GetPoE reads the PoE state of every PoE port, with powers in milliwatts, and
// its configuration. Supported by gs305ep, gsm7228ps, gsm7252ps, m4300-16x and
// gs728tpp. The gs728tpp has no mode, limit type, detection type or maximum power,
// and the gs305ep no maximum power.
//
// The gs305ep needs two pages, so a change in between can show in one of them
// only. Both are known only from another project's captures of a real switch with
// unknown firmware.
//
// An answer that does not list each PoE port once is an error wrapping
// [model.ErrHTTPUnexpectedPage].
func (r *Reader) GetPoE(ctx context.Context) ([]model.PoEStatus, error) {
	path, err := requirePath(r.model.Key, r.spec.PoEStatusPath, "PoE status")
	if err != nil {
		return nil, err
	}
	html, err := r.session.GetPage(ctx, path)
	if err != nil {
		return nil, err
	}
	statuses, err := r.poeStatuses(ctx, html)
	if err != nil {
		return nil, err
	}
	if err := poe.CheckEveryPort(r.model, statuses); err != nil {
		return nil, errUnexpectedPage("%v", err)
	}
	return statuses, nil
}

func (r *Reader) poeStatuses(ctx context.Context, html string) ([]model.PoEStatus, error) {
	if r.spec.HTMLDialect == HTMLDialectStandard {
		return r.getGS305EPPoE(ctx, html)
	}
	rows, err := poeRows(r.spec, html)
	if err != nil {
		return nil, err
	}
	return poe.Statuses(rows)
}

// poeBudgetNeeds says what to capture on the models with PoE whose budget page
// nobody has read.
var poeBudgetNeeds = map[string]string{
	"m4300-16x": "its PoE configuration page (poeConfiguration.html on the GSM7252PS and S3300; not confirmed here)",
	"gs728tpp":  "the page beside PoE Port Configuration, and the wcd query it makes (name not known)",
	"gs305ep":   "any page or answer with the budget in it; the captured PoE pages have none",
}

// PoEBudgetRefusal returns why the web interface of model m cannot give the PoE
// power budget, or "" if it can. unverified is true when the only obstacle is
// that the page was never captured.
func PoEBudgetRefusal(m *model.SwitchModel) (reason string, unverified bool) {
	if m.PoEPortCount == 0 {
		return poe.NoPoE(m), false
	}
	spec, err := HTTPSpec(m)
	if err != nil {
		return err.Error(), false
	}
	if spec.PoEBudgetPath == "" {
		return poe.MissingCapture(m, poeBudgetNeeds[m.Key]), true
	}
	return "", false
}

// GetPoEBudget reads the PoE power budget of each unit. A model for which
// [PoEBudgetRefusal] gives a reason returns an error wrapping
// [model.ErrUnsupportedCapability], without a request.
func (r *Reader) GetPoEBudget(ctx context.Context) ([]model.PoEBudget, error) {
	if reason, _ := PoEBudgetRefusal(r.model); reason != "" {
		return nil, fmt.Errorf("%s: %w", reason, model.ErrUnsupportedCapability)
	}
	html, err := r.session.GetPage(ctx, r.spec.PoEBudgetPath)
	if err != nil {
		return nil, err
	}
	if isXEFastpathDialect(r.spec) {
		return ParseXEPoEBudget(html)
	}
	return ParseS3300PoEBudget(html)
}

var (
	xeFormFieldRE = regexp.MustCompile(`<TD class=\w+ id=(\d+_\d+_\d+)>([^<]+)</TD>\s*<TD class=\w+ id=(\d+_\d+_\d+)><INPUT [^>]*VALUE="([^"]*)"`)
	xeUnitRE      = regexp.MustCompile(`xeData\.arghelp_(\d+_\d+_\d+) = "([^"]*)"`)
	xeUnitListRE  = regexp.MustCompile(`allWebEnums\.e_v_1_1_1_values = \[([^\]]*)\]`)
	brRE          = regexp.MustCompile(`(?i)<br\s*/?>`)
)

// ParseXEPoEBudget parses the page poeConfiguration.html of a gsm7252ps: a form
// with one field a line. The unit of a field is in the page's script, and differs
// from field to field.
func ParseXEPoEBudget(html string) ([]model.PoEBudget, error) {
	units := map[string]string{}
	for _, m := range xeUnitRE.FindAllStringSubmatch(html, -1) {
		if !strings.Contains(m[2], "%") { // "(1% to 99%)" is a range
			units[m[1]] = m[2]
		}
	}
	fields := map[string]string{}
	for _, m := range xeFormFieldRE.FindAllStringSubmatch(html, -1) {
		if m[1] != m[3] {
			continue
		}
		name := strings.TrimSuffix(strings.TrimSpace(unescapeHTML(m[2])), ":")
		if _, twice := fields[name]; twice {
			return nil, errUnexpectedPage("poeConfiguration.html: %q occurs twice", name)
		}
		fields[name] = withUnit(unescapeHTML(m[4]), units[m[1]])
	}
	return poeBudgets(html, []map[string]string{fields})
}

// ParseS3300PoEBudget parses the page poeConfiguration.html of a gsm7228ps: a
// table with a row for each unit. The unit of a column is below its heading.
func ParseS3300PoEBudget(html string) ([]model.PoEBudget, error) {
	type heading struct{ name, unit string }
	headings := map[string]heading{}
	for _, m := range xeHeadingRE.FindAllStringSubmatch(html, -1) {
		parts := brRE.Split(m[2], 2)
		h := heading{name: strings.TrimSpace(unescapeHTML(parts[0]))}
		if len(parts) == 2 && !strings.Contains(parts[1], "%") {
			h.unit = strings.TrimSpace(parts[1])
		}
		headings[m[1]] = h
	}
	var rows []map[string]string
	for _, row := range ParseXERows(html) {
		fields := map[string]string{}
		for column, value := range row {
			if h, ok := headings[column]; ok {
				fields[h.name] = withUnit(value, h.unit)
			}
		}
		rows = append(rows, fields)
	}
	return poeBudgets(html, rows)
}

// withUnit puts a unit behind a value, but not behind an empty one.
func withUnit(value, unit string) string {
	if value = strings.TrimSpace(value); value == "" {
		return ""
	}
	return strings.TrimSpace(value + " " + unit)
}

// poeBudgets makes the budget of each unit. Both pages have a list of the units
// to choose from. If it offers one that is not shown, the answer is incomplete.
func poeBudgets(html string, units []map[string]string) ([]model.PoEBudget, error) {
	var out []model.PoEBudget
	var shown []string
	for _, fields := range units {
		b, err := poe.Budget(fields["Unit"], fields, poe.BudgetLabels{
			Status: "Power Status", Consumed: "Consumed Power", Threshold: "System Usage Threshold",
		})
		if err != nil {
			return nil, errUnexpectedPage("poeConfiguration.html: %v", err)
		}
		out = append(out, b)
		shown = append(shown, strconv.Itoa(b.Group))
	}
	m := xeUnitListRE.FindStringSubmatch(html)
	if m == nil {
		return nil, errUnexpectedPage("poeConfiguration.html: no list of units")
	}
	var offered []string
	for _, unit := range strings.Split(m[1], ",") {
		offered = append(offered, strings.Trim(strings.TrimSpace(unit), `"`))
	}
	slices.Sort(offered)
	slices.Sort(shown)
	if !slices.Equal(offered, shown) {
		return nil, errUnexpectedPage("poeConfiguration.html: shows the units %v of %v", shown, offered)
	}
	return out, nil
}
