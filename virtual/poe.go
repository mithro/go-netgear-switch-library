package virtual

import (
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/mithro/go-netgear-switch-library/internal/poe"
	"github.com/mithro/go-netgear-switch-library/snmp"
)

// PoeConfigSim is the configuration of one PoE port, in the words that the web
// page of the switch carries. An empty text is a value the switch does not
// report. The web pages change all but the class and what the port can deliver, on
// the gs728tpp only the priority, and SNMP all but the power mode too. The command line of the
// gsm7252ps and m4300-16x changes the same as their web pages.
type PoeConfigSim struct {
	// HighPower says whether the port supports high power.
	HighPower bool
	// MaxPowerMw is the most that the port can deliver, in milliwatts.
	MaxPowerMw int
	// Priority is "Low", "Medium", "High" or "Critical". Over SNMP the gs728tpp
	// has only a guessed number for "Medium" and "High".
	Priority string
	// PowerMode is the power-up mode, such as "802.3at" or "Disable".
	PowerMode string
	// LimitType is "User", or "Dot3AF" for a limit that follows the class, which
	// is "Class" on the gs305ep.
	LimitType string
	// LimitMw is the configured power limit, in milliwatts.
	LimitMw int
	// DetectionType is how the port detects a device, such as "802.3af 4point
	// Only", or "IEEE 802" on the gs305ep.
	DetectionType string
	// Class is the class, 0 to 4, of the device on the port. A switch shows it
	// only while it powers the device.
	Class int
}

// PoeBudgetSim is the PoE power budget of the switch. The fake has one PSE group,
// as every switch that was read. ConsumedMw is a value of its own: it does not
// follow the ports, whose captures are from other moments.
type PoeBudgetSim struct {
	// NominalMw is the power the switch can supply, in milliwatts.
	NominalMw int
	// ConsumedMw is the power it is supplying, in milliwatts.
	ConsumedMw int
	// OperStatus is pethMainPseOperStatus: 1 on, 2 off, 3 faulty.
	OperStatus int
	// ThresholdPercent is the usage above which the switch raises an alarm.
	ThresholdPercent int
}

// deliveredMw is the power that the switch reports for the port: none unless
// it is delivering, whatever the device would draw.
func (p *PoeSim) deliveredMw() int {
	if !p.Admin || p.Detect != 3 {
		return 0
	}
	return p.PowerMw
}

// poeClassText is the class as the command line and the managed web pages show
// it. They know the class only of a device that they power.
func (s *State) poeClassText(port int, prefix string) string {
	if s.Poe[port].Detect != 3 {
		return "Unknown"
	}
	return prefix + strconv.Itoa(s.PoeConfig[port].Class)
}

// sameConfig gives ports 1 to n the same configuration, except for the class of
// the devices in classes. The class of the others is 0.
func sameConfig(n int, config PoeConfigSim, classes map[int]int) map[int]PoeConfigSim {
	out := make(map[int]PoeConfigSim, n)
	for port := 1; port <= n; port++ {
		config.Class = classes[port]
		out[port] = config
	}
	return out
}

// fastpathPoEPriorityCode and goAheadPoEPriorityCode are the numbers that stand
// for a priority: over SNMP on the switches with FASTPATH, and on the GS728TPP
// both over SNMP and on the web. Only Low was seen on the first; the others are from
// Netgear's MIB.
var (
	fastpathPoEPriorityCode = map[string]int{"Critical": 1, "High": 2, "Medium": 3, "Low": 4}
	goAheadPoEPriorityCode  = map[string]int{"High": 1, "Medium": 2, "Low": 3}
)

// goAheadPoEPriority is the code in the web page, empty for no priority.
func goAheadPoEPriority(priority string) string {
	if code, ok := goAheadPoEPriorityCode[priority]; ok {
		return strconv.Itoa(code)
	}
	return ""
}

// xePoEChoices are what poeInterfaceConfiguration.html accepts, by column. The
// gsm7252ps has no Medium, over SNMP too, which is an assumption there.
var xePoEChoices = []struct {
	column, label string
	choices       []string
	word          func(*PoeConfigSim) *string
}{
	{"v_1_2_5", "Port Priority", []string{"Low", "Medium", "High", "Critical"}, func(c *PoeConfigSim) *string { return &c.Priority }},
	{"v_1_2_6", "Power Mode", []string{"Disable", "Legacy", "Pre-802.3at", "802.3at"}, func(c *PoeConfigSim) *string { return &c.PowerMode }},
	{"v_1_2_7", "Power Limit Type", []string{"None", "Dot3AF", "User"}, func(c *PoeConfigSim) *string { return &c.LimitType }},
	{"v_1_2_9", "Detection Type", []string{"Legacy Only", "802.3af 4point Only", "802.3af 4point and Legacy"}, func(c *PoeConfigSim) *string { return &c.DetectionType }},
}

func (s *State) offersPoEPriority(priority string) bool {
	return s.ModelKey != "gsm7252ps" || priority != "Medium"
}

// setXEPoEConfig stores the configuration that a row of
// poeInterfaceConfiguration.html carries, or returns the refusal and stores
// nothing. A column that is not sent stays as it is.
func (s *State) setXEPoEConfig(port int, cell func(column string) (string, bool)) string {
	c, ok := s.PoeConfig[port]
	if !ok {
		return ""
	}
	refusal := func(label, value string) string {
		return fmt.Sprintf("Error! Failed to Set '%s' with '%s'", label, value)
	}
	for _, setting := range xePoEChoices {
		value, sent := cell(setting.column)
		if !sent {
			continue
		}
		if !slices.Contains(setting.choices, value) || setting.column == "v_1_2_5" && !s.offersPoEPriority(value) {
			return refusal(setting.label, value)
		}
		*setting.word(&c) = value
	}
	if value, sent := cell("v_1_2_8"); sent {
		unit := "mW"
		if s.ModelKey == "m4300-16x" {
			unit = "W"
		}
		limit, err := poe.Milliwatts(value, unit)
		if err != nil || limit == nil || *limit < 3000 || *limit > c.MaxPowerMw {
			return refusal("Power Limit", value)
		}
		c.LimitMw = *limit
	}
	s.PoeConfig[port] = c
	return ""
}

// setPoEPriorityCode stores the priority that a number stands for over SNMP, or on
// the page of the gs728tpp, and reports whether the switch has it.
func (s *State) setPoEPriorityCode(port, code int) bool {
	codes := fastpathPoEPriorityCode
	if s.ModelKey == "gs728tpp" {
		codes = goAheadPoEPriorityCode
	}
	c, ok := s.PoeConfig[port]
	for priority, number := range codes {
		if ok && number == code && s.offersPoEPriority(priority) {
			c.Priority = priority
			s.PoeConfig[port] = c
			return true
		}
	}
	return false
}

// The codes of NETGEAR's PoE table (agentPethPsePortTable), by the words of the web page.
//
// ASSUMED, from the text of the MIB alone: everything about these columns. Only the power
// that a port delivers was read on a switch. So nobody knows whether they are there, what
// they give, whether a port takes a limit while its type is another than user, as here, and
// which error a switch gives for a value that it does not take.
var (
	snmpPoELimitType = map[string]int{"Dot3AF": 1, "User": 2, "None": 3}
	snmpPoEDetection = map[string]int{"Legacy Only": 1, "802.3af 4point Only": 2, "802.3af 4point and Legacy": 3}
)

// poeTableCell returns the port and the column of a cell of that table that can be written,
// or 0. High power can be too, says the MIB, but not here, as the library leaves it alone.
func (s *State) poeTableCell(oid string) (port int, column string) {
	v := resolveVendorOids(s.mustModel())
	if v == nil || s.NoPoETable {
		return 0, ""
	}
	for _, column := range []string{v.PoELimit, v.PoELimitType, v.PoEDetection} {
		if port, ok := columnTail(column+".1", oid); ok {
			if _, configured := s.PoeConfig[port]; configured {
				return port, column
			}
		}
	}
	return 0, ""
}

// applyPoETableWrite carries out a SET to the table, and reports whether oid was in it.
func (s *State) applyPoETableWrite(oid string, value any) bool {
	port, column := s.poeTableCell(oid)
	if port == 0 {
		return false
	}
	c, number := s.PoeConfig[port], mustInt(oid, value)
	word := func(codes map[string]int) string {
		for word, code := range codes {
			if code == number {
				return word
			}
		}
		panic(fmt.Errorf("virtual: PoE port %d does not take %d for %s: %w", port, number, column, errInconsistentValue))
	}
	switch v := resolveVendorOids(s.mustModel()); column {
	case v.PoELimit:
		if number < 3000 || number > c.MaxPowerMw {
			panic(fmt.Errorf("virtual: PoE port %d does not take a limit of %d mW: %w", port, number, errInconsistentValue))
		}
		c.LimitMw = number
	case v.PoELimitType:
		c.LimitType = word(snmpPoELimitType)
	case v.PoEDetection:
		c.DetectionType = word(snmpPoEDetection)
	}
	s.PoeConfig[port] = c
	return true
}

// addPoEOIDs adds the PoE tables of RFC 3621 and NETGEAR's table beside it.
func (s *State) addPoEOIDs(out map[string]OIDEntry, v *snmp.VendorOids) {
	priorityCode := goAheadPoEPriorityCode
	if v != nil {
		priorityCode = fastpathPoEPriorityCode
	}
	for port, p := range s.Poe {
		config, configured := s.PoeConfig[port]
		out[fmt.Sprintf("%s.1.%d", snmp.PethPsePortAdmin, port)] = entry("INTEGER", boolToStatus(p.Admin))
		out[fmt.Sprintf("%s.1.%d", snmp.PethPsePortDetect, port)] = entry("INTEGER", strconv.Itoa(p.Detect))
		if code, ok := priorityCode[config.Priority]; ok {
			out[fmt.Sprintf("%s.1.%d", snmp.PethPsePortPriority, port)] = entry("INTEGER", strconv.Itoa(code))
		}
		// A FASTPATH switch has a class row only for a port that delivers power.
		if configured && (v == nil || p.Detect == 3) {
			out[fmt.Sprintf("%s.1.%d", snmp.PethPsePortClass, port)] = entry("INTEGER", strconv.Itoa(config.Class+1))
		}
		// The power is a vendor column, which gs728tpp does not have.
		if v != nil {
			out[fmt.Sprintf("%s.1.%d", v.PoEPowerMw, port)] = entry("Gauge32", strconv.Itoa(p.deliveredMw()))
		}
		if v != nil && configured && !s.NoPoETable {
			highPower := 1
			if config.PowerMode == "Disable" {
				highPower = 2
			}
			least, most := entry("Gauge32", "3000"), entry("Gauge32", strconv.Itoa(config.MaxPowerMw))
			if s.OldPoETable {
				mode := map[string]int{"Legacy": 1, "Pre-802.3at": 2, "802.3at": 3}[config.PowerMode]
				least, most = entry("INTEGER", strconv.Itoa(mode)), entry("INTEGER", "1")
			}
			for column, cell := range map[string]OIDEntry{
				v.PoELimit:     entry("Gauge32", strconv.Itoa(config.LimitMw)),
				v.PoELimitType: entry("INTEGER", strconv.Itoa(snmpPoELimitType[config.LimitType])),
				v.PoEHighPower: entry("INTEGER", strconv.Itoa(highPower)),
				v.PoEDetection: entry("INTEGER", strconv.Itoa(snmpPoEDetection[config.DetectionType])),
				v.PoELimitMin:  least,
				v.PoELimitMax:  most,
			} {
				out[fmt.Sprintf("%s.1.%d", column, port)] = cell
			}
		}
	}

	rules := s.mustModel().SNMPPoEBudget
	if s.PoeBudget == nil || rules == nil {
		return
	}
	nominal := s.PoeBudget.NominalMw / rules.UnitMw
	if rules.ZeroNominalIsUnknown {
		nominal = 0
	}
	out[snmp.PethMainPsePower+".1"] = entry("Gauge32", strconv.Itoa(nominal))
	out[snmp.PethMainPseOperStatus+".1"] = entry("INTEGER", strconv.Itoa(s.PoeBudget.OperStatus))
	out[snmp.PethMainPseConsumption+".1"] = entry("Gauge32", strconv.Itoa(s.PoeBudget.ConsumedMw/rules.UnitMw))
	firmware := poeFirmware[s.ModelKey]
	if firmware.snmp {
		out[snmp.PethMainPseFirmware+".1"] = entry("OCTETSTR", firmware.version)
	}
	groups := 1
	if rules.ThresholdOnlyGroups {
		groups = 8 // an M4300-16X has room for a stack of 8 in two columns
		for group := 2; group <= groups; group++ {
			out[fmt.Sprintf("%s.%d", snmp.PethMainPseFirmware, group)] = entry("OCTETSTR", "POE Request Timeout")
		}
	}
	for group := 1; group <= groups; group++ {
		out[fmt.Sprintf("%s.%d", snmp.PethMainPseThreshold, group)] = entry("INTEGER", strconv.Itoa(s.PoeBudget.ThresholdPercent))
	}
}

// poeFirmware is the version of the PoE controller in each capture, and whether
// the switch gives it over SNMP. The GS728TPP does not show it at all.
var poeFirmware = map[string]struct {
	version string
	snmp    bool
}{
	"gsm7252ps": {"4.0.0.3", false}, "gsm7228ps": {"1.8.0.5", true}, "m4300-16x": {"4.1.0.12", true},
}

// decimalWatts is a power in watts with the given number of decimals.
func decimalWatts(mw, decimals int) string {
	return strconv.FormatFloat(float64(mw)/1000, 'f', decimals, 64)
}

// thresholdMw is the power at which the alarm is raised.
func (b *PoeBudgetSim) thresholdMw() int { return b.NominalMw * b.ThresholdPercent / 100 }

func (b *PoeBudgetSim) statusText() string {
	return map[int]string{1: "On", 2: "Off", 3: "Faulty"}[b.OperStatus]
}

// renderPoEBudget is "show poe". The GSM7252PS mixes watts and milliwatts, and
// the S3300 has watts with one decimal. The M4300-16X was never captured: its
// powers have no unit, as in its manual, and that they are watts is ASSUMED.
func (f *CliFace) renderPoEBudget() string {
	b := f.state.PoeBudget
	nominal, threshold, consumed := fmt.Sprintf("%d W", b.NominalMw/1000), fmt.Sprintf("%d mW", b.thresholdMw()), fmt.Sprintf("%d mW", b.ConsumedMw)
	if f.state.ModelKey == "gsm7228ps" {
		nominal, threshold, consumed = decimalWatts(b.NominalMw, 1)+" Watts", decimalWatts(b.thresholdMw(), 1)+" Watts", decimalWatts(b.ConsumedMw, 1)+" Watts"
	}
	if f.isM4300() {
		nominal, threshold, consumed = decimalWatts(b.NominalMw, 0), decimalWatts(b.thresholdMw(), 0), decimalWatts(b.ConsumedMw, 0)
	}
	return cliDottedTo(45, "Unit", "1") + "\n\n" + strings.Join([]string{
		cliDotted("Firmware Version", poeFirmware[f.state.ModelKey].version),
		cliDotted("PSE Main Operational Status", strings.ToUpper(b.statusText())),
		cliDotted("Total Power (Main AC)", nominal),
		cliDotted("Power Source", "Main AC"),
		cliDotted("Threshold Power", threshold),
		cliDotted("Total Power Consumed", consumed),
		cliDotted("Usage Threshold", strconv.Itoa(b.ThresholdPercent)),
		cliDotted("Power Management Mode", "Dynamic"),
		cliDotted("Traps", "Enable"),
	}, "\n")
}

// cliPoEWords are the words of the command line for those of the web page, by column of
// "show poe port configuration all". The commands take them with "-" for a space.
//
// FROM THE MANUALS: the commands. ASSUMED: that the table shows the same words. The
// manuals' samples have only Low, User Defined, Disable and Auto. No command for Medium
// is known, which the web page of the M4300-16X can set.
var cliPoEWords = []struct {
	command string
	words   map[string]string // by the word of the web page
	field   func(*PoeConfigSim) *string
}{
	{"poe priority ", map[string]string{"Low": "Low", "High": "High", "Critical": "Crit"}, func(c *PoeConfigSim) *string { return &c.Priority }},
	{"poe power limit ", map[string]string{"User": "User Defined", "Dot3AF": "Class Based", "None": "None"}, func(c *PoeConfigSim) *string { return &c.LimitType }},
	{"poe high-power ", map[string]string{"Disable": "Disable", "Legacy": "Legacy", "Pre-802.3at": "Pre-dot3at", "802.3at": "Dot3at"}, func(c *PoeConfigSim) *string { return &c.PowerMode }},
	{"poe detection ", map[string]string{"Legacy Only": "Pre-ieee", "802.3af 4point Only": "IEEE", "802.3af 4point and Legacy": "Auto"}, func(c *PoeConfigSim) *string { return &c.DetectionType }},
}

// poeConfigCommand is a command in the configuration of a port that changes its PoE
// configuration. It returns what the switch prints: nothing if it took the command.
func (f *CliFace) poeConfigCommand(command string, port int) string {
	config, ok := f.state.PoeConfig[port]
	if !ok || f.spec.PoeConfigCmd == "" {
		return cliInvalid
	}
	if command == "no poe high-power" {
		config.PowerMode = "Disable"
		f.state.PoeConfig[port] = config
		return cliAccepted
	}
	for _, setting := range cliPoEWords {
		value, found := strings.CutPrefix(command, setting.command)
		if !found {
			continue
		}
		if setting.command == "poe power limit " {
			var limit string
			if value, limit, _ = strings.Cut(value, " "); limit != "" || value == "user-defined" && f.isM4300() {
				mw, err := strconv.Atoi(limit)
				if err != nil || value != "user-defined" || mw < 3000 || mw > config.MaxPowerMw { // ASSUMED: that the port's own maximum counts
					return cliInvalid
				}
				config.LimitMw = mw
			}
		}
		for word, shown := range setting.words {
			// "poe high-power disable" is no command: it is "no poe high-power".
			if strings.EqualFold(strings.ReplaceAll(shown, " ", "-"), value) && shown != "Disable" {
				*setting.field(&config) = word
				f.state.PoeConfig[port] = config
				return cliAccepted
			}
		}
	}
	return cliInvalid
}

// renderPoEConfig is "show poe port configuration all", laid out as in the manuals'
// sample. No capture has it.
func (f *CliFace) renderPoEConfig() string {
	out := []string{
		"         Admin           Power    Power Limit    High Power         Detection",
		"Intf     Mode  Priority Limit     Type           Mode               Type",
		"                             (W)",
		"------ ------- -------- ------ -------------- ------------- ---------------------",
	}
	for _, port := range sortedIntKeys(f.state.Poe) {
		c := f.state.PoeConfig[port]
		cells := make([]string, len(cliPoEWords))
		for i, setting := range cliPoEWords {
			cells[i] = *setting.field(&c)
			if word, ok := setting.words[cells[i]]; ok {
				cells[i] = word
			}
		}
		out = append(out, fmt.Sprintf("%-5s %-11s %-6s %-6s %-16s %-16s %s", f.iface(port), enableDisable(f.state.Poe[port].Admin),
			cells[0], decimalWatts(c.LimitMw, 3), cells[1], cells[2], cells[3]))
	}
	return strings.Join(out, "\n")
}

// unitListScript is the list of units that both budget pages offer.
const unitListScript = "<script type=\"text/javascript\" >\nallWebEnums.e_v_1_1_1_values = [ \"1\" ];\n"

// RenderXEPoEBudget returns the page poeConfiguration.html of a gsm7252ps: a
// form, with the units in its script.
func RenderXEPoEBudget(state *State) string {
	b := state.PoeBudget
	body, script := "", unitListScript
	for _, f := range []struct{ id, label, value, unit string }{
		{"1_1_1", "Unit:", "1", ""},
		{"2_3_2", "Power Status", b.statusText(), ""},
		{"2_4_3", "Total Power (Main AC)", strconv.Itoa(b.NominalMw / 1000), "Watt"},
		{"2_11_2", "Power Source", "Main AC", ""},
		{"2_5_3", "Threshold Power", strconv.Itoa(b.thresholdMw()), "mW"},
		{"2_6_4", "Consumed Power", strconv.Itoa(b.ConsumedMw), "mW"},
		{"2_7_1", "System Usage Threshold", strconv.Itoa(b.ThresholdPercent), "(1% to 99%)"},
	} {
		body += fmt.Sprintf("<TR><TD class=defleft id=%s>%s</TD>\n<TD class=defright id=%s><INPUT xid=%s TYPE=hidden NAME=v_%s VALUE=\"%s\"></TD></TR>\n",
			f.id, f.label, f.id, f.id, f.id, f.value)
		if f.unit != "" {
			script += fmt.Sprintf("xeData.arghelp_%s = %q;\n", f.id, f.unit)
		}
	}
	return xePage(body) + script + "</script>\n"
}

// RenderS3300PoEBudget returns the page poeConfiguration.html of a gsm7228ps: a
// table, with the units below the headings.
func RenderS3300PoEBudget(state *State) string {
	b := state.PoeBudget
	body := xeHeader([]xeHeaderCol{
		{"1_2_21", "Unit"},
		{"1_2_6", "Power Status"},
		{"1_2_7", "Total Power (Main AC)<br>Watts"},
		{"1_2_10", "Power Source"},
		{"1_2_12", "Threshold Power<br>Watts"},
		{"1_2_13", "Consumed Power<br>Watts"},
		{"1_2_14", "System Usage Threshold<br>(1% to 99%)"},
	})
	inst := fastpathInstance(0, 1)
	for _, c := range [][2]string{
		{"1_2_21", "1"},
		{"1_2_6", b.statusText()},
		{"1_2_7", decimalWatts(b.NominalMw, 1)},
		{"1_2_10", "Main AC"},
		{"1_2_12", decimalWatts(b.thresholdMw(), 1)},
		{"1_2_13", decimalWatts(b.ConsumedMw, 1)},
		{"1_2_14", strconv.Itoa(b.ThresholdPercent)},
	} {
		body += xeCell(inst, c[0], c[1])
	}
	return xePage(body) + unitListScript + "</script>\n"
}

// xePoEPage is how one model shows poeInterfaceConfiguration.html.
type xePoEPage struct {
	admin, mode, output string // headings that differ
	watts               bool   // two decimals, as on the M4300-16X
	iface               func(int) string
	checkbox            string
	resetLabel          string
	path                string
	script              string // labels that the page itself has
}

var (
	gsm7252psPoEPage = xePoEPage{
		admin: "Admin Mode", mode: "High Power Mode", output: "Ouput Power", //nolint:misspell // the page spells it so
		iface: xeIface, checkbox: xePoECheckbox, resetLabel: "RESET", path: "/poeInterfaceConfiguration.html",
	}
	gsm7228psPoEPage = xePoEPage{
		admin: "Port Power", mode: "Power Mode", output: "Output Power",
		iface: s3300Iface, checkbox: s3300PoECheckbox, resetLabel: "RESET", path: "/poeInterfaceConfiguration.html",
	}
	m4300PoEPage = xePoEPage{
		admin: "Port Power", mode: "Power Mode", output: "Output Power", watts: true,
		iface: m4300Iface, checkbox: m4300PoECheckbox, resetLabel: "Power Cycle Port(s)", path: "/v1/poeInterfaceConfiguration.html",
		script: "<script type=\"text/javascript\" >\n" +
			"xeData[\"xew_1_2_6_Disable\"] = \"802.3af\"\nxeData[\"xew_1_2_7_Dot3AF\"] = \"Class\"\n</script>\n",
	}
)

// RenderXEPoE returns the PoE page of a gsm7252ps. errMsg is a refusal to show,
// or "".
func RenderXEPoE(state *State, errMsg string) string { return gsm7252psPoEPage.render(state, errMsg) }

// RenderS3300PoE returns the PoE page of a gsm7228ps. errMsg is a refusal to
// show, or "".
func RenderS3300PoE(state *State, errMsg string) string {
	return gsm7228psPoEPage.render(state, errMsg)
}

// RenderM4300PoE returns the PoE page of an M4300-16X, with power in watts. The
// M4300-24X has no such page. errMsg is a refusal to show, or "".
func RenderM4300PoE(state *State, errMsg string) string { return m4300PoEPage.render(state, errMsg) }

func (page *xePoEPage) render(state *State, errMsg string) string {
	unit, power := " (mW)", strconv.Itoa
	if page.watts {
		unit, power = " (W)", func(mw int) string { return decimalWatts(mw, 2) }
	}
	columns := []struct {
		id, heading string
		cell        func(port int, c PoeConfigSim) string
	}{
		{"1_2_1", "Port", func(port int, _ PoeConfigSim) string { return page.iface(port) }},
		{"1_2_2", page.admin, func(port int, _ PoeConfigSim) string { return enableDisable(state.Poe[port].Admin) }},
		{"1_2_3", "High Power", func(_ int, c PoeConfigSim) string { return yesNo(c.HighPower) }},
		{"1_2_4", "Max Power" + unit, func(_ int, c PoeConfigSim) string { return power(c.MaxPowerMw) }},
		{"1_2_5", "Port Priority", func(_ int, c PoeConfigSim) string { return c.Priority }},
		{"1_2_6", page.mode, func(_ int, c PoeConfigSim) string { return c.PowerMode }},
		{"1_2_7", "Power Limit Type", func(_ int, c PoeConfigSim) string { return c.LimitType }},
		{"1_2_8", "Power Limit" + unit, func(_ int, c PoeConfigSim) string { return power(c.LimitMw) }},
		{"1_2_9", "Detection Type", func(_ int, c PoeConfigSim) string { return c.DetectionType }},
		{"1_2_12", "Class", func(port int, _ PoeConfigSim) string { return state.poeClassText(port, "Class") }},
		{"1_2_15", page.output + unit, func(port int, _ PoeConfigSim) string { return power(state.Poe[port].deliveredMw()) }},
		{"1_2_17", "Status", func(port int, _ PoeConfigSim) string { return xeDetectText(state.Poe[port].Detect) }},
	}
	header := make([]xeHeaderCol, 0, len(columns))
	for _, c := range columns {
		header = append(header, xeHeaderCol{XID: c.id, Text: c.heading})
	}
	body := xeHeader(header)
	ports := sortedIntKeys(state.Poe)
	for index, port := range ports {
		inst := fastpathInstance(index, len(ports))
		cells := ""
		for _, c := range columns {
			cells += xeCell(inst, c.id, c.cell(port, state.PoeConfig[port]))
		}
		cells += xeCell(inst, "1_2_20", "Reset") // a hidden column
		body += fastpathRow(inst, cells, page.checkbox)
	}
	return fastpathPage(page.path, fastpathNavRows()+"<table>\n"+body+"</table>\n"+page.script,
		[]fastpathButton{
			{XID: "2_1_3", Label: page.resetLabel},
			{XID: "2_1_1", Label: "CANCEL"},
			{XID: "2_1_2", Label: "APPLY"},
		}, errMsg, "NetGear - PoE Port Configuration")
}

func yesNo(b bool) string {
	if b {
		return "Yes"
	}
	return "No"
}
