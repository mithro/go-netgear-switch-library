package fastpath

// poe_config.go changes the PoE configuration of a port. Python has no counterpart.

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"

	"github.com/mithro/go-netgear-switch-library/internal/poe"
	"github.com/mithro/go-netgear-switch-library/model"
)

// The settings, as the errors name them.
const (
	settingPriority  = "priority"
	settingMode      = "power mode"
	settingLimitType = "limit type"
	settingDetection = "detection type"
)

// poeWord is one value of a setting: what it means, the command that sets it, and the
// words with which "show poe port configuration all" may show it.
//
// FROM THE MANUALS (see CliModelSpec.ServiceWriteSource), never recorded on a switch: the
// commands, and what the values mean. Their samples of the table show only Low, User
// Defined, Disable and Auto. ASSUMED: that the table shows the other values with the
// words of the commands too. Another word is an error that quotes it.
type poeWord[T ~string] struct {
	means   T
	command string
	shown   []string // lower case, with "-" for a space
}

// The manual for the M4300 has "no poe priority" but forgot the format of "poe priority"
// itself. ASSUMED: that it is the one of version 10.0.
var poePriorityWords = []poeWord[model.PoEPriority]{
	{model.PoEPriorityLow, "poe priority Low", []string{"low"}},
	{model.PoEPriorityHigh, "poe priority High", []string{"high"}},
	{model.PoEPriorityCritical, "poe priority Crit", []string{"crit", "critical"}},
}

// poeModeWords returns the power modes of m. "no poe high-power" is 802.3af alone, says
// the manual. Where the web page calls that "Disable", [Reader.GetPoE] over HTTP returns
// that word, so it is the one to write there too.
func poeModeWords(m *model.SwitchModel) []poeWord[model.PoEPowerMode] {
	off := model.PoEPowerModeDot3AF
	if m.Key == "gsm7252ps" {
		off = "Disable"
	}
	return []poeWord[model.PoEPowerMode]{
		{off, "no poe high-power", []string{"disable"}},
		{model.PoEPowerModeLegacy, "poe high-power legacy", []string{"legacy"}},
		{model.PoEPowerModePreDot3AT, "poe high-power pre-dot3at", []string{"pre-dot3at"}},
		{model.PoEPowerModeDot3AT, "poe high-power dot3at", []string{"dot3at"}},
	}
}

// poeLimitUserCmd needs a number after it on the M4300. The GSM7252PS can do without.
const poeLimitUserCmd = "poe power limit user-defined"

var poeLimitTypeWords = []poeWord[model.PoELimitType]{
	{model.PoELimitTypeNone, "poe power limit none", []string{"none"}},
	{model.PoELimitTypeClass, "poe power limit class-based", []string{"class-based"}},
	{model.PoELimitTypeUser, poeLimitUserCmd, []string{"user-defined"}},
}

// The script of the GSM7252PS's own web page (gsm7252ps_xe_poeInterfaceConfiguration.js)
// ties the library's words to these three, and the web manual of the M4300 explains them
// alike: 4-point detection, the same with legacy detection after it, and legacy alone.
var poeDetectionWords = []poeWord[model.PoEDetectionType]{
	{model.PoEDetectionTypeLegacyOnly, "poe detection pre-ieee", []string{"pre-ieee"}},
	{model.PoEDetectionTypeDot3AF4Point, "poe detection ieee", []string{"ieee"}},
	{model.PoEDetectionTypeDot3AF4PointLegacy, "poe detection auto", []string{"auto"}},
}

// poeCommand returns the command for want, or "" if want is nil.
func poeCommand[T ~string](m *model.SwitchModel, setting string, want *T, words []poeWord[T]) (string, error) {
	if want == nil {
		return "", nil
	}
	var has []string
	for _, w := range words {
		if strings.EqualFold(string(w.means), string(*want)) {
			return w.command, nil
		}
		has = append(has, fmt.Sprintf("%q", w.means))
	}
	hint := ""
	if m.Key == "m4300-16x" && setting == settingPriority && strings.EqualFold(string(*want), string(model.PoEPriorityMedium)) {
		hint = "; use the SNMP or HTTP backend"
	}
	return "", fmt.Errorf("model %q: the manual's commands have no PoE %s %q, only %s%s: %w",
		m.Key, setting, *want, strings.Join(has, ", "), hint, model.ErrUnsupportedCapability)
}

// readPoEWord returns what a cell of the table means.
func readPoEWord[T ~string](port int, setting, cell string, words []poeWord[T]) (*T, error) {
	word := strings.ReplaceAll(strings.ToLower(cell), " ", "-")
	for _, w := range words {
		if slices.Contains(w.shown, word) {
			return &w.means, nil
		}
	}
	return nil, errCliCommand("PoE port %d: the switch shows the %s %q, a word that is in neither the sample nor the "+
		"commands of the manual, so what it means is not known; please record the output of \"show poe port configuration all\"",
		port, setting, cell)
}

// poeConfigHeadRE matches the words above the table in the manuals' samples, whatever the
// space between them: the columns stand elsewhere in the manual than on a switch, and its
// cells do not start below the ruler. The unit is a group, because "show poe port info
// all" has watts in the manual and milliwatts on every switch that was captured.
var poeConfigHeadRE = regexp.MustCompile(`^Admin Power Power Limit High Power Detection Intf Mode Priority Limit Type Mode Type \((W|mW)\)$`)

// poeConfigRowRE matches a row: interface, on or off, priority, limit, then the three
// cells that can have a space in them.
var poeConfigRowRE = regexp.MustCompile(`^\s*(\S+)\s+(\S+)\s+(\S+)\s+(\S+)\s+(\S+(?: \S+)*)\s{2,}(\S+(?: \S+)*)\s{2,}(\S+(?: \S+)*)\s*$`)

// poeConfigUnit returns the unit of the limits, or "" if text does not have the table.
func poeConfigUnit(text string) (unit string, rows []string) {
	lines := splitLines(text)
	ruler, ok := findAfterAndRuler(lines, "")
	if !ok {
		return "", nil
	}
	first := ruler
	for first > 0 && strings.TrimSpace(lines[first-1]) != "" {
		first--
	}
	head := strings.Join(strings.Fields(strings.Join(lines[first:ruler], " ")), " ")
	if m := poeConfigHeadRE.FindStringSubmatch(head); m != nil {
		return m[1], lines[ruler+1:]
	}
	return "", nil
}

func hasPoEConfigTable(text string) bool {
	unit, _ := poeConfigUnit(text)
	return unit != ""
}

// poeConfigRow is a row of the table: the number of its port, and its seven cells after
// the whole line, or nil if it does not have seven.
type poeConfigRow struct {
	port  int
	line  string
	cells []string
}

// parsePoEConfigRows returns the unit of the limits and the rows of the ports.
func parsePoEConfigRows(text string) (unit string, out []poeConfigRow, err error) {
	unit, lines := poeConfigUnit(text)
	if unit == "" {
		return "", nil, errCliCommand("the table of the PoE configuration does not have the columns of the manual's sample")
	}
	for _, line := range lines {
		name, _, _ := strings.Cut(strings.TrimSpace(line), " ")
		if name == "" {
			break
		}
		if port, ok := physPort(name); ok {
			out = append(out, poeConfigRow{port, strings.TrimSpace(line), poeConfigRowRE.FindStringSubmatch(line)})
		}
	}
	return unit, out, nil
}

func (r poeConfigRow) check() error {
	if r.cells == nil {
		return errCliCommand("PoE port %d: the row %q does not have the seven cells of the manual's sample", r.port, r.line)
	}
	return nil
}

// limit is the limit in mW, whatever the type.
func (r poeConfigRow) limit(unit string) (*int, error) { return poe.Milliwatts(r.cells[4], unit) }

// status is what the row says of the port.
func (r poeConfigRow) status(m *model.SwitchModel, unit string) (model.PoEStatus, error) {
	s := model.PoEStatus{Port: r.port, Detect: model.PoEDetectUnknown}
	if err := r.check(); err != nil {
		return s, err
	}
	switch admin := r.cells[2]; {
	case strings.EqualFold(admin, "Enable"):
		s.AdminEnabled = true
	case !strings.EqualFold(admin, "Disable"):
		return s, errCliCommand("PoE port %d: the admin mode is %q, not Enable or Disable", r.port, admin)
	}
	if err := r.words(m, &s, func(string) bool { return true }); err != nil {
		return s, err
	}
	// Only the user's limit counts; what a switch shows with another type is not known.
	var err error
	s.PowerLimitMw, err = r.limit(unit)
	if err != nil && *s.LimitType == model.PoELimitTypeUser {
		return s, errCliCommand("PoE port %d: the power limit: %v", r.port, err)
	}
	return s, nil
}

// words puts into s what the cells of the wanted settings mean.
func (r poeConfigRow) words(m *model.SwitchModel, s *model.PoEStatus, wanted func(setting string) bool) error {
	var err error
	if wanted(settingPriority) {
		if s.Priority, err = readPoEWord(r.port, settingPriority, r.cells[3], poePriorityWords); err != nil {
			return err
		}
	}
	if wanted(settingLimitType) {
		if s.LimitType, err = readPoEWord(r.port, settingLimitType, r.cells[5], poeLimitTypeWords); err != nil {
			return err
		}
	}
	if wanted(settingMode) {
		if s.PowerMode, err = readPoEWord(r.port, settingMode, r.cells[6], poeModeWords(m)); err != nil {
			return err
		}
	}
	if wanted(settingDetection) {
		if s.DetectionType, err = readPoEWord(r.port, settingDetection, r.cells[7], poeDetectionWords); err != nil {
			return err
		}
	}
	return nil
}

// poeRowOfPort returns the one row of port.
func poeRowOfPort(rows []poeConfigRow, port int) (poeConfigRow, error) {
	i := slices.IndexFunc(rows, func(r poeConfigRow) bool { return r.port == port })
	if i < 0 {
		return poeConfigRow{}, errCliCommand("port %d is not in the table of the PoE configuration, so it is no PoE port", port)
	}
	if slices.ContainsFunc(rows[i+1:], func(r poeConfigRow) bool { return r.port == port }) {
		return poeConfigRow{}, errCliCommand("PoE port %d occurs more than once in the table of the PoE configuration", port)
	}
	return rows[i], nil
}

// parsePoEConfig returns the configuration of port from "show poe port configuration
// all". Of the other rows it reads only the port.
func parsePoEConfig(m *model.SwitchModel, text string, port int) (model.PoEStatus, error) {
	s := model.PoEStatus{Port: port, Detect: model.PoEDetectUnknown}
	unit, rows, err := parsePoEConfigRows(text)
	if err != nil {
		return s, err
	}
	row, err := poeRowOfPort(rows, port)
	if err != nil {
		return s, err
	}
	return row.status(m, unit)
}

// mostPortMw is more than any PoE port delivers: IEEE 802.3bt ends at 99.9 W.
const mostPortMw = 100_000

// checkPoEConfigTable looks, before the change c of a port, for signs that the switch does
// not print the table as the manual does. The change could then not be checked, or would
// send a stored limit that was read in the wrong unit. before is what both tables say of
// the port.
func checkPoEConfigTable(m *model.SwitchModel, text string, before model.PoEStatus, c model.PoEConfig) error {
	unit, rows, err := parsePoEConfigRows(text)
	if err != nil {
		return err
	}
	changesLimit := c.PowerLimitMw != nil || c.LimitType != nil && strings.EqualFold(string(*c.LimitType), string(model.PoELimitTypeUser))
	if most := before.MaxPowerMw; changesLimit && most != nil && (*most < poe.MinLimitMw || *most > mostPortMw) {
		return errCliCommand("PoE port %d: %d mW as the most that it can deliver cannot be right, so the unit of the port table is in doubt; "+
			"use the HTTP backend", before.Port, *most)
	}
	written := map[string]bool{
		settingPriority: c.Priority != nil, settingMode: c.PowerMode != nil, settingDetection: c.DetectionType != nil,
		settingLimitType: c.LimitType != nil || c.PowerLimitMw != nil,
	}
	row, err := poeRowOfPort(rows, before.Port)
	if err != nil {
		return err
	}
	for _, r := range append([]poeConfigRow{row}, rows...) { // the own row first, for the error
		own := r.port == before.Port
		if !own { // all the words of the own row are known already
			err := r.check()
			if err == nil {
				var s model.PoEStatus
				err = r.words(m, &s, func(setting string) bool { return written[setting] })
			}
			if err != nil {
				return fmt.Errorf("%w. So it is not known how the table would show the change of port %d", err, before.Port)
			}
		}
		limit, err := r.limit(unit)
		if err != nil || limit == nil {
			continue // status refuses that where it counts
		}
		counts := own && *before.LimitType == model.PoELimitTypeUser
		switch {
		case !counts && !changesLimit:
		case *limit == 0 && (!counts || c.PowerLimitMw != nil): // 0 can stand for none, and says nothing of the unit
		case *limit == 0:
			return errCliCommand("PoE port %d: the row %q has the limit 0 with the type user, so name a limit too, or use the HTTP backend", r.port, r.line)
		case *limit < poe.MinLimitMw || *limit > mostPortMw:
			return errCliCommand("PoE port %d: the row %q would be a limit of %d mW, since the heading says (%s), and that is outside %d-%d mW. "+
				"So the unit is in doubt; use the HTTP backend", r.port, r.line, *limit, unit, poe.MinLimitMw, mostPortMw)
		}
	}
	return nil
}

// PoEConfigRefusal returns why the command line of m cannot change the PoE configuration
// of a port, or "" if it can. unverified is true when the only obstacle is that nobody
// knows its commands.
func PoEConfigRefusal(m *model.SwitchModel) (reason string, unverified bool) {
	if m.PoEPortCount == 0 {
		return poe.NoPoE(m), false
	}
	spec, err := CLISpec(m)
	if err != nil {
		return err.Error(), false
	}
	if spec.PoeConfigCmd == "" {
		return fmt.Sprintf("model %q: no manual describes the command line of its S3300 firmware, and nobody has recorded "+
			"how it shows or changes the PoE configuration (UNVERIFIED-pending-capture); use the HTTP backend", m.Key), true
	}
	return "", false
}

// SetPoEConfig changes the PoE configuration of port, on gsm7252ps and m4300-16x. Only
// the settings that c names change. gsm7228ps gives an error wrapping
// [model.ErrUnsupportedCapability], as does a value that the commands do not have, such
// as the priority medium; nothing is sent then.
//
// None of this was ever tried on a real switch, nor was the table recorded with which it
// is checked, "show poe port configuration all". Both are from NETGEAR's manuals, for
// version 10.0 and for 12.0.15 and earlier, and so are the words. So nothing is changed if
// the table has another word in the row of the port, or for any port in a column that c
// changes, or if a limit in it shows that the unit in its heading is wrong. A word that
// only the new value has is found after the change; the error quotes it.
//
// A power limit is 3000 mW to the most that the port can deliver, and needs the limit
// type user. If c changes the type to user and names no limit, the one that the table
// shows is sent along. A protected port needs force for every change. So does, on any port,
// a new limit below what the port delivers now, and a change to "no high-power" (802.3af)
// if that is more than 15.4 W, since the device could lose its power.
//
// There is one command for each setting: power mode, limit type with the limit, detection
// type, priority. Each is sent once. If one is refused, or its answer is lost, the rest are
// not sent, and what was set stays. The port is then read once more, for at most 2 seconds
// if ctx has ended. If that works, the error is a [*StoppedPartWayError] and says how it is
// now. Else that is NOT KNOWN. An error wrapping [ErrNothingChanged] came before the first of them.
//
// After a change the port must have the new settings and the others as before, or the
// error is a [*model.WriteVerificationError]. Whether the switch takes the power off the
// port for a moment is not known.
func (w *Writer) SetPoEConfig(ctx context.Context, port int, c model.PoEConfig, force bool) error {
	if reason, _ := PoEConfigRefusal(w.model); reason != "" {
		return fmt.Errorf("%s: %w", reason, model.ErrUnsupportedCapability)
	}
	if err := poe.CheckChange(c); err != nil {
		return err
	}
	mode, modeErr := poeCommand(w.model, settingMode, c.PowerMode, poeModeWords(w.model))
	limit, limitErr := poeCommand(w.model, settingLimitType, c.LimitType, poeLimitTypeWords)
	detection, detectionErr := poeCommand(w.model, settingDetection, c.DetectionType, poeDetectionWords)
	priority, priorityErr := poeCommand(w.model, settingPriority, c.Priority, poePriorityWords)
	if err := errors.Join(modeErr, limitErr, detectionErr, priorityErr); err != nil {
		return err
	}
	if err := w.guard(port, force); err != nil {
		return err
	}
	before, err := w.poeConfigBefore(ctx, port, c)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrNothingChanged, err)
	}
	if c.PowerLimitMw != nil || limit == poeLimitUserCmd {
		if err := poe.CheckLimit(c, before, 1); err != nil {
			return err
		}
		mw := c.PowerLimitMw
		if mw == nil {
			mw = before.PowerLimitMw // CheckLimit wants one, and so does the table with the type user
			kept := c
			kept.PowerLimitMw = mw
			if err := poe.CheckLimit(kept, before, 1); err != nil {
				return fmt.Errorf("the command has to send the stored limit too, so name another one: %w", err)
			}
		}
		limit = fmt.Sprintf("%s %d", poeLimitUserCmd, *mw)
	}
	if !force {
		if err := poe.CheckDraw(c, before); err != nil {
			return err
		}
	}

	commands := slices.DeleteFunc([]string{mode, limit, detection, priority}, func(s string) bool { return s == "" })
	sent, err := w.sendToPort(ctx, port, commands)
	if err != nil && len(sent) == 0 {
		return fmt.Errorf("%w: %w", ErrNothingChanged, err)
	}
	if err != nil {
		return w.poeConfigCutShort(ctx, c, before, sent, len(commands), err)
	}
	after, err := w.poeConfig(ctx, port)
	if err != nil {
		return errNotReadBack(fmt.Sprintf("the PoE configuration of port %d", port), err)
	}
	return poe.Verify(c, before, after)
}

// sendToPort runs commands in the configuration of port until one fails, and leaves that
// mode. sent has those that the switch may have carried out, so also one that failed.
func (w *Writer) sendToPort(ctx context.Context, port int, commands []string) (sent []string, err error) {
	entered := 0
	defer func() {
		if left := leaveMode(ctx, w.session, w.spec.ExitCmd, entered); left != nil && err == nil {
			renewSession(w.session, left) // all is set, and what follows only reads
		}
	}()
	for _, command := range []string{w.spec.ConfigureCmd, w.spec.Interface(port)} {
		if err := run(ctx, w.session, command); err != nil {
			return nil, err
		}
		entered++
	}
	for _, command := range commands {
		_, err := runChange(ctx, w.session, command) // what is in doubt is read back
		if notSent(err) {
			return sent, err
		}
		sent = append(sent, command)
		if err != nil {
			return sent, err
		}
	}
	return sent, nil
}

// poeConfigCutShort is the error of a change that stopped with cause after the commands
// in sent, of all that there are. It reads how the port is now, which must not hide cause.
func (w *Writer) poeConfigCutShort(ctx context.Context, c model.PoEConfig, before model.PoEStatus, sent []string, all int, cause error) error {
	// A session that failed is not opened again within an operation, as a new shell is in
	// no configuration mode. What follows only reads, so it may be.
	renewSession(w.session, cause)
	if ctx.Err() != nil {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(context.WithoutCancel(ctx), chosenLimits.cancelShow)
		defer cancel()
	}
	what := fmt.Sprintf("the PoE configuration of port %d: stopped after %d of %d commands, which were sent once (%q)",
		before.Port, len(sent), all, sent)
	after, err := w.poeConfig(ctx, before.Port)
	switch {
	case err != nil: // not wrapped: it may say that nothing was sent, which is true of the reading only
		return fmt.Errorf("%s. What is set now is NOT KNOWN, since it could not be read back (%s); read it another way: %w", what, err.Error(), cause)
	case poe.Verify(c, before, after) == nil:
		return &StoppedPartWayError{fmt.Errorf("%s. All that was asked for is set now, although: %w", what, cause)}
	}
	return &StoppedPartWayError{fmt.Errorf("%s. The port now has: %s; it had: %s: %w", what, poe.ConfigText(after), poe.ConfigText(before), cause)}
}

// poeConfig reads the configuration of port.
func (w *Writer) poeConfig(ctx context.Context, port int) (model.PoEStatus, error) {
	text, err := w.reader.show(ctx, w.spec.PoeConfigCmd, hasPoEConfigTable)
	if err != nil {
		return model.PoEStatus{}, err
	}
	return parsePoEConfig(w.model, text, port)
}

// poeConfigBefore reads the configuration of port, the most it can deliver and what it
// delivers now, and checks both tables before the change c.
func (w *Writer) poeConfigBefore(ctx context.Context, port int, c model.PoEConfig) (model.PoEStatus, error) {
	text, err := w.reader.show(ctx, w.spec.PoeConfigCmd, hasPoEConfigTable)
	if err != nil {
		return model.PoEStatus{}, err
	}
	before, err := parsePoEConfig(w.model, text, port)
	if err != nil {
		return before, err
	}
	rows, err := w.reader.poeRows(ctx)
	if err != nil {
		return before, err
	}
	i := slices.IndexFunc(rows, func(r poe.Row) bool { return r.Port == port })
	if i < 0 {
		return before, errCliCommand("%q does not list port %d", w.spec.PoeCmd, port)
	}
	now, err := rows[i].State()
	if err != nil {
		return before, err
	}
	if err := rows[i].Others(&now); err != nil {
		return before, err
	}
	before.PowerMw, before.MaxPowerMw = now.PowerMw, now.MaxPowerMw
	return before, checkPoEConfigTable(w.model, text, before, c)
}
