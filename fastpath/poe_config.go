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
	if m.Key == "m4300-16x" && setting == "priority" && strings.EqualFold(string(*want), string(model.PoEPriorityMedium)) {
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

// parsePoEConfig returns the configuration of port from "show poe port configuration
// all". The rows of the other ports are not read, but none may have the same number.
func parsePoEConfig(m *model.SwitchModel, text string, port int) (model.PoEStatus, error) {
	s := model.PoEStatus{Port: port, Detect: model.PoEDetectUnknown}
	unit, rows := poeConfigUnit(text)
	if unit == "" {
		return s, errCliCommand("the table of the PoE configuration does not have the columns of the manual's sample")
	}
	var row string
	for _, line := range rows {
		cells := strings.Fields(line)
		if len(cells) == 0 {
			break
		}
		if number, ok := physPort(cells[0]); !ok || number != port {
			continue
		}
		if row != "" {
			return s, errCliCommand("PoE port %d occurs more than once in the table of the PoE configuration", port)
		}
		row = line
	}
	if row == "" {
		return s, errCliCommand("port %d is not in the table of the PoE configuration, so it is no PoE port", port)
	}
	cells := poeConfigRowRE.FindStringSubmatch(row)
	if cells == nil {
		return s, errCliCommand("PoE port %d: the row %q does not have the seven cells of the manual's sample", port, strings.TrimSpace(row))
	}
	switch admin := cells[2]; {
	case strings.EqualFold(admin, "Enable"):
		s.AdminEnabled = true
	case !strings.EqualFold(admin, "Disable"):
		return s, errCliCommand("PoE port %d: the admin mode is %q, not Enable or Disable", port, admin)
	}
	var err error
	if s.Priority, err = readPoEWord(port, "priority", cells[3], poePriorityWords); err != nil {
		return s, err
	}
	if s.LimitType, err = readPoEWord(port, "limit type", cells[5], poeLimitTypeWords); err != nil {
		return s, err
	}
	if s.PowerMode, err = readPoEWord(port, "power mode", cells[6], poeModeWords(m)); err != nil {
		return s, err
	}
	if s.DetectionType, err = readPoEWord(port, "detection type", cells[7], poeDetectionWords); err != nil {
		return s, err
	}
	// Only the user's limit counts; what a switch shows with another type is not known.
	s.PowerLimitMw, err = poe.Milliwatts(cells[4], unit)
	if err != nil && *s.LimitType == model.PoELimitTypeUser {
		return s, errCliCommand("PoE port %d: the power limit: %v", port, err)
	}
	return s, nil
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
// version 10.0 and for 12.0.15 and earlier, and so are the words. If the table shows a
// setting of this port in another way, the error quotes it. That is most likely found
// before the change, and then nothing is changed.
//
// A power limit is 3000 mW to the most that the port can deliver, and needs the limit
// type user. If c changes the type to user and names no limit, the one that the table
// shows is sent along. A protected port needs force for every change.
//
// There is one command for each setting: power mode, limit type with the limit, detection
// type, priority. Each is sent once. If one is refused, or its answer is lost, the rest are
// not sent, and what was set stays. The port is then read once more, for at most 2 seconds
// if ctx has ended, and the error says how it is now, or that this is NOT KNOWN. An error
// wrapping [ErrNothingChanged] came before the first of them.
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
	mode, modeErr := poeCommand(w.model, "power mode", c.PowerMode, poeModeWords(w.model))
	limit, limitErr := poeCommand(w.model, "limit type", c.LimitType, poeLimitTypeWords)
	detection, detectionErr := poeCommand(w.model, "detection type", c.DetectionType, poeDetectionWords)
	priority, priorityErr := poeCommand(w.model, "priority", c.Priority, poePriorityWords)
	if err := errors.Join(modeErr, limitErr, detectionErr, priorityErr); err != nil {
		return err
	}
	if err := w.guard(port, force); err != nil {
		return err
	}
	before, err := w.poeConfig(ctx, port)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrNothingChanged, err)
	}
	if c.PowerLimitMw != nil || limit == poeLimitUserCmd {
		if before.MaxPowerMw, err = w.poeMaxPower(ctx, port); err != nil {
			return fmt.Errorf("%w: %w", ErrNothingChanged, err)
		}
		if err := poe.CheckLimit(c, before, 1); err != nil {
			return err
		}
		mw := c.PowerLimitMw
		if mw == nil {
			mw = before.PowerLimitMw // CheckLimit wants one, and so does the table with the type user
		}
		limit = fmt.Sprintf("%s %d", poeLimitUserCmd, *mw)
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
	defer func() { leaveMode(ctx, w.session, w.spec.ExitCmd, entered) }()
	for _, command := range []string{w.spec.ConfigureCmd, w.spec.Interface(port)} {
		if err := run(ctx, w.session, command); err != nil {
			return nil, err
		}
		entered++
	}
	for _, command := range commands {
		err := runChanges(ctx, w.session, []string{command})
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
	if s, ok := w.session.(interface{ Renew(cause error) }); ok {
		s.Renew(cause)
	}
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
		return fmt.Errorf("%s. All that was asked for is set now, although: %w", what, cause)
	}
	return fmt.Errorf("%s. The port now has: %s; it had: %s: %w", what, poe.ConfigText(after), poe.ConfigText(before), cause)
}

// poeConfig reads the configuration of port.
func (w *Writer) poeConfig(ctx context.Context, port int) (model.PoEStatus, error) {
	text, err := w.reader.show(ctx, w.spec.PoeConfigCmd, hasPoEConfigTable)
	if err != nil {
		return model.PoEStatus{}, err
	}
	return parsePoEConfig(w.model, text, port)
}

// poeMaxPower returns the most that port can deliver.
func (w *Writer) poeMaxPower(ctx context.Context, port int) (*int, error) {
	rows, err := w.reader.poeRows(ctx)
	if err != nil {
		return nil, err
	}
	for _, row := range rows {
		if row.Port == port {
			s, err := row.State()
			if err != nil {
				return nil, err
			}
			return s.MaxPowerMw, row.Others(&s)
		}
	}
	return nil, errCliCommand("%q does not list port %d", w.spec.PoeCmd, port)
}
