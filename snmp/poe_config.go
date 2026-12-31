package snmp

import (
	"cmp"
	"context"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"

	"github.com/mithro/go-netgear-switch-library/internal/poe"
	"github.com/mithro/go-netgear-switch-library/model"
)

// The power limit, the limit type and the detection type of a PoE port, in
// agentPethPsePortTable of NETGEAR-POWER-ETHERNET-MIB, which adds columns to the standard
// table of PoE ports. Of its columns only the power that a port delivers was read on a
// switch. What rests on what is in POE-2 in docs/hardware-findings.md.

// PoETableCaveat is what setting the power limit, limit type and detection type of a port
// rests on.
const PoETableCaveat = "follow the text of NETGEAR's PoE MIB; nobody has read or changed these columns on a real switch"

// poeTableByName are the models on which a change that needs more than the priority goes
// over SNMP only if the caller names SNMP, since nobody has tried it on one. To lift that
// for a model after a trial (POE-2), take it out of this line.
var poeTableByName = map[string]bool{"gsm7252ps": true, "gsm7228ps": true, "m4300-16x": true}

// PoEConfigNeedsName reports whether SNMP has to be named to make the change c on model m.
// It is so for everything but the priority, where nobody has tried it.
func PoEConfigNeedsName(m *model.SwitchModel, c model.PoEConfig) bool {
	return poeTableByName[m.Key] && c != model.PoEConfig{Priority: c.Priority}
}

// PoEConfigRefusal returns why the PoE configuration of model m cannot be changed
// over SNMP, or "" if it can. Even then the power mode cannot, see [CheckPoEConfig].
func PoEConfigRefusal(m *model.SwitchModel) string {
	switch {
	case m.PoEPortCount == 0:
		return poe.NoPoE(m)
	case !HasVendorOids(m):
		return fmt.Sprintf("model %q: of its SNMP codes for the PoE priority only the one for low is known; use the HTTP backend", m.Key)
	}
	return ""
}

// CheckPoEConfig returns the error with which [Writer.SetPoEConfig] refuses the change c on
// model m whatever the state of the switch, or nil. The switch is not contacted.
func CheckPoEConfig(m *model.SwitchModel, c model.PoEConfig) error {
	_, err := poeCodesFor(m, c)
	return err
}

// The codes of agentPethPowerLimitType and agentPethPowerDetectionType. The four copies of
// the MIB that were compared (POE-2), from 2007 to 2018, agree on them, except that the one
// of 2007 for Smart switches has no limit type none. They do not agree on the columns of
// the lowest and highest limit, which are other settings in one of them.
var (
	poeLimitTypes = map[int64]model.PoELimitType{
		1: model.PoELimitTypeClass, 2: model.PoELimitTypeUser, 3: model.PoELimitTypeNone,
	}
	poeDetectionTypes = map[int64]model.PoEDetectionType{
		0: model.PoEDetectionTypeNone, 1: model.PoEDetectionTypeLegacyOnly,
		2: model.PoEDetectionTypeDot3AF4Point, 3: model.PoEDetectionTypeDot3AF4PointLegacy,
		4: model.PoEDetectionTypeDot3AF2Point, 5: model.PoEDetectionTypeDot3AF2PointLegacy,
	}
	// poeDetectionOffered are those that the web pages of the three switches offer.
	poeDetectionOffered = map[int64]model.PoEDetectionType{1: poeDetectionTypes[1], 2: poeDetectionTypes[2], 3: poeDetectionTypes[3]}
)

// poePriorityCodes has the priorities that m offers. The web page of the gsm7252ps
// has no medium.
func poePriorityCodes(m *model.SwitchModel) map[int64]model.PoEPriority {
	codes := maps.Clone(fastpathPoEPriority)
	if m.Key == "gsm7252ps" {
		delete(codes, 3)
	}
	return codes
}

// notShown stands for a cell that the switch does not show. 0 is a code.
const notShown = -1

// poeCodes are the settings of a port as the switch gives them, or those that a change
// asks for.
type poeCodes struct{ admin, priority, limit, limitType, detection, highPower int64 }

// poeCodesFor returns the codes that c asks for on m, and notShown for the rest.
func poeCodesFor(m *model.SwitchModel, c model.PoEConfig) (poeCodes, error) {
	want := poeCodes{notShown, notShown, notShown, notShown, notShown, notShown}
	if reason := PoEConfigRefusal(m); reason != "" {
		return want, fmt.Errorf("%s: %w", reason, model.ErrUnsupportedCapability)
	}
	if err := poe.CheckChange(c); err != nil {
		return want, err
	}
	if c.PowerMode != nil {
		return want, fmt.Errorf("model %q: over SNMP the PoE power mode cannot be changed, since the PoE MIB that NETGEAR offers says "+
			"only whether a port may deliver high power, and not in which mode. Nothing was sent; use the HTTP backend: %w", m.Key, model.ErrUnsupportedCapability)
	}
	var err error
	if c.Priority != nil {
		if want.priority, err = poe.Code("priority", *c.Priority, poePriorityCodes(m)); err != nil {
			return want, err
		}
	}
	if c.LimitType != nil {
		if want.limitType, err = poe.Code("limit type", *c.LimitType, poeLimitTypes); err != nil {
			return want, err
		}
	}
	if c.DetectionType != nil {
		if want.detection, err = poe.Code("detection type", *c.DetectionType, poeDetectionOffered); err != nil {
			return want, err
		}
	}
	if c.PowerLimitMw != nil {
		if *c.PowerLimitMw < poe.MinLimitMw || *c.PowerLimitMw > poe.MostPortMw {
			return want, fmt.Errorf("a power limit of %d mW is outside %d-%d mW: %w", *c.PowerLimitMw, poe.MinLimitMw, poe.MostPortMw, model.ErrConfig)
		}
		want.limit = int64(*c.PowerLimitMw)
	}
	return want, nil
}

// poeName returns the word for a code, its digits if the MIB has none, or nil if the
// switch does not show one.
func poeName[T ~string](code int64, names map[int64]T) *T {
	if code == notShown {
		return nil
	}
	name, ok := names[code]
	if !ok {
		name = T(strconv.FormatInt(code, 10))
	}
	return &name
}

// status is what the codes mean.
func (p poeCodes) status(port int) model.PoEStatus {
	s := model.PoEStatus{Port: port, AdminEnabled: p.admin == 1, Priority: poeName(p.priority, fastpathPoEPriority),
		LimitType: poeName(p.limitType, poeLimitTypes), DetectionType: poeName(p.detection, poeDetectionTypes)}
	if p.limit != notShown {
		s.PowerLimitMw = model.Ptr(int(p.limit))
	}
	return s
}

// describe names every setting that the switch shows, for an error that says how a port
// was left.
func (p poeCodes) describe() string {
	text := map[int64]string{1: "PoE on", 2: "PoE off"}[p.admin]
	if text == "" {
		text = "PoE neither on nor off"
		if p.admin != notShown {
			text += fmt.Sprintf(" (code %d)", p.admin)
		}
	}
	s := p.status(0)
	if s.Priority != nil {
		text += ", the priority " + string(*s.Priority)
	}
	if s.LimitType != nil {
		text += ", the limit type " + string(*s.LimitType)
	}
	if s.PowerLimitMw != nil {
		text += fmt.Sprintf(", a stored power limit of %d mW", *s.PowerLimitMw)
	}
	if s.DetectionType != nil {
		text += ", the detection type " + string(*s.DetectionType)
	}
	if p.highPower != notShown {
		text += ", high power " + cmp.Or(map[int64]string{1: "allowed", 2: "not allowed"}[p.highPower], fmt.Sprintf("with the unknown code %d", p.highPower))
	}
	return text
}

// isUser reports whether the stored limit counts.
func (p poeCodes) isUser() bool { return poeLimitTypes[p.limitType] == model.PoELimitTypeUser }

// poeCell is a column of the PoE tables and where its value goes.
type poeCell struct {
	column string
	into   *int64
}

// readPoECells reads the cells of one port. The rows of both tables have the PSE group and
// the port as their index. Only the port's own rows count, whatever is wrong with another.
func (w *Writer) readPoECells(ctx context.Context, port int, cells []poeCell) error {
	for _, cell := range cells {
		*cell.into = notShown
		rows, err := walkBulk(ctx, w.client, cell.column, poeMaxRepetitions)
		if err != nil {
			return err
		}
		rows = slices.DeleteFunc(slices.Clone(rows), func(row Row) bool {
			index, _ := suffix(row, cell.column)
			_, of, _ := strings.Cut(index, ".")
			return of != strconv.Itoa(port)
		})
		values, err := poeColumn(rows, cell.column)
		if err != nil {
			return misfitError{err.Error()}
		}
		if value, ok := values[port]; ok {
			*cell.into = value
		}
	}
	return nil
}

// readPoECodes reads the settings of a port, those of NETGEAR's table only if vendor.
func (w *Writer) readPoECodes(ctx context.Context, port int, vendor bool) (poeCodes, error) {
	p := poeCodes{notShown, notShown, notShown, notShown, notShown, notShown}
	cells := []poeCell{{PethPsePortAdmin, &p.admin}, {PethPsePortPriority, &p.priority}}
	if vendor {
		v, err := GetVendorOids(w.model)
		if err != nil {
			return p, err
		}
		cells = append(cells, poeCell{v.PoELimit, &p.limit}, poeCell{v.PoELimitType, &p.limitType},
			poeCell{v.PoEDetection, &p.detection}, poeCell{v.PoEHighPower, &p.highPower})
	}
	return p, w.readPoECells(ctx, port, cells)
}

// SetPoEConfig changes the PoE configuration of a port, on the switches with FASTPATH:
// gsm7228ps, gsm7252ps and m4300-16x. The power mode cannot be changed. That, a value that
// the switch does not offer, and other models give an error wrapping
// [model.ErrUnsupportedCapability], and nothing is sent. A protected port needs force.
//
// This was never tried on a real switch. The codes of the priority are from Netgear's MIB
// for the M4300, and only the one for low has been seen on a switch. The power limit, limit
// type and detection type are in another table of NETGEAR's, and nobody has read these
// columns. If the switch does not show them, or no highest limit that can be one, the error
// wraps [model.ErrUnsupportedCapability], and one with a code or a limit that does not fit
// the MIB wraps [model.ErrSNMP]; nothing is sent. [Reader.GetPoE] does not show these three.
//
// A power limit is 3000 mW to the most that the switch says the port can deliver, and needs
// the limit type user. Without force a new limit below what the port delivers now is refused
// with an error wrapping [model.ErrProtectedPort].
//
// Each setting is a request of its own: first the limit, which does not count before the
// type is user, then the limit type, the detection type and the priority. So at no time is
// the port allowed less than both before and after. A setting that the port has already is
// not sent. After each request the port is read until it shows the change, for a few
// seconds. If it does not, the rest is not sent, what was set stays, and the error says what
// the port has now, or that this is NOT KNOWN. No request is sent twice, unless w has a
// client of your own that does so. Once the change has begun, it goes on for up to a
// minute even if ctx ends. At the end the port's other settings must be as before. That a
// change does not interrupt the power of the port is not known.
func (w *Writer) SetPoEConfig(ctx context.Context, port int, c model.PoEConfig, force bool) error {
	want, err := poeCodesFor(w.model, c)
	if err != nil {
		return err
	}
	if err := w.checkPort(port); err != nil {
		return err
	}
	if err := w.guard(port, force); err != nil {
		return err
	}
	vendor := c != model.PoEConfig{Priority: c.Priority}
	before, err := w.readPoECodes(ctx, port, vendor)
	if err != nil {
		return fmt.Errorf("nothing was sent: %w", err)
	}
	if before.priority == notShown {
		return errSNMP("port %d has no PoE priority, so it is no PoE port", port)
	}
	if vendor {
		if err := w.checkPoETable(ctx, port, c, want, before, force); err != nil {
			return err
		}
	}
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("nothing was sent: %w", err)
	}
	ctx, cancel := w.finishAccess(ctx)
	defer cancel()

	v, _ := GetVendorOids(w.model) // the refusals above leave only models that have them
	steps := cellSteps[poeCodes]{w, fmt.Sprintf("the PoE configuration of port %d", port),
		func(ctx context.Context) (poeCodes, error) {
			now, err := w.readPoECodes(ctx, port, vendor)
			if err == nil && now.admin == notShown && now.priority == notShown {
				err = errSNMP("the switch shows no PoE port %d any more", port)
			}
			return now, err
		}, poeCodes.describe, before}
	expected, now := before, before
	for _, s := range []struct {
		column, letter string
		want           int64
		cell           func(*poeCodes) *int64
	}{
		{v.PoELimit, "u", want.limit, func(p *poeCodes) *int64 { return &p.limit }},
		{v.PoELimitType, "i", want.limitType, func(p *poeCodes) *int64 { return &p.limitType }},
		{v.PoEDetection, "i", want.detection, func(p *poeCodes) *int64 { return &p.detection }},
		{PethPsePortPriority, "i", want.priority, func(p *poeCodes) *int64 { return &p.priority }},
	} {
		if s.want == notShown {
			continue
		}
		*s.cell(&expected) = s.want
		if *s.cell(&now) == s.want {
			continue
		}
		now, err = steps.step(ctx, now, SetVarbind{OID: fmt.Sprintf("%s.1.%d", s.column, port), Value: s.want, TypeLetter: s.letter},
			func(p poeCodes) bool {
				return *s.cell(&p) == s.want && (s.column != v.PoELimitType || !p.isUser() || p.limit == expected.limit)
			})
		if err != nil {
			return err
		}
	}
	if !now.isUser() {
		expected.limit = now.limit // it does not count, and the switch may show what it likes
	}
	if now != expected {
		return steps.mismatch(fmt.Sprintf("it was changed, but not only as requested. The port should have %s, and has %s", expected.describe(), now.describe()), now)
	}
	return nil
}

// checkPoETable returns an error if NETGEAR's table does not show that the change c, whose
// codes are want, can be made and checked on a port that now has before.
func (w *Writer) checkPoETable(ctx context.Context, port int, c model.PoEConfig, want, before poeCodes, force bool) error {
	if before.limit == notShown && before.limitType == notShown && before.detection == notShown {
		return fmt.Errorf("model %q: the switch shows no settings of port %d in NETGEAR's PoE table (agentPethPsePortTable), so its firmware does not "+
			"have them or does not show them to this community. Nothing was sent; use the HTTP backend: %w", w.model.Key, port, model.ErrUnsupportedCapability)
	}
	// A code that the MIB does not have says that the others may mean something else too, so
	// it stops every change. Codes that are in the MIB prove nothing: a table whose columns
	// have other meanings, but small numbers too, looks the same.
	for _, shown := range []struct {
		what  string
		code  int64
		known bool
	}{
		{"limit type", before.limitType, poeLimitTypes[before.limitType] != ""},
		{"detection type", before.detection, poeDetectionTypes[before.detection] != ""},
		{"code for high power", before.highPower, before.highPower == 1 || before.highPower == 2},
	} {
		if shown.code != notShown && !shown.known {
			return errSNMP("PoE port %d has the %s %d, which is not in NETGEAR's MIB, so the other columns may mean something else too. "+
				"Nothing was sent; use the HTTP backend", port, shown.what, shown.code)
		}
	}
	limits := want.limit != notShown || want.limitType != notShown
	if limits && before.limitType == notShown {
		return errSNMP("PoE port %d: the switch shows no limit type. Nothing was sent; use the HTTP backend", port)
	}
	if want.detection != notShown && before.detection == notShown {
		return errSNMP("PoE port %d: the switch shows no detection type. Nothing was sent; use the HTTP backend", port)
	}
	if !limits {
		return nil
	}

	v, _ := GetVendorOids(w.model)
	var least, most, power int64
	if err := w.readPoECells(ctx, port, []poeCell{{v.PoELimitMin, &least}, {v.PoELimitMax, &most}, {v.PoEPowerMw, &power}}); err != nil {
		return fmt.Errorf("nothing was sent: %w", err)
	}
	now := before.status(port)
	// The MIB says milliwatts. A limit in watts, or in tenths of them, shows here.
	inMw := func(value int64) bool { return value >= poe.MinLimitMw && value <= poe.MostPortMw }
	user := c.PowerLimitMw != nil || want.limitType != notShown && want.isUser()
	if user {
		if most < poe.MinLimitMw {
			shown := "does not show the highest limit that the port takes"
			if most != notShown {
				shown = fmt.Sprintf("gives %d as the highest limit that the port takes, which is not one in mW", most)
			}
			return fmt.Errorf("model %q: the switch %s. Its firmware may have an older PoE table, without the limits. "+
				"Nothing was sent to port %d; use the HTTP backend: %w", w.model.Key, shown, port, model.ErrUnsupportedCapability)
		}
		now.MaxPowerMw = model.Ptr(int(most))
		for _, shown := range []struct {
			what  string
			value int64
		}{{"the highest limit that the port takes", most}, {"the stored limit", before.limit}} {
			if shown.value != notShown && shown.value != 0 && !inMw(shown.value) {
				return errSNMP("PoE port %d: the switch gives %d as %s. In mW, the unit of NETGEAR's MIB, that is outside %d-%d, so the unit is in doubt. "+
					"Nothing was sent; use the HTTP backend", port, shown.value, shown.what, poe.MinLimitMw, poe.MostPortMw)
			}
		}
		if err := poe.CheckLimit(c, now, 1); err != nil {
			return err
		}
		limit := before.limit
		if want.limit != notShown {
			limit = want.limit
		}
		if limit < least {
			return fmt.Errorf("PoE port %d: a power limit of %d mW is below %d mW, the least that the switch says the port takes. Nothing was sent: %w",
				port, limit, least, model.ErrConfig)
		}
	}
	if before.admin == 1 {
		if power == notShown {
			return errSNMP("PoE port %d has no row in the vendor power column, so it is not known whether the change takes power away. Nothing was sent", port)
		}
		now.PowerMw = model.Ptr(int(power))
	}
	if force {
		return nil
	}
	return poe.CheckDraw(c, now)
}
