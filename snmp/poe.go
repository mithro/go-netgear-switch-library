package snmp

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"

	"github.com/mithro/go-netgear-switch-library/internal/poe"
	"github.com/mithro/go-netgear-switch-library/model"
)

// poeMaxRepetitions is the GETBULK max-repetitions for the PoE walks. A GS728TPP
// takes about 0.35 s a row, so 25 rows would come close to the client's 10 s.
const poeMaxRepetitions = 10

// fastpathPoEPriority and standardPoEPriority name the priority codes. Only one
// code was seen on each family (2026-12-30), and the web page of the same switch
// calls it Low. The other FASTPATH codes are from the PoE MIB in Netgear's archive
// for the M4300, which has four levels where RFC 3621 and Netgear's older copies have
// three; see POE-2 in docs/hardware-findings.md. Which list the gs728tpp follows is
// not known, so its other codes stay numbers.
var (
	fastpathPoEPriority = map[int64]model.PoEPriority{
		1: model.PoEPriorityCritical, 2: model.PoEPriorityHigh, 3: model.PoEPriorityMedium, 4: model.PoEPriorityLow,
	}
	standardPoEPriority = map[int64]model.PoEPriority{3: model.PoEPriorityLow}
)

// poeClassMap maps pethPsePortPowerClassifications: class0(1) to class4(5).
var poeClassMap = map[int64]model.PoEClass{
	1: model.PoEClass0, 2: model.PoEClass1, 3: model.PoEClass2, 4: model.PoEClass3, 5: model.PoEClass4,
}

// errPoEClassRowMissing means that a port was delivering in one walk and had no
// class in a later one. Either the later walk was cut short, or the port stopped
// delivering in between.
var errPoEClassRowMissing = errSNMP("a port that is delivering power has no class row")

// GetPoE reads the state of the PoE ports, with their priority and class.
//
// A model without PoE ports gives an error wrapping
// [model.ErrUnsupportedCapability] without contacting the switch. PowerMw comes
// from a vendor column and is nil on gs728tpp, which has none. That switch is
// also slow here: about 45 s for its 24 ports.
//
// An answer that lacks a port, or a value that every port has, is an error
// wrapping [model.ErrSNMP], since a walk can be cut short without one.
func (r *Reader) GetPoE(ctx context.Context) ([]model.PoEStatus, error) {
	out, err := r.poeWithConfig(ctx)
	if errors.Is(err, errPoEClassRowMissing) {
		// A second reading tells the two causes apart.
		return r.poeWithConfig(ctx)
	}
	return out, err
}

func (r *Reader) poeWithConfig(ctx context.Context) ([]model.PoEStatus, error) {
	state, err := r.poeStateRows(ctx)
	if err != nil {
		return nil, err
	}
	var power []Row
	if HasVendorOids(r.model) {
		vendor, err := GetVendorOids(r.model)
		if err != nil {
			return nil, err
		}
		if power, err = walkBulk(ctx, r.client, vendor.PoEPowerMw, poeMaxRepetitions); err != nil {
			return nil, err
		}
	}
	statuses, err := ParsePoe(state, power)
	if err != nil {
		return nil, err
	}
	if err := poe.CheckEveryPort(r.model, statuses); err != nil {
		return nil, errSNMP("%v", err)
	}
	if HasVendorOids(r.model) {
		// An idle port has a power row too. One that is turned off may lack it: a
		// GSM7252PS has it, and no port of the others was off when they were read.
		for _, s := range statuses {
			if s.AdminEnabled && s.PowerMw == nil {
				return nil, errSNMP("PoE port %d has no row in the vendor power column", s.Port)
			}
		}
	}
	priority, err := walkBulk(ctx, r.client, PethPsePortPriority, poeMaxRepetitions)
	if err != nil {
		return nil, err
	}
	class, err := walkBulk(ctx, r.client, PethPsePortClass, poeMaxRepetitions)
	if err != nil {
		return nil, err
	}
	if err := addPoEConfig(r.model, statuses, priority, class); err != nil {
		return nil, err
	}
	return statuses, nil
}

// poeStateRows walks the two columns that a write needs to check itself: whether
// PoE is on, and what each port is doing. On a GS728TPP this takes half as long
// as GetPoE.
func (r *Reader) poeStateRows(ctx context.Context) ([]Row, error) {
	if r.model.PoEPortCount == 0 {
		return nil, fmt.Errorf("%s: %w", poe.NoPoE(r.model), model.ErrUnsupportedCapability)
	}
	admin, err := walkBulk(ctx, r.client, PethPsePortAdmin, poeMaxRepetitions)
	if err != nil {
		return nil, err
	}
	detect, err := walkBulk(ctx, r.client, PethPsePortDetect, poeMaxRepetitions)
	if err != nil {
		return nil, err
	}
	return slices.Concat(admin, detect), nil
}

// addPoEConfig sets the priority and class of each port.
//
// Every port has a priority. The GS728TPP has a class for every port too, but a
// FASTPATH switch only for one that is delivering power (65 of 65 on three
// switches, 2026-12-30, and on no other port).
func addPoEConfig(m *model.SwitchModel, statuses []model.PoEStatus, priorityRows, classRows []Row) error {
	priorities, err := poeColumn(priorityRows, PethPsePortPriority)
	if err != nil {
		return err
	}
	classes, err := poeColumn(classRows, PethPsePortClass)
	if err != nil {
		return err
	}
	priorityNames := standardPoEPriority
	if HasVendorOids(m) {
		priorityNames = fastpathPoEPriority
	}
	for i := range statuses {
		s := &statuses[i]
		code, ok := priorities[s.Port]
		if !ok {
			return errSNMP("PoE port %d missing priority (col 7)", s.Port)
		}
		name, ok := priorityNames[code]
		if !ok {
			name = model.PoEPriority(strconv.FormatInt(code, 10))
		}
		s.Priority = &name

		code, ok = classes[s.Port]
		class := model.PoEClassUnknown
		switch {
		case ok:
			if class, ok = poeClassMap[code]; !ok {
				return errSNMP("PoE port %d has class code %d, outside 1-5 (col 10)", s.Port, code)
			}
		case !HasVendorOids(m):
			return errSNMP("PoE port %d missing class (col 10)", s.Port)
		case s.Delivering():
			return fmt.Errorf("PoE port %d: %w", s.Port, errPoEClassRowMissing)
		}
		s.PdClass = &class
	}
	return nil
}

// poeColumn indexes one column of pethPsePortTable by port.
func poeColumn(rows []Row, column string) (map[int]int64, error) {
	out := make(map[int]int64, len(rows))
	for _, row := range rows {
		index, ok := suffix(row, column)
		if !ok {
			continue
		}
		_, portText, _ := strings.Cut(index, ".") // <group>.<port>
		port, err := strconv.Atoi(portText)
		value, isInt := row.Value.(int64)
		if err != nil || !isInt {
			return nil, errOID(row.OID, "non-integer PoE value %s", formatValue(row.Value))
		}
		if _, twice := out[port]; twice {
			return nil, errOID(row.OID, "a second row for PoE port %d", port)
		}
		out[port] = value
	}
	return out, nil
}

// PoEConfigRefusal returns why the PoE configuration of model m cannot be changed
// over SNMP, or "" if it can. Even then only the priority can.
func PoEConfigRefusal(m *model.SwitchModel) string {
	switch {
	case m.PoEPortCount == 0:
		return poe.NoPoE(m)
	case !HasVendorOids(m):
		return fmt.Sprintf("model %q: of its SNMP codes for the PoE priority only the one for low is known; use the HTTP backend", m.Key)
	}
	return ""
}

// poePriorityCodes has the priorities that m offers. The web page of the gsm7252ps
// has no medium.
func poePriorityCodes(m *model.SwitchModel) map[int64]model.PoEPriority {
	codes := maps.Clone(fastpathPoEPriority)
	if m.Key == "gsm7252ps" {
		delete(codes, 3)
	}
	return codes
}

// SetPoEConfig changes the PoE priority of a port, on the switches with FASTPATH:
// gsm7228ps, gsm7252ps and m4300-16x. The other settings of c, and other models,
// give an error wrapping [model.ErrUnsupportedCapability], and nothing is sent. A
// protected port needs force.
//
// This was never tried on a real switch. The codes are from Netgear's MIB for the
// M4300, and only the one for low has been seen on a switch. If the switch does not
// answer, the client may send the request again, see [GoSNMPClient.SetMany], and the
// error says that it is not known whether the priority was changed. That the change does not interrupt
// the power of the port is not known either.
func (w *Writer) SetPoEConfig(ctx context.Context, port int, c model.PoEConfig, force bool) error {
	if reason := PoEConfigRefusal(w.model); reason != "" {
		return fmt.Errorf("%s: %w", reason, model.ErrUnsupportedCapability)
	}
	if err := poe.CheckChange(c); err != nil {
		return err
	}
	if c != (model.PoEConfig{Priority: c.Priority}) {
		return fmt.Errorf("model %q: over SNMP only the PoE priority can be changed; nothing was. For the power mode, "+
			"limit type, power limit and detection type use the HTTP backend: %w", w.model.Key, model.ErrUnsupportedCapability)
	}
	code, err := poe.Code("priority", *c.Priority, poePriorityCodes(w.model))
	if err != nil {
		return err
	}
	if err := w.checkPort(port); err != nil {
		return err
	}
	if err := w.guard(port, force); err != nil {
		return err
	}
	before, err := w.poePriority(ctx, port)
	if err != nil {
		return err
	}
	vb, err := NewSetVarbind(poePriorityOID(port), int(code), "i")
	if err != nil {
		return err
	}
	if err := w.client.Set(ctx, vb); err != nil {
		return fmt.Errorf("PoE priority of port %d: %w", port, err)
	}
	after, err := w.poePriority(ctx, port)
	if err != nil {
		return fmt.Errorf("PoE priority of port %d: the switch accepted the change, but it could not be verified: %w", port, err)
	}
	if after != code {
		return &model.WriteVerificationError{
			Msg:    fmt.Sprintf("PoE priority of port %d did not read back as %s (code %d)", port, *c.Priority, code),
			Before: before, After: after,
		}
	}
	return nil
}

func poePriorityOID(port int) string { return fmt.Sprintf("%s.1.%d", PethPsePortPriority, port) }

// poePriority returns the priority code of one port.
func (w *Writer) poePriority(ctx context.Context, port int) (int64, error) {
	rows, err := walkBulk(ctx, w.client, PethPsePortPriority, poeMaxRepetitions)
	if err != nil {
		return 0, err
	}
	for _, row := range rows {
		if row.OID == poePriorityOID(port) {
			if code, ok := row.Value.(int64); ok {
				return code, nil
			}
			return 0, errOID(row.OID, "non-integer PoE priority %s", formatValue(row.Value))
		}
	}
	return 0, errSNMP("port %d has no PoE priority, so it is no PoE port", port)
}

var poeSupplyStatusMap = map[int64]model.PoESupplyStatus{
	1: model.PoESupplyOn, 2: model.PoESupplyOff, 3: model.PoESupplyFaulty,
}

// PoEBudgetRefusal returns why the PoE power budget of model m cannot be read
// over SNMP, or "" if it can. unverified is true when the only obstacle is that
// nobody has measured the unit of its powers.
func PoEBudgetRefusal(m *model.SwitchModel) (reason string, unverified bool) {
	if m.PoEPortCount == 0 {
		return poe.NoPoE(m), false
	}
	if m.SNMPPoEBudget == nil {
		return fmt.Sprintf("model %q: the unit of pethMainPseTable is not measured "+
			"(UNVERIFIED-pending-capture); the MIB says watts, but switches differ", m.Key), true
	}
	return "", false
}

// GetPoEBudget reads the PoE power budget of each PSE group. A model for which
// [PoEBudgetRefusal] gives a reason returns an error wrapping
// [model.ErrUnsupportedCapability], without contacting the switch.
func (r *Reader) GetPoEBudget(ctx context.Context) ([]model.PoEBudget, error) {
	if reason, _ := PoEBudgetRefusal(r.model); reason != "" {
		return nil, fmt.Errorf("%s: %w", reason, model.ErrUnsupportedCapability)
	}
	rows, err := walkBulk(ctx, r.client, PethMainPseTable, poeMaxRepetitions)
	if err != nil {
		return nil, err
	}
	return ParsePoEBudget(rows, *r.model.SNMPPoEBudget)
}

// ParsePoEBudget builds the budget of each PSE group from a walk of
// [PethMainPseTable]. rules says how the model fills it in.
//
// A group without one of the four values, or a table without a group, is a walk
// that lost rows, and gives an error wrapping [model.ErrSNMP].
func ParsePoEBudget(rows []Row, rules model.SNMPPoEBudget) ([]model.PoEBudget, error) {
	columns := []struct{ name, oid string }{
		{"nominal power", PethMainPsePower},
		{"operating status", PethMainPseOperStatus},
		{"consumption", PethMainPseConsumption},
		{"usage threshold", PethMainPseThreshold},
	}
	values := make([]map[int]int64, len(columns))
	seen := map[int]bool{}
	for i, c := range columns {
		var err error
		if values[i], err = IndexIntColumn(rows, c.oid); err != nil {
			return nil, err
		}
		if c.oid == PethMainPseThreshold && rules.ThresholdOnlyGroups {
			continue
		}
		for group := range values[i] {
			seen[group] = true
		}
	}
	if len(seen) == 0 {
		return nil, errSNMP("no PSE group in pethMainPseTable (%s)", PethMainPseTable)
	}
	groups := make([]int, 0, len(seen))
	for group := range seen {
		groups = append(groups, group)
	}
	slices.Sort(groups)

	out := make([]model.PoEBudget, 0, len(groups))
	for _, group := range groups {
		for i, c := range columns {
			if _, ok := values[i][group]; !ok {
				return nil, errSNMP("PSE group %d has no %s row (%s.%d)", group, c.name, c.oid, group)
			}
		}
		nominal, code, consumed, threshold := values[0][group], values[1][group], values[2][group], values[3][group]
		status, ok := poeSupplyStatusMap[code]
		if !ok {
			return nil, errSNMP("PSE group %d has operating status %d, outside 1-3", group, code)
		}
		if nominal < 0 || consumed < 0 {
			return nil, errSNMP("PSE group %d has a negative power", group)
		}
		if err := poe.CheckThreshold(int(threshold)); err != nil {
			return nil, errSNMP("PSE group %d: %v", group, err)
		}
		b := model.PoEBudget{
			Group:              group,
			NominalMw:          model.Ptr(int(nominal) * rules.UnitMw),
			ConsumedMw:         model.Ptr(int(consumed) * rules.UnitMw),
			OperStatus:         &status,
			ThresholdPercent:   model.Ptr(int(threshold)),
			PowerUnitConfirmed: !rules.UnitInferred,
		}
		if nominal == 0 && rules.ZeroNominalIsUnknown {
			b.NominalMw = nil
		}
		out = append(out, b)
	}
	return out, nil
}
