package fastpath

import (
	"context"
	"fmt"
	"slices"
	"strings"

	"github.com/mithro/go-netgear-switch-library/internal/poe"
	"github.com/mithro/go-netgear-switch-library/model"
)

// The columns of "show poe port info all" that parsePoE reads. It finds them by
// name, because the M4300 leaves out the Temperature column of the GSM7252PS.
//
// "High Power" says whether the port supports high power. It is not the
// configured mode: a GSM7252PS prints Yes for ports whose web page says that the
// mode is Disable.
const (
	poeIntfHdr   = "Intf"
	poePowerHdr  = "Power (mW)" // drawn now
	poeStatusHdr = "Status"     // not "Fault Status"
	poeMaxHdr    = "Max Power (mW)"
	poeClassHdr  = "Class"
)

var poeColumns = []string{poeIntfHdr, poePowerHdr, poeStatusHdr, poeMaxHdr, poeClassHdr}

// poeDetectText maps a part of the Status text to a state, tried in this order.
var poeDetectText = []struct {
	substr string
	detect model.PoEDetect
}{
	{"delivering", model.PoEDetectDelivering},
	{"searching", model.PoEDetectSearching},
	{"disabled", model.PoEDetectDisabled},
	{"fault", model.PoEDetectFault},
}

// hasPoETable reports whether text has the table parsePoE reads.
func hasPoETable(text string) bool {
	names := headerColumns(text, "")
	for _, name := range poeColumns {
		if !slices.Contains(names, name) {
			return false
		}
	}
	return true
}

// parsePoE parses "show poe port info all". The switch prints no admin column, so
// AdminEnabled is inferred: a port that is searching or delivering is on.
func parsePoE(text string) ([]model.PoEStatus, error) {
	column := map[string]int{}
	last := 0
	names := headerColumns(text, "")
	for _, name := range poeColumns {
		i := slices.Index(names, name)
		if i < 0 {
			return nil, errCliCommand("the PoE table has no column %q; it has %q", name, names)
		}
		column[name] = i
		last = max(last, i)
	}
	var out []model.PoEStatus
	for _, cells := range iterTableRows(text, "") {
		if len(cells) <= last {
			continue
		}
		cell := func(name string) string { return strings.TrimSpace(cells[column[name]]) }
		port, ok := physPort(cell(poeIntfHdr))
		if !ok {
			continue
		}
		p := model.PoEStatus{Port: port, Detect: model.PoEDetectUnknown, PdClass: poe.Class(cell(poeClassHdr))}
		for _, d := range poeDetectText {
			if strings.Contains(strings.ToLower(cell(poeStatusHdr)), d.substr) {
				p.Detect = d.detect
				break
			}
		}
		p.AdminEnabled = p.Detect != model.PoEDetectDisabled
		var err error
		if p.PowerMw, err = poe.Milliwatts(cell(poePowerHdr), "mW"); err != nil {
			return nil, errCliCommand("PoE port %d: %v", port, err)
		}
		if p.MaxPowerMw, err = poe.Milliwatts(cell(poeMaxHdr), "mW"); err != nil {
			return nil, errCliCommand("PoE port %d: %v", port, err)
		}
		out = append(out, p)
	}
	if len(out) == 0 {
		return nil, errCliCommand("the PoE table has no port")
	}
	return out, nil
}

// GetPoE returns the state of each PoE port, with the most it can deliver and the
// class of its device, with one command. The switch prints no on/off setting
// here, so AdminEnabled is derived: it is false only when the port's status is
// "Disabled". On a model without PoE ports (m4300-24x) the error wraps
// [model.ErrUnsupportedCapability] and nothing is sent.
func (r *Reader) GetPoE(ctx context.Context) ([]model.PoEStatus, error) {
	statuses, err := r.poeState(ctx)
	if err != nil {
		return nil, err
	}
	if err := poe.CheckEveryPort(r.model, statuses); err != nil {
		return nil, errCliCommand("%q: %v", r.spec.PoeCmd, err)
	}
	return statuses, nil
}

// poeState is GetPoE without the check that every port is there. A write needs
// only its own port.
func (r *Reader) poeState(ctx context.Context) ([]model.PoEStatus, error) {
	if r.model.PoEPortCount == 0 {
		return nil, unsupportedReadOp(r.model.Key, "PoE (model has no PSE ports)")
	}
	text, err := r.show(ctx, r.spec.PoeCmd, hasPoETable)
	if err != nil {
		return nil, err
	}
	return parsePoE(text)
}

// PoEBudgetRefusal returns why the command line of model m cannot show the PoE
// power budget, or "" if it can. unverified is true when the only obstacle is
// that the output was never captured.
func PoEBudgetRefusal(m *model.SwitchModel) (reason string, unverified bool) {
	if m.PoEPortCount == 0 {
		return poe.NoPoE(m), false
	}
	spec, err := CLISpec(m)
	if err != nil {
		return err.Error(), false
	}
	if spec.PoeBudgetCmd == "" {
		return poe.MissingCapture(m, `the output of "show poe"`), true
	}
	return "", false
}

// GetPoEBudget returns the PoE power budget of each unit, with two commands. A
// model for which [PoEBudgetRefusal] gives a reason returns an error wrapping
// [model.ErrUnsupportedCapability], and nothing is sent.
//
// No stack has been read, and "show poe" might print only one of its units. So a
// unit that has ports in the PoE port table and no budget is an error.
func (r *Reader) GetPoEBudget(ctx context.Context) ([]model.PoEBudget, error) {
	if reason, _ := PoEBudgetRefusal(r.model); reason != "" {
		return nil, fmt.Errorf("%s: %w", reason, model.ErrUnsupportedCapability)
	}
	text, err := r.show(ctx, r.spec.PoeBudgetCmd, hasLabel("Unit"))
	if err != nil {
		return nil, err
	}
	budgets, err := parsePoEBudget(text)
	if err != nil {
		return nil, err
	}
	ports, err := r.show(ctx, r.spec.PoeCmd, hasPoETable)
	if err != nil {
		return nil, err
	}
	units := poePortUnits(ports)
	if len(units) == 0 {
		return nil, errCliCommand("%q lists no port", r.spec.PoeCmd)
	}
	for _, unit := range units {
		if !slices.ContainsFunc(budgets, func(b model.PoEBudget) bool { return fmt.Sprint(b.Group) == unit }) {
			return nil, errCliCommand("%q has no budget for unit %s, whose ports are in %q", r.spec.PoeBudgetCmd, unit, r.spec.PoeCmd)
		}
	}
	return budgets, nil
}

// poePortUnits returns the units whose ports the PoE port table lists: 1 for
// "1/0/7" and "1/g7".
func poePortUnits(text string) []string {
	var units []string
	for _, cells := range iterTableRows(text, "") {
		if _, ok := physPort(cells[0]); !ok {
			continue
		}
		unit, _, _ := strings.Cut(strings.TrimSpace(cells[0]), "/")
		if !slices.Contains(units, unit) {
			units = append(units, unit)
		}
	}
	return units
}

// parsePoEBudget parses "show poe". Both captures are of a single switch, with
// one unit. That a stack prints a block for each unit is an assumption.
func parsePoEBudget(text string) ([]model.PoEBudget, error) {
	var out []model.PoEBudget
	var unit string
	var fields map[string]string
	finish := func() error {
		if fields == nil {
			return nil
		}
		b, err := poe.Budget(unit, fields, poe.BudgetLabels{
			Status: "PSE Main Operational Status", Consumed: "Total Power Consumed", Threshold: "Usage Threshold",
		})
		if err != nil {
			return errCliCommand("show poe: %v", err)
		}
		if slices.ContainsFunc(out, func(o model.PoEBudget) bool { return o.Group == b.Group }) {
			return errCliCommand("show poe: unit %s twice", unit)
		}
		out = append(out, b)
		return nil
	}
	for _, line := range splitLines(text) {
		m := labelRE.FindStringSubmatch(line)
		if m == nil {
			continue
		}
		label, value := m[1], m[2]
		if label == "Unit" {
			if err := finish(); err != nil {
				return nil, err
			}
			unit, fields = value, map[string]string{}
			continue
		}
		if fields == nil {
			return nil, errCliCommand("show poe: %q comes before any unit", label)
		}
		if _, twice := fields[label]; twice {
			return nil, errCliCommand("show poe: %q twice in unit %s", label, unit)
		}
		fields[label] = value
	}
	if fields == nil {
		return nil, errCliCommand("show poe: no unit")
	}
	if err := finish(); err != nil {
		return nil, err
	}
	return out, nil
}
