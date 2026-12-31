package poe

import (
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/mithro/go-netgear-switch-library/model"
)

// BudgetLabels are the labels that differ between the command line and the web
// pages. "Total Power (Main AC)" and "Power Source" are the same on both.
type BudgetLabels struct {
	Status    string // of the power supply
	Consumed  string // the power in use
	Threshold string // the usage threshold
	// BareNumbers lets the powers come without a unit. What they mean is then not
	// known, so both are nil and PowerUnitConfirmed is false. Elsewhere that is an error.
	BareNumbers bool
}

// Budget makes the budget of one group from the labels and values the switch
// prints. A power is a number and its unit, such as "384 W". A label that is
// missing, or a value that is not understood, is an error.
//
// A switch that runs from another source than its main supply is an error too:
// every capture says "Main AC", so which total then counts is not known.
func Budget(group string, fields map[string]string, labels BudgetLabels) (model.PoEBudget, error) {
	const nominal, source = "Total Power (Main AC)", "Power Source"
	for _, label := range []string{nominal, source, labels.Status, labels.Consumed, labels.Threshold} {
		if fields[label] == "" {
			return model.PoEBudget{}, fmt.Errorf("unit %s has no %q", group, label)
		}
	}
	if fields[source] != "Main AC" {
		return model.PoEBudget{}, fmt.Errorf("the power source is %q; only \"Main AC\" is captured", fields[source])
	}
	b := model.PoEBudget{PowerUnitConfirmed: true}
	var err error
	if b.Group, err = strconv.Atoi(group); err != nil {
		return b, fmt.Errorf("the unit %q is not a number", group)
	}
	for _, p := range []struct {
		label string
		mw    **int
	}{{nominal, &b.NominalMw}, {labels.Consumed, &b.ConsumedMw}} {
		if labels.BareNumbers && numberRE.MatchString(fields[p.label]) {
			b.PowerUnitConfirmed = false
		} else if *p.mw, err = power(fields[p.label]); err != nil {
			return b, fmt.Errorf("%q: %w", p.label, err)
		}
	}
	if !b.PowerUnitConfirmed {
		b.NominalMw, b.ConsumedMw = nil, nil
	}
	status := model.PoESupplyStatus(strings.ToLower(fields[labels.Status]))
	if !slices.Contains([]model.PoESupplyStatus{model.PoESupplyOn, model.PoESupplyOff, model.PoESupplyFaulty}, status) {
		return b, fmt.Errorf("%q is %q, not a known status", labels.Status, fields[labels.Status])
	}
	b.OperStatus = &status
	threshold, err := strconv.Atoi(fields[labels.Threshold])
	if err != nil {
		return b, fmt.Errorf("%q is %q, not a whole number", labels.Threshold, fields[labels.Threshold])
	}
	b.ThresholdPercent = &threshold
	return b, CheckThreshold(threshold)
}

func power(text string) (*int, error) {
	number, unit, _ := strings.Cut(text, " ")
	return Milliwatts(number, unit)
}

// CheckThreshold returns an error unless percent is 1 to 99, the range that RFC
// 3621 gives and that the web pages of the GSM7252PS and S3300 accept.
func CheckThreshold(percent int) error {
	if percent < 1 || percent > 99 {
		return fmt.Errorf("the usage threshold is %d, outside 1 to 99 percent", percent)
	}
	return nil
}

// NoPoE is why a model without PoE ports has no budget.
func NoPoE(m *model.SwitchModel) string {
	return fmt.Sprintf("model %q has no PoE (no PSE ports)", m.Key)
}

// MissingCapture is why a backend cannot read the budget of m yet. It is a
// missing capture, not a limit of the switch. needed says what to capture.
func MissingCapture(m *model.SwitchModel, needed string) string {
	return fmt.Sprintf("model %q: no capture shows the PoE power budget on this backend "+
		"(UNVERIFIED-pending-capture); needed: %s", m.Key, needed)
}
