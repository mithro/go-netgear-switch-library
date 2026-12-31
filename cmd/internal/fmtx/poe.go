package fmtx

import (
	"strconv"
	"strings"

	"github.com/mithro/go-netgear-switch-library/model"
)

// PoeTable returns the PoE state and configuration of each port as a table.
func PoeTable(entries []model.PoEStatus) string {
	rows := make([][]string, len(entries))
	for i, e := range entries {
		rows[i] = []string{
			strconv.Itoa(e.Port),
			enabledWord(e.AdminEnabled),
			string(e.Detect),
			intOrDash(e.PowerMw),
			wordOrDash(e.PdClass),
			wordOrDash(e.Priority),
			wordOrDash(e.PowerMode),
			wordOrDash(e.LimitType),
			intOrDash(e.PowerLimitMw),
			intOrDash(e.MaxPowerMw),
			wordOrDash(e.DetectionType),
		}
	}
	return table([]string{"Port", "Admin", "Detect", "Power(mW)", "Class", "Priority", "Mode",
		"LimitType", "Limit(mW)", "Max(mW)", "Detection"}, rows)
}

// PoeBudgetTable returns the PoE power budget of each group as a table. A line
// below it says so if the unit of the powers is inferred, or not known.
func PoeBudgetTable(entries []model.PoEBudget) string {
	rows := make([][]string, len(entries))
	note := ""
	for i, e := range entries {
		rows[i] = []string{
			strconv.Itoa(e.Group),
			wordOrDash(e.OperStatus),
			intOrDash(e.NominalMw),
			intOrDash(e.ConsumedMw),
			intOrDash(e.ThresholdPercent),
		}
		if !e.PowerUnitConfirmed && e.NominalMw == nil && e.ConsumedMw == nil {
			note = "\nUNKNOWN UNIT: this switch gives the powers as bare numbers, and nothing says in which unit, so they are left out."
		} else if !e.PowerUnitConfirmed {
			note = "\nUNCONFIRMED UNIT: this switch gives bare numbers. That they are watts is inferred, not measured."
		}
	}
	return table([]string{"Group", "Status", "Nominal(mW)", "Consumed(mW)", "Threshold(%)"}, rows) + note
}

// wordOrDash is the word, or "-" if the backend did not report one.
func wordOrDash[T ~string](v *T) string {
	if v == nil || strings.TrimSpace(string(*v)) == "" {
		return "-"
	}
	return string(*v)
}
