package fmtx

import (
	"strings"

	"github.com/mithro/go-netgear-switch-library/model"
)

// SaveConfigReport is a [model.SaveConfigResult] in the form that gngsw and
// gngsw-mcp print. A status is its name, such as "SAVING_COMPLETE".
type SaveConfigReport struct {
	// Model is the registry key.
	Model string `json:"model"`
	// StatusBefore is the status just before the request.
	StatusBefore string `json:"status_before"`
	// StatusesAfter lists the statuses seen after it, in order, without
	// repeats.
	StatusesAfter []string `json:"statuses_after"`
	// InProcessSeen reports whether the switch was seen saving.
	InProcessSeen bool `json:"in_process_seen"`
	// Confirmed reports whether the status showed that this save ran.
	Confirmed bool `json:"confirmed"`
	// WriteVerified is false until a save was checked on this model's hardware.
	WriteVerified bool `json:"write_verified"`
}

// NewSaveConfigReport returns the report of r.
func NewSaveConfigReport(r model.SaveConfigResult) SaveConfigReport {
	after := make([]string, len(r.StatusesAfter))
	for i, s := range r.StatusesAfter {
		after[i] = s.String()
	}
	return SaveConfigReport{
		Model:         r.ModelKey,
		StatusBefore:  r.StatusBefore.String(),
		StatusesAfter: after,
		InProcessSeen: r.InProcessSeen(),
		Confirmed:     r.Confirmed,
		WriteVerified: r.WriteVerified,
	}
}

// SaveConfigText returns r as text for people, with an explanation if the save
// was not confirmed.
func SaveConfigText(r SaveConfigReport) string {
	lines := []string{
		"model " + r.Model,
		"status before the request:  " + r.StatusBefore,
		"statuses after the request: " + strings.Join(r.StatusesAfter, " -> "),
	}
	if r.Confirmed {
		lines = append(lines, "CONFIRMED: the status changed around this request and ended complete")
	} else {
		lines = append(lines, "NOT CONFIRMED: the status read savingComplete before the request "+
			"and at every poll after it, which is also what an idle switch reads. "+
			"The save may have run between two polls, or while the answer to one was late or lost; nothing observed shows it.")
	}
	if !r.WriteVerified {
		lines = append(lines, "note: the SET was accepted on this model's hardware on 2026-12-12 (status 3, 2, 3), "+
			"but this write is not verified: no one compared the startup configuration or restarted a switch")
	}
	return strings.Join(lines, "\n")
}
