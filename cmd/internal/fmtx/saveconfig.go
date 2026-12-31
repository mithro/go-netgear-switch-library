package fmtx

import (
	"fmt"
	"strings"

	"github.com/mithro/go-netgear-switch-library/model"
)

// SaveConfigReport is a [model.SaveConfigResult] in the form that gngsw and
// gngsw-mcp print. A status is its name, such as "SAVING_COMPLETE".
type SaveConfigReport struct {
	// Model is the registry key.
	Model string `json:"model"`
	// StatusBefore is the status just before the request.
	StatusBefore string `json:"status_before,omitempty"`
	// StatusesAfter lists the statuses seen after it, in order, without
	// repeats.
	StatusesAfter []string `json:"statuses_after,omitempty"`
	// Said is what the switch answered over the command line, which has no status.
	Said string `json:"said,omitempty"`
	// AlsoSaid is the part of it that puts the save in doubt.
	AlsoSaid string `json:"also_said,omitempty"`
	// InProcessSeen reports whether the switch was seen saving.
	InProcessSeen bool `json:"in_process_seen"`
	// Confirmed reports whether the status showed that this save ran.
	Confirmed bool `json:"confirmed"`
	// Unconfirmed says why a save is not confirmed.
	Unconfirmed string `json:"unconfirmed,omitempty"`
	// WriteVerified is false until a save was checked on this model's hardware.
	WriteVerified bool `json:"write_verified"`
}

// NewSaveConfigReport returns the report of r.
func NewSaveConfigReport(r model.SaveConfigResult) SaveConfigReport {
	after := make([]string, len(r.StatusesAfter))
	for i, s := range r.StatusesAfter {
		after[i] = s.String()
	}
	before := ""
	if r.StatusBefore != 0 {
		before = r.StatusBefore.String()
	}
	return SaveConfigReport{
		Model:         r.ModelKey,
		StatusBefore:  before,
		StatusesAfter: after,
		Said:          r.Said,
		AlsoSaid:      r.AlsoSaid,
		InProcessSeen: r.InProcessSeen(),
		Confirmed:     r.Confirmed,
		Unconfirmed:   r.Unconfirmed,
		WriteVerified: r.WriteVerified,
	}
}

// SaveConfigText returns r as text for people, with an explanation if the save
// was not confirmed.
func SaveConfigText(r SaveConfigReport) string {
	if r.StatusBefore == "" {
		return saveByCLIText(r)
	}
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

// saveByCLIText is SaveConfigText for a save over the command line.
func saveByCLIText(r SaveConfigReport) string {
	lines := []string{"model " + r.Model, fmt.Sprintf("the switch answered: %q", r.Said)}
	switch {
	case r.Confirmed:
		lines = append(lines, "CONFIRMED: the switch's log has a new line that says that it stored a configuration")
	case r.AlsoSaid != "":
		lines = append(lines, "NOT CONFIRMED: "+r.Unconfirmed, "Read what the switch said: the save may have FAILED")
	default:
		lines = append(lines, "NOT CONFIRMED: apart from that answer nothing shows the save: "+r.Unconfirmed)
		if r.Model != "gsm7228ps" {
			lines = append(lines, "This is the normal end on this model, and not a failure: only an S3300 is known to log a save. Saving again shows nothing more")
		} else {
			lines = append(lines, "This is not a failure. An S3300 was seen to log the saves of web logins; whether it logs this one is not known, so saving again may show nothing more")
		}
	}
	if !r.WriteVerified {
		lines = append(lines, "note: this write is not verified: no one compared the startup configuration or restarted a switch")
	}
	return strings.Join(lines, "\n")
}
