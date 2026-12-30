package fmtx

import (
	"strings"

	"github.com/mithro/go-netgear-switch-library/model"
)

// SaveConfigReport is a model.SaveConfigResult as the CLI and the MCP server
// report it, mirroring Python format.save_config_report.
type SaveConfigReport struct {
	Model         string   `json:"model"`
	StatusBefore  string   `json:"status_before"`
	StatusesAfter []string `json:"statuses_after"`
	InProcessSeen bool     `json:"in_process_seen"`
	Confirmed     bool     `json:"confirmed"`
	WriteVerified bool     `json:"write_verified"`
}

// NewSaveConfigReport builds the report of r.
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

// SaveConfigText renders r as text, mirroring Python format.save_config_text
// except for why a save may go unseen.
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
