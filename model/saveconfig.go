package model

import (
	"fmt"
	"slices"
)

// SaveConfigStatus is agentSaveConfigStatus, how the switch says a save is
// going. The values are those of NETGEAR-SWITCHING-MIB (agentSystemGroup
// object 11).
type SaveConfigStatus int

// The SaveConfigStatus values.
const (
	SaveNotInitiated SaveConfigStatus = 1
	SaveInProcess    SaveConfigStatus = 2
	SaveComplete     SaveConfigStatus = 3
	SaveFailed       SaveConfigStatus = 4
)

// String returns the name the Python library, the CLI and the MCP server use.
func (s SaveConfigStatus) String() string {
	switch s {
	case SaveNotInitiated:
		return "NOT_INITIATED"
	case SaveInProcess:
		return "SAVING_IN_PROCESS"
	case SaveComplete:
		return "SAVING_COMPLETE"
	case SaveFailed:
		return "SAVING_FAILED"
	default:
		return fmt.Sprintf("SaveConfigStatus(%d)", int(s))
	}
}

// SaveConfigResult is what a configuration save was seen to do, mirroring
// Python models.SaveConfigResult.
//
// The status reads SaveComplete on a switch that was never asked to save, so
// SaveComplete after the request does not by itself prove that this save ran.
// A failed save, a status stuck short of complete and a refused request are
// errors, not results.
type SaveConfigResult struct {
	ModelKey string `json:"model_key"`
	// StatusBefore was read just before the request was sent.
	StatusBefore SaveConfigStatus `json:"status_before"`
	// StatusesAfter is every distinct status read after the request, in order,
	// with consecutive repeats collapsed. SaveConfig never leaves it empty.
	StatusesAfter []SaveConfigStatus `json:"statuses_after"`
	// Confirmed is true only if the final status is SaveComplete and the status
	// reacted to the request: it was not SaveComplete before, or it was seen to
	// leave SaveComplete after. If false, the save may have run, but nothing
	// observed shows it.
	Confirmed bool `json:"confirmed"`
	// WriteVerified is false until this library's own save has been run on this
	// model's hardware and the saved configuration compared. See
	// snmp.SaveConfigOids.
	WriteVerified bool `json:"write_verified"`
}

// StatusAfter returns the final status read, or 0 if there is none, as in a zero
// SaveConfigResult.
func (r SaveConfigResult) StatusAfter() SaveConfigStatus {
	if len(r.StatusesAfter) == 0 {
		return 0
	}
	return r.StatusesAfter[len(r.StatusesAfter)-1]
}

// InProcessSeen reports whether SaveInProcess was read after the request.
func (r SaveConfigResult) InProcessSeen() bool {
	return slices.Contains(r.StatusesAfter, SaveInProcess)
}
