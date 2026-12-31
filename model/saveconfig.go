package model

import (
	"fmt"
	"slices"
)

// SaveConfigStatus is what the switch says about saving its configuration. The
// numbers are those of agentSaveConfigStatus in NETGEAR-SWITCHING-MIB.
type SaveConfigStatus int

// States of a configuration save.
const (
	// SaveNotInitiated means that no save has been asked for.
	SaveNotInitiated SaveConfigStatus = 1
	// SaveInProcess means that a save is running.
	SaveInProcess SaveConfigStatus = 2
	// SaveComplete means that a save has finished. A switch that is idle also
	// reports it: both models read this before any request.
	SaveComplete SaveConfigStatus = 3
	// SaveFailed means that the last save failed.
	SaveFailed SaveConfigStatus = 4
)

// String returns the name used in the output of the commands, such as
// "SAVING_COMPLETE".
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

// SaveConfigResult is what a configuration save was seen to do.
//
// A switch that was never asked to save also reports [SaveComplete], so that
// status alone does not prove that this save ran; see Confirmed. A failed save,
// one that does not finish and a refused request are errors, not results.
type SaveConfigResult struct {
	// ModelKey is the registry key of the switch's model.
	ModelKey string `json:"model_key"`
	// StatusBefore was read just before the request was sent.
	// It is 0 over the command line, which has no status.
	StatusBefore SaveConfigStatus `json:"status_before"`
	// StatusesAfter is every distinct status read after the request, in order,
	// with consecutive repeats collapsed. It is empty over the command line only.
	StatusesAfter []SaveConfigStatus `json:"statuses_after"`
	// Said is what the switch answered over the command line, such as
	// "Configuration Saved!". Over SNMP it is empty.
	Said string `json:"said,omitempty"`
	// AlsoSaid is the part of the answer that puts the save in doubt: text after "saved", or a
	// line before it that sounds like a failure, such as "Flash write failed on unit 2".
	// Show it to whoever asked for the save, since it may have failed. If it is not empty,
	// Confirmed is false.
	AlsoSaid string `json:"also_said,omitempty"`
	// Confirmed is true only if something shows that this save ran. Over SNMP the
	// final status is then SaveComplete and the status reacted to the request: it was
	// not SaveComplete before, or it was seen to leave SaveComplete after. Over the
	// command line the switch's log has a new line about a stored configuration; its
	// answer alone does not count, and with AlsoSaid nothing does. If false, the save may
	// have run, but nothing observed shows it.
	Confirmed bool `json:"confirmed"`
	// Unconfirmed says why not, if Confirmed is false. Over SNMP the status read complete
	// all along. Over the command line the log has no such line or could not be read, or it
	// quotes AlsoSaid.
	Unconfirmed string `json:"unconfirmed,omitempty"`
	// WriteVerified is false until this library's own save has been run on this
	// model's hardware and the saved configuration compared. That is not the
	// case for any model yet.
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
