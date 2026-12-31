package snmp

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/mithro/go-netgear-switch-library/model"
)

// SaveConfigOids holds the two OIDs that [Writer.SaveConfig] uses on one model,
// both from agentSystemGroup of NETGEAR-SWITCHING-MIB. Get them from
// [GetSaveConfigOids].
//
// Do not work out other OIDs from these. Their neighbours clear the
// configuration (.3.2.0), reset the switch (.3.10.0), erase the startup
// configuration (.3.12.0) and restore the factory defaults (.3.13.0).
//
// On 2026-12-12 a real GSM7252PS and a real S3300 were asked to save by
// net-snmp's snmpset. Before that Save read 2 and Status 3. Both accepted the
// request, and Status then read 3, 2, 3, with 2 lasting about 5.8 s on the
// GSM7252PS and 0.4 to 0.9 s on the S3300. SaveConfig itself has not been run
// on a real switch, and nobody compared the startup configuration or restarted
// a switch.
type SaveConfigOids struct {
	// Save is agentSaveConfig.0. Writing 1 (enable) starts a save.
	Save string
	// Status is agentSaveConfigStatus.0, which can only be read. Its values are
	// those of [model.SaveConfigStatus].
	Status string
	// WriteVerified reports whether SaveConfig was checked on this model's
	// hardware. It is false for both models.
	WriteVerified bool
}

// saveConfigEnable is the only value SaveConfig ever writes, enable(1).
const saveConfigEnable = 1

// saveConfigOids lists the models whose agent was read answering both OIDs.
// The M4300 shares the 4526.10 subtree, but nobody has read these objects
// there, so it is not listed.
var saveConfigOids = map[string]SaveConfigOids{
	"gsm7252ps": {
		Save:   "1.3.6.1.4.1.4526.10.1.3.1.0",
		Status: "1.3.6.1.4.1.4526.10.1.3.11.0",
	},
	"gsm7228ps": { // the S3300
		Save:   "1.3.6.1.4.1.4526.11.1.3.1.0",
		Status: "1.3.6.1.4.1.4526.11.1.3.11.0",
	},
}

// GetSaveConfigOids returns the save OIDs of m. Only gsm7252ps and gsm7228ps
// (S3300) have them here, because only their agents were seen answering. Any
// other model gives an error wrapping [model.ErrUnsupportedCapability].
func GetSaveConfigOids(m *model.SwitchModel) (SaveConfigOids, error) {
	if o, ok := saveConfigOids[m.Key]; ok {
		return o, nil
	}
	known := make([]string, 0, len(saveConfigOids))
	for key := range saveConfigOids {
		known = append(known, key)
	}
	sort.Strings(known)
	return SaveConfigOids{}, fmt.Errorf("model %q: saving the running configuration over SNMP is only supported on %s "+
		"(the models whose agent was read answering the save objects); no other model's agent has been checked. "+
		"A FASTPATH switch can save over its command line instead, backend ssh or telnet: %w",
		m.Key, strings.Join(known, ", "), model.ErrUnsupportedCapability)
}

// ParseSaveConfigStatus returns the save status from the answer to a GET of
// oid, which is the Status of [SaveConfigOids]. A missing row, an absent
// object, a value that is not an integer and a number the MIB does not define
// give an error wrapping [model.ErrSNMP].
func ParseSaveConfigStatus(rows []Row, oid string) (model.SaveConfigStatus, error) {
	matching := rowsFor(rows, oid)
	if len(matching) != 1 {
		return 0, errSNMP("expected exactly one answer for agentSaveConfigStatus (%s), got %d", oid, len(matching))
	}
	row := matching[0]
	if AbsentTypes[row.SnmpType] {
		return 0, errSNMP("agentSaveConfigStatus (%s) is absent on this agent (%s)", oid, row.SnmpType)
	}
	v, ok := row.Value.(int64)
	if !ok {
		return 0, errSNMP("agentSaveConfigStatus (%s) is not an INTEGER: %#v", oid, row.Value)
	}
	if v < int64(model.SaveNotInitiated) || v > int64(model.SaveFailed) {
		return 0, errSNMP("agentSaveConfigStatus (%s) answered %d, which is not one of notInitiated(1), "+
			"savingInProcess(2), savingComplete(3), savingFailed(4)", oid, v)
	}
	return model.SaveConfigStatus(v), nil
}

// SaveConfigTimeouts sets how long [Writer.SaveConfig] waits and how often it
// reads the status. Start from [DefaultSaveConfigTimeouts] and change what you
// need.
type SaveConfigTimeouts struct {
	// Timeout is how long the status may stay short of complete after the
	// request. It is checked after each read, so a slow answer can exceed it.
	Timeout time.Duration
	// PollInterval is the least time from the start of one status read to the
	// start of the next, once FastWindow has passed.
	PollInterval time.Duration
	// FastInterval is the same for the first FastWindow and for the read
	// before the request. It must be shorter than the time savingInProcess
	// lasts, or that state can be stepped over: the S3300 showed it from 0.142 s
	// to 0.572 s after the SET at least, so for 0.43 s or more. Even then it is
	// seen only if the answers come promptly: a read that is lost or takes
	// longer than that can miss it, and the save is then not confirmed.
	FastInterval time.Duration
	// FastWindow is how long after the request FastInterval applies.
	FastWindow time.Duration
	// Settle is used only if the status was already complete or failed before
	// the request and nothing else has been read since: how long to keep
	// reading in case it is slow to change. Both real switches left complete
	// within 0.15 s.
	Settle time.Duration
}

// DefaultSaveConfigTimeouts returns 60 s for Timeout, 1 s for PollInterval, 250
// ms for FastInterval, 10 s for FastWindow and 3 s for Settle.
func DefaultSaveConfigTimeouts() SaveConfigTimeouts {
	return SaveConfigTimeouts{
		Timeout:      60 * time.Second,
		PollInterval: time.Second,
		FastInterval: 250 * time.Millisecond,
		FastWindow:   10 * time.Second,
		Settle:       3 * time.Second,
	}
}

// intervalAfter is the least time between read starts, elapsed after the request.
func (t SaveConfigTimeouts) intervalAfter(elapsed time.Duration) time.Duration {
	if elapsed < t.FastWindow {
		return t.FastInterval
	}
	return t.PollInterval
}

// saveWatch decides what a sequence of status reads means. It does no I/O.
type saveWatch struct {
	modelKey string
	oids     SaveConfigOids
	before   model.SaveConfigStatus
	timeouts SaveConfigTimeouts
	started  time.Time

	seen     []model.SaveConfigStatus
	settleBy time.Time // zero until settling is first called
}

func (w *saveWatch) failure(format string, args ...any) error {
	return &model.WriteVerificationError{
		Msg: fmt.Sprintf("model %q: %s. Status before the request: %s; after: %v. "+
			"The running configuration is NOT known to be saved", w.modelKey, fmt.Sprintf(format, args...), w.before, w.seen),
		Before: w.before,
		After:  w.seen,
	}
}

// settling reports whether to keep reading although the status is final, because
// it is still the one from before the request and may be about to change.
func (w *saveWatch) settling(now time.Time) bool {
	if w.settleBy.IsZero() {
		w.settleBy = now.Add(w.timeouts.Settle)
	}
	return now.Before(w.settleBy)
}

// observe takes one status read at now. done is false while polling must go on.
func (w *saveWatch) observe(status model.SaveConfigStatus, now time.Time) (result model.SaveConfigResult, done bool, err error) {
	if len(w.seen) == 0 || w.seen[len(w.seen)-1] != status {
		w.seen = append(w.seen, status)
	}
	switch status {
	case model.SaveFailed:
		stale := ""
		if w.before == status && len(w.seen) == 1 {
			if w.settling(now) {
				return result, false, nil
			}
			stale = "; it read savingFailed before the request too, and nothing else since, so this may be the earlier failure"
		}
		return result, false, w.failure("the switch reports the save FAILED (savingFailed, %s)%s", w.oids.Status, stale)
	case model.SaveComplete:
		// An idle switch reads complete too, so only a change around the
		// request shows that this save ran. seen has more than one entry only
		// if some other status was read before this one.
		confirmed := w.before != model.SaveComplete || len(w.seen) > 1
		if !confirmed && w.settling(now) {
			return result, false, nil
		}
		unconfirmed := ""
		if !confirmed {
			unconfirmed = "the status read complete before the request and at every poll after it, as on an idle switch"
		}
		return model.SaveConfigResult{
			ModelKey:      w.modelKey,
			StatusBefore:  w.before,
			StatusesAfter: w.seen,
			Confirmed:     confirmed,
			Unconfirmed:   unconfirmed,
			WriteVerified: w.oids.WriteVerified,
		}, true, nil
	default:
		if !now.Before(w.started.Add(w.timeouts.Timeout)) {
			return result, false, w.failure("after the save request the status did not reach savingComplete within %s (%s)",
				formatSeconds(w.timeouts.Timeout), w.oids.Status)
		}
		return result, false, nil
	}
}

func (w *Writer) saveConfigStatus(ctx context.Context, oid string) (model.SaveConfigStatus, error) {
	rows, err := w.client.Get(ctx, []string{oid})
	if err != nil {
		return 0, err
	}
	return ParseSaveConfigStatus(rows, oid)
}

// SaveConfig saves the running configuration to non-volatile memory. It asks
// for the save with one SET request and then reads the status until the switch
// says the save is complete. All of the running configuration is saved,
// including changes made by others. The last argument, force, is ignored.
//
// It works on gsm7252ps and gsm7228ps (S3300). It has not been verified on
// hardware; see [SaveConfigOids]. An idle switch reports a complete save too,
// so check Confirmed in the [model.SaveConfigResult].
//
// [GoSNMPClient] sends a SET again if no answer comes in time (10 s and one
// retry by default). If only the answer was lost, the switch gets the request
// twice.
//
// Errors, which say whether the request was sent, except for the first:
//
//   - [model.ErrUnsupportedCapability]: another model. Nothing is sent, not
//     even a read.
//   - [model.ErrSNMP]: the status could not be read before the request (nothing
//     sent), the request failed, or the status could not be read afterwards.
//   - [*model.WriteVerificationError]: a save was already running (nothing
//     sent), the switch reported that the save failed, or it did not complete
//     within timeouts.Timeout.
//   - the error of ctx, if it ended first.
func (w *Writer) SaveConfig(ctx context.Context, timeouts SaveConfigTimeouts, _ bool) (model.SaveConfigResult, error) {
	var none model.SaveConfigResult
	oids, err := GetSaveConfigOids(w.model)
	if err != nil {
		return none, err
	}
	readStart := w.clock()
	before, err := w.saveConfigStatus(ctx, oids.Status)
	if err == nil {
		err = ctx.Err()
	}
	if err != nil {
		return none, fmt.Errorf("save_config on model %q: no save request was sent: %w", w.model.Key, err)
	}
	if before == model.SaveInProcess {
		// A second request could not be told apart from the running save.
		return none, &model.WriteVerificationError{
			Msg: fmt.Sprintf("model %q: a save is already in process (%s reads savingInProcess); "+
				"not sending another request. Nothing was sent", w.model.Key, oids.Status),
			Before: before,
			After:  before,
		}
	}
	vb, err := NewSetVarbind(oids.Save, saveConfigEnable, "i")
	if err != nil {
		return none, err
	}
	if err := w.client.Set(ctx, vb); err != nil {
		return none, fmt.Errorf("save_config on model %q: SET %s = %d (INTEGER enable) failed. The SNMP client sends a request "+
			"again if no answer comes, so even if the switch refused this one, an earlier one may have been carried out. "+
			"The running configuration is NOT known to be saved: %w", w.model.Key, oids.Save, saveConfigEnable, err)
	}

	watch := saveWatch{modelKey: w.model.Key, oids: oids, before: before, timeouts: timeouts, started: w.clock()}
	unknown := func(err error) error {
		return model.NotReadBack(fmt.Sprintf("save_config on model %q", w.model.Key),
			fmt.Errorf("the status of the save could not be followed (%s), so whether the configuration was saved is NOT KNOWN: %w", oids.Status, err))
	}
	for {
		now := w.clock()
		next := readStart.Add(timeouts.intervalAfter(now.Sub(watch.started)))
		if pause := next.Sub(now); pause > 0 {
			if err := w.sleep(ctx, pause); err != nil {
				return none, unknown(err)
			}
		}
		readStart = w.clock()
		status, err := w.saveConfigStatus(ctx, oids.Status)
		if err != nil {
			return none, unknown(err)
		}
		result, done, err := watch.observe(status, w.clock())
		if err != nil || done {
			return result, err
		}
	}
}
