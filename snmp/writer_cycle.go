package snmp

// writer_cycle.go: the PoE off->on re-arm state machine (CyclePoE /
// ClearPoEFault), ported field-for-field from
// src/netgear_switch/snmp_write.py's SnmpWriter._poe_rearm/cycle_poe/
// clear_poe_fault (the normative source; see D-WR §2.2-§2.7). Any
// discrepancy between this file and the Python source is a bug in this
// file.
//
// The single trickiest piece of the whole write surface (called out 3x in
// the Python source's own comments): the off->on re-arm is TWO SEPARATE
// single-varbind client.Set calls, each polled to completion BEFORE the
// next Set is issued -- NEVER one SetMany PDU carrying both varbinds for
// the same (duplicate) OID. Per-varbind ordering within one PDU carrying
// the same OID twice is undefined on real hardware (RFC 3416); a real
// agent may reject it or collapse it (last-wins), silently defeating the
// off->on re-arm.

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/mithro/go-netgear-switch-library/model"
)

// PoeCycleTimeouts sets how long [Writer.CyclePoE] and [Writer.ClearPoEFault]
// wait. A zero Off or On allows a single check, which usually fails on a real
// switch, so start from [DefaultPoeCycleTimeouts].
type PoeCycleTimeouts struct {
	// Off is how long to wait for the power and the link to go down.
	Off time.Duration
	// On is how long to wait for the port to come back.
	On time.Duration
	// Poll is the pause between two checks. The time a check itself takes comes
	// on top.
	Poll time.Duration
}

// DefaultPoeCycleTimeouts returns 30 s for Off, 60 s for On and 2 s for Poll.
func DefaultPoeCycleTimeouts() PoeCycleTimeouts {
	return PoeCycleTimeouts{Off: 30 * time.Second, On: 60 * time.Second, Poll: 2 * time.Second}
}

// poeIsOff reports whether status/portUp together indicate PoE has
// actually turned off: detect has settled to DISABLED or SEARCHING
// ("unused", per the coherence rule: admin-off -> detect=disabled) AND the
// port's link is actually down. All THREE conditions (status present,
// detect in that set, link down) are required simultaneously. Mirrors
// Python's module-level _poe_is_off.
func poeIsOff(status *model.PoEStatus, portUp bool) bool {
	return status != nil &&
		(status.Detect == model.PoEDetectDisabled || status.Detect == model.PoEDetectSearching) &&
		!portUp
}

// poeRecovered reports whether detect has left FAULT and settled to
// DELIVERING or SEARCHING -- looser than CyclePoE's recovery predicate
// (model.PoeCycleComplete, which is strict about a port that WAS delivering
// having to deliver again): used by ClearPoEFault, which doesn't require the
// port to actually be delivering power, just no longer faulted, whatever it
// was doing before the clear. Mirrors Python's module-level _poe_recovered
// EXACTLY -- before is unused (clearing a fault succeeds when the port has
// left FAULT, whatever it was doing beforehand), kept in the signature only
// so both recovery predicates poeRearm accepts share one shape (see
// model.PoeCycleComplete, which CyclePoE passes directly).
func poeRecovered(_, status *model.PoEStatus) bool {
	return status != nil &&
		(status.Detect == model.PoEDetectDelivering || status.Detect == model.PoEDetectSearching)
}

// poeRearm is the shared off->on re-arm primitive behind CyclePoE and
// ClearPoEFault. Ported from Python's SnmpWriter._poe_rearm -- see D-WR
// §2.6, the load-bearing piece of this whole slice.
//
// Phase 1: SET admin off (one Set), then poll poeIsOff (status+link) every
// timeouts.Poll until either satisfied or timeouts.Off elapses (measured
// from a deadline computed via w.clock() right after the SET) --
// exceeding it raises *model.WriteVerificationError. Phase 2: SET admin on
// (a SECOND, separate Set -- never combined with phase 1's into one
// SetMany), then poll onRecovered every timeouts.Poll until either
// satisfied or timeouts.On elapses -- exceeding it raises
// *model.WriteVerificationError with onTimeoutMessage(timeouts.On) as the
// message.
//
// Both poll loops check the predicate BEFORE ever sleeping (an
// already-satisfied predicate on the very first check returns immediately
// with zero sleeps/deadline checks) and re-read fresh status on every
// iteration via the Writer's internal reader (never cached), so a
// mid-poll state change is observed on the very next iteration.
//
// Any failure after the off SET, a cancelled ctx included, goes through
// restorePoE, so the port is not silently left without power.
func (w *Writer) poeRearm(
	ctx context.Context,
	port int,
	timeouts PoeCycleTimeouts,
	onRecovered func(before, now *model.PoEStatus) bool,
	onTimeoutMessage func(timeout time.Duration) string,
) (retErr error) {
	before, err := w.poeStatus(ctx, port)
	if err != nil {
		return err
	}
	if before == nil {
		// Without the state before there is nothing to restore on failure.
		return errSNMP("port %d has no PoE status, so its PoE was not changed", port)
	}

	// Phase 1: off, poll until unused/searching + link down.
	offVb, err := NewSetVarbind(poeAdminOID(port), 2, "i")
	if err != nil {
		return err
	}
	onSet := onNotSent
	defer func() {
		if retErr != nil {
			retErr = w.restorePoE(ctx, port, before, onSet, retErr)
		}
	}()
	// A failed SET is restored too: the switch may have acted on it and only
	// its answer been lost.
	if err := w.client.Set(ctx, offVb); err != nil {
		return err
	}
	deadline := w.clock().Add(timeouts.Off)
	for {
		status, err := w.poeStatus(ctx, port)
		if err != nil {
			return model.NotReadBack(fmt.Sprintf("turning PoE of port %d off", port), err)
		}
		portStatus, err := w.portStatus(ctx, port)
		if err != nil {
			return model.NotReadBack(fmt.Sprintf("turning PoE of port %d off", port), err)
		}
		up := portStatus != nil && portStatus.LinkUp
		if poeIsOff(status, up) {
			break
		}
		if !w.clock().Before(deadline) {
			return &model.WriteVerificationError{
				Msg:    fmt.Sprintf("PoE port %d did not turn off within %s", port, formatSeconds(timeouts.Off)),
				Before: before,
				After:  status,
			}
		}
		if err := w.sleep(ctx, timeouts.Poll); err != nil {
			return err
		}
	}

	// Phase 2: on, poll until the caller's recovery predicate is met.
	onVb, err := NewSetVarbind(poeAdminOID(port), 1, "i")
	if err != nil {
		return err
	}
	onSet = onUnanswered
	if err := w.client.Set(ctx, onVb); err != nil {
		return err
	}
	onSet = onAccepted
	deadline = w.clock().Add(timeouts.On)
	for {
		status, err := w.poeStatus(ctx, port)
		if err != nil {
			return model.NotReadBack(fmt.Sprintf("turning PoE of port %d on", port), err)
		}
		if onRecovered(before, status) {
			return nil
		}
		if !w.clock().Before(deadline) {
			return &model.WriteVerificationError{
				Msg:    onTimeoutMessage(timeouts.On),
				Before: before,
				After:  status,
			}
		}
		if err := w.sleep(ctx, timeouts.Poll); err != nil {
			return err
		}
	}
}

// poeRestoreTimeout bounds restorePoE. One PoE read took 23s on a GS728TPP
// (see PethPsePortAdmin), so it has to be well above that.
const poeRestoreTimeout = 60 * time.Second

// onSetState is how far poeRearm's on SET got.
type onSetState int

const (
	onNotSent    onSetState = iota
	onUnanswered            // sent, but it failed: the switch may still have acted on it
	onAccepted
)

// restorePoE runs after poeRearm failed with cause. It puts port's PoE admin
// back to what it was before the cycle, reads the port back, and returns cause
// with the outcome added. It ignores ctx's cancellation, so a cancelled cycle
// returns only after the port has been dealt with.
func (w *Writer) restorePoE(ctx context.Context, port int, before *model.PoEStatus, onSet onSetState, cause error) error {
	if !before.AdminEnabled && onSet == onNotSent {
		return addToError(cause, fmt.Sprintf("PoE on port %d was already off before this call and was not turned on", port))
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), poeRestoreTimeout)
	defer cancel()

	admin, state, wrong := 1, "on", "OFF"
	if !before.AdminEnabled {
		admin, state, wrong = 2, "off", "ON"
	}
	var setErr error
	if !before.AdminEnabled || onSet != onAccepted {
		vb, err := NewSetVarbind(poeAdminOID(port), admin, "i")
		if err != nil {
			return err
		}
		setErr = w.client.Set(ctx, vb)
	}
	// The read decides, not setErr: a refused off SET leaves the port on.
	status, readErr := w.poeStatus(ctx, port)
	known := readErr == nil && status != nil
	if known && status.AdminEnabled == before.AdminEnabled {
		note := fmt.Sprintf("PoE on port %d is %s, as before this call", port, state)
		switch {
		case !before.AdminEnabled:
		case onSet == onNotSent:
			note += ", but it may have been off in between"
		default: // poeIsOff: PoE was disabled, or searching without a link
			note += ", but it was off in between"
		}
		return addToError(cause, note)
	}
	note := fmt.Sprintf("PoE ON PORT %d WAS LEFT %s", port, wrong)
	if !known {
		note = fmt.Sprintf("PoE ON PORT %d MAY HAVE BEEN LEFT %s", port, wrong)
	}
	if setErr != nil {
		note += fmt.Sprintf(": turning it back %s failed: %v", state, setErr)
	}
	if readErr != nil {
		note += fmt.Sprintf(": its state could not be read: %v", readErr)
	}
	return addToError(cause, note)
}

// addToError adds note to err's message, keeping its type and chain.
func addToError(err error, note string) error {
	var verr *model.WriteVerificationError
	if errors.As(err, &verr) {
		verr.Msg += "; " + note
		return err
	}
	return fmt.Errorf("%w; %s", err, note)
}

// CyclePoE turns PoE on a port off, waits until it is off, turns it on, and
// waits until it is back. It blocks for up to timeouts.Off plus timeouts.On,
// plus the time the reads take. A protected port always needs force. A model
// without PoE ports gives an error wrapping [model.ErrUnsupportedCapability],
// and a port without a PoE status one wrapping [model.ErrSNMP]; neither is
// changed.
//
// The port counts as off when its detection state is disabled or searching and
// its link is down. It counts as back when it delivers power again, or, if it
// delivered none before, when it is searching for a device; see
// [model.PoeCycleComplete]. Afterwards PoE is on, even if it was off before.
//
// A wait that runs out gives a [*model.WriteVerificationError]. A device with
// its own power supply can keep the link up and cause this.
//
// If anything fails once PoE has been turned off, or ctx ends, the method puts
// PoE back as it was before it returns. This goes on after ctx has ended, for
// up to 60 seconds. The error then says how PoE was left. If it says that PoE
// was or may have been left off, call [Writer.SetPoE].
func (w *Writer) CyclePoE(ctx context.Context, port int, timeouts PoeCycleTimeouts, force bool) error {
	if err := w.checkPort(port); err != nil {
		return err
	}
	if err := w.guard(port, force); err != nil {
		return err
	}
	return w.poeRearm(ctx, port, timeouts,
		model.PoeCycleComplete,
		func(timeout time.Duration) string {
			return fmt.Sprintf("PoE port %d did not come back after the power cycle within %s", port, formatSeconds(timeout))
		},
	)
}

// ClearPoEFault clears a PoE fault by turning the port off and on, as
// [Writer.CyclePoE] does, with the same waits, errors, restoring of PoE and
// need for force on a protected port. It succeeds once the port is delivering
// power or searching for a device. It does not check first that there is a
// fault.
func (w *Writer) ClearPoEFault(ctx context.Context, port int, timeouts PoeCycleTimeouts, force bool) error {
	if err := w.checkPort(port); err != nil {
		return err
	}
	if err := w.guard(port, force); err != nil {
		return err
	}
	return w.poeRearm(ctx, port, timeouts, poeRecovered,
		func(timeout time.Duration) string {
			return fmt.Sprintf("PoE port %d still in FAULT after clear within %s", port, formatSeconds(timeout))
		},
	)
}

// formatSeconds renders d the way the timeout error messages want it
// ("<N>s"), mirroring Python's f"{timeouts.off_timeout}s" (a plain float
// render) closely enough for the message's asserted substrings ("did not
// turn off", "did not return to delivering", "still in FAULT") -- the
// exact numeric formatting isn't itself pinned by the test suite, only
// those substrings are.
func formatSeconds(d time.Duration) string {
	return fmt.Sprintf("%gs", d.Seconds())
}

// defaultSleep is the production Sleep implementation: it waits for d (a
// no-op if d <= 0) unless ctx is cancelled first, in which case it returns
// ctx.Err() -- letting a caller's context cancellation abort a stuck poll
// loop. This is a deliberate, Go-idiomatic improvement over Python's plain
// time.sleep/asyncio.sleep defaults (which can't be interrupted), while
// matching Python's default behavior (real elapsed time, uninterrupted)
// whenever no cancellation occurs.
func defaultSleep(ctx context.Context, d time.Duration) error {
	if d <= 0 {
		select {
		case <-ctx.Done():
			return ctx.Err()
		default:
			return nil
		}
	}
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-timer.C:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// WithClock replaces the clock and the pause used by [Writer.CyclePoE],
// [Writer.ClearPoEFault] and [Writer.SaveConfig], so that a test need not wait.
// sleep should return ctx.Err() if ctx ends. A nil argument keeps the default.
func WithClock(now func() time.Time, sleep func(ctx context.Context, d time.Duration) error) WriterOption {
	return func(w *Writer) {
		if now != nil {
			w.clock = now
		}
		if sleep != nil {
			w.sleep = sleep
		}
	}
}
