package fastpath

// onswitch.go sends a command with which the switch makes or deletes something by itself,
// an SSH host key or its HTTPS certificate, and looks until that is done.

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/mithro/go-netgear-switch-library/model"
)

// How long to wait for what the switch makes, and between two looks. ASSUMED: nobody has
// recorded how long a switch takes.
const (
	makingWait   = 2 * time.Minute
	lookInterval = 2 * time.Second
)

// changeLooks is how often to look whether a deletion has worked, or whether the switch
// has begun to replace something. ASSUMED as well.
const changeLooks = 5

// refusalLooks is how often to look at the state before an answer that looks like a refusal
// is taken for one: other switches also begin lines about progress with "%".
const refusalLooks = 2

// onSwitch is one such command. P is what the switch says about its state.
type onSwitch[P any] struct {
	w       *Writer
	command string
	read    func(context.Context) (P, error)
	// there is whether the thing is there, and making whether the switch is making one.
	// nil is that it does not say.
	there, making func(P) *bool
	// replaces is set if the thing was there before it is made. Then only having seen the
	// switch at work shows that it is a new one.
	replaces bool
	// maybeReplaces is set also if it is not known whether the thing was there. Then after
	// an answer that looks like a refusal, what is there may be the old one.
	maybeReplaces bool
	// name is the state in an error, and whatNow that and what to do next.
	name, whatNow func(P) string

	// The words for the thing in the errors.
	it, all        string // "a key", "the keys"
	names, missing string // "names a host key of that type", "names no host key of that type"
	noWord         error  // why a deletion cannot be seen if the switch says nothing
}

// send sends the command once, in configuration mode, after which the state was before. The
// error wraps [ErrNothingChanged] if the switch never got it.
//
// If no prompt comes after it, the switch may be waiting for the answer to a question.
// [ShellDriver] then sends nothing more, not even the command that leaves the mode.
func (o onSwitch[P]) send(ctx context.Context, before P) (said string, err error) {
	session := o.w.session
	if err := run(ctx, session, o.w.spec.ConfigureCmd); err != nil {
		return "", fmt.Errorf("%w: %w", ErrNothingChanged, err)
	}
	said, err = session.Run(ctx, o.command)
	sent := !notSent(err)
	if err != nil && sent && CarriedBy(session) != model.BackendTelnet && CarriedBy(session) != model.BackendSSH {
		err = fmt.Errorf("%w. If the switch asked something, the question is still open on a serial console, where the next Enter could answer it", err)
	}
	// After an answer no question is open, so a new session answers none.
	if left := leaveMode(ctx, session, o.w.spec.ExitCmd, 1); left != nil && err == nil {
		renewSession(session, left)
	}
	if !sent {
		return "", fmt.Errorf("%w: %w", ErrNothingChanged, err)
	}
	if err != nil {
		return "", o.unknown("", before, err)
	}
	return strings.TrimSpace(said), nil
}

func isTrue(b *bool) bool  { return b != nil && *b }
func isFalse(b *bool) bool { return b != nil && !*b }

// awaitMade reads the state until the thing is there and none is being made. Only what
// looks like a refusal ends the wait early, if the state agrees: any other answer may say
// that the work began.
func (o onSwitch[P]) awaitMade(ctx context.Context, said string, before P) (P, error) {
	last := before
	deadline := o.w.clock().Add(makingWait)
	worked := false // whether one was being made at any look: then nothing was refused at first
	doubtful := o.maybeReplaces && rejectionRE.MatchString(said)
	for look := 1; ; look++ {
		page, err := o.read(ctx)
		if err != nil {
			return page, o.unread(said, last, err)
		}
		last = page
		there, making := o.there(page), o.making(page)
		worked = worked || isTrue(making)
		late := !o.w.clock().Before(deadline)
		done := isTrue(there) && !isTrue(making)
		switch {
		case done && worked && doubtful:
			return page, o.unknown(said, page, fmt.Errorf("the switch was seen making one, but that answer looks like a refusal, so %s that is there now may be the old one", o.it))
		case done && !doubtful && (worked || !o.replaces):
			return page, nil
		case !worked && look >= refusalLooks && rejectionRE.MatchString(said):
			return page, o.refused(said, page)
		case !worked && o.replaces && look >= changeLooks:
			return page, o.unknown(said, page, fmt.Errorf("the switch had %s before and was not seen making one, so whether this is a new one cannot be told", o.it))
		case late && isTrue(making):
			return page, o.unknown(said, page, fmt.Errorf("the switch was still generating %s after %s", o.it, makingWait))
		case late && (said != "" || making == nil || there == nil):
			return page, o.unknown(said, page, fmt.Errorf("after %s the switch %s", makingWait, o.missing))
		case late:
			return page, &model.WriteVerificationError{
				Msg:    fmt.Sprintf("%q was sent, but after %s the switch %s; %s", o.command, makingWait, o.missing, o.whatNow(page)),
				Before: o.name(before), After: o.name(page),
			}
		}
		if err := o.w.sleep(ctx, lookInterval); err != nil {
			return page, o.unknown(said, page, err)
		}
	}
}

// awaitDeleted reads the state until the switch says that the thing is not there. If it
// says nothing about it, that is no proof.
func (o onSwitch[P]) awaitDeleted(ctx context.Context, said string, before P) (P, error) {
	last := before
	for look := 1; ; look++ {
		page, err := o.read(ctx)
		if err != nil {
			return page, o.unread(said, last, err)
		}
		last = page
		there := o.there(page)
		switch {
		case isFalse(there):
			return page, nil
		case there != nil && look >= refusalLooks && rejectionRE.MatchString(said):
			return page, o.refused(said, page)
		case look < changeLooks:
		case there == nil:
			return page, o.unknown(said, page, o.noWord)
		case said != "":
			return page, o.unknown(said, page, fmt.Errorf("the switch still %s", o.names))
		default:
			return page, &model.WriteVerificationError{
				Msg:    fmt.Sprintf("%q was sent, but the switch still %s; %s", o.command, o.names, o.whatNow(page)),
				Before: o.name(before), After: o.name(page),
			}
		}
		if err := o.w.sleep(ctx, lookInterval); err != nil {
			return page, o.unknown(said, page, err)
		}
	}
}

// refused is the error of a command that the switch refused.
func (o onSwitch[P]) refused(said string, last P) error {
	return errAnswer(said, "%q: %s; that looks like a refusal, but look at %s before you send it again; %s", o.command, said, o.all, o.whatNow(last))
}

// unknown is the error of a command that was sent and whose effect was not seen.
func (o onSwitch[P]) unknown(said string, last P, err error) error {
	answer := ""
	if said != "" {
		answer = fmt.Sprintf(" and answered with %q", said)
	}
	return fmt.Errorf("%q was sent%s, but the outcome is NOT KNOWN; do not send it again: %w; %s", o.command, answer, err, o.whatNow(last))
}

// unread is unknown if the state cannot be read. A switch that said nothing to the command
// accepted it.
func (o onSwitch[P]) unread(said string, last P, err error) error {
	if said != "" {
		return o.unknown(said, last, err)
	}
	return errNotReadBack(fmt.Sprintf("%q", o.command), fmt.Errorf("what the switch has now is NOT KNOWN; do not send it again: %w; %s", err, o.whatNow(last)))
}

const saveWarning = "whether the change outlasts a restart without saving the configuration is not known: the manuals do not say"

// stackRisk says, for a stack, what generating keys or certificates can do to it.
const stackRisk = "this is a stack of %d units, and NETGEAR says that before the M4300 firmware 12.0.19.24 " +
	"this could make a stack unstable and the switch unreachable"
