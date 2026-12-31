package fastpath

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/mithro/go-netgear-switch-library/model"
)

// What a switch says to "write memory". Nobody has recorded it on one of our models. That
// the command exists and asks before it saves is from NETGEAR's manuals for version 10.0
// (GSM7252PS) and 12.0 (M4300); no manual for the S3300's command line was found.
//
//   - "Configuration Not Saved!" is REPORTED: owners of an M4100, which has the same kind
//     of firmware, got it in NETGEAR's forum, after the line "Config file 'startup-config'
//     created successfully". So that line alone shows nothing.
//   - "Configuration Saved!" is ASSUMED to be its counterpart.
//
// An answer counts as "saved" only if a line holds that and nothing else but dots before
// it, which some commands print while they work. Every other text, such as
// "No configuration saved", is not known.
var (
	savedRE    = regexp.MustCompile(`(?im)^[. ]*configuration\s+saved(?:\s+successfully)?\s*[.!]?$`)
	notSavedRE = regexp.MustCompile(`(?i)[^\r\n]*\bnot\s+saved\b[^\r\n]*`)

	// troubleRE matches a line before "saved" that sounds like a failure. The words are
	// ASSUMED. Other lines there, such as the one about the file, are expected.
	troubleRE = regexp.MustCompile(`(?im)^.*\b(?:fail|error|unable|cannot|can't|could not|couldn't|not enough|insufficient|invalid|denied|timed out)[a-z]*\b.*$`)
	// dotsRE matches a line of dots only, which shows progress.
	dotsRE = regexp.MustCompile(`(?m)^[. ]+$`)
)

// saveConfirmRE matches the question of "write memory" that gets a "y", as a whole line.
// NETGEAR's manual for the M4300 says that there is one, but not its words, and no capture
// has them. All of them are ASSUMED: "Are you sure you want to save? (y/n)" is what the
// fake switches of this project and the Python one ask. Any other question is left open.
var saveConfirmRE = regexp.MustCompile(`(?i)^(?:.*[.!:?]\s*)?(?:(?:are you sure (?:that )?you (?:want|wish|would like)|would you like|do you (?:want|wish)) to )?` +
	`save(?: (?:the|this|these|them|it|your|all|any|current|running|unsaved|system|switch|startup|config|configuration|settings|changes|now|to|nvram|flash|memory))*` +
	`\s*\??\s*\(\s*y\s*/\s*n\s*\)$`)

// saveDangerRE matches words that must not come before the "y", in the question or in the
// text before it. A save does overwrite the saved configuration, so a real question could
// say that. But no capture shows it, and "overwrite" could as well be about a backup. To
// leave a question open costs only the save, so that word counts too.
var saveDangerRE = regexp.MustCompile(`(?i)\b(?:eras|delet|overwr|reset|reload|reboot|restart|factory|default|format|clear|remov|discard|wip)[a-z]*`)

// yesNoRE matches the end of a question.
var yesNoRE = regexp.MustCompile(`(?i)\(\s*y\s*/\s*n\s*\)`)

// firstQuestion returns the first question in text as a line, and where it ends.
func firstQuestion(text string) (question string, end int, asked bool) {
	at := yesNoRE.FindStringIndex(text)
	if at == nil {
		return "", 0, false
	}
	return pendingLine(text[:at[1]]), at[1], true
}

// saveAnswer is what a switch said to "write memory".
type saveAnswer struct {
	said   string // in lines, without the question; empty if it said nothing
	failed string // the line that says that it was refused or not saved, or empty
	saved  string // the line that says that it was saved, or empty
	other  string // what came after that line, or sounds like a failure before it
	doubt  bool   // an error came before the question, which was answered all the same
}

// judgeSave reads an answer without the echo and the prompt.
func judgeSave(text string) saveAnswer {
	lines := func(text string) string {
		var out []string
		for line := range strings.Lines(text) {
			if line = plainLine(line); line != "" {
				out = append(out, line)
			}
		}
		return strings.Join(out, "\n")
	}
	before := ""
	if _, end, asked := firstQuestion(text); asked {
		before = lines(text[:end])
		text = strings.TrimSpace(text[end:])
		// The echo of the answer. The next text may follow it at once.
		if rest, found := strings.CutPrefix(text, "y"); found && (rest == "" || rest[0] < 'a' || rest[0] > 'z') {
			text = rest
		}
	}
	a := saveAnswer{said: lines(text)}
	if at := savedRE.FindStringIndex(a.said); at != nil {
		a.saved = strings.TrimLeft(a.said[at[0]:at[1]], ". \n")
		after := dotsRE.ReplaceAllString(savedRE.ReplaceAllString(a.said[at[1]:], ""), "")
		a.other = lines(strings.Join(troubleRE.FindAllString(a.said[:at[0]], -1), "\n") + "\n" + after)
	}
	a.failed = strings.TrimSpace(cmp.Or(notSavedRE.FindString(a.said), rejectionRE.FindString(a.said)))
	a.doubt = rejectionRE.MatchString(before)
	return a
}

// refusal is the error if the switch said that it did not save, and nothing else.
func (a saveAnswer) refusal() error {
	if a.failed == "" || a.saved != "" {
		return nil
	}
	return withNotSaved(errCliCommand("%q: %s", scpWriteMemoryCmd, a.failed))
}

// withNotSaved adds a [*model.WriteVerificationError] to a refusal that says so.
func withNotSaved(refusal error) error {
	var there *model.WriteVerificationError
	if errors.As(refusal, &there) || !notSavedRE.MatchString(refusal.Error()) {
		return refusal
	}
	return fmt.Errorf("%w: %w", refusal, &model.WriteVerificationError{Msg: "the switch says that it did not save the configuration", After: "not saved"})
}

// problem is nil only if the switch said that it saved, and nothing known to be against
// that. See more for any other text.
func (a saveAnswer) problem() error {
	if a.saved != "" && a.failed == "" && !a.doubt {
		return nil
	}
	if err := a.refusal(); err != nil {
		return err
	}
	if a.said == "" {
		return &model.WriteVerificationError{Msg: fmt.Sprintf("the switch said nothing to %q", scpWriteMemoryCmd), After: "not known"}
	}
	return &model.WriteVerificationError{
		Msg: fmt.Sprintf("this library does not know the switch's answer to %q: %q", scpWriteMemoryCmd, a.shown()), After: "not known",
	}
}

// more says what else the switch said besides "Configuration Saved!", if that matters. This
// library does not know what that means, so it is no error, but the save is not confirmed.
func (a saveAnswer) more() string {
	if a.other == "" {
		return ""
	}
	return fmt.Sprintf("besides %q the switch also said %q, which this library does not know", a.saved, cut(a.other, 300))
}

// shown is the answer on one line. If it is long it is cut, but the lines that counted are
// in it.
func (a saveAnswer) shown() string {
	out := cut(a.said, 300)
	if strings.Contains(out, cut(a.saved, 300)) && strings.Contains(out, cut(a.failed, 300)) {
		return out
	}
	out = cut(a.said, 150)
	for _, line := range []string{a.saved, a.failed} {
		if line != "" {
			out += " " + cut(line, 70)
		}
	}
	return out
}

// cut returns text on one line, and no more than most characters of it.
func cut(text string, most int) string {
	text = strings.ReplaceAll(text, "\n", " ")
	if out := []rune(text); len(out) > most {
		return string(out[:most]) + "..."
	}
	return text
}

// logBufferCmd shows the log that the switch keeps in memory.
const logBufferCmd = "show logging buffered"

// savedLogRE matches the log line of a save. MEASURED on an S3300-52X with firmware
// 6.6.4.26, for the saves that a web login makes: WEB-2 in docs/hardware-findings.md. That
// "write memory" logs it too, and that other models do, is not known.
var savedLogRE = regexp.MustCompile(`(?m)^.*\bConfiguration propagation successful for config type 0\b.*$`)

// How often and how far apart to look for that line after the save. Both are chosen; at a
// web login the line came within the same second.
const (
	savedLogLooks = 3
	savedLogPause = time.Second
)

// SaveConfig saves the running configuration with "write memory", so that it survives a
// restart. All of it is saved, including changes made by others. The last argument, force,
// is ignored. The command is sent once and never again.
//
// There is no error if the switch says "Configuration Saved!", which is then in Said. No
// model's answer was recorded, so that is not taken for a proof: Confirmed is true only if
// the switch's own log, read before and after, also has a new line that says that a
// configuration was stored, and the switch said nothing else after "saved", and nothing
// that sounds like a failure before it; AlsoSaid has such text. Unconfirmed
// says why not. Such a line was seen on an S3300 only, and there for the saves of a web
// login. So on the other models a save that is not confirmed is the normal end, and saving
// again shows nothing more; on an S3300 it may well show nothing more either. If the switch
// says nothing at all, but its log has the line, Confirmed is true as well. A save by
// somebody else at the same moment leaves the same line. The saved configuration itself is
// not read, since it can hold passwords.
//
// Errors:
//
//   - one wrapping [ErrNothingChanged]: the session failed or got out of step while the log
//     was read first, so nothing was saved. A log that merely cannot be used does not stop
//     the save.
//   - one wrapping [ErrCliCommandRejected] and not [ErrCliWrongAnswer]: the switch refused
//     the command or said that the configuration was not saved. In the second case it is
//     also a [*model.WriteVerificationError].
//   - [*model.WriteVerificationError] otherwise: the switch answered something unknown.
//     Whether it saved is NOT KNOWN, whatever its log says.
//   - one wrapping [ErrCliTransport] or [ErrCliWrongAnswer], or the error of ctx: unless it
//     also wraps [ErrNotSent], whether the switch saved is NOT KNOWN. So it is if the
//     switch asked something else than whether to save, see [ShellDriver.RunWriteMemory].
func (w *Writer) SaveConfig(ctx context.Context, _ bool) (model.SaveConfigResult, error) {
	var none model.SaveConfigResult
	before, unusable, err := w.savedLogFirst(ctx)
	if err != nil {
		return none, fmt.Errorf("%w: save_config on model %q: the switch's log could not be read: %w", ErrNothingChanged, w.model.Key, err)
	}
	profile := scpCertProfiles[w.model.Key]
	transcript, err := w.session.RunWriteMemory(ctx, scpWriteMemoryCmd, profile != nil && profile.WritememStuff)
	var answer saveAnswer
	if err == nil {
		answer = judgeSave(cleanOutput(transcript, scpWriteMemoryCmd))
		if answer.said != "" || answer.doubt { // else the log may know
			err = answer.problem()
		}
	}
	unknown := func(err error) error {
		return fmt.Errorf("save_config on model %q: %q was sent, once. Whether the configuration was saved is NOT KNOWN: %w", w.model.Key, scpWriteMemoryCmd, err)
	}
	switch {
	case err == nil:
	case notSent(err):
		return none, fmt.Errorf("save_config on model %q: nothing was sent: %w", w.model.Key, err)
	case refused(err):
		return none, fmt.Errorf("save_config on model %q: the running configuration was NOT saved: %w", w.model.Key, withNotSaved(err))
	default:
		return none, unknown(err)
	}

	result := model.SaveConfigResult{ModelKey: w.model.Key, Said: answer.shown(), AlsoSaid: cut(answer.other, 300), Unconfirmed: cmp.Or(answer.more(), unusable)}
	if result.Unconfirmed == "" {
		result.Unconfirmed = w.newSavedLine(ctx, before)
	}
	result.Confirmed = result.Unconfirmed == ""
	if !result.Confirmed && answer.said == "" {
		return none, unknown(fmt.Errorf("%w; %s", answer.problem(), result.Unconfirmed))
	}
	return result, nil
}

// refused reports whether err means that the switch refused the command. An answer that
// belongs to another command also wraps ErrCliCommandRejected, and shows nothing.
func refused(err error) bool {
	return errors.Is(err, ErrCliCommandRejected) && !errors.Is(err, ErrCliWrongAnswer)
}

// savedLogFirst reads the log before the save. unusable says why it cannot be compared
// later, if it cannot. Others choose what is in a log, and that can look like a prompt. So
// the session is then brought back in step, and err says that this failed, or that the
// session did.
func (w *Writer) savedLogFirst(ctx context.Context) (lines map[string]int, unusable string, err error) {
	lines, err = w.savedLogLines(ctx)
	switch {
	case errors.Is(err, ErrCliWrongAnswer):
		unusable = "where the switch's log ends could not be told, for instance because its own prompt is in it"
	case refused(err):
		unusable = fmt.Sprintf("the switch's log could not be read: %v", err)
	case err != nil:
		return nil, "", err
	}
	stepper, ok := w.session.(interface {
		Resync(ctx context.Context) (late string, err error)
	})
	if !ok {
		if errors.Is(err, ErrCliWrongAnswer) {
			return nil, "", err
		}
		return lines, unusable, nil
	}
	late, err := stepper.Resync(ctx)
	if err != nil {
		return nil, "", err
	}
	if late != "" && unusable == "" {
		unusable = "the switch's log went on after a text like its prompt, so not all of it was read"
	}
	return lines, unusable, nil
}

// newSavedLine waits a little for a new line about a save, and says why there is none.
func (w *Writer) newSavedLine(ctx context.Context, before map[string]int) (why string) {
	for look := range savedLogLooks {
		if look > 0 {
			if err := w.sleep(ctx, savedLogPause); err != nil {
				return fmt.Sprintf("the wait for a new line in the switch's log was cut short: %v", err)
			}
		}
		after, err := w.savedLogLines(ctx)
		if err != nil {
			return fmt.Sprintf("the switch's log could not be read after the save: %v", err)
		}
		for line, times := range after {
			if times > before[line] {
				return ""
			}
		}
	}
	return "the switch's log has no new line about a stored configuration"
}

// savedLogNumberRE matches the number that the S3300 gives each line of its log.
var savedLogNumberRE = regexp.MustCompile(`\s(\d+)\s+%%\s`)

// savedLogLines counts each line in the switch's log that says that it stored a
// configuration. A line with a number is known by that, since its time could be shown in
// another way after the clock was set. Else a new save gives another line by its time.
func (w *Writer) savedLogLines(ctx context.Context) (map[string]int, error) {
	text, err := w.session.Run(ctx, logBufferCmd)
	if err != nil {
		return nil, err
	}
	if said := rejectionRE.FindString(text); said != "" {
		return nil, errCliCommand("%q: %s", logBufferCmd, strings.TrimSpace(said))
	}
	lines := map[string]int{}
	for _, line := range savedLogRE.FindAllString(text, -1) {
		if number := savedLogNumberRE.FindStringSubmatch(line); number != nil {
			lines[number[1]] = 1
		} else {
			lines[strings.TrimSpace(line)]++
		}
	}
	return lines, nil
}
