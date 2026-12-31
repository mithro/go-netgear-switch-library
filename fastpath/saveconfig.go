package fastpath

import (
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
var (
	savedRE    = regexp.MustCompile(`(?i)\bconfiguration saved\b`)
	notSavedRE = regexp.MustCompile(`(?i)[^\r\n]*\bnot saved\b[^\r\n]*`)
)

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
// Said in the result is the switch's answer, which was "Configuration Saved!" or something
// like it. No model's answer was recorded, so that is not taken for a proof: Confirmed is
// true only if the switch's own log, read before and after, has a new line that says that
// a configuration was stored. Such a line was seen on an S3300 only. So on the other
// models expect a save that is not confirmed. A save by somebody else at the same moment
// leaves the same line. The saved configuration itself is not read, since it can hold
// passwords.
//
// Errors:
//
//   - one wrapping [ErrNothingChanged]: the log could not be read first, so nothing was
//     saved.
//   - one wrapping [ErrCliCommandRejected]: the switch refused the command or said that the
//     configuration was not saved. In the second case it is also a
//     [*model.WriteVerificationError].
//   - [*model.WriteVerificationError]: the switch answered something unknown, and its log
//     shows no save. Whether it saved is NOT KNOWN.
//   - one wrapping [ErrCliTransport] or [ErrCliWrongAnswer], or the error of ctx: unless it
//     also wraps [ErrNotSent], whether the switch saved is NOT KNOWN.
func (w *Writer) SaveConfig(ctx context.Context, _ bool) (model.SaveConfigResult, error) {
	var none model.SaveConfigResult
	before, err := w.savedLogLines(ctx)
	canLook := err == nil
	if err != nil && !refused(err) {
		return none, fmt.Errorf("%w: save_config on model %q: the switch's log could not be read: %w", ErrNothingChanged, w.model.Key, err)
	}
	profile := scpCertProfiles[w.model.Key]
	transcript, err := w.session.RunWriteMemory(ctx, scpWriteMemoryCmd, profile != nil && profile.WritememStuff)
	switch {
	case err == nil:
	case notSent(err):
		return none, fmt.Errorf("save_config on model %q: nothing was sent: %w", w.model.Key, err)
	case refused(err):
		if said := notSavedRE.FindString(err.Error()); said != "" {
			err = fmt.Errorf("%w: %w", err, &model.WriteVerificationError{Msg: "the switch says that it did not save the configuration", After: "not saved"})
		}
		return none, fmt.Errorf("save_config on model %q: the running configuration was NOT saved: %w", w.model.Key, err)
	default:
		return none, fmt.Errorf("save_config on model %q: %q was sent, once. Whether the configuration was saved is NOT KNOWN: %w", w.model.Key, scpWriteMemoryCmd, err)
	}

	result := model.SaveConfigResult{ModelKey: w.model.Key, Said: saidToSave(transcript)}
	for look := 0; canLook && look < savedLogLooks && !result.Confirmed; look++ {
		if look > 0 && w.sleep(ctx, savedLogPause) != nil {
			break
		}
		after, err := w.savedLogLines(ctx)
		if err != nil { // then nothing confirms the save
			break
		}
		for line, times := range after {
			result.Confirmed = result.Confirmed || times > before[line]
		}
	}
	if !result.Confirmed && !savedRE.MatchString(result.Said) {
		return none, &model.WriteVerificationError{
			Msg: fmt.Sprintf("save_config on model %q: %q was sent, once, but this library does not know the switch's answer. "+
				"Whether the configuration was saved is NOT KNOWN", w.model.Key, scpWriteMemoryCmd),
			After: fmt.Sprintf("%q", result.Said),
		}
	}
	return result, nil
}

// refused reports whether err means that the switch refused the command. An answer that
// belongs to another command also wraps ErrCliCommandRejected, and shows nothing.
func refused(err error) bool {
	return errors.Is(err, ErrCliCommandRejected) && !errors.Is(err, ErrCliWrongAnswer)
}

// savedLogLines counts each line in the switch's log that says that it stored a
// configuration. They have a time and a number, so a new save gives another line.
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
		lines[strings.TrimSpace(line)]++
	}
	return lines, nil
}

// saidToSave is what the switch said after the question, on one line and cut if long.
func saidToSave(transcript string) string {
	text := cleanOutput(transcript, scpWriteMemoryCmd)
	if asked := scpConfirmRE.FindAllStringIndex(text, -1); asked != nil {
		text = text[asked[len(asked)-1][1]:]
	}
	var said []string
	for line := range strings.Lines(text) {
		if line = plainLine(line); line != "" && line != "y" {
			said = append(said, line)
		}
	}
	const most = 300
	out := []rune(strings.Join(said, " "))
	return string(out[:min(len(out), most)])
}
