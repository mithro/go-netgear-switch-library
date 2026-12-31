// reload.go reboots a switch: it sends "reload" and answers only the questions
// it knows. It mirrors ShellDriver.run_reload in Python's
// transport/cli/session.py at d4e885d.

package fastpath

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"regexp"
	"slices"
	"strings"
	"syscall"
)

// reloadQuestions are the questions "reload" is known to ask before it reboots,
// and nothing else. They are compared as whole lines, without case and spacing.
// Neither was captured by this project or the Python one.
var reloadQuestions = []string{
	// M4300. REPORTED: a NETGEAR community thread (business-managed-switches,
	// 1950818), quoted by a web search on 2026-12-30.
	"Are you sure you want to reload the stack? (y/n)",
	// ASSUMED: from memory, no source.
	"Are you sure you would like to reset the system? (y/n)",
}

// saveQuestionRE matches a line that asks to save. ASSUMED wording: "The system
// has unsaved changes. Would you like to save them now? (y/n)".
var saveQuestionRE = regexp.MustCompile(`(?i)^(?:.*[.!]\s*)?(?:(?:would you like|do you want|do you wish) to )?save\b[^.?!]*\?\s*\(\s*y\s*/\s*n\s*\)$`)

// questionEndRE matches the end of a line that waits for a yes or no.
var questionEndRE = regexp.MustCompile(`(?i)(?:\?|[(\[]\s*y(?:es)?\s*/\s*n(?:o)?\s*[)\]])\s*[:?]?$`)

// maxReloadText is how many bytes a switch may print after "reload".
const maxReloadText = 1 << 20

// controlRE matches terminal control sequences and control characters.
var controlRE = regexp.MustCompile(`\x1b\[[0-?]*[ -/]*[@-~]|[\x00-\x1f\x7f-\x{9f}]`)

// pendingLine is the line the switch has not ended yet, where its cursor waits.
func pendingLine(text string) string { return plainLine(text[strings.LastIndexByte(text, '\n')+1:]) }

// plainLine is line without control characters and with single spaces.
func plainLine(line string) string {
	return strings.Join(strings.Fields(controlRE.ReplaceAllStringFunc(line, func(c string) string {
		if c == "\n" {
			return " "
		}
		return ""
	})), " ")
}

func isQuestion(line string) bool { return questionEndRE.MatchString(line) }

func isReloadQuestion(line string) bool {
	squeeze := func(s string) string { return strings.ToLower(strings.Join(strings.Fields(s), "")) }
	return slices.ContainsFunc(reloadQuestions, func(q string) bool { return squeeze(q) == squeeze(line) })
}

// wsaConnReset is Windows' own ECONNRESET, which Go's syscall.ECONNRESET is not.
const wsaConnReset = syscall.Errno(10054)

// isHangUp reports whether err means that the other end closed the connection.
func isHangUp(err error) bool {
	return errors.Is(err, io.EOF) || errors.Is(err, syscall.ECONNRESET) || errors.Is(err, wsaConnReset)
}

// quoteStart quotes the first line with text.
func quoteStart(text string) string {
	if mayNameCommunity(text) {
		return notQuoted
	}
	for line := range strings.Lines(text) {
		if line = plainLine(line); line != "" {
			return fmt.Sprintf("%.100q", line)
		}
	}
	return "nothing"
}

// quoteEnd quotes the end of what a switch said.
func quoteEnd(text string) string {
	if mayNameCommunity(text) {
		return notQuoted
	}
	const most = 300
	if r := []rune(text); len(r) > most {
		return fmt.Sprintf("(shortened) %q", string(r[len(r)-most:]))
	}
	return fmt.Sprintf("%q", text)
}

// RunReload implements [Session]. The session has ended afterwards, whatever
// the result: the driver refuses further commands, unless the switch answered
// with a prompt. Close it then, too.
//
// Only a connection that the switch closes counts as a reboot. Over
// [NewSerialTransport] there is none, and what a switch prints there when it
// reboots was never captured, so there the outcome is always unknown at best.
//
// Once "y" was sent, nothing the switch prints shows that it did not reboot: boot
// text can look like a prompt. A hang-up counts as a reboot if "y" was sent before
// it was noticed, so a connection lost at that very moment does too.
//
// ctx is checked before the command and before each answer. If it ends while the switch
// says nothing that ends the command, RunReload gives up 20 seconds later, and after 5
// minutes in any case. A question that is
// left without an answer is still open at the switch until the session closes; on
// a serial console, until somebody answers it there. The gsm7252ps soon gives up
// waiting for the answer to "write memory". If it does so here as well, which
// nobody has tried, it does not reboot. The error says so if its new prompt comes
// before the "y" is sent; after that, only that the outcome is unknown.
func (d *ShellDriver) RunReload(ctx context.Context, command string) error {
	const notRebooted = "the switch was not rebooted"
	if err := d.begin(ctx, command); err != nil {
		return fmt.Errorf("%s: %w", notRebooted, err)
	}
	// A CR alone, because an LF after it could answer the first question.
	if err := d.write(command + "\r"); err != nil {
		return fmt.Errorf("%s: %w", notRebooted, err)
	}
	var transcript, text string // text is what came since the last answer
	confirmed, declined := false, false
	unknown := func(why error) error {
		return fmt.Errorf("%w: %q was sent, outcome unknown, so the switch may be rebooting: %w; it said %s", ErrCliTransport, command, why, quoteEnd(transcript))
	}
	unanswered := func(question string) error {
		if confirmed {
			return unknown(fmt.Errorf("after the reboot was confirmed the switch asked %q, which was left without an answer", question))
		}
		why := "which this library does not know"
		if declined && saveQuestionRE.MatchString(question) {
			why = "which was already answered once"
		}
		return errCliCommand("%s: %q was stopped at the question %q, %s; it was left without an answer", notRebooted, command, question, why)
	}
	answer := func(question, key string) error {
		if err := ctx.Err(); err != nil {
			if confirmed {
				return unknown(fmt.Errorf("cancelled before %q was answered: %w", question, err))
			}
			return fmt.Errorf("%s: %q was cancelled before %q was answered: %w", notRebooted, command, question, err)
		}
		if _, err := d.transport.Write([]byte(key)); err != nil {
			return unknown(fmt.Errorf("the answer %q to %q failed: %w", key, question, err))
		}
		return nil
	}
	chunk := make([]byte, recvChunkSize)
	waiting, stop := d.limits.patient(ctx, d.limits.cancelChange, d.limits.reload)
	defer stop()
	for len(transcript) <= min(maxReloadText, d.limits.bytes) {
		n, err := d.read(waiting, chunk)
		if n == 0 {
			silent := err == nil || errors.Is(err, os.ErrDeadlineExceeded) || errors.Is(err, errCutOff)
			question := pendingLine(text)
			switch {
			case d.closed.Load():
				return unknown(errors.New("the session was closed on this side"))
			case isHangUp(err) && confirmed:
				return nil
			case isHangUp(err):
				return unknown(errors.New("the connection closed before the switch was told to reboot"))
			case silent && isQuestion(question):
				return unanswered(question)
			case err == nil:
				return unknown(errors.New("no more output came"))
			}
			return unknown(err)
		}
		received := decodeLatin1(chunk[:n])
		transcript += received
		text += received
		if confirmed && promptLikeRE.MatchString(text) {
			return unknown(errors.New("a prompt, or text like one, came after the reboot was confirmed"))
		}
		if _, done, err := d.shell.answer(transcript, command); err != nil && !confirmed {
			return fmt.Errorf("%s: %w", notRebooted, err)
		} else if done && !confirmed {
			d.waiting = false
			return errCliCommand("%s: it answered %q with %s and a new prompt", notRebooted, command, quoteEnd(strings.TrimSpace(cleanOutput(transcript, command))))
		}
		line := pendingLine(text)
		if isQuestion(line) && !confirmed && d.shell.echoes {
			if before, _, _ := typed(transcript, command); d.shell.isStale(before) {
				return fmt.Errorf("%s: %w", notRebooted, errStale(command))
			}
		}
		switch {
		case isReloadQuestion(line) && !confirmed:
			if t, ok := d.transport.(*serialTransport); ok && ctx.Err() == nil {
				t.willReboot()
			}
			if err := answer(line, "y"); err != nil {
				return err
			}
			confirmed = true
		case saveQuestionRE.MatchString(line) && !declined:
			if err := answer(line, "n"); err != nil {
				return err
			}
			declined = true
		case isQuestion(line) && !strings.HasSuffix(line, "?"):
			return unanswered(line)
		default:
			continue // more may come, such as the "(y/n)" after a "?"
		}
		text = ""
	}
	return unknown(errors.New("the switch kept sending"))
}
