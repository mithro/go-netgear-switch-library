// prompt.go finds the end of an answer: which text is the switch's own prompt, and which
// answer belongs to which command.
//
// Much of what a switch prints was chosen by others: a neighbour's name in "show lldp",
// port descriptions, log lines, a login banner. Such text can look like a prompt. So
// Setup learns the exact prompt, only a whole last line counts as one, and an answer
// starts at the echo of its command.
//
// Known from switches: the prompts "(manage-sw-netgear-s3300-1) >", "(GSM7252PS) #" and
// "(GSM7252PS) (Config)#". In testdata/cli/gsm7228ps_vlan_brief.txt the S3300 points at
// a word of the command from below, and the column fits "(manage-sw-netgear-s3300-1) #"
// with the command right after it. No capture holds an echo, and over telnet this
// package declines the switch's offer to echo, so Setup finds out whether there is one.

package fastpath

import (
	"errors"
	"fmt"
	"io"
	"regexp"
	"strings"
)

// promptRE matches a line that is a prompt, by its look: "(name) #", "(name) >",
// "(name) (Config)#". The first group is the part with the name, which can contain
// brackets and spaces.
var promptRE = regexp.MustCompile(`^(\(.+?\)) ?(?:\([^()]*\) ?)*[#>]$`)

// promptLikeRE matches anything at the end of text that could be taken for a prompt.
var promptLikeRE = regexp.MustCompile(`\)\s*(?:\([^)]*\)\s*)?[#>]\s*$`)

// configModeRE matches the commands that lead from the EXEC prompt into a mode.
var configModeRE = regexp.MustCompile(`^(?:configure(?: terminal)?|vlan database)$`)

// shell is what Setup learned about the switch's prompt and echo.
type shell struct {
	names  []string       // "(name)" as in the prompt; none before Setup
	prompt *regexp.Regexp // matches the pending line if it is the prompt
	echoes bool           // the switch repeats each command before it answers
}

// learn adds a name to those that the prompt may have.
func (s *shell) learn(name string) {
	s.names = append(s.names, regexp.QuoteMeta(name))
	s.prompt = regexp.MustCompile(`^(?:` + strings.Join(s.names, "|") + `) ?(?:\([^()]*\) ?)*[#>]$`)
}

func (s *shell) isPrompt(line string) bool {
	if s.prompt == nil {
		return promptRE.MatchString(line)
	}
	return s.prompt.MatchString(line)
}

// atPrompt reports whether text ends in the prompt, as a line of its own.
func (s *shell) atPrompt(text string) bool { return s.isPrompt(pendingLine(text)) }

// hasPrompt reports whether a whole line of text is the prompt.
func (s *shell) hasPrompt(text string) bool {
	for line := range strings.Lines(text) {
		if s.isPrompt(plainLine(line)) {
			return true
		}
	}
	return false
}

// isStale reports whether text, which came before the echo of a command, holds the end
// of an earlier answer: a prompt and something else. Prompts alone do no harm. A switch
// that takes the LF of a CR LF for a second Enter would send one more each time. Text
// without a prompt can be a log line on a console, and is dropped.
func (s *shell) isStale(text string) bool {
	prompt, other := false, false
	for line := range strings.Lines(text) {
		line = plainLine(line)
		prompt = prompt || s.isPrompt(line)
		other = other || line != "" && !s.isPrompt(line)
	}
	return prompt && other
}

// typed returns where the line after command starts, if a line of text is command, with
// or without a prompt before it. The switch may break a long line where it likes, so
// spaces and line breaks are not compared. before is what came before command, the
// prompt included.
func typed(text, command string) (before string, after int, found bool) {
	for start := 0; start <= len(text); {
		if end := matchTyped(text[start:], command); end >= 0 {
			return text[:start], start + end, true
		}
		line, _, more := strings.Cut(text[start:], "\n")
		for at := range len(line) {
			if at > 0 && line[at] == command[0] && promptRE.MatchString(plainLine(line[:at])) {
				if end := matchTyped(text[start+at:], command); end >= 0 {
					return text[:start+at], start + at + end, true
				}
			}
		}
		if !more {
			break
		}
		start += len(line) + 1
	}
	return "", 0, false
}

// matchTyped returns the end of the line in which text starts with command, or -1. The
// line must have ended, or more of it may come.
func matchTyped(text, command string) int {
	at := 0
	skip := func(alsoBreaks bool) {
		for at < len(text) {
			c := text[at]
			if loc := controlRE.FindStringIndex(text[at:]); c == '\x1b' && loc != nil && loc[0] == 0 {
				at += loc[1]
			} else if c == '\n' && !alsoBreaks || c > ' ' && c != 0x7f {
				return
			} else {
				at++
			}
		}
	}
	for _, c := range []byte(strings.ReplaceAll(command, " ", "")) {
		if skip(true); at == len(text) || text[at] != c {
			return -1
		}
		at++
	}
	if skip(false); at == len(text) || text[at] != '\n' {
		return -1
	}
	return at + 1
}

// answer looks for the answer to command in what came since it was sent. done says that
// it is complete, and body is then the answer without the echo and the prompt. The error
// wraps [ErrCliWrongAnswer] if the prompt is in a place that shows that the session is
// out of step.
func (s *shell) answer(text, command string) (body string, done bool, err error) {
	if !s.atPrompt(text) { // looked at first, since the rest reads all of text again
		return "", false, nil
	}
	before, after, found := typed(text, command)
	switch {
	case s.echoes && !found:
		return "", false, nil // an earlier answer, or the start of this one
	case s.echoes && s.isStale(before):
		return "", false, errStale(command)
	case !s.atPrompt(text[after:]):
		return "", false, nil
	}
	body = text[after:]
	for ok := true; ok; ok = s.atPrompt(strings.TrimRight(body, "\r\n")) { // more than one, see isStale
		body = strings.TrimRight(body, "\r\n")
		body = body[:strings.LastIndexByte(body, '\n')+1]
	}
	if s.hasPrompt(body) {
		return "", false, errOutOfStep(command, "its answer contains the switch's own prompt, so where it ends is not known")
	}
	body = strings.ReplaceAll(strings.ReplaceAll(body, "\r\n", "\n"), "\r", "\n")
	return strings.Trim(body, "\n"), true, nil
}

func errStale(command string) error {
	return errOutOfStep(command, "the switch was still answering an earlier command")
}

func errOutOfStep(command, why string) error {
	return fmt.Errorf("%w: %q: %s; the command was sent, but do not trust this session", ErrCliWrongAnswer, HideSCPPassword(command), why)
}

// readOn reads until done accepts what came so far, beginning with text. It returns an
// error wrapping [ErrCliTransport] if the stream ends first, with the text so far.
func (d *ShellDriver) readOn(text string, done func(text string) (bool, error)) (string, error) {
	var all strings.Builder
	all.WriteString(text)
	chunk := make([]byte, recvChunkSize)
	for range maxReads {
		n, err := d.transport.Read(chunk)
		if n > 0 {
			all.WriteString(decodeLatin1(chunk[:n]))
			text = all.String()
			if ok, err := done(text); ok || err != nil {
				return text, err
			}
			continue
		}
		if err != nil && !errors.Is(err, io.EOF) {
			return text, fmt.Errorf("%w: read failed: %w", ErrCliTransport, err)
		}
		break
	}
	return text, fmt.Errorf("%w: no CLI prompt seen before end of stream", ErrCliTransport)
}

// learnPrompt is done for the answer to the last command of Setup. all is what came since
// the login, and last what came since that command.
func (d *ShellDriver) learnPrompt(all, last string) bool {
	if before, after, found := typed(all, d.cfg.PagingOffCmd); found {
		if name := promptRE.FindStringSubmatch(pendingLine(before)); name != nil {
			sh := shell{echoes: true}
			if sh.learn(name[1]); sh.atPrompt(all[after:]) {
				d.shell = sh
				return true
			}
			return false
		}
	}
	if before, _, found := typed(all, d.cfg.EnableCmd); found && promptRE.MatchString(pendingLine(before)) {
		return false // this switch echoes, so what is there answers something else
	}
	name := promptRE.FindStringSubmatch(pendingLine(last))
	if name == nil {
		return false
	}
	// Without an echo only the number of prompts tells: after the login, after "enable"
	// and now. A banner that looks like a prompt has another name.
	if strings.Count(plainLine(all), name[1]) < 3 {
		return false
	}
	d.shell = shell{}
	d.shell.learn(name[1])
	return true
}

// inAMode reports whether the prompt at the end of text names a mode: "(name) (Config)#".
func inAMode(text string) bool { return strings.Contains(pendingLine(text), ") (") }

// renames reports whether command changes the name in the prompt, or may do so.
func renames(command string) bool { return strings.HasPrefix(command, "hostname ") }

// rename learns the new name from the answer to a "hostname" command, which is empty if
// the switch accepted it. Whether the prompt follows the name, at once or later, and how
// long a name it shows, was not captured. So the old one stays good, and so is the new
// one as it was typed.
func (s *shell) rename(text, command string) bool {
	line := promptRE.FindStringSubmatch(pendingLine(text))
	if s.prompt == nil || line == nil {
		return false
	}
	_, after, found := typed(text, command)
	if s.echoes && !found || strings.TrimSpace(text[after:][:strings.LastIndexByte(text[after:], '\n')+1]) != "" {
		return false
	}
	s.learn("(" + strings.TrimSpace(strings.TrimPrefix(command, "hostname ")) + ")")
	if !s.isPrompt(line[0]) {
		s.learn(line[1])
	}
	return true
}
