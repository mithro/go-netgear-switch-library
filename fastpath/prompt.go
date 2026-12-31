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
	"context"
	"errors"
	"fmt"
	"github.com/mithro/go-netgear-switch-library/internal/cli"
	"io"
	"os"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/mithro/go-netgear-switch-library/model"
)

// promptRE matches a line that is a prompt, by its look: "(name) #", "(name) >",
// "(name) (Config)#". The first group is the part with the name, which can contain
// brackets and spaces. A "*" or "!" before it is said to mark unsaved changes on some
// firmware; no capture has one. It may come and go within a session.
var promptRE = regexp.MustCompile(`^[*!]? ?(\(.+?\)) ?(?:\([^()]*\) ?)*[#>]$`)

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
	s.prompt = regexp.MustCompile(`^[*!]? ?(?:` + strings.Join(s.names, "|") + `) ?(?:\([^()]*\) ?)*[#>]$`)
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

// isUnclear reports whether text ends in the prompt and has something before it, but no
// echo of command: that of a long command may have been drawn again, or an earlier answer
// came late.
func (s *shell) isUnclear(text, command string) bool {
	if !s.echoes || !s.atPrompt(text) || plainLine(text[:strings.LastIndexByte(text, '\n')+1]) == "" {
		return false
	}
	_, _, found := typed(text, command)
	return !found
}

// judge decides about an answer that isUnclear when nothing more came. That of a "show"
// command is taken, unless there is another prompt in it, or the echo of an earlier
// command. The rest of the line in which the command was typed is its echo.
func (s *shell) judge(text, command string, earlier []string, over model.Backend) (string, error) {
	came := "in place of the command the switch repeated " + quoteStart(text)
	if !strings.HasPrefix(command, "show ") {
		return "", fmt.Errorf("%w: %q was sent, but %s, so whether it was carried out is not known; %s", ErrCliTransport, HideSCPPassword(command), came, howToReport(over))
	}
	first, rest, _ := strings.Cut(text, "\n")
	body := rest[:strings.LastIndexByte(rest, '\n')+1]
	if plainLine(first) == "" {
		body = text[:strings.LastIndexByte(text, '\n')+1]
	}
	old := func(command string) bool { _, _, found := typed(text, command); return found }
	if s.hasPrompt(body) || slices.ContainsFunc(earlier, old) {
		return "", errOutOfStep(command, came+"; if that is only another form of the command, "+howToReport(over))
	}
	body = strings.ReplaceAll(strings.ReplaceAll(body, "\r\n", "\n"), "\r", "\n")
	return strings.Trim(body, "\n"), nil
}

func errStale(command string) error {
	return errOutOfStep(command, "the switch was still answering an earlier command")
}

func errOutOfStep(command, why string) error {
	return fmt.Errorf("%w: %q: %s; the command was sent, but do not trust this session", ErrCliWrongAnswer, HideSCPPassword(command), why)
}

// quietTime is how long nothing may come before a session counts as in step, and
// unclearTime how long before an answer that cannot be told for sure is judged. Both are
// chosen, not measured.
const (
	quietTime   = 200 * time.Millisecond
	settleTime  = 2 * time.Second // for settle, however much comes
	maxSettle   = 64 << 10        // bytes
	unclearTime = time.Second
)

// howToReport ends the errors about a prompt or echo that this package does not know.
// "gngsw record" makes the recording.
func howToReport(over model.Backend) string {
	const where = "please report this to github.com/mithro/go-netgear-switch-library with "
	switch over {
	case model.BackendSSH:
		return where + `what "gngsw --backend ssh record DIRECTORY" writes, once you have read it for secrets (docs/recording.md)`
	case model.BackendTelnet:
		return where + `what "gngsw --backend telnet record DIRECTORY" writes, once you have read it for secrets (docs/recording.md); telnet sends the password unencrypted`
	case model.BackendConsole:
		return where + `what "gngsw --backend console --console DEVICE record DIRECTORY" writes, once you have read it for secrets (docs/recording.md)`
	}
	return where + `a copy of a session typed by hand, for example from the program "script": the login, enable, terminal length 0 and one show command, without the passwords`
}

// received is what one read of the transport gave.
type received struct {
	data []byte
	err  error
	took time.Duration
}

// startRead makes sure that a read of the transport is under way. It may outlast the
// command, and then the next one gets what it finds.
func (d *ShellDriver) startRead() {
	if d.pending != nil {
		return
	}
	pending := make(chan received, 1)
	d.pending = pending
	go func() {
		buf := make([]byte, recvChunkSize)
		start := time.Now()
		n, err := d.transport.Read(buf)
		pending <- received{buf[:n], err, time.Since(start)}
	}()
}

// limits are how long the driver waits, and for how much. All of them are chosen, not
// measured. They end a wait in which the switch does send something, for instance a log
// line every second; one that sends nothing is noticed by the transport.
type limits struct {
	// answer is for the answer to a command. It must be enough for a long one on a slow
	// console: 9600 baud are 960 characters a second, so a table of 16,000 MAC addresses
	// takes about a quarter of an hour. Lines of a table and log lines look alike, so this
	// is a total.
	answer time.Duration
	// login is for all of Setup, and for the prompt after a copy that has ended.
	login   time.Duration
	copying time.Duration // for a file copy that still prints something
	reload  time.Duration
	// cancelShow and cancelChange are how long a "show" command and any other may go on
	// after the context has ended. If the answer comes in that time, the session stays
	// good, and a certificate deployment for instance can turn HTTPS on again. The second
	// is as long as the transports wait for a switch that says nothing.
	cancelShow, cancelChange time.Duration
	// cancelCopy is the same for a file copy. HTTPS is off meanwhile, and only a session
	// whose copy has ended can turn it on again.
	cancelCopy time.Duration
	// bytes is as much as Python reads: 10,000 times 4096.
	bytes int
}

var chosenLimits = limits{
	answer: 30 * time.Minute, login: 2 * time.Minute, copying: 2 * time.Hour, reload: 5 * time.Minute,
	cancelShow: 2 * time.Second, cancelChange: 20 * time.Second, cancelCopy: 2 * time.Minute,
	bytes: 10_000 * recvChunkSize,
}

// changesNothing reports whether command is a "show" command, the one that turns paging
// off, or "exit". Nothing is lost if the wait for one of them is cut off.
func (d *ShellDriver) changesNothing(command string) bool {
	return strings.HasPrefix(command, "show ") || command == d.cfg.PagingOffCmd || command == "exit"
}

// grace is how long command may go on after its context has ended.
func (d *ShellDriver) grace(command string) time.Duration {
	if d.changesNothing(command) {
		return d.limits.cancelShow
	}
	return d.limits.cancelChange
}

// errCutOff is wrapped by the error of a wait that this package ended itself.
var errCutOff = cli.ErrCutOff

// patient returns a context that ends grace after ctx does, and after limit in any case.
// Its cause says which. Once [cli.Hurry] of ctx is closed, no more than cancelChange is
// left of grace. Call stop when the wait is over.
func (l limits) patient(ctx context.Context, grace, limit time.Duration) (waiting context.Context, stop func()) {
	waiting, end := context.WithCancelCause(context.WithoutCancel(ctx))
	timer := time.AfterFunc(limit, func() { end(fmt.Errorf("it still had not finished after %s", limit)) })
	unhook := context.AfterFunc(ctx, func() {
		if grace > 0 {
			over, hurry, hurried := time.After(grace), cli.Hurry(ctx), (<-chan time.Time)(nil)
			for waits := true; waits; {
				select {
				case <-over:
					waits = false
				case <-hurried:
					waits = false
				case <-hurry:
					hurry, hurried = nil, time.After(l.cancelChange)
				case <-waiting.Done():
					return
				}
			}
		}
		end(ctx.Err())
	})
	return waiting, func() {
		unhook()
		timer.Stop()
		end(nil)
	}
}

func cutOff(ctx context.Context) error { return fmt.Errorf("%w: %w", errCutOff, context.Cause(ctx)) }

// read is Read of the transport. If ctx ends first, the error wraps errCutOff, and that
// Read goes on, see startRead.
func (d *ShellDriver) read(ctx context.Context, p []byte) (int, error) {
	for old := d.pending != nil; ; old = false {
		if ctx.Err() != nil { // also so that no other Read begins
			return 0, cutOff(ctx)
		}
		d.startRead()
		select {
		case <-ctx.Done():
			return 0, cutOff(ctx)
		case got := <-d.pending:
			d.pending = nil
			// The time of an old read began before this command. It counts only if nearly
			// all of it has passed since then.
			if old && len(got.data) == 0 && errors.Is(got.err, os.ErrDeadlineExceeded) && time.Since(d.asked) < got.took*9/10 {
				continue
			}
			return copy(p, got.data), got.err // both have recvChunkSize
		}
	}
}

// readWithin is read, but gives up after limit, and then silent is true. So it is if the
// transport says that nothing more is coming, with io.EOF if the connection has closed.
func (d *ShellDriver) readWithin(ctx context.Context, p []byte, limit time.Duration) (n int, silent bool, err error) {
	timer := time.NewTimer(limit)
	defer timer.Stop()
	for {
		if ctx.Err() != nil {
			return 0, false, cutOff(ctx)
		}
		d.startRead()
		select {
		case <-ctx.Done():
			return 0, false, cutOff(ctx)
		case got := <-d.pending:
			d.pending = nil
			switch {
			case len(got.data) == 0 && errors.Is(got.err, os.ErrDeadlineExceeded):
				continue // that time began earlier, and says nothing about this one
			case len(got.data) == 0 && (got.err == nil || errors.Is(got.err, io.EOF)):
				return 0, true, got.err
			}
			return copy(p, got.data), false, got.err
		case <-timer.C:
			return 0, true, nil
		}
	}
}

// unread returns what still comes until nothing does for quietTime, or until settleTime
// is over or ctx ends. A flood ends it too: searching all of that would take long.
func (d *ShellDriver) unread(ctx context.Context) (string, error) {
	var all strings.Builder
	chunk := make([]byte, recvChunkSize)
	for end := time.Now().Add(settleTime); time.Now().Before(end) && all.Len() < maxSettle; {
		n, silent, err := d.readWithin(ctx, chunk, quietTime)
		all.WriteString(decodeLatin1(chunk[:n]))
		if silent {
			return all.String(), nil
		}
		if err != nil {
			return all.String(), err
		}
	}
	return all.String(), nil
}

// CheckQuiet returns an error wrapping [ErrCliWrongAnswer] if the switch still sends
// something although the last command has its answer. The session is then out of step, or
// something else writes to it, and the driver takes no more commands. If the connection has
// closed or fails, the error wraps [ErrCliTransport]. It takes 0.2 s at most.
//
// A text that others chose can hold copies of the prompt and of whole commands with their
// answers. Use this before a command that changes something, so that such a copy cannot
// answer for it.
func (d *ShellDriver) CheckQuiet() error {
	chunk := make([]byte, recvChunkSize)
	n, _, err := d.readWithin(context.Background(), chunk, quietTime)
	if n > 0 {
		d.waiting = true
		if d.hidden {
			return fmt.Errorf("%w: nothing was asked, but the switch sent %s", ErrCliWrongAnswer, notQuoted)
		}
		return fmt.Errorf("%w: nothing was asked, but the switch sent %s", ErrCliWrongAnswer, quoteStart(decodeLatin1(chunk[:n])))
	}
	if err != nil {
		d.waiting = true
		return fmt.Errorf("%w: read failed: %w", ErrCliTransport, err)
	}
	return nil
}

// Resync brings the session back in step after a "show" command whose answer had no clear
// end. It drops what still comes, until nothing does for 0.2 s or for 2 s at most, sends
// the command that turns paging off, once more, and looks for 0.2 s whether the switch is
// quiet. On a quiet switch that is about 0.4 s and one answer.
//
// late is the text that was dropped. If it is not empty, the "show" command's answer was
// not complete, even if that gave no error.
//
// If the last command was any other, nothing is sent and the error wraps [ErrNotSent]: the
// switch could still be asking something, and take this for the answer. After any other
// error the driver takes no more commands.
func (d *ShellDriver) Resync(ctx context.Context) (late string, err error) {
	if !strings.HasPrefix(d.last, "show ") && d.last != d.cfg.PagingOffCmd {
		return "", fmt.Errorf("%w: the last command was not a \"show\" command, so the session cannot be brought back in step; open a new session", ErrNotSent)
	}
	d.waiting = true
	if late, err = d.unread(ctx); err != nil {
		return late, fmt.Errorf("%w: read failed: %w", ErrCliTransport, err)
	}
	d.waiting = false
	hidden := d.hidden
	if _, err := d.Run(ctx, d.cfg.PagingOffCmd); err != nil {
		return late, err
	}
	if hidden { // more of the answer can still come
		d.hideScreen(true)
	}
	if err := d.CheckQuiet(); err != nil {
		return late, err
	}
	d.hideScreen(false)
	return late, nil
}

// errUnclear is returned by readOn if it waited long enough after a text that is unclear.
var errUnclear = errors.New("the text is unclear")

// readOn reads until done accepts what came so far, beginning with text. It returns an
// error wrapping [ErrCliTransport] if the stream ends first, with the text so far. If
// unclear, which may be nil, is true for the text and nothing more comes for
// unclearTime, it returns errUnclear. So it does if it has waited like this for
// settleTime, although more did come. It also ends with ctx.
func (d *ShellDriver) readOn(ctx context.Context, text string, done func(text string) (bool, error), unclear func(text string) bool) (string, error) {
	var all strings.Builder
	all.WriteString(text)
	chunk := make([]byte, recvChunkSize)
	var since time.Time // the first wait
	for all.Len() <= d.limits.bytes {
		var n int
		var err error
		if unclear != nil && unclear(text) {
			if since.IsZero() {
				since = time.Now()
			} else if time.Since(since) > settleTime {
				return text, errUnclear
			}
			var silent bool
			if n, silent, err = d.readWithin(ctx, chunk, unclearTime); silent {
				return text, errUnclear
			}
		} else {
			n, err = d.read(ctx, chunk)
		}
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
		return text, fmt.Errorf("%w: no CLI prompt seen before end of stream", ErrCliTransport)
	}
	return text, fmt.Errorf("%w: %w after %d bytes without a CLI prompt", ErrCliTransport, errCutOff, all.Len())
}

// readPrompt reads until something that looks like a prompt comes after from, or the
// question for a password. command is what was sent. A log line may follow the prompt at
// once, so then it waits a little.
func (d *ShellDriver) readPrompt(ctx context.Context, all string, from int, command string) (string, error) {
	all, err := d.readOn(ctx, all, func(text string) (bool, error) {
		return promptRE.MatchString(pendingLine(text[from:])) || command != "" && passwordRE.MatchString(text[from:]), nil
	}, promptBeforeLog(from, command))
	if errors.Is(err, errUnclear) {
		return all, nil
	}
	return all, err
}

// promptStartRE matches a prompt with anything after it.
var promptStartRE = regexp.MustCompile(`^[*!]? ?\(.+?\) ?(?:\([^()]*\) ?)*[#>]`)

// promptBeforeLog says whether something that looks like a prompt came after from, with a
// log line after it, on the same line or the next, and not the echo of command. Only the
// end of the text is looked at, or a switch that keeps sending would make this slow. A
// prompt that was seen once counts from then on, wherever it is.
func promptBeforeLog(from int, command string) func(text string) bool {
	const most = 2000
	seen := false
	return func(text string) bool {
		if seen {
			return true
		}
		for line := range strings.Lines(text[max(from, len(text)-most):]) {
			line = plainLine(line)
			if prompt := promptStartRE.FindString(line); prompt != "" && (command == "" || strings.TrimSpace(line[len(prompt):]) != command) {
				seen = true
				return true
			}
		}
		return false
	}
}

// withoutLog is text up to the end of the last prompt that starts a line.
func withoutLog(text string) string {
	for start := len(text); start > 0; {
		start = strings.LastIndexByte(text[:max(0, start-1)], '\n') + 1
		line, _, _ := strings.Cut(text[start:], "\n")
		if at := promptStartRE.FindStringIndex(line); at != nil {
			return text[:start+at[1]]
		}
	}
	return text
}

// learnPrompt is done for the answer to the last command of Setup. all is what came since
// the login, and last what came since that command.
func (d *ShellDriver) learnPrompt(all, last string) bool {
	nameBefore := func(text string) []string { return promptRE.FindStringSubmatch(pendingLine(text)) }
	if before, after, found := typed(all, d.cfg.PagingOffCmd); found {
		name := nameBefore(before)
		if name == nil { // a log line came between
			if start, _, ok := typed(all, d.cfg.EnableCmd); ok {
				name = nameBefore(start)
			}
		}
		if name != nil {
			sh := shell{echoes: true}
			if sh.learn(name[1]); sh.atPrompt(all[after:]) {
				d.shell = sh
				return true
			}
			return false
		}
	}
	name := nameBefore(last)
	if name == nil {
		return false
	}
	// Without an echo that is known, only the number of prompts tells: after the login,
	// after "enable" and now. A banner that looks like a prompt has another name.
	if strings.Count(plainLine(all), name[1]) < 3 {
		return false
	}
	d.shell = shell{}
	d.shell.learn(name[1])
	return true
}

// settle ends Setup if the switch does not echo: a banner with prompts can then have ended
// it early. It reads what else comes, and learns again if that was the end of the answer.
// A log line does no harm.
func (d *ShellDriver) settle(ctx context.Context, all string, from int) (string, error) {
	more, err := d.unread(ctx)
	if err != nil {
		return all, fmt.Errorf("%w: read failed: %w", ErrCliTransport, err)
	}
	all += more
	if more == "" || !(&shell{}).hasPrompt(more) {
		return all, nil
	}
	if cut := withoutLog(all); len(cut) >= from && d.learnPrompt(cut, cut[from:]) {
		return all, nil
	}
	return all, fmt.Errorf("%w: the switch went on after its last prompt", ErrCliTransport)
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
