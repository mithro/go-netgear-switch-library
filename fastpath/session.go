// session.go ports src/netgear_switch/transport/cli/session.py (241 lines)
// at pin b26eb1f -- the shared, transport-free FASTPATH shell-session state
// machine every real CLI transport (SSH/telnet/serial, Tasks 6-7) reuses
// unchanged, and the package's write path (Task 9-10) drives through the
// `run`/`inMode` accept-reject convention (protocol dossier §4.1). Any
// discrepancy between this file and the pin is a bug in this file, not a
// deliberate deviation, unless called out in a comment.
//
// Field mapping notes (Python -> Go), mirroring the conventions already
// established by webui.Session / nsdp.Client:
//
//   - Python's `send`/`recv` callables (session.py:82-84, "deliberately
//     transport-free so SSH, telnet and console reuse it unchanged")
//     become one Go interface, Transport (io.ReadWriteCloser): a
//     Read/Write/Close-able byte channel. Any concrete type that already
//     satisfies io.ReadWriteCloser satisfies Transport with no adapter
//     code, and a scripted in-memory fake is trivial to write for tests.
//   - Go has no default arguments and no separate sync/async client split
//     (Python needs neither a `command: str = "write memory"` default nor
//     two Protocol classes); every Session method takes context.Context
//     first, matching the webui.Session / nsdp.Client idiom already
//     established elsewhere in this repo.
//   - ShellDriver directly implements Session (unlike Python, where each
//     of the three real transport CLASSES implements CliSession and each
//     independently *contains* a ShellDriver): since Go's ShellDriver is
//     already transport-agnostic via the Transport interface, there is no
//     need for a second wrapping type per transport -- ssh.go/telnet.go/
//     serial.go (Tasks 6-7) each only need to construct a Transport value
//     (dial + authenticate at the byte level) and hand it to
//     NewShellDriver, then call Setup once before returning the
//     *ShellDriver as a Session. This also means ShellDriver owns Close
//     (Python's ShellDriver has no close method at all -- closing is each
//     transport CLASS's own job, session.py has none) since there is no
//     separate wrapper type left to own it in the Go shape.
//   - `run`/`inMode` (protocol dossier §4.1, CliWriter._run/_in_mode,
//     python-netgear-switch-library dossier
//     2026-08-01-slice-07-dossier-cli-protocol.md lines 1169-1212) are
//     ported here, ahead of the Task 9/10 Writer, as free functions over
//     the Session interface rather than CliWriter methods: Go has no
//     access-modifier reason to duplicate them per writer, and hoisting
//     them here lets this file's own tests exercise the counted-unwind
//     hazard (protocol dossier risk #5) against a scripted Session
//     directly, without needing a CliModelSpec or Writer.

package fastpath

import (
	"context"
	"errors"
	"fmt"
	"io"
	"regexp"
	"slices"
	"strings"
	"sync/atomic"
	"time"

	"github.com/mithro/go-netgear-switch-library/internal/cli"
	"github.com/mithro/go-netgear-switch-library/internal/hidden"
)

// --- Sentinels (transport dossier §1.1, quoted/ported verbatim) -----------

// passwordRE mirrors Python `_PASSWORD_RE` (session.py:29). Also
// end-anchored.
var passwordRE = regexp.MustCompile(`[Pp]assword:\s*$`)

// recvChunkSize mirrors Python's `self._recv(4096)` -- the fixed read size
// every ShellDriver read loop uses.
const recvChunkSize = 4096

// What the switch says in a copy over SCP. They are not anchored to the end, unlike
// passwordRE, and are matched in all that came since the last answer. They began as those
// of a certbot hook in use, by way of Python (session.py:39-47). scpTOFURE, scpHostKeyLineRE
// and scpNotValidRE are this library's own.
var (
	// The question whether to trust the SCP server's key. The hook takes every "host key"
	// for it, which messages that ask nothing have too: "Host key verification failed.", and
	// an M4100's "Host key file transfer operation completed successfully." So here it
	// counts only in scpHostKeyLineRE, which is for a line that has not ended.
	scpTOFURE        = regexp.MustCompile(`(?i)\(yes\s*/\s*no|continue connecting[^\r\n]*[?:]`)
	scpHostKeyLineRE = regexp.MustCompile(`(?i)host key[^\r\n]*[?:][ \t]*$`)
	scpPasswordRE    = regexp.MustCompile(`[Pp]assword:`)
	scpConfirmRE     = regexp.MustCompile(`\(y\s*/\s*n\)`)
	scpSuccessRE     = regexp.MustCompile(`(?i)bytes transferred|completed successfully|operation completed`)
	scpFailureRE     = regexp.MustCompile(`(?i)transfer failed|failed!|%\s*error|error during`)
	// As a user reported it of an M4100, for a public key.
	scpNotValidRE = regexp.MustCompile(`(?i)\bfile not valid\b`)
)

// copyRefusedError is in the error of [ShellDriver.RunSCPCopy] if the switch said in known
// words that it did not copy. Without it the prompt came back after something else, which
// can be a success in words that nobody has recorded.
type copyRefusedError struct{ error }

func (e copyRefusedError) Unwrap() error { return e.error }

// consoleQuestion is what an error says if a question may have been left open.
const consoleQuestion = "If the connection is a serial console, a question may still be open there, where the next Enter could answer it"

// rejectionRE matches a line with which a switch refused a command. Measured:
// "% Invalid input detected at '^' marker.", "% Unrecognized command",
// "Command not found / Incomplete command. ..." and the S3300's "Invalid input.
// Please specify an integer ..." (testdata/cli/gsm7228ps_vlan_brief.txt).
var rejectionRE = regexp.MustCompile(`(?im)^\s*(?:%|command not found|invalid input|error:).*`)

// ErrCliTransport is wrapped by failures to connect or log in, by commands that
// could not be sent, by reads that fail or time out, and by a stream that ends
// without a CLI prompt. Unless the error also wraps [ErrNotSent], a command that
// was sent may have been carried out: after a reload, the switch may be
// rebooting. Match it with errors.Is. The session is unusable
// afterwards and should be closed.
var ErrCliTransport = errors.New("fastpath: cli transport error")

// ErrNotSent is wrapped, beside [ErrCliTransport], when a command did not go
// out in full, so the switch did not carry it out. A session also returns it
// for every command after one whose answer never ended; open a new session
// then.
//
// An implementation of [Session] that refuses a command must return it, because
// any other [ErrCliTransport] means that the command may have been carried out.
var ErrNotSent = fmt.Errorf("%w: command not sent", ErrCliTransport)

// ErrCliCommandRejected is wrapped when a command did not get the answer it should
// have: a configuration command that is answered with any output at all, since an
// accepted one prints nothing; a "show" command whose output is not what was
// expected; a file copy without a success message; or a reload that did not
// reboot the switch. The error text contains the command and the switch's answer.
//
// For a configuration command it does not show that nothing was changed. Answers can
// come late, so that a command gets the one to the command before it, even a
// refusal. If a command that changes something was sent, the error says that the
// setting should be read back.
//
// It is also wrapped when this package refuses a command before sending it: for
// text that the command line would misread, a VLAN that does not exist, or a
// speed that cannot be forced.
//
// If it comes from reading a setting back, the error wraps
// [model.ErrNotReadBack] too, or with [ErrCliWrongAnswer] says that the change was sent.
var ErrCliCommandRejected = errors.New("fastpath: cli command rejected")

// ErrCliWrongAnswer is wrapped, beside [ErrCliCommandRejected], when a command got
// an answer that is neither its own nor a known refusal: a "show" command that of
// another command, port or VLAN, or a configuration command any other text. The
// session may be one answer behind, so do not trust what it says next. Close it and
// open another.
//
// [ShellDriver] also returns it when it finds the switch's own prompt where none should
// be: before the echo of the command, after the rest of an earlier answer, or in the
// middle of an answer.
//
// What cannot be excluded: if a switch prints a line break that is part of a name, a
// neighbour can copy the whole prompt line. If a read ends just there, the rows before it
// look like the whole table and are returned without an error. The next command on the
// session usually fails then, but not if the name also foretells that command, its echo
// and an answer to it. Call [ShellDriver.CheckQuiet] before a change; a switch without an
// echo needs that most.
var ErrCliWrongAnswer = fmt.Errorf("%w: not a known answer to this command", ErrCliCommandRejected)

// errCancelledFirst is wrapped, beside the error of ctx, when ctx had ended before a
// command was sent. It is not an [ErrNotSent], since the session is still good: a
// certificate deployment uses it to put HTTPS back.
var errCancelledFirst = errors.New("cancelled before the command was sent")

// notSent reports whether err says that the command did not go out.
func notSent(err error) bool {
	return errors.Is(err, ErrNotSent) || errors.Is(err, errCancelledFirst)
}

// --- Session ---------------------------------------------------------------

// Session is a logged-in FASTPATH shell, ready for commands: privileged mode
// entered and paging turned off. [ShellDriver] implements it over any
// [Transport] once Setup has run; tests can supply their own.
//
// It is one shell, so an operation of several commands must finish before the
// next one starts. A Session is not safe for concurrent use unless its
// implementation says so.
//
// A command that was refused or could not be sent must give an error wrapping
// [ErrNotSent].
//
// Output must hold one character for each byte that the switch sent, as from
// [ShellDriver]. An implementation that plays back saved output must decode it as
// Latin-1 too, or a name that is not ASCII shifts the columns after it.
type Session interface {
	// Run sends one command and returns its output without the echoed command
	// line and the trailing prompt. A command the switch rejects is not an
	// error here: the message is returned as output. An error can quote the end of
	// what the switch sent, so a secret in command or in the answer may be in it.
	Run(ctx context.Context, command string) (string, error)

	// RunSCPCopy sends a "copy scp://..." command and answers the prompts that
	// follow: "yes" to an unknown host key, scpPassword to a password prompt,
	// "y" to an overwrite confirmation. It returns the transcript. If the
	// switch does not report a completed copy, the error wraps
	// [ErrCliCommandRejected], or [ErrCliTransport] if the session ended.
	RunSCPCopy(ctx context.Context, command, scpPassword string) (string, error)

	// RunWriteMemory sends a command that asks for a (y/n) confirmation,
	// normally "write memory", answers "y" to the question whether to save, once, and
	// returns the transcript. No error does not mean that the switch saved: read it. With
	// prestuff the answer is sent together with the command, for firmware whose
	// confirmation times out too quickly (gsm7252ps); without it, the answer
	// follows once the prompt appears (M4300).
	RunWriteMemory(ctx context.Context, command string, prestuff bool) (string, error)

	// RunReload sends command, normally "reload", once, to reboot the switch
	// without saving its configuration. It answers "y" to the questions known to
	// ask for the reboot, "n" to an offer to save, and nothing to any other. It
	// returns nil only if that "y" was sent and the switch closed the
	// connection.
	//
	// If the switch gave a new prompt or asked something else before the "y", it
	// has not rebooted and the error wraps [ErrCliCommandRejected]. If the outcome is
	// not known, the error wraps [ErrCliTransport] but not [ErrNotSent]. Close
	// the session afterwards in every case.
	RunReload(ctx context.Context, command string) error

	// Close ends the session and releases the connection.
	Close() error
}

// Transport is the byte stream of an interactive shell that has already logged
// in. Use [NewSSHTransport], [NewTelnetTransport] or [NewSerialTransport], or
// supply any io.ReadWriteCloser.
//
// Read should block for a bounded time only: that is how [ShellDriver] notices a
// switch that says nothing. A read of 0 bytes with a nil error or io.EOF means that no
// more output is coming; 0 bytes with any other error is reported as a failure.
//
// ShellDriver calls Read from a goroutine of its own, one call at a time, and may call
// Write or Close meanwhile. If it stops waiting, that Read goes on. So Close should end
// a Read that is under way; if it does not, the goroutine stays until Read returns.
//
// io.EOF says that the connection has closed, which is how [Session].RunReload
// recognises a reboot. A read that timed out must not return it, but an error
// wrapping os.ErrDeadlineExceeded.
type Transport interface {
	io.ReadWriteCloser
}

// ShellDriverConfig holds the session setup commands for [NewShellDriver]. The
// zero value works for every registered model whose "enable" needs no password.
type ShellDriverConfig struct {
	// EnableCmd enters privileged mode. Empty means "enable".
	EnableCmd string
	// PagingOffCmd turns off output paging. Empty means "terminal length 0".
	PagingOffCmd string
	// EnablePassword is sent if EnableCmd prompts for a password. Empty sends
	// an empty line; the login password is not used in its place.
	EnablePassword string
	// Newline ends each line sent to the switch. Empty means "\r\n", or "\r" on
	// a transport from [NewSerialTransport], where the switch could take an LF
	// for a second Enter.
	Newline string
}

// ShellDriver turns the byte stream of a [Transport] into a [Session]: it sends
// a command, reads until the FASTPATH prompt returns, and strips the echo and
// the prompt. It reads what the switch sends as Latin-1, so its text is always
// valid UTF-8. Create it with [NewShellDriver] and call [ShellDriver.Setup] once
// before anything else. It has no locking; use it from one goroutine at a time.
type ShellDriver struct {
	transport Transport
	cfg       ShellDriverConfig
	// waiting is true from sending a command until its prompt is seen. If
	// that never happens, later output could belong to the old command.
	waiting bool
	last    string // the last command that begin let through
	shell   shell
	earlier []string      // the commands that Run has sent
	asked   time.Time     // when something was last sent
	pending chan received // a read of the transport that is under way, see startRead
	limits  limits
	// closed is set by Close, which may come while a command is running. What
	// Read then returns is no sign of what the switch did.
	closed atomic.Bool
	// hidden is true from a command that shows or has secrets until the prompt after it was
	// seen. Until then no error quotes the switch or a command, see hideScreen.
	hidden bool
}

// NewShellDriver returns a ShellDriver over a transport that has already logged
// in, filling empty cfg fields with their defaults. It sends nothing; call
// [ShellDriver.Setup] next. The driver takes over the transport, and closing
// the driver closes it.
func NewShellDriver(transport Transport, cfg ShellDriverConfig) *ShellDriver {
	if cfg.EnableCmd == "" {
		cfg.EnableCmd = "enable"
	}
	if cfg.PagingOffCmd == "" {
		cfg.PagingOffCmd = "terminal length 0"
	}
	if cfg.Newline == "" {
		cfg.Newline = cli.Newline(transport)
	}
	d := &ShellDriver{transport: transport, cfg: cfg, limits: chosenLimits}
	if t, ok := transport.(interface{ hidden() bool }); ok {
		d.hidden = t.hidden()
	}
	return d
}

// String does not show the enable password.
func (d *ShellDriver) String() string { return "fastpath.ShellDriver" }

// GoString is String.
func (d *ShellDriver) GoString() string { return d.String() }

// writeLine mirrors Python `_write_line` (session.py:120-122): writes
// text+Newline as raw bytes.
func (d *ShellDriver) writeLine(text string) error {
	return d.write(text + d.cfg.Newline)
}

// write sends text as it is.
func (d *ShellDriver) write(text string) error {
	d.asked = time.Now()
	if _, err := d.transport.Write([]byte(text)); err != nil {
		return fmt.Errorf("%w: %w", ErrNotSent, err)
	}
	return nil
}

// begin is called before each command. It refuses one that is not a single
// line of plain text (see input.go), and any command on a session whose
// previous command never finished.
func (d *ShellDriver) begin(ctx context.Context, command string) error {
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("%w: %w", errCancelledFirst, err)
	}
	if err := checkCommand("command", command); err != nil {
		return err
	}
	if d.waiting {
		return fmt.Errorf("%w: an earlier command on this session never finished; open a new session", ErrNotSent)
	}
	d.waiting, d.last = true, command
	return nil
}

// decodeLatin1 makes one character of each byte, as Python does. No capture shows
// a switch sending anything but ASCII, so the encoding is ASSUMED. Bytes that are
// also valid UTF-8 are no exception: guessing could give two names that differ on
// the switch the same text, and would move the columns of a table, which the
// switch lines up by bytes. So "ü" that somebody stored as UTF-8 reads as "Ã¼".
//
// Names can still read the same: the bytes 0x85 and 0xa0 count as spaces and are
// trimmed at either end of a table cell. A name stored as UTF-8 that ends in "à"
// or "Å" ends in "Ã" here.
func decodeLatin1(data []byte) string {
	out := make([]rune, len(data))
	for i, b := range data {
		out[i] = rune(b)
	}
	return string(out)
}

// lastWords quotes the end of what came after command instead of a prompt, which
// may be a question. The output of a "show" command is quoted only if it ends in a
// question, since a configuration can hold secrets.
func lastWords(command, text string) string {
	question := pendingLine(text)
	said := strings.TrimSpace(controlRE.ReplaceAllStringFunc(cleanOutput(text, command), func(c string) string {
		if c == "\n" {
			return c
		}
		return ""
	}))
	switch {
	case said == "":
		return "; the switch said nothing"
	case !strings.HasPrefix(command, "show "):
		return "; the switch last said " + quoteEnd(said)
	case isQuestion(question):
		return fmt.Sprintf("; the switch asked %q", question)
	}
	return ""
}

// Setup waits for the first prompt, enters privileged mode, answers an enable
// password prompt with EnablePassword, and turns paging off. It learns the switch's
// exact prompt, and whether the switch echoes commands, so that later no text that
// only looks like a prompt ends an answer. Call it once, before any command.
//
// It returns an error wrapping [ErrCliTransport] if a prompt does not arrive,
// which is also how a wrong telnet or console password shows up. It does not
// detect a refused enable password when the switch returns to its unprivileged
// prompt.
//
// It ends when ctx does, and after 2 minutes at the latest, also if the switch keeps
// sending. Setup does not close the transport on failure.
func (d *ShellDriver) Setup(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	waiting, done := d.limits.patient(ctx, 0, d.limits.login)
	defer done()
	all, from, err := d.setup(waiting)
	if err == nil && !d.shell.echoes {
		all, err = d.settle(waiting, all, from)
	}
	if err != nil && ctx.Err() != nil {
		return fmt.Errorf("the login was cut short: %w", err)
	}
	if err != nil {
		if d.hidden {
			return fmt.Errorf("the command prompt after the login could not be told from other text: %w", withoutScreen(err))
		}
		if d.cfg.EnablePassword != "" {
			all = strings.ReplaceAll(all, decodeLatin1([]byte(d.cfg.EnablePassword)), "***")
		}
		return fmt.Errorf("%w; the command prompt could not be told from other text; since the login the switch sent %s; if the login was right, %s", err, quoteEnd(all), howToReport(d.CarriedBy()))
	}
	d.hideScreen(false)
	return nil
}

// setup returns what the switch sent, and where the answer to the last command starts.
func (d *ShellDriver) setup(ctx context.Context) (all string, from int, err error) {
	// A banner can look like a prompt. That is sorted out at the end, see learnPrompt.
	if all, err = d.readPrompt(ctx, "", 0, ""); err != nil {
		return all, 0, err
	}
	if err := d.writeLine(d.cfg.EnableCmd); err != nil {
		return all, 0, err
	}
	from = len(all)
	if all, err = d.readPrompt(ctx, all, from, d.cfg.EnableCmd); err != nil {
		return all, from, err
	}
	if passwordRE.MatchString(all[from:]) {
		if ctx.Err() != nil {
			return all, from, fmt.Errorf("%w: %w", ErrCliTransport, cutOff(ctx))
		}
		// enable asked for a password; reuse the login password by default.
		if err := checkLogin("enable password", d.cfg.EnablePassword); err != nil {
			return all, from, err
		}
		if err := d.writeLine(d.cfg.EnablePassword); err != nil {
			return all, from, err
		}
		from = len(all)
		if all, err = d.readPrompt(ctx, all, from, ""); err != nil {
			return all, from, err
		}
	}
	if err := d.writeLine(d.cfg.PagingOffCmd); err != nil {
		return all, from, err
	}
	from = len(all)
	learn := func(text string) bool { return d.learnPrompt(text, text[from:]) }
	learned := func(text string) (bool, error) { return learn(text), nil }
	all, err = d.readOn(ctx, all, learned, promptBeforeLog(from, d.cfg.PagingOffCmd))
	if errors.Is(err, errUnclear) {
		if cut := withoutLog(all); len(cut) >= from && learn(cut) {
			return all, from, nil
		}
		all, err = d.readOn(ctx, all, learned, nil)
	}
	return all, from, err
}

// Run implements [Session]. If ctx has ended already, nothing is sent. If it ends while
// the switch answers, Run still waits a little, 20 seconds, or 2 for "show" commands,
// "exit" and the one that turns paging off, because a session that got its answer can go on, for instance to leave a
// configuration mode. After that, or if the answer has not ended after 30 minutes, the
// error wraps [ErrCliTransport], and also the error of ctx if that was the reason. The
// session takes no more commands then, and the command may have been carried out. A
// switch that sends nothing at all is noticed much sooner, by the transport's own read
// timeout.
//
// Nothing is sent, and the error wraps [ErrCliCommandRejected], if command
// contains "?", a control character, anything outside printable ASCII, or text
// that looks like the switch's prompt.
//
// If the switch does not repeat the command in a form that is known, a "show" command is
// still answered if the text ends in the prompt and nothing more comes for a second. For
// any other command the error wraps [ErrCliTransport], and the outcome is not known.
//
// If the switch turns out to be still answering an earlier command, or its own prompt
// stands in the middle of the answer, the error wraps [ErrCliWrongAnswer] and the
// session takes no more commands. The switch acts on a "?" at once, as a
// request for help, and a line break would start a second command.
//
// While a command runs that shows or changes SNMP communities, or shows the switch's log,
// and until the prompt after it was seen, no error quotes what the switch sent or the
// command: the names of communities are secrets, and by the manuals the log has every
// command. That goes for the errors of Close and of the login of the next console session too.
func (d *ShellDriver) Run(ctx context.Context, command string) (string, error) {
	if !d.hidden && !hasSecrets(command) {
		return d.run(ctx, command)
	}
	d.hideScreen(true)
	out, err := d.run(ctx, command)
	if err != nil {
		what := "the command"
		if !hasSecrets(command) || strings.HasPrefix(command, "show ") {
			what = fmt.Sprintf("%q", command)
		}
		err = hideNames(what, err)
	}
	if !d.waiting { // nothing was sent, or the prompt was seen
		d.hideScreen(false)
	}
	return out, err
}

func (d *ShellDriver) run(ctx context.Context, command string) (string, error) {
	if err := d.begin(ctx, command); err != nil {
		return "", err
	}
	if err := d.writeLine(command); err != nil {
		return "", err
	}
	waiting, stop := d.limits.patient(ctx, d.grace(command), d.limits.answer)
	defer stop()
	var out string
	raw, err := d.readOn(waiting, "", func(text string) (done bool, err error) {
		if renames(command) && d.shell.rename(text, command) {
			return true, nil
		}
		out, done, err = d.shell.answer(text, command)
		return done, err
	}, func(text string) bool { return d.shell.isUnclear(text, command) })
	earlier := d.earlier
	if !slices.Contains(earlier, command) {
		d.earlier = append(d.earlier, command)
	}
	if errors.Is(err, errUnclear) {
		if out, err = d.shell.judge(raw, command, earlier, d.CarriedBy()); err == nil {
			d.waiting = false
		}
		return out, err
	}
	switch {
	case errors.Is(err, ErrCliWrongAnswer):
		return "", err
	case err != nil:
		if _, _, found := typed(raw, command); d.shell.echoes && !found {
			err = fmt.Errorf("%w; the switch repeated earlier commands before it answered, but in place of this one came %s", err, quoteStart(raw))
		}
		if !d.changesNothing(command) {
			err = inDoubt(err, command)
		}
		return "", fmt.Errorf("%w%s", err, lastWords(command, raw))
	case !d.shell.echoes && d.shell.prompt != nil && out == "" && configModeRE.MatchString(command) && !inAMode(raw):
		return "", errOutOfStep(command, "the prompt after it is not that of a configuration mode")
	}
	d.waiting = false
	return out, nil
}

// RunSCPCopy implements [Session]. The host key of the SCP server is always
// accepted, with one "yes"; a second such question is left open, and the copy fails. The
// question is one with "(yes/no" or "continue connecting", or a line about a "host key" that
// ends in "?" or ":" and after which nothing comes for a second. Any other question stays
// open too, and the error quotes it, unless "password:" or "(y/n)" is in it.
//
// Each read is bounded by the transport's timeout, so a transfer that
// prints nothing for longer than that fails. One that goes on printing may take 2 hours.
// Once the switch has reported success or failure, its prompt must follow within 2
// minutes. After each of these limits the error wraps [ErrCliTransport], and the file may
// have been copied.
//
// If ctx ends, the copy may go on for up to 2 minutes, until its prompt comes. The
// switch's questions are still answered in that time, also with the password, because one
// that is left open would take the next command for its answer.
//
// If the prompt returns without a success message, the error wraps
// [ErrCliCommandRejected] and quotes the switch. If the session ends first, it
// wraps [ErrCliTransport]. Passwords are left out of both.
func (d *ShellDriver) RunSCPCopy(ctx context.Context, command, scpPassword string) (string, error) {
	if err := checkLogin("SCP password", scpPassword); err != nil {
		return "", err
	}
	// The echo of the command is searched for prompts too.
	for _, prompt := range []*regexp.Regexp{scpTOFURE, scpPasswordRE, scpConfirmRE, scpSuccessRE, scpFailureRE} {
		if prompt.MatchString(command) {
			return "", errCliCommand("%q contains text that would be taken for the switch's own words; nothing was sent", HideSCPPassword(command))
		}
	}
	if err := d.begin(ctx, command); err != nil {
		return "", err
	}
	if err := d.writeLine(command); err != nil {
		return "", err
	}
	hide := func(text string) string {
		if scpPassword == "" {
			return text
		}
		return strings.ReplaceAll(text, decodeLatin1([]byte(scpPassword)), "***") // as an echo reads
	}
	var transcript strings.Builder
	var buf strings.Builder
	succeeded, failed, answered := false, false, false
	trusted, loggedIn := false, false // the SCP server's key was accepted, the password sent
	chunk := make([]byte, recvChunkSize)
	waiting, stop := d.limits.patient(ctx, d.limits.cancelCopy, d.limits.copying)
	defer stop()
	reported := false // success or failure
	for transcript.Len() <= d.limits.bytes {
		var n int
		var err error
		silent := false // after what may be a question; the rest of its line can still come
		if !failed && !trusted && !loggedIn && scpHostKeyLineRE.MatchString(buf.String()) {
			n, silent, err = d.readWithin(waiting, chunk, unclearTime)
			silent = silent && err == nil
		} else {
			n, err = d.read(waiting, chunk)
		}
		if n > 0 {
			received := decodeLatin1(chunk[:n])
			transcript.WriteString(received)
			buf.WriteString(received)
		}
		text := buf.String()
		// After a failure keep reading, so that the prompt which follows is
		// not left for the next command.
		failed = failed || scpFailureRE.MatchString(text)
		// Once only: the rest of the question may come in a later read, and a second "yes"
		// would answer whatever comes next.
		if !failed && !trusted && (silent || scpTOFURE.MatchString(text)) {
			trusted = true
			if err := d.writeLine("yes"); err != nil {
				return "", err
			}
			buf.Reset()
			answered = true
			continue
		}
		if !failed && scpPasswordRE.MatchString(text) {
			loggedIn = true
			if err := d.writeLine(scpPassword); err != nil {
				return "", err
			}
			buf.Reset()
			answered = true
			continue
		}
		if !failed && scpConfirmRE.MatchString(text) {
			// FASTPATH's (y/n) overwrite confirm takes a single keystroke.
			if err := d.write("y"); err != nil {
				return "", err
			}
			buf.Reset()
			answered = true
			continue
		}
		if scpSuccessRE.MatchString(text) {
			succeeded = true
		}
		if (succeeded || failed) && !reported { // only the prompt is missing
			reported = true
			var end context.CancelFunc
			waiting, end = context.WithTimeoutCause(waiting, d.limits.login, fmt.Errorf("no prompt came within %s of the result", d.limits.login))
			defer end()
		}
		if d.shell.atPrompt(text) {
			// This command is long, and how a switch repeats it was not captured, so
			// only a prompt that comes before anything else needs the echo.
			if _, _, found := typed(text, command); d.shell.echoes && !found && !answered && !failed && !succeeded {
				return "", errOutOfStep(command, "a prompt came before the switch repeated the command")
			}
			d.waiting = false
			if failed || !succeeded {
				said := cleanOutput(text, command)
				err := fmt.Errorf("%w: %q: the switch did not report a completed copy; it said %q", ErrCliCommandRejected, HideSCPPassword(command), hide(HideSCPPassword(said)))
				if failed || rejectionRE.MatchString(said) || scpNotValidRE.MatchString(said) {
					err = copyRefusedError{err}
				}
				return "", err
			}
			return transcript.String(), nil
		}
		if n == 0 {
			if err != nil && !errors.Is(err, io.EOF) {
				last := HideSCPPassword(lastWords(command, hide(text)))
				if answered && strings.TrimSpace(text) == "" {
					last = "; after this library's last answer the switch said nothing"
				} else if pendingLine(text) != "" {
					last += ". " + consoleQuestion
				}
				return "", inDoubt(fmt.Errorf("%w: read failed: %w%s", ErrCliTransport, err, last), command)
			}
			break
		}
	}
	if succeeded && !failed {
		return transcript.String(), nil
	}
	if transcript.Len() > d.limits.bytes {
		return "", inDoubt(fmt.Errorf("%w: %w after %d bytes", ErrCliTransport, errCutOff, transcript.Len()), command)
	}
	return "", fmt.Errorf("%w: SCP copy did not complete: %q", ErrCliTransport, HideSCPPassword(command))
}

// RunWriteMemory implements [Session]. It waits as long as [ShellDriver.Run], and 20
// seconds after ctx has ended.
//
// It answers one question with "y", and only if it asks whether to save, also in those 20
// seconds: a question left open would take the next command for its answer. No question of
// a real switch was captured, so which ones count is ASSUMED. One does not if a word such as
// "erase", "overwrite" or "reboot" is in it or in the text before it. At any other, and at
// a second one, it stops and leaves it open. The error then wraps [ErrCliWrongAnswer], and
// the session takes no more commands. With prestuff the "y" goes along with the command, so it
// answers whatever is asked first.
//
// If the switch only prints a known error message or says that the configuration was not
// saved, the error wraps [ErrCliCommandRejected] and not [ErrCliWrongAnswer]. If the prompt
// does not return, it wraps [ErrCliTransport], and the configuration may have been saved.
// No error does not mean that it was: read the text.
func (d *ShellDriver) RunWriteMemory(ctx context.Context, command string, prestuff bool) (string, error) {
	if err := d.begin(ctx, command); err != nil {
		return "", err
	}
	if prestuff {
		// GSM7252PS pre-stuffs the "y" answer in the SAME write as the
		// command, because that image's confirm has a tiny timeout that a
		// read-then-answer round trip races.
		if err := d.write(command + "\ry\r"); err != nil {
			return "", err
		}
	} else {
		if err := d.writeLine(command); err != nil {
			return "", err
		}
	}
	answeredAt := 0 // where the text after the "y" starts
	var out string
	waiting, stop := d.limits.patient(ctx, d.limits.cancelChange, d.limits.answer)
	defer stop()
	leftOpen := func(question, why string) error {
		return errOutOfStep(command, fmt.Sprintf("the switch asked %q, %s. %s", question, why, consoleQuestion))
	}
	transcript, err := d.readOn(waiting, "", func(text string) (done bool, err error) {
		_, after, found := typed(text, command)
		for found || !d.shell.echoes {
			after = max(after, answeredAt)
			question, end, asked := firstQuestion(text[after:])
			if !asked {
				break
			}
			if answeredAt > 0 {
				return false, leftOpen(question, "after the first question was answered, and this library left that without an answer")
			}
			why := ""
			if word := saveDangerRE.FindString(text[after : after+end]); word != "" {
				why = fmt.Sprintf("with the word %q in or before it, which may be about more than a save", word)
			} else if !saveConfirmRE.MatchString(question) {
				why = "which this library does not know"
			}
			if why != "" && prestuff {
				return false, leftOpen(question, why+", and may have taken the \"y\" sent with the command for the answer")
			} else if why != "" {
				return false, leftOpen(question, why+", and left without an answer")
			}
			if answeredAt = after + end; !prestuff {
				answeredAt = len(text)
				return false, d.write("y")
			}
		}
		// The prompt may follow the "y" on the same line.
		out, done, err = d.shell.answer(text[:answeredAt]+"\n"+text[answeredAt:], command)
		if done && !d.shell.echoes && d.shell.prompt != nil && strings.TrimSpace(out) == "" {
			return false, errOutOfStep(command, "the switch gave a prompt and said nothing")
		}
		return done, err
	}, func(text string) bool { return d.shell.isUnclear(text, command) })
	if errors.Is(err, errUnclear) {
		_, err = d.shell.judge(transcript, command, nil, d.CarriedBy())
	}
	switch {
	case errors.Is(err, ErrCliWrongAnswer) || errors.Is(err, ErrNotSent):
		return "", err
	case errors.Is(err, errCutOff):
		return "", inDoubt(err, command)
	case err != nil:
		return "", fmt.Errorf("%w; write memory did not complete%s", err, lastWords(command, transcript))
	}
	d.waiting = false
	if err := judgeSave(out).refusal(); err != nil {
		return "", err
	}
	return transcript, nil
}

// inDoubt adds to the error of a wait that was cut off what that means for command.
func inDoubt(err error, command string) error {
	if !errors.Is(err, errCutOff) {
		return err
	}
	return fmt.Errorf("%w; %q was sent, so whether it was carried out is not known", err, HideSCPPassword(command))
}

// Close closes the underlying transport and returns its error. It sends no
// logout command.
func (d *ShellDriver) Close() error {
	d.closed.Store(true)
	return d.transport.Close()
}

// cleanOutput takes the echo of command and the prompt out of what an error quotes. What
// is returned as an answer comes from shell.answer.
func cleanOutput(raw, command string) string {
	normalized := strings.ReplaceAll(strings.ReplaceAll(raw, "\r\n", "\n"), "\r", "\n")
	lines := strings.Split(normalized, "\n")
	trimmedCmd := strings.TrimSpace(command)
	if trimmedCmd != "" && strings.Contains(lines[0], trimmedCmd) {
		lines = lines[1:]
	}
	for len(lines) > 0 && promptRE.MatchString(plainLine(lines[len(lines)-1])) {
		lines = lines[:len(lines)-1]
	}
	return strings.Trim(strings.Join(lines, "\n"), "\n")
}

// --- run / inMode: the FASTPATH config-mode accept/reject convention ------

// run issues command on sess and returns an error if the switch answered
// with ANY non-empty (trimmed) output -- the blanket FASTPATH config-mode
// accept/reject convention every write op relies on (protocol dossier
// §4.1, CliWriter._run: "FASTPATH answers an ACCEPTED configuration
// command with EMPTY output, so any text back... is treated as a failure
// and raised... never swallowed"). Nothing here parses the rejection text
// itself, only its emptiness.
func run(ctx context.Context, sess Session, command string) error {
	out, err := sess.Run(ctx, command)
	if err != nil {
		return err
	}
	return checkAccepted(command, out)
}

// checkAccepted returns an error if a configuration command was answered with text.
// Text that is not a known refusal may belong to an earlier command, so its error
// wraps [ErrCliWrongAnswer].
func checkAccepted(command, out string) error {
	if trimmed := strings.TrimSpace(out); trimmed != "" {
		if mayNameCommunity(trimmed) {
			return errAnswer(trimmed, "%q: %s", command, notQuoted)
		}
		return errAnswer(trimmed, "%q: %s", command, trimmed)
	}
	return nil
}

// runChanges is run for commands that change something. If one of them is answered
// with text, the change may have been made all the same, and the error says so. Even
// a refusal can be the late answer to the command before.
func runChanges(ctx context.Context, sess Session, commands []string) error {
	for _, command := range commands {
		if doubt, err := runChange(ctx, sess, command); err != nil && doubt != "" {
			return fmt.Errorf("%w; %s, so read the setting back", err, doubt)
		} else if err != nil {
			return err
		}
	}
	return nil
}

// runChange sends one command that changes something. If it fails, doubt says why the
// change may have been made all the same, unless err does.
func runChange(ctx context.Context, sess Session, command string) (doubt string, err error) {
	const doubtful = "the change may have been made"
	out, err := sess.Run(ctx, command)
	if errors.Is(err, ErrCliWrongAnswer) {
		return doubtful, err
	} else if err != nil {
		return "", err
	}
	if err := checkAccepted(command, out); errors.Is(err, ErrCliWrongAnswer) {
		return doubtful, err
	} else if err != nil {
		return "if this answer came late, " + doubtful, err
	}
	return "", nil
}

// inMode runs enter (a nested config-mode entry sequence, e.g.
// []string{"vlan database"} or []string{"configure terminal", "interface
// 1/0/7"}) then body, each command through run's accept/reject convention, body
// with what [runChanges] adds,
// and ALWAYS unwinds with one exitCmd per level ACTUALLY entered -- even
// when a body command (or a later enter command) is rejected -- mirroring
// Python `CliWriter._in_mode` (protocol dossier §4.1, lines 1186-1212).
//
// This is the counted-unwind hazard call out by protocol dossier risk #5:
// entered only increments strictly AFTER each enter[] command succeeds, so
// if e.g. the 2nd of 3 enter commands is rejected, entered == 1 and only
// ONE exitCmd is issued during unwind -- NOT len(enter), and NOT zero. The
// unwind issues exitCmd via sess.Run directly, never through run: "an
// error while backing out must not mask the real failure" -- exit's own
// output/error (if any) is silently discarded, never returned. Getting
// this wrong strands the shared session in a nested config prompt,
// corrupting every subsequent read on that session -- including this same
// write's own verify-after-write read-back.
//
// If every command was accepted and the connection fails on the way out, what follows gets
// a new session, see renewSession: the change is made, and can be read back.
func inMode(ctx context.Context, sess Session, enter, body []string, exitCmd string) error {
	left, err := inModeOnce(ctx, sess, enter, body, exitCmd)
	if err == nil && left != nil {
		renewSession(sess, left)
	}
	return err
}

// inModeOnce is inMode without a new session. left is why the way out of the mode failed.
func inModeOnce(ctx context.Context, sess Session, enter, body []string, exitCmd string) (left, err error) {
	entered := 0
	defer func() {
		left = leaveMode(ctx, sess, exitCmd, entered)
	}()
	for _, cmd := range enter {
		if err := run(ctx, sess, cmd); err != nil {
			return nil, err
		}
		entered++
	}
	return nil, runChanges(ctx, sess, body)
}

// renewSession lets the current operation go on with a new session after cause ended the
// last one, if sess can do that. A new session is in no mode, so call it only if every
// command that changes something was answered, or if what follows only reads.
func renewSession(sess Session, cause error) bool {
	s, ok := sess.(interface{ Renew(cause error) })
	if ok {
		s.Renew(cause)
	}
	return ok
}

// leaveMode sends exitCmd once for each level, even if ctx has ended, or the next command
// would run in that mode. It takes cancelChange at most, with the grace of the last one.
// The error is that of a session that failed or is out of step meanwhile. It must not hide
// a real failure.
func leaveMode(ctx context.Context, sess Session, exitCmd string, levels int) error {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), chosenLimits.cancelChange-chosenLimits.cancelShow)
	defer cancel()
	for range levels {
		if _, err := sess.Run(ctx, exitCmd); errors.Is(err, ErrCliTransport) || errors.Is(err, ErrCliWrongAnswer) {
			return err
		}
	}
	return nil
}

// String hides the password from fmt, which does not call it for a value in an
// unexported field of another struct.
func (c ShellDriverConfig) String() string { return fmt.Sprintf("%+v", c.shown()) }

// GoString hides the password from fmt.
func (c ShellDriverConfig) GoString() string { return fmt.Sprintf("%#v", c.shown()) }

func (c ShellDriverConfig) shown() any {
	type plain ShellDriverConfig
	p := plain(c)
	p.EnablePassword = hidden.Text(p.EnablePassword)
	return p
}
