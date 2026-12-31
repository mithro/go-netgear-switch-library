// This file defines the injectable-dependency seam (App/cmdContext) every
// subcommand's RunE closes over, mirroring Python main()'s own
// switch_factory/stdin/stdout/stderr/env/prompt parameters -- see
// tests/cli/test_cli_integration.py's own doc comment: "the resolve seam is
// bypassed via switch_factory (exactly how main is designed to be driven in
// tests)". Every ngsw subcommand ultimately returns a distinct process exit
// code (safety.ExitOK/ExitError/ExitUsage/ExitVerify/ExitProtected), which
// cobra's own RunE-returns-error convention cannot carry on the SUCCESS
// path (a dry-run or a declined confirmation both return nil error but a
// non-zero code) -- so the resolved code is tracked out-of-band on
// cmdContext rather than through cobra's Execute() return value; see
// Run's own doc comment.

package main

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	netgearswitch "github.com/mithro/go-netgear-switch-library"
	"github.com/mithro/go-netgear-switch-library/cmd/internal/fmtx"
	"github.com/mithro/go-netgear-switch-library/cmd/internal/resolve"
	"github.com/mithro/go-netgear-switch-library/cmd/internal/safety"
)

// App holds what gngsw takes from its surroundings, so that tests can replace
// it.
type App struct {
	// Stdout receives results.
	Stdout io.Writer
	// Stderr receives prompts and errors.
	Stderr io.Writer
	// Stdin supplies answers to prompts.
	Stdin io.Reader
	// StdinFile is the file under Stdin, to tell a terminal; nil if there is none.
	StdinFile *os.File

	// Env looks up environment variables; nil means os.LookupEnv.
	Env func(string) (string, bool)
	// Prompt asks for an SNMP read community that was not given; nil means
	// never ask.
	Prompt resolve.PromptFunc

	// SwitchFactory builds the Switch in place of the resolve package; nil
	// means use that package. When it is set, Env and Prompt are not used.
	SwitchFactory func(p resolve.Params) (*netgearswitch.Switch, error)
	// RecordPause is the pause between two requests of "record"; zero means the usual.
	RecordPause time.Duration
}

// defaultApp returns the production App: the process's real stdio streams,
// the real environment, and an interactive stdin prompt for an unresolved
// SNMP community -- mirroring Python main()'s own defaults (stdin=sys.stdin,
// stdout=sys.stdout, stderr=sys.stderr, env=os.environ, prompt=getpass.getpass).
// Go has no direct getpass.getpass() equivalent in the standard library;
// resolve.NewStdinPrompt (echoing the typed community to stderr) is the
// closest -- an intentional, documented deviation, not an oversight.
func defaultApp() *App { return newApp(os.Stdin, os.Stdout, os.Stderr) }

func newApp(stdin *os.File, stdout, stderr io.Writer) *App {
	in := bufio.NewReader(stdin) // one for all, or lines get lost between them
	return &App{
		Stdout:    stdout,
		Stderr:    stderr,
		Stdin:     in,
		StdinFile: stdin,
		Prompt:    resolve.NewStdinPrompt(stderr, in),
	}
}

// globalFlags holds the 10 persistent (global) flag values every gngsw
// subcommand reads, mirroring main.py's _global_parser fields. Registered
// ONCE on the root cobra.Command (root.go): cobra's persistent flags are
// inherited by every descendant command regardless of whether the flag
// appears before or after the subcommand name on the command line, so --
// unlike main.py's own suppress_defaults/child_gp dance, which exists
// purely to work around argparse's subparser default-clobbering quirk --
// no per-subcommand re-registration is needed here at all.
type globalFlags struct {
	config, switchName, host, modelKey string
	community, writeCommunity          string
	nsdpInterface, httpPassword        string
	backend                            string
	asJSON, verbose                    bool
	needsSNMP, noCredentials           bool // set by the command, not flags
	sshHostKeys, httpsCertificates     []string
	https                              *bool // nil if not given
	sshPort, telnetPort                int   // 0 if not given

	console               string
	consoleBaud           int
	consoleUseOpenSession bool

	communityFile, writeCommunityFile, httpPasswordFile string
}

// params builds a resolve.Params from f, mirroring resolve.py's own
// argparse.Namespace field reads.
func (f *globalFlags) params() resolve.Params {
	return resolve.Params{
		Switch:         f.switchName,
		Config:         f.config,
		Host:           f.host,
		Model:          f.modelKey,
		Community:      f.community,
		WriteCommunity: f.writeCommunity,
		Backend:        f.backend,
		NeedsSNMP:      f.needsSNMP,
		NoCredentials:  f.noCredentials,
		NSDPInterface:  f.nsdpInterface,
		HTTPPassword:   f.httpPassword,
		Console:        f.console,
		ConsoleBaud:    f.consoleBaud,

		ConsoleUseOpenSession: f.consoleUseOpenSession,

		SSHHostKeySHA256: f.sshHostKeys, HTTPSCertificateSHA256: f.httpsCertificates, HTTPS: f.https,
		SSHPort: f.sshPort, TelnetPort: f.telnetPort,
	}
}

// cmdContext is threaded through every RunE closure (root.go builds one
// per Run call): flags is the shared globalFlags every subcommand reads,
// code is the resolved process exit code (see this file's doc comment for
// why cobra's Execute() error return alone cannot carry it), and app is
// the injected I/O/factory bundle.
type cmdContext struct {
	app   *App
	flags *globalFlags
	code  int

	dryRun       bool          // a write command with --dry-run
	command      string        // as in "gngsw vlan set"
	afterSecrets []afterSecret // words that no error may show

	words func(string) string // set by a command that has its own words for those of the library

	uses      netgearswitch.Backend // set by a command that uses one whatever --backend says
	stdin     *bufio.Reader         // app.Stdin, which must not be buffered twice
	stdinFlag string                // the flag whose secret was read from stdin, if any
}

// getSwitch builds the target *netgearswitch.Switch for this invocation:
// cc.app.SwitchFactory if set (test seam), else resolve.Resolve wired with
// cc.app's Env/Prompt -- mirroring main.py's get_switch() closure exactly
// (switch_factory when given, else resolve_switch(args, env=env,
// prompt=prompt)). The caller MUST defer Close() on a successful result,
// mirroring resolve.Resolve's own doc comment.
func (cc *cmdContext) getSwitch() (*netgearswitch.Switch, error) {
	sw, err := cc.resolveSwitch(cc.dryRun)
	if err == nil {
		cc.remarkOnLogin(sw)
	}
	return sw, err
}

func (cc *cmdContext) resolveSwitch(noSecrets bool) (*netgearswitch.Switch, error) {
	if !noSecrets { // a dry run uses none, so it does not ask for a community either
		if err := cc.readSecrets(); err != nil {
			return nil, err
		}
	}
	p := cc.flags.params()
	p.NoCredentials = p.NoCredentials || noSecrets
	if cc.app.SwitchFactory != nil {
		return cc.app.SwitchFactory(p)
	}
	var opts []resolve.Option
	if cc.app.Env != nil {
		opts = append(opts, resolve.WithEnv(cc.app.Env))
	}
	if cc.app.Prompt != nil {
		opts = append(opts, resolve.WithPrompt(cc.app.Prompt))
	}
	return resolve.Resolve(p, opts...)
}

// streams builds the safety.Streams DoWrite/Confirm read from and write
// to, mirroring cli.CliContext's out/err/inp fields.
func (cc *cmdContext) streams() safety.Streams {
	return safety.Streams{Out: cc.app.Stdout, Err: cc.app.Stderr, In: cc.input()}
}

// say prints a message with text that may come from a switch or its neighbours. If it
// cannot be written, there is nowhere left to report that.
func say(w io.Writer, lead, text string) {
	_, _ = fmt.Fprintf(w, "%s%s\n", lead, fmtx.Message(text))
}

// fail records a plain "error: <message>" outcome at the given exit code
// -- used for CLI-shape problems this package detects itself (a bad
// positional argument, a missing file) rather than an error the library
// raised. Always returns nil so the caller's RunE can `return cc.fail(...)`
// without cobra treating this as a hard parse failure (which would ALSO
// dump cobra's own usage text -- this package handles all its own error
// reporting, see root.go's SilenceErrors/SilenceUsage).
func (cc *cmdContext) fail(code int, format string, args ...any) error {
	cc.sayError(cc.usageText(fmt.Sprintf(format, args...)))
	cc.code = code
	return nil
}

// sayError prints why the command failed. All that can fail in a dry run would have stopped
// the real run before it sent anything, and this one place says so.
func (cc *cmdContext) sayError(text string) {
	lead := "error: "
	if cc.dryRun {
		lead += "DRY-RUN: this would be refused: "
	}
	say(cc.app.Stderr, lead, text)
}

// usageError is fail(safety.ExitUsage, ...), mirroring main.py's several
// `print(...); return EXIT_USAGE` sites (a bad --backend value, a poe
// port given with no action, an unparsable speed rate, ...).
func (cc *cmdContext) usageError(format string, args ...any) error {
	return cc.fail(safety.ExitUsage, format, args...)
}

// libraryError records the outcome of an error returned by the facade
// (get_switch() or a Switch method), mirroring main.py's top-level
// try/except NetgearSwitchError block exactly: the exit code comes from
// safety.ExitCodeFor(err) (WriteVerificationError -> 3, a wrapped
// ErrProtectedPort -> 4, else 1), --verbose prints a best-effort diagnostic
// first (Go has no exception traceback to replay; see printVerboseChain's
// own doc comment), then "error: <err>" is printed to stderr -- exactly
// once, here, never inside a lower-level helper (mirrors do_write/DoWrite
// never printing the error themselves, leaving that to this single site).
func (cc *cmdContext) libraryError(err error) error {
	if cc.flags.verbose {
		cc.printVerboseChain(err)
	}
	cc.sayError(cc.errorText(cc.ownWords(err.Error())))
	cc.code = safety.ExitCodeFor(err)
	if errors.Is(err, errStdinTwice) {
		cc.code = safety.ExitUsage
	}
	return nil
}

func (cc *cmdContext) ownWords(text string) string {
	if cc.words == nil {
		return text
	}
	return cc.words(text)
}

// printVerboseChain is gngsw's best-effort analogue of Python -v/--verbose's
// `traceback.print_exc(file=err)`: Go errors carry no call-stack traceback
// (there is nothing equivalent to replay), so this instead prints every
// layer of err's Unwrap chain, innermost cause last-printed-first-in becomes
// last -- actually printed OUTERMOST first (the same order err.Error()'s own
// ": "-joined text already reads in), one per line, as strictly-more-
// diagnostic-than-nothing context for a caller debugging a failure. This is
// a deliberate, documented deviation from Python's own output, not a
// literal port -- there is no Go stdlib feature to port faithfully here.
func (cc *cmdContext) printVerboseChain(err error) {
	last := ""
	for e := err; e != nil; e = errors.Unwrap(e) {
		if text := e.Error(); text != last { // a layer can add a kind and no words
			say(cc.app.Stderr, "  ", cc.errorText(cc.ownWords(text)))
			last = text
		}
	}
}

// Run runs gngsw with the arguments argv, without the program name, and returns
// the exit code.
func Run(argv []string, app *App) int {
	cc := &cmdContext{app: app, flags: &globalFlags{}, code: safety.ExitOK}
	root := newRootCmd(cc)
	cc.afterSecrets = wordsAfterSecrets(root, argv)
	root.InitDefaultHelpCmd()
	for _, cmd := range root.Commands() {
		if cmd.Name() == "help" {
			cmd.Args = helpTopic
		}
	}
	root.SetArgs(argv)
	root.SetOut(app.Stdout)
	root.SetErr(app.Stderr)

	if cmd, err := root.ExecuteC(); err != nil {
		if cmd == root && strings.HasPrefix(err.Error(), "unknown command ") {
			err = unknownCommand(root, argv, err)
		}
		cc.dryRun = isDryRun(cmd) // wrong arguments end the command before anything sets it
		cc.sayError(cc.usageText(err.Error()))
		return safety.ExitUsage
	}
	return cc.code
}
