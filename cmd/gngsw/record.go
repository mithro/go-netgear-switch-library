package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	netgearswitch "github.com/mithro/go-netgear-switch-library"
	"github.com/mithro/go-netgear-switch-library/cmd/internal/safety"
	"github.com/spf13/cobra"
)

func newRecordCmd(cc *cmdContext) *cobra.Command {
	var options netgearswitch.RecordOptions
	var dryRun, yes bool
	cmd := &cobra.Command{
		Use: "record DIRECTORY", Short: "record what nobody has seen of a switch yet; sets nothing", Args: cobra.ExactArgs(1),
		Long: `Records what a switch sends to "show" commands, for some web pages and SNMP tables,
in new files in DIRECTORY, which must not exist yet. It sends nothing that
sets anything. But a web login makes an S3300 (gsm7228ps) save its running configuration,
so unsaved changes become permanent. Whether other models do so is not known, so the web
UI is only used with --backend http.

--backend console records the serial console, with the login and the logout, which nobody
has recorded yet. Make sure first that nobody else needs it.

--dry-run prints everything that would be sent. Telnet is only used with --backend
telnet. It sends the password unencrypted, and so does the web UI of all models but the
M4300-16X, unless --https is given where the model has it. The HTTPS certificate and the
SSH host key are read first, and if one is not the pinned one, or a pinned one cannot be
read, no password or community is sent. An SNMP request that gets no answer is sent once
more; nothing else is repeated. If the switch asks about unsaved changes at the end, the
program hangs up without an answer. On a console, where that ends nothing, it answers
no.

The files are private until somebody has read all of them: only
secrets that are known or look like one are taken out.`,
	}
	cmd.Flags().BoolVar(&dryRun, "dry-run", false, "print everything that would be sent, and send nothing")
	cmd.Flags().IntSliceVar(&options.Ports, "port", nil, "port for the commands about one port; can be repeated (default port 1)")
	cmd.Flags().BoolVar(&options.HideNames, "hide-names", false, "replace host names, descriptions and neighbours' names too")
	cmd.Flags().BoolVarP(&yes, "yes", "y", false, "do not ask")
	cmd.RunE = func(_ *cobra.Command, args []string) error {
		if cc.flags.asJSON {
			return cc.usageError("record has no --json output")
		}
		if !dryRun && !yes && (cc.app.StdinFile == nil || !isTerminal(cc.app.StdinFile)) {
			return cc.usageError("record asks before it starts, and standard input is not a terminal: use --yes, or --dry-run to see what it would send")
		}
		cc.flags.noCredentials = dryRun
		sw, err := cc.getSwitch()
		if err != nil {
			return cc.libraryError(err)
		}
		defer cc.closeSwitch(sw)
		options.Pause = cc.app.RecordPause
		options.Progress = func(line string) { say(cc.app.Stderr, "", line) }
		return runRecord(cc, sw, args[0], options, dryRun, yes)
	}
	return cmd
}

func runRecord(cc *cmdContext, sw *netgearswitch.Switch, directory string, options netgearswitch.RecordOptions, dryRun, yes bool) error {
	plan, err := sw.PlanRecording(options)
	if err != nil {
		return cc.libraryError(err)
	}
	if dryRun {
		if err := writeRecordingPlan(cc.app.Stdout, plan, true); err != nil {
			return cc.libraryError(err)
		}
		cc.code = safety.ExitOK
		return nil
	}
	if _, err := os.Lstat(directory); !errors.Is(err, os.ErrNotExist) {
		return cc.fail(safety.ExitError, "the recording needs a new directory, and %s is there already or cannot be looked at", directory)
	}
	if err := writeRecordingPlan(cc.app.Stderr, plan, false); err != nil {
		return cc.libraryError(err)
	}
	ok, err := safety.Confirm(cc.streams(), "Record it in "+directory+"?", yes)
	if err != nil {
		return cc.libraryError(err)
	}
	if !ok {
		say(cc.app.Stderr, "", "not recorded: nothing was sent")
		cc.code = safety.ExitError
		return nil
	}

	var summary string
	_, err = interruptible(cc.app.Stderr, func(ctx context.Context) (err error) {
		summary, err = sw.Record(ctx, directory, options)
		return err
	})
	if summary != "" { // also after trouble
		for line := range strings.Lines(summary) {
			say(cc.app.Stdout, "", strings.TrimSuffix(line, "\n"))
		}
	}
	if err != nil {
		return cc.libraryError(err)
	}
	cc.code = safety.ExitOK
	return nil
}

// writeRecordingPlan prints what a recording does, with every line that it sends if all.
func writeRecordingPlan(w io.Writer, plan netgearswitch.RecordingPlan, all bool) error {
	var text strings.Builder
	fmt.Fprintf(&text, "%s at %s: %d requests, one after the other; %s\n", plan.Model, plan.Host, plan.Requests, plan.Effect)
	for _, line := range plan.Identities {
		fmt.Fprintf(&text, "first %s\n", line)
	}
	for _, use := range plan.Interfaces {
		fmt.Fprintf(&text, "over %s\n", use.Backend)
		if all {
			for _, line := range use.Lines {
				fmt.Fprintf(&text, "  %s\n", line)
			}
		}
	}
	for _, line := range plan.LeftOut {
		fmt.Fprintf(&text, "not over %s\n", line)
	}
	for _, line := range plan.Warnings {
		fmt.Fprintf(&text, "warning: %s\n", line)
	}
	fmt.Fprintf(&text, "pauses: about %s, and more for each SNMP row and for the answers; it stops after 30 minutes\n", plan.Pauses.Round(time.Second))
	_, err := io.WriteString(w, text.String())
	return err
}
