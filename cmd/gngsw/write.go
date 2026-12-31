// write.go: gngsw's disruptive-write subcommands (and the four read/write
// hybrids -- poe/hostname/ip/syslog -- whose bare form reads and whose
// subcommand/arg form writes), mirroring main.py's corresponding _cmd_*
// handlers one-for-one, including their EXACT Description/Warning text
// (these strings appear verbatim in a write's "ok: <description>" success
// line, which -- per this package's stdout-byte-parity mandate -- goes to
// STDOUT, not just an interactive prompt).

package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"

	netgearswitch "github.com/mithro/go-netgear-switch-library"
	"github.com/mithro/go-netgear-switch-library/capabilities"
	"github.com/mithro/go-netgear-switch-library/cmd/internal/fmtx"
	"github.com/mithro/go-netgear-switch-library/cmd/internal/safety"
	"github.com/mithro/go-netgear-switch-library/fastpath"
	"github.com/mithro/go-netgear-switch-library/internal/mgmtip"
	"github.com/mithro/go-netgear-switch-library/model"
	"github.com/mithro/go-netgear-switch-library/webui"
	"github.com/spf13/cobra"
)

// writeFlags holds the three flags every disruptive write subcommand
// shares, mirroring safety.py's add_write_args.
type writeFlags struct {
	dryRun bool
	yes    bool
	force  bool
	// refuses, if set, returns why the backend would refuse the arguments whatever the state
	// of the switch, or nil. It is asked before anybody is.
	refuses func(sw *netgearswitch.Switch, backend model.Backend) error
}

// addWriteFlags registers --dry-run/-y,--yes/--force on cmd's OWN (local,
// non-persistent) flag set -- mirroring add_write_args(parser) being
// called only for write subcommands, never the read-only ones -- and
// returns the struct their values land in. Must be called at command
// CONSTRUCTION time (before cobra parses argv), with the returned pointer
// captured by the command's RunE closure.
func addWriteFlags(cmd *cobra.Command) *writeFlags {
	wf := &writeFlags{}
	cmd.Flags().BoolVar(&wf.dryRun, "dry-run", false, "print the operation that would be sent, or why it would be refused, and send nothing")
	cmd.Flags().BoolVarP(&wf.yes, "yes", "y", false, "skip the confirmation prompt")
	cmd.Flags().BoolVar(&wf.force, "force", false, "override protected_ports and other force-gates")
	return wf
}

// getSwitchToWrite is getSwitch for a write. A change that needs a named backend and has
// none ends here, before anybody is asked to agree to it. So does a dry run of an operation
// that the backend refuses on this model, as the real run would.
func (cc *cmdContext) getSwitchToWrite(wf *writeFlags) (*netgearswitch.Switch, error) {
	sw, err := cc.getSwitch()
	if err != nil {
		return nil, err
	}
	if err := cc.refused(sw, wf); err != nil {
		cc.closeSwitch(sw)
		return nil, err
	}
	return sw, nil
}

// refused returns why this change is refused because no backend is named, or because the
// backend does not take its arguments, and for a dry run
// also why the real run would be, if package capabilities says that it would. What depends on the state of the switch,
// such as a VLAN that exists, is not looked at: a dry run sends nothing.
func (cc *cmdContext) refused(sw *netgearswitch.Switch, wf *writeFlags) error {
	err := cc.whyRefused(sw, wf)
	if err != nil && wf.dryRun {
		err = fmt.Errorf("DRY-RUN: this would be refused: %w", err)
	}
	return err
}

// whyRefused is refused without the words for a dry run.
func (cc *cmdContext) whyRefused(sw *netgearswitch.Switch, wf *writeFlags) error {
	op, backend := cc.operation, cc.uses
	if op == "" {
		op = operations[cc.command]
	}
	if backend == "" {
		var err error
		if backend, err = sw.ResolveBackend(); err != nil {
			return err
		}
		if op == "" && !wf.dryRun {
			return nil // a command that is not in operations; the library itself refuses
		}
		if err := sw.RequireNamedBackend(op); err != nil {
			return err
		}
	}
	var err error
	if wf.dryRun {
		err = capabilities.RequireSupported(sw.Model(), backend, op)
	}
	if err == nil && wf.refuses != nil {
		err = wf.refuses(sw, backend)
	}
	if err == nil && cc.uses != "" {
		_, err = sw.ResolveBackend(cc.uses)
	}
	return err
}

// runWrite is the shared body every disruptive write subcommand's RunE
// delegates to: build the switch, run it through safety.DoWrite (dry-run /
// confirm / execute / report -- see that package's own doc comment), and
// record the resolved exit code -- mirroring main.py's
// `return safety.do_write(ctx, dry_run=..., assume_yes=..., host=...,
// description=..., action=..., warning=...)` shape exactly. Unlike
// runRead, DoWrite itself already prints "DRY-RUN: ...", the confirmation
// prompt, and "ok: ..."/"aborted: ..." to the right stream; this method's
// only remaining job on an error return is the SAME single "error: ..."
// report site cmdContext.libraryError uses everywhere else (mirroring
// main.py's do_write NEVER printing the exception itself -- that happens
// only in main()'s own except block).
func (cc *cmdContext) runWrite(wf *writeFlags, description, warning string, action func(ctx context.Context, sw *netgearswitch.Switch) error) error {
	sw, err := cc.getSwitchToWrite(wf)
	if err != nil {
		return cc.libraryError(err)
	}
	defer cc.closeSwitch(sw)
	return cc.runWriteWithSwitch(sw, wf, description, warning, action)
}

// runWriteWithSwitch is runWrite's shared tail once sw is already resolved
// -- pulled out so a command that must interleave local I/O (reading a
// cert/key/password file) BETWEEN switch resolution and the DoWrite call
// can do so in main.py's own order: get_switch() FIRST, then the file
// reads (see newUploadCertificateCmd/newUploadCertificateSCPCmd, the only
// two callers that need this split; every other write command goes
// through the single-call runWrite above). The caller owns sw (built via
// cc.getSwitch()) and is responsible for closing it.
func (cc *cmdContext) runWriteWithSwitch(sw *netgearswitch.Switch, wf *writeFlags, description, warning string, action func(ctx context.Context, sw *netgearswitch.Switch) error) error {
	code, err := safety.DoWrite(cc.streams(), safety.WriteRequest{
		DryRun:      wf.dryRun,
		AssumeYes:   wf.yes,
		Host:        sw.Host(),
		Description: description,
		Warning:     warning,
		Action: func() error {
			interrupted, err := interruptible(cc.app.Stderr, func(ctx context.Context) error { return action(ctx, sw) })
			switch {
			case !interrupted:
				return err
			case err != nil:
				return safety.CancelledWrite(err)
			}
			return errors.New("interrupted, but the change had already been made")
		},
	})
	cc.code = code
	if err != nil {
		if cc.flags.verbose {
			cc.printVerboseChain(err)
		}
		say(cc.app.Stderr, "error: ", cc.errorText(err.Error()))
	}
	return nil
}

// interruptible runs write with a context that the first Ctrl-C or SIGTERM
// cancels, so that the library can clean up where it knows how to: over SNMP, and
// over HTTP on the GS728TPP, it puts a port's PoE back. The second signal kills
// the process, as it would without this. The error is write's own.
func interruptible(stderr io.Writer, write func(context.Context) error) (interrupted bool, err error) {
	return interruptibleRisk(stderr, "", write)
}

// interruptibleRisk is interruptible that says what stopping at once can do.
func interruptibleRisk(stderr io.Writer, risk string, write func(context.Context) error) (interrupted bool, err error) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	signals := make(chan os.Signal, 1)
	signal.Notify(signals, os.Interrupt, syscall.SIGTERM)
	defer signal.Stop(signals)
	go func() {
		select {
		case <-signals:
			signal.Stop(signals)
			// In "gngsw ... 2>&1 | tee log", Ctrl-C ends tee as well. The
			// message below must not then kill this process.
			signal.Ignore(syscall.SIGPIPE)
			_, _ = fmt.Fprintln(stderr, "interrupted: finishing safely, which may take a minute, or some minutes for a copy over SCP; interrupt again to stop at once"+risk)
			cancel()
		case <-ctx.Done():
		}
	}()
	err = write(ctx)
	return ctx.Err() != nil, err
}

// parseIntArg parses a positional argument as a decimal integer, mirroring
// argparse's `type=int` -- a conversion failure becomes a usage-shaped
// error (%s-formatted straight into cc.usageError by every call site).
func parseIntArg(s, name string) (int, error) {
	n, err := strconv.Atoi(s)
	if err != nil {
		return 0, fmt.Errorf("invalid %s %q: must be an integer", name, s)
	}
	return n, nil
}

// parseRate mirrors main.py's _parse_rate: "100" -> 100, "10G" -> 10000.
func parseRate(text string) (int, error) {
	token := strings.ToUpper(strings.TrimSpace(text))
	if token == "2.5G" { // the only rate that is no whole number of G
		return 2500, nil
	}
	if strings.HasSuffix(token, "G") {
		n, err := strconv.Atoi(strings.TrimSuffix(token, "G"))
		if err != nil {
			return 0, err
		}
		if n < 1 || n > math.MaxInt/1000 {
			return 0, strconv.ErrRange
		}
		return n * 1000, nil
	}
	n, err := strconv.Atoi(token)
	if err == nil && n < 1 {
		err = strconv.ErrRange
	}
	return n, err
}

// vlanModes maps the vlan-set command's mode positional argument to
// netgearswitch.VlanMode, mirroring main.py's `VlanMode(args.mode)`.
var vlanModes = map[string]netgearswitch.VlanMode{
	"untagged": netgearswitch.VlanUntagged,
	"tagged":   netgearswitch.VlanTagged,
	"excluded": netgearswitch.VlanExcluded,
}

// readTextFile reads path and applies Python's Path.read_text() universal-
// newline translation ("\r\n"/"\r" -> "\n") so a cert/key/password file
// staged on a different platform still parses the same way Python's own
// upload-certificate handler would read it.
func readTextFile(path string) (string, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	return universalNewlines(string(raw)), nil
}

// universalNewlines mirrors Python text-mode file reading's default
// newline translation.
func universalNewlines(s string) string {
	s = strings.ReplaceAll(s, "\r\n", "\n")
	return strings.ReplaceAll(s, "\r", "\n")
}

// --- poe: bare read, or `poe PORT ACTION` write -----------------------

const (
	poeCycleHelp = `Over a web page this does not check that the port came back, except on the
GS728TPP. The GS305EP has only the web page. Look at the port afterwards with
"gngsw poe".`
	poeGS305EPHelp = `The GS305EP's PoE pages are known only from another project's captures of a real
switch. This program has never used them on one.`
)

func newPoeCmd(cc *cmdContext) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "poe [port] [on|off|cycle|clear-fault]",
		Short: "show PoE status, or control a port's PoE",
		Long:  "Show the PoE status of every port, or control the PoE of one.\n\ncycle and clear-fault turn a port's power off and on. " + poeCycleHelp + "\n\n" + poeGS305EPHelp,
		Args:  cobra.MaximumNArgs(2),
	}
	wf := addWriteFlags(cmd)
	cmd.RunE = func(_ *cobra.Command, args []string) error {
		if len(args) == 0 {
			return runRead(cc, func(ctx context.Context, sw *netgearswitch.Switch) ([]netgearswitch.PoEStatus, error) {
				return sw.GetPoE(ctx)
			}, fmtx.PoeTable)
		}
		port, err := parseIntArg(args[0], "port")
		if err != nil {
			return cc.usageError("%s", err)
		}
		if len(args) == 1 {
			return cc.usageError("an action (on|off|cycle|clear-fault) is required with a port")
		}
		action := args[1]
		description := fmt.Sprintf("set PoE port %d -> %s", port, action)
		cc.operation = map[string]string{"cycle": "cycle_poe", "clear-fault": "clear_poe_fault"}[action]
		if cc.operation == "" {
			cc.operation = "set_poe"
		}
		switch action {
		case "on":
			return cc.runWrite(wf, description, "", func(ctx context.Context, sw *netgearswitch.Switch) error {
				return sw.SetPoE(ctx, port, true, netgearswitch.Write{Force: wf.force})
			})
		case "off":
			return cc.runWrite(wf, description, "", func(ctx context.Context, sw *netgearswitch.Switch) error {
				return sw.SetPoE(ctx, port, false, netgearswitch.Write{Force: wf.force})
			})
		case "cycle":
			return cc.runWrite(wf, description, "", func(ctx context.Context, sw *netgearswitch.Switch) error {
				return sw.CyclePoE(ctx, port, netgearswitch.Write{Force: wf.force})
			})
		case "clear-fault":
			return cc.runWrite(wf, description, "", func(ctx context.Context, sw *netgearswitch.Switch) error {
				return sw.ClearPoEFault(ctx, port, netgearswitch.Write{Force: wf.force})
			})
		default:
			return cc.usageError("invalid action %q: must be one of on, off, cycle, clear-fault", action)
		}
	}
	return cmd
}

// --- set-poe-config PORT ------------------------------------------------

func newSetPoEConfigCmd(cc *cmdContext) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "set-poe-config PORT",
		Short: "change a port's PoE priority, power mode, limit or detection type",
		Long: `Change the PoE configuration of a port. Only the settings that are named
change. The words are those that "gngsw poe" shows; which of them a switch takes
depends on the model, and an error lists them.

Over SNMP, the default backend of the managed models, the priority can be changed, but
not on the GS728TPP. The limit type, power limit and detection type can be too, one
after the other, but only with --backend snmp: that follows the text of NETGEAR's MIB,
and nobody has seen these columns on a switch. If the switch does not show them, nothing
is sent. "gngsw poe" shows these three only with --backend http. The power mode cannot
be changed over SNMP. Add --backend http for it, and for the GS728TPP and GS305EP. On
the GS728TPP only the priority can be changed.

The GSM7252PS and M4300-16X also take all but the priority medium with --backend ssh,
telnet or console. There each setting is a command of its own. If one fails, the rest
are not sent, nothing is sent again, and the error says how the port is now.

--limit-mw needs the limit type user, which the port must have or be given. With
--limit-type user alone the limit counts that the switch has stored.

A new limit below what the port delivers now, or a change to the mode 802.3af on a port
that delivers more than 15.4 W ("Disable" on the GSM7252PS), is refused without --force.
This is not checked on the GS305EP, whose page with the settings does not show the
power.

None of this was ever tried on a real switch. A device on the port can lose its
power, for example if the limit is too low. Whether a switch interrupts the power
for a moment to apply a change is not known. Look at the port afterwards with
"gngsw poe". A port that gets a higher priority keeps its power longer than the
others, protected ones too. A protected port needs --force for every change.`,
		Args: cobra.ExactArgs(1),
	}
	var priority, mode, limitType, detection string
	var limit int
	f := cmd.Flags()
	f.StringVar(&priority, "priority", "", "low, medium, high or critical")
	f.StringVar(&mode, "power-mode", "", "such as 802.3af, legacy, pre-802.3at or 802.3at")
	f.StringVar(&limitType, "limit-type", "", "none, class or user")
	f.IntVar(&limit, "limit-mw", 0, "power limit in milliwatts, with the limit type user")
	f.StringVar(&detection, "detection", "", `such as "802.3af 4point only"`)
	wf := addWriteFlags(cmd)
	cmd.RunE = func(_ *cobra.Command, args []string) error {
		port, err := parseIntArg(args[0], "port")
		if err != nil {
			return cc.usageError("%s", err)
		}
		var c netgearswitch.PoEConfig
		var changes []string
		for _, setting := range []struct {
			flag string
			put  func()
		}{
			{"priority", func() { c.Priority = (*netgearswitch.PoEPriority)(&priority) }},
			{"power-mode", func() { c.PowerMode = (*netgearswitch.PoEPowerMode)(&mode) }},
			{"limit-type", func() { c.LimitType = (*netgearswitch.PoELimitType)(&limitType) }},
			{"limit-mw", func() { c.PowerLimitMw = &limit }},
			{"detection", func() { c.DetectionType = (*netgearswitch.PoEDetectionType)(&detection) }},
		} {
			if flag := f.Lookup(setting.flag); flag.Changed {
				setting.put()
				changes = append(changes, setting.flag+" "+flag.Value.String())
			}
		}
		if len(changes) == 0 {
			return cc.usageError("name at least one setting: --priority, --power-mode, --limit-type, --limit-mw or --detection")
		}
		wf.refuses = func(sw *netgearswitch.Switch, _ model.Backend) error { return sw.CheckPoEConfig(c) }
		description := fmt.Sprintf("set PoE of port %d: %s", port, strings.Join(changes, ", "))
		return cc.runWrite(wf, description, "", func(ctx context.Context, sw *netgearswitch.Switch) error {
			return sw.SetPoEConfig(ctx, port, c, netgearswitch.Write{Force: wf.force})
		})
	}
	return cmd
}

// --- port PORT up|down --------------------------------------------------

func newPortCmd(cc *cmdContext) *cobra.Command {
	cmd := &cobra.Command{Use: "port PORT up|down", Short: "bring a port up or down", Args: cobra.ExactArgs(2), Long: `Bring a port up or down.

A GS110EMX has one setting for on or off and for the speed. So bringing up a port
that is down by its setting also sets its speed to auto. If the port is on already,
nothing is sent and a fixed speed stays.`}
	wf := addWriteFlags(cmd)
	cmd.RunE = func(_ *cobra.Command, args []string) error {
		port, err := parseIntArg(args[0], "port")
		if err != nil {
			return cc.usageError("%s", err)
		}
		state := args[1]
		if state != "up" && state != "down" {
			return cc.usageError("invalid state %q: must be 'up' or 'down'", state)
		}
		enabled := state == "up"
		description := fmt.Sprintf("set port %d %s", port, state)
		warn := func(sw *netgearswitch.Switch) string { return portUpWarning(sw, enabled) }
		return cc.runWarnedWrite(wf, description, warn, func(ctx context.Context, sw *netgearswitch.Switch) error {
			return sw.SetPortEnabled(ctx, port, enabled, netgearswitch.Write{Force: wf.force})
		})
	}
	return cmd
}

// portUpWarning returns "" if turning on a port leaves its speed alone.
func portUpWarning(sw *netgearswitch.Switch, enabled bool) string {
	backend, err := sw.ResolveBackend()
	if !enabled || sw.Model().Key != "gs110emx" || err != nil || backend != model.BackendHTTP {
		return "" // the write itself reports err
	}
	return "WARNING: unless the port is on already, this also sets its speed to auto."
}

// --- describe PORT DESCRIPTION -----------------------------------------

func newDescribeCmd(cc *cmdContext) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "describe PORT DESCRIPTION",
		Short: "set or clear a port's description (pass '' to clear)",
		Long: `Set a port's description, or clear it with ''.

"--backend http" does this on the S3300, GS110EMX, GS305EP and GS728TPP only. But for the
GS728TPP it was never tried on a real switch: the S3300 takes up to 64 characters, the
GS110EMX 20 and the GS305EP 16, without & < > " ' \ and %. The request carries the port's
other settings too, as the page has them, and they are compared afterwards. A GS110EMX port
with a fixed speed is refused, and a GS305EP port whose PoE priority is not low, because the
request could change those. SNMP and NSDP, the defaults, send the description alone.`,
		Args: cobra.ExactArgs(2),
	}
	wf := addWriteFlags(cmd)
	cmd.RunE = func(_ *cobra.Command, args []string) error {
		port, err := parseIntArg(args[0], "port")
		if err != nil {
			return cc.usageError("%s", err)
		}
		text := args[1]
		description := fmt.Sprintf("clear the description on port %d", port)
		if text != "" {
			description = fmt.Sprintf("describe port %d as %s", port, pyRepr(text))
		}
		wf.refuses = func(sw *netgearswitch.Switch, backend model.Backend) error {
			switch backend {
			case model.BackendHTTP:
				spec, err := webui.HTTPSpec(sw.Model())
				if err != nil {
					return err
				}
				return webui.CheckPortDescription(spec, text)
			case model.BackendSSH, model.BackendTelnet, model.BackendConsole:
				return fastpath.CheckPortDescription(text)
			}
			return nil
		}
		return cc.runWrite(wf, description, "", func(ctx context.Context, sw *netgearswitch.Switch) error {
			return sw.SetPortDescription(ctx, port, text, netgearswitch.Write{Force: wf.force})
		})
	}
	return cmd
}

// --- speed PORT RATE [--duplex full|half] -------------------------------

func newSpeedCmd(cc *cmdContext) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "speed PORT RATE",
		Short: "force a port's speed/duplex, or restore auto-negotiation",
		Long: `Force a port's speed and duplex, or restore auto-negotiation. RATE is auto, or a rate
such as 100, 2.5G or 10G. Which ones a port takes depends on the port. The command line
of the managed switches does not force 1000: gigabit over copper is always negotiated.
The web UIs know fewer speeds, and that of the GS110EMX only "auto"; the error lists
what a model has.

On a GSM7252PS, S3300 or M4300 choose a --backend: ssh, telnet, http or snmp (the S3300 has
no ssh). Without one it is refused, since a change over SNMP, the default there, follows
Netgear's MIB and was never tried on a real switch. SNMP takes auto, 10 and 100 (an M4300
no 10), and a fixed speed only on a copper port. It reads back each step, and an error says
what the port has now.

The link of the port drops, and stays down if the other end does not match. If you reach
the switch through this port, you may lock yourself out. --force is only for protected
ports and LAG members; it does not make a bad speed work.

A rate that the port has already is not sent again. "auto" is always sent, and drops the
link: a port that negotiates from a limited list of speeds shows "auto" too. For the same
reason nothing shows afterwards whether such a list is gone. On an M4300 "auto" was never
tried over the command line; its manual may want a list of speeds after it.

A member of a LAG is refused without --force, over SNMP, the command line and the web UIs
of the managed switches. Over SNMP so is any port if the switch shows no member of any LAG.
The GS728TPP's page and those of the smaller models do not show membership, so there it is
not noticed.

On a GS305EP the request over the web also sends the priority 0, always, as in the projects
it comes from. That may be the PoE priority, where 0 is low. So a port whose PoE priority
is not low is refused, and the PoE priority is read back afterwards.`,
		Args: cobra.ExactArgs(2),
	}
	var duplex string
	cmd.Flags().StringVar(&duplex, "duplex", "full", "duplex for a forced rate (default: full; ignored for 'auto')")
	wf := addWriteFlags(cmd)
	cmd.RunE = func(_ *cobra.Command, args []string) error {
		port, err := parseIntArg(args[0], "port")
		if err != nil {
			return cc.usageError("%s", err)
		}
		if duplex != "full" && duplex != "half" {
			return cc.usageError("invalid --duplex %q: must be 'full' or 'half'", duplex)
		}
		rateArg := args[1]

		var speed netgearswitch.PortSpeed
		var description string
		if strings.ToLower(rateArg) == "auto" {
			speed = netgearswitch.AutoPortSpeed()
			description = fmt.Sprintf("set port %d to auto-negotiate", port)
		} else {
			rate, perr := parseRate(rateArg)
			if perr != nil {
				return cc.usageError("not a port rate: %s (try 'auto', '100', '2.5G' or '10G')", pyRepr(rateArg))
			}
			speed = netgearswitch.ForcedPortSpeed(rate, duplex == "full")
			description = fmt.Sprintf("force port %d to %d Mbit/s %s-duplex", port, rate, duplex)
		}
		wf.refuses = func(sw *netgearswitch.Switch, backend model.Backend) error {
			if backend != model.BackendHTTP {
				return nil
			}
			spec, err := webui.HTTPSpec(sw.Model())
			if err != nil {
				return err
			}
			return webui.CheckPortSpeed(spec, speed)
		}
		warn := func(sw *netgearswitch.Switch) string {
			return fmt.Sprintf("WARNING: the link of port %d drops, and stays down if the other end does not match. "+
				"If you reach the switch through this port, you may lock yourself out.", port) + priorityWarning(sw)
		}
		return cc.runWarnedWrite(wf, description, warn, func(ctx context.Context, sw *netgearswitch.Switch) error {
			return sw.SetPortSpeed(ctx, port, speed, netgearswitch.Write{Force: wf.force})
		})
	}
	return cmd
}

// priorityWarning returns "" if a change of a port's speed or flow control sends no
// priority.
func priorityWarning(sw *netgearswitch.Switch) string {
	backend, err := sw.ResolveBackend()
	if sw.Model().Key != "gs305ep" || err != nil || backend != model.BackendHTTP {
		return "" // the write itself reports err
	}
	return " The request also sends the priority 0, which may set the port's PoE priority to low; a port with another one is refused."
}

// --- flow-control PORT on|off -------------------------------------------

func newFlowControlCmd(cc *cmdContext) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "flow-control PORT on|off",
		Short: "turn IEEE 802.3x flow control on or off for a port",
		Long: `Turn IEEE 802.3x flow control on or off for a port. If it is so already, nothing is sent.

An M4300 has two kinds. "on" sets symmetric, where the port sends and obeys pause frames.
A port that is set to asymmetric, where it only obeys them, counts as on and is left alone.

On a GSM7252PS, S3300 or M4300 choose a --backend: ssh, telnet, http or snmp (the S3300 has
no ssh). Without one it is refused, since a change over SNMP, the default there, follows
Netgear's MIB and was never tried on a real switch. On an S3300 "off" may set asymmetric
over SNMP, if its firmware has the values of the other models, and then reads as off.

The web UIs of the GSM7252PS and GS728TPP cannot change it, and that of the GS110EMX not
on a port with a fixed speed.

A member of a LAG is refused without --force, over SNMP, the command line and the web UIs
of the managed switches. Over SNMP so is any port if the switch shows no member of any LAG.
The GS728TPP's page and those of the smaller models do not show membership, so there it is
not noticed.

On a GS305EP the request over the web also sends the priority 0, always, as in the projects
it comes from. That may be the PoE priority, where 0 is low. So a port whose PoE priority
is not low is refused, and the PoE priority is read back afterwards.`,
		Args: cobra.ExactArgs(2),
	}
	wf := addWriteFlags(cmd)
	cmd.RunE = func(_ *cobra.Command, args []string) error {
		port, err := parseIntArg(args[0], "port")
		if err != nil {
			return cc.usageError("%s", err)
		}
		state := args[1]
		if state != "on" && state != "off" {
			return cc.usageError("invalid state %q: must be 'on' or 'off'", state)
		}
		description := fmt.Sprintf("turn flow control %s for port %d", state, port)
		warn := func(sw *netgearswitch.Switch) string {
			return fmt.Sprintf("WARNING: the link of port %d may drop for a moment.", port) + priorityWarning(sw)
		}
		return cc.runWarnedWrite(wf, description, warn, func(ctx context.Context, sw *netgearswitch.Switch) error {
			return sw.SetFlowControl(ctx, port, state == "on", netgearswitch.Write{Force: wf.force})
		})
	}
	return cmd
}

// --- set-service SERVICE on|off -----------------------------------------

func newSetServiceCmd(cc *cmdContext) *cobra.Command {
	cmd := &cobra.Command{
		Use: "set-service SERVICE on|off",
		Short: "turn http, https, ssh or telnet access on or off " +
			"(ssh, telnet or console backend; GSM7252PS and M4300 only; commands from NETGEAR's manuals, never recorded on a switch)",
		Long: `Turn http, https, ssh or telnet access to the switch on or off, and read the
state back. It needs the ssh, telnet or console backend, and works on the
GSM7252PS, M4300-24X and M4300-16X.

The commands come from NETGEAR's manuals: version 10.0 for the GSM7252PS, and
12.0.15 and earlier for the M4300s. Nobody has recorded them on a switch, and our
M4300-16X has newer firmware than the manual.

Without --force it refuses (exit code 4) to turn off the service that the command
itself goes over, and the last one that lets anybody in. A service that is on
counts, unless the switch says that nobody gets in: no sessions allowed, no
certificate, no host keys, or no new telnet logins. Nobody tries to log in, so
check that yourself first. The check and the command are two steps: two people who
turn off each other's service at the same moment can lock everybody out.

With --force the switch may end the session before the state is read back. The
outcome is then not known, which is an error (exit code 1); read it back with
"services" over another backend.

Turning a service on creates no certificate or host keys (for those, see
generate-ssh-host-key, upload-ssh-host-key-scp, generate-https-certificate and
upload-certificate-scp) and
changes no user.
Nothing is saved, so a restart of the switch brings the old state back, unless
save-config is used.

SNMP cannot be turned on or off: no command for it is known.`,
		Args: cobra.ExactArgs(2),
	}
	wf := addWriteFlags(cmd)
	cmd.RunE = func(_ *cobra.Command, args []string) error {
		service, state := model.Service(args[0]), args[1]
		if err := service.CheckSwitchable(); errors.Is(err, model.ErrConfig) {
			return cc.usageError("%s", err)
		} else if err != nil {
			return cc.libraryError(err)
		}
		if state != "on" && state != "off" {
			return cc.usageError("invalid state %q: must be 'on' or 'off'", state)
		}
		sw, err := cc.getSwitchToWrite(wf)
		if err != nil {
			return cc.libraryError(err)
		}
		defer cc.closeSwitch(sw)
		warning := "WARNING: the change is not saved, so a restart of the switch undoes it."
		if state == "off" {
			warning = "WARNING: this can cut off access to the switch. It is not saved, so a restart of the switch undoes it."
		}
		approved, code, err := safety.Approve(cc.streams(), safety.WriteRequest{
			DryRun:      wf.dryRun,
			AssumeYes:   wf.yes,
			Host:        sw.Host(),
			Description: fmt.Sprintf("turn %s %s", service, state),
			Warning:     warning,
		})
		if err != nil {
			return cc.libraryError(err)
		}
		if !approved {
			cc.code = code
			return nil
		}
		var result model.SetServiceResult
		interrupted, err := interruptible(cc.app.Stderr, func(ctx context.Context) (err error) {
			result, err = sw.SetService(ctx, service, state == "on", netgearswitch.Write{Force: wf.force})
			return err
		})
		if err != nil {
			if interrupted {
				err = safety.CancelledWrite(err)
			}
			return cc.libraryError(err)
		}
		if err := fmtx.Emit(cc.app.Stdout, result, cc.flags.asJSON, fmtx.SetServiceText); err != nil {
			return cc.libraryError(err)
		}
		if interrupted { // the report above is the outcome
			return cc.libraryError(interruptedSetService(result))
		}
		cc.code = safety.ExitOK
		return nil
	}
	return cmd
}

// interruptedSetService is the error of a set-service that ended well although it
// was interrupted.
func interruptedSetService(result model.SetServiceResult) error {
	if result.Changed {
		return errors.New("interrupted, but the service had been set")
	}
	return errors.New("interrupted; nothing was sent, because the service was as asked already")
}

// --- save-config --------------------------------------------------------

// newSaveConfigCmd does not use runWrite, which prints "ok: ..." once the call
// returns: a save that is not confirmed is neither an error nor "ok". It exits 0
// only for a confirmed save, and 3 (safety.ExitVerify) for an unconfirmed one.
func newSaveConfigCmd(cc *cmdContext) *cobra.Command {
	cmd := &cobra.Command{
		Use: "save-config",
		Short: "save the running configuration to non-volatile memory " +
			"(SNMP on the GSM7252PS and S3300, --backend ssh, telnet or console on these and the M4300s; " +
			"not yet checked by a restart)",
		Long: `Save the running configuration to non-volatile memory. This saves everything
that is running, including unsaved changes made by others.

It goes over SNMP on the GSM7252PS and S3300. With --backend ssh, telnet or
console it uses "write memory" on the command line, on these and on the M4300s,
which need the option. The S3300 has no SSH, and that it knows this command
is assumed: no manual describes its command line.

Over the command line, "NOT CONFIRMED" and exit code 3 are the normal end on the
M4300s and the GSM7252PS: the switch says that it saved, and nothing else shows
it, since only an S3300 is known to log a save. Saving again shows nothing more.
An S3300 was seen to log the saves of web logins; whether it logs this one is not
known, so there too saving again may show nothing more.
A failure also exits with 3 or 1, but prints "error: ..." on stderr and nothing
on stdout; after a save the report is on stdout.

The GSM7252PS and S3300 accepted the SNMP request on 2026-12-12. What a switch
answers to "write memory" was never recorded. Nobody has yet restarted a switch to
check the saved configuration.

Exit codes:
  0  the save is confirmed: the switch's save status changed around the
     request and ended complete, or it said "Configuration Saved" and nothing
     that puts it in doubt, or nothing at all, and its log has a new line about a stored configuration
     (also for --dry-run)
  1  error: the switch or backend cannot do this, the request failed, the
     status could not be read, or you answered no
  2  wrong usage
  3  with a report on stdout: not confirmed. The status read complete all along,
     or the switch said on its command line that it saved, and its log does not
     show it. The save may have run, but nothing showed it. If the switch said something
     that puts the save in doubt, the report quotes it: the save may have failed.
     With an error on stderr: the switch reported a failure, gave an unknown
     answer, did not finish in time, or was already saving

After exit code 3, or an error once the request was sent, the configuration may
or may not have been saved. The command does not start a save while one is
running. An interrupted save (Ctrl-C) exits with 1, or with 3 if the switch had
already reported a failure; the message says whether a save was requested.`,
		Args: cobra.NoArgs,
	}
	wf := addWriteFlags(cmd)
	cmd.RunE = func(*cobra.Command, []string) error {
		sw, err := cc.getSwitchToWrite(wf)
		if err != nil {
			return cc.libraryError(err)
		}
		defer cc.closeSwitch(sw)
		backend, err := sw.ResolveBackend()
		if err != nil {
			return cc.libraryError(err)
		}
		if err := capabilities.RequireSupported(sw.Model(), backend, "save_config"); err != nil {
			return cc.libraryError(err) // before the question; the M4300s refuse it over SNMP, their default
		}
		warning := "WARNING: this saves everything that is running, including unsaved changes made by others."
		if wf.yes {
			warning = "" // it is always the same, and a job that saves every night would send it by mail each time
		}
		approved, code, err := safety.Approve(cc.streams(), safety.WriteRequest{
			DryRun:      wf.dryRun,
			AssumeYes:   wf.yes,
			Host:        sw.Host(),
			Description: "save the running configuration to non-volatile memory",
			Warning:     warning,
		})
		if err != nil {
			return cc.libraryError(err)
		}
		if !approved {
			cc.code = code
			return nil
		}
		var result model.SaveConfigResult
		interrupted, err := interruptible(cc.app.Stderr, func(ctx context.Context) (err error) {
			result, err = sw.SaveConfig(ctx, netgearswitch.Write{Force: wf.force})
			return err
		})
		if err != nil { // it says whether a save was requested
			return cc.libraryError(err)
		}
		report := fmtx.NewSaveConfigReport(result)
		if err := fmtx.Emit(cc.app.Stdout, report, cc.flags.asJSON, fmtx.SaveConfigText); err != nil {
			return cc.libraryError(err)
		}
		cc.code = safety.ExitOK
		if !result.Confirmed {
			cc.code = safety.ExitVerify
		}
		if interrupted { // the report above is the outcome
			return cc.libraryError(errors.New("interrupted once the save had ended"))
		}
		return nil
	}
	return cmd
}

// --- cycle-poe PORT / clear-poe-fault PORT ------------------------------

func newCyclePoECmd(cc *cmdContext) *cobra.Command {
	cmd := &cobra.Command{Use: "cycle-poe PORT", Short: "power-cycle a port's PoE", Long: "Turn a port's PoE off and on.\n\n" + poeCycleHelp + "\n\n" + poeGS305EPHelp, Args: cobra.ExactArgs(1)}
	wf := addWriteFlags(cmd)
	cmd.RunE = func(_ *cobra.Command, args []string) error {
		port, err := parseIntArg(args[0], "port")
		if err != nil {
			return cc.usageError("%s", err)
		}
		description := fmt.Sprintf("power-cycle PoE port %d", port)
		return cc.runWrite(wf, description, "", func(ctx context.Context, sw *netgearswitch.Switch) error {
			return sw.CyclePoE(ctx, port, netgearswitch.Write{Force: wf.force})
		})
	}
	return cmd
}

func newClearPoEFaultCmd(cc *cmdContext) *cobra.Command {
	cmd := &cobra.Command{Use: "clear-poe-fault PORT", Short: "clear a port's PoE fault state", Long: "Clear a port's PoE fault state by turning its power off and on.\n\n" + poeCycleHelp + "\n\n" + poeGS305EPHelp, Args: cobra.ExactArgs(1)}
	wf := addWriteFlags(cmd)
	cmd.RunE = func(_ *cobra.Command, args []string) error {
		port, err := parseIntArg(args[0], "port")
		if err != nil {
			return cc.usageError("%s", err)
		}
		description := fmt.Sprintf("clear PoE fault on port %d", port)
		return cc.runWrite(wf, description, "", func(ctx context.Context, sw *netgearswitch.Switch) error {
			return sw.ClearPoEFault(ctx, port, netgearswitch.Write{Force: wf.force})
		})
	}
	return cmd
}

// --- upload-certificate / upload-certificate-scp ------------------------

func newUploadCertificateCmd(cc *cmdContext) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "upload-certificate",
		Short: "upload an HTTPS SSL certificate + private key",
		Long: `Upload an HTTPS SSL certificate + private key over the web UI (S3300, GS728TPP).

The files are checked before anything is sent. If one file holds both the
certificate and the key, give it as --cert and as --key. Chain certificates must be
in the file given as --cert, after the switch's own: any that are only in the file
given as --key are not sent, with a warning.

NETGEAR's manuals say that these switches take a certificate only while HTTPS is
off, but an S3300 with HTTPS on said that it had taken one. This command does not look
whether HTTPS is on. If the switch refuses, turn HTTPS off and upload again.

Afterwards the command compares the certificate that the switch presents, for up to
15 s, and fails if that is another one or could not be read. While HTTPS is off that
failure is EXPECTED: if it says that the switch accepted the certificate, turn HTTPS on
and compare what "gngsw https-certificate" shows. It always needs --force.

The private key crosses the network unencrypted. On the S3300 --https avoids that. Then
pin the present certificate and the new one too, with --https-certificate-sha256 or in the
inventory: without a pin, whatever answers at the switch's address gets the key.

It logs in to the web UI whatever --backend says. On the S3300 that makes the switch
save its running configuration, so unsaved changes become permanent.`,
		Args: cobra.NoArgs,
	}
	var certPath, keyPath string
	cmd.Flags().StringVar(&certPath, "cert", "", "PEM certificate file")
	cmd.Flags().StringVar(&keyPath, "key", "", "PEM private-key file; can be the same as --cert")
	_ = cmd.MarkFlagRequired("cert")
	_ = cmd.MarkFlagRequired("key")
	wf := addWriteFlags(cmd)
	cmd.RunE = func(_ *cobra.Command, _ []string) error {
		// Resolve the switch FIRST, then read the local cert/key files --
		// mirroring main.py's _cmd_upload_certificate exactly (`switch =
		// get_switch()` precedes the `Path(...).read_text()` calls): a
		// resolve failure (bad --model, unresolved credential, ...) must
		// report as SUCH even when the cert/key paths are also wrong,
		// not be masked by a file-not-found error that happened to run
		// first only because of this file's own evaluation order.
		cc.uses = netgearswitch.BackendHTTP
		sw, err := cc.getSwitchToWrite(wf)
		if err != nil {
			return cc.libraryError(err)
		}
		defer cc.closeSwitch(sw)

		certPEM, err := readTextFile(certPath)
		if err != nil {
			return cc.fail(safety.ExitError, "%s", err)
		}
		keyPEM, err := readTextFile(keyPath)
		if err != nil {
			return cc.fail(safety.ExitError, "%s", err)
		}
		description := fmt.Sprintf("upload SSL certificate (%s) + key (%s)", certPath, keyPath)
		warning := "WARNING: uploading a certificate replaces the switch's running certificate and restarts its web server."
		switch {
		case !sw.WebOverHTTPS():
			warning += " The private key crosses the network unencrypted."
		case sw.PinnedIdentities(netgearswitch.BackendHTTP) == nil:
			warning += " No certificate is pinned, so whatever answers at the switch's address gets the private key: pin the present one and the new one, with --https-certificate-sha256 or https.certificate_sha256 in the inventory."
		}
		if err := cc.warnAboutCertificate(sw.CheckCertificateAndKey(certPEM, keyPEM)); err != nil {
			return cc.libraryError(err)
		}
		return cc.runWriteWithSwitch(sw, wf, description, warning, func(ctx context.Context, sw *netgearswitch.Switch) error {
			return sw.UploadCertificate(ctx, certPEM, keyPEM, wf.force)
		})
	}
	return cmd
}

func newUploadCertificateSCPCmd(cc *cmdContext) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "upload-certificate-scp",
		Short: "deploy an HTTPS SSL certificate over SCP (FASTPATH M4300/GSM7252PS)",
		Long: `Deploy an HTTPS SSL certificate over SCP (FASTPATH M4300/GSM7252PS).

HTTPS is turned off for the copy. Once the certificate is copied, HTTPS is on and
the configuration is saved, even if HTTPS was off before. If the copy fails,
HTTPS is left as it was, or the error says that it is off or not known.

Afterwards the certificate that the switch presents is compared with --cert, a local
copy of the staged one, which is also checked before anything is sent. Without
--cert the switch only has to present another certificate than before. It always
needs --force.

If the certificate was copied but whether the configuration was saved is not
known, for example since the switch's answer is not, the command fails, and the
error says whether the new certificate is in use. Do not upload it again then. Look
at the answer, or save with "write memory" on the switch's own command line.`,
		Args: cobra.NoArgs,
	}
	var scpSource, scpPasswordFile, remoteDir, certPath string
	var chain bool
	cmd.Flags().Var(cc.secretFlag(&scpSource, "--scp-source", "USER@HOST and --scp-password-file FILE", hasPassword), "scp-source", "SCP source the switch pulls the staged PEM from")
	cmd.Flags().StringVar(&scpPasswordFile, "scp-password-file", "", "file holding the SCP source password; - is a line of standard input")
	cmd.Flags().StringVar(&remoteDir, "remote-dir", "/var/lib/switchcert/staging", "directory on the SCP source holding the staged PEM(s)")
	cmd.Flags().BoolVar(&chain, "chain", false, "also copy the CA-chain PEM to nvram:sslpem-root")
	cmd.Flags().StringVar(&certPath, "cert", "", "local copy of the staged PEM certificate, to compare with")
	_ = cmd.MarkFlagRequired("scp-source")
	_ = cmd.MarkFlagRequired("scp-password-file")
	wf := addWriteFlags(cmd)
	cmd.RunE = func(_ *cobra.Command, _ []string) error {
		cc.uses = netgearswitch.BackendSSH
		if cc.flags.backend == string(netgearswitch.BackendConsole) {
			cc.uses = netgearswitch.BackendConsole
		}
		// Resolve the switch FIRST, then read the local password file --
		// see newUploadCertificateCmd's identical comment; mirrors
		// main.py's _cmd_upload_certificate_scp exactly.
		sw, err := cc.resolveSwitch()
		if err != nil {
			return cc.libraryError(err)
		}
		defer cc.closeSwitch(sw)
		if err := cc.refused(sw, wf); err != nil {
			return cc.libraryError(err)
		}

		scpPassword, err := cc.readSecret("--scp-password-file", scpPasswordFile)
		if err != nil {
			return cc.libraryError(err)
		}
		var certPEM string
		if certPath != "" {
			if certPEM, err = readTextFile(certPath); err != nil {
				return cc.fail(safety.ExitError, "%s", err)
			}
		}
		if err := cc.warnAboutCertificate(sw.CheckSCPCertificate(netgearswitch.SCPCertificate{CertPEM: certPEM})); err != nil {
			return cc.libraryError(err)
		}
		cc.remarkOnLogin(sw) // only now, since nothing is sent if the check fails
		from := strings.TrimPrefix(fastpath.HideSCPPassword("scp://"+scpSource), "scp://") + remoteDir
		description := "deploy SSL certificate over SCP from " + from
		warning := "WARNING: this replaces the switch's running HTTPS certificate (disables + re-enables the secure web server); stage the PEM on the SCP source first."
		return cc.runWriteWithSwitch(sw, wf, description, warning, func(ctx context.Context, sw *netgearswitch.Switch) error {
			return sw.UploadCertificateSCP(ctx, netgearswitch.SCPCertificate{
				Source: scpSource, Password: scpPassword, RemoteDir: remoteDir, Chain: chain, CertPEM: certPEM,
			}, wf.force)
		})
	}
	return cmd
}

// warnAboutCertificate prints the warnings of a check, so that they are seen before
// the question, and returns its error.
func (cc *cmdContext) warnAboutCertificate(warnings []string, err error) error {
	for _, warning := range warnings {
		say(cc.app.Stderr, "warning: ", warning)
	}
	return err
}

// --- pvid PORT VLAN ------------------------------------------------------

const trunkHelp = `Over ssh, telnet and console on the M4300s and S3300, this puts the port in switchport
mode general, which can take it out of its other VLANs. A trunk port, such as an
uplink, is refused without --force; on the S3300, so is every port that is tagged
in a VLAN. Not recognised, and so not refused: a trunk that carries only its native
VLAN, and a member of a LAG.`

// runPortVlanWrite is runWrite for the writes that can put the port in general
// mode. Where they do, it warns.
func (cc *cmdContext) runPortVlanWrite(wf *writeFlags, description string, action func(ctx context.Context, sw *netgearswitch.Switch) error) error {
	warn := func(sw *netgearswitch.Switch) string { return generalModeWarning(sw, wf.force) }
	return cc.runWarnedWrite(wf, description, warn, action)
}

// runWarnedWrite is runWrite with a warning that depends on the switch, so the help
// alone does not tell whether it applies.
func (cc *cmdContext) runWarnedWrite(wf *writeFlags, description string, warn func(*netgearswitch.Switch) string, action func(ctx context.Context, sw *netgearswitch.Switch) error) error {
	sw, err := cc.getSwitchToWrite(wf)
	if err != nil {
		return cc.libraryError(err)
	}
	defer cc.closeSwitch(sw)
	return cc.runWriteWithSwitch(sw, wf, description, warn(sw), action)
}

// generalModeWarning returns "" if sw's backend leaves the port's mode alone.
func generalModeWarning(sw *netgearswitch.Switch, force bool) string {
	backend, err := sw.ResolveBackend()
	if err != nil || backend != model.BackendSSH && backend != model.BackendTelnet && backend != model.BackendConsole {
		return "" // the write itself reports err
	}
	spec, err := fastpath.CLISpec(sw.Model())
	if err != nil || spec.SwitchportGeneralCmd == "" {
		return ""
	}
	trunk := "A port that is known to be a trunk is refused without --force."
	if !spec.FilteringShowsTrunk {
		trunk = "A port that is tagged in a VLAN is refused without --force."
	}
	if force {
		trunk = "With --force that is not checked, even for an uplink."
	}
	return fmt.Sprintf("WARNING: over %s this puts the port in switchport mode general, which can take it out of its other VLANs. %s", backend, trunk)
}

const webPVIDHelp = `No other backend checks whether the port is a trunk, and on the GSM7252PS none does.

Over http on the GSM7252PS, a member of a LAG is refused, also with --force. The port
need not be in the VLAN: untagged traffic then goes to the new VLAN at once. List
uplinks in protected_ports.`

func pvidWarning(sw *netgearswitch.Switch, force bool) string {
	if safety.WebPVIDUnchecked(sw, nil) {
		return "WARNING: over http on the GSM7252PS it is not checked whether the port is a trunk, nor is it over its other backends, and the port need not be in the VLAN: untagged traffic then goes to the new VLAN at once. List uplinks in protected_ports."
	}
	return generalModeWarning(sw, force)
}

func newPVIDCmd(cc *cmdContext) *cobra.Command {
	cmd := &cobra.Command{Use: "pvid PORT VLAN", Short: "set a port's PVID", Long: "Set a port's PVID.\n\n" + trunkHelp + "\n\n" + webPVIDHelp, Args: cobra.ExactArgs(2)}
	wf := addWriteFlags(cmd)
	cmd.RunE = func(_ *cobra.Command, args []string) error {
		port, err := parseIntArg(args[0], "port")
		if err != nil {
			return cc.usageError("%s", err)
		}
		vlan, err := parseIntArg(args[1], "vlan")
		if err != nil {
			return cc.usageError("%s", err)
		}
		description := fmt.Sprintf("set PVID port %d -> VLAN %d", port, vlan)
		warn := func(sw *netgearswitch.Switch) string { return pvidWarning(sw, wf.force) }
		return cc.runWarnedWrite(wf, description, warn, func(ctx context.Context, sw *netgearswitch.Switch) error {
			if err := sw.SetPVID(ctx, port, vlan, netgearswitch.Write{Force: wf.force}); err != nil {
				return err
			}
			if safety.WebPVIDUnchecked(sw, nil) {
				_, _ = fmt.Fprintf(cc.app.Stderr, "NOTE: %s\n", safety.TrunkNotChecked(port, vlan, nil))
			}
			return nil
		})
	}
	return cmd
}

// --- vlan {set,create,delete} --------------------------------------------

func newVlanCmd(cc *cmdContext) *cobra.Command {
	vlan := &cobra.Command{
		Use:   "vlan",
		Short: "create/delete VLANs or set membership",
		// Unlike ip/hostname/syslog, `vlan` has no bare-read form: main.py
		// registers a REQUIRED vlan_cmd subparser and no _cmd_vlan handler
		// at all, so a bare `ngsw vlan` always exits 2 (argparse's own
		// "the following arguments are required: vlan_cmd" usage error).
		RunE: func(_ *cobra.Command, _ []string) error {
			return cc.usageError("vlan requires a subcommand: set, create, or delete")
		},
	}
	vlan.AddCommand(newVlanSetCmd(cc), newVlanCreateCmd(cc), newVlanDeleteCmd(cc))
	return vlan
}

func newVlanSetCmd(cc *cmdContext) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "set VLAN PORT MODE",
		Short: "set port VLAN membership",
		Long:  "Set port VLAN membership. MODE is untagged, tagged or excluded.\n\n" + trunkHelp,
		Args:  cobra.ExactArgs(3),
	}
	wf := addWriteFlags(cmd)
	cmd.RunE = func(_ *cobra.Command, args []string) error {
		vlan, err := parseIntArg(args[0], "vlan")
		if err != nil {
			return cc.usageError("%s", err)
		}
		port, err := parseIntArg(args[1], "port")
		if err != nil {
			return cc.usageError("%s", err)
		}
		mode := args[2]
		modeVal, ok := vlanModes[mode]
		if !ok {
			return cc.usageError("invalid mode %q: must be one of untagged, tagged, excluded", mode)
		}
		description := fmt.Sprintf("set VLAN %d port %d -> %s", vlan, port, mode)
		return cc.runPortVlanWrite(wf, description, func(ctx context.Context, sw *netgearswitch.Switch) error {
			return sw.SetVlanMembership(ctx, vlan, port, modeVal, netgearswitch.Write{Force: wf.force})
		})
	}
	return cmd
}

func newVlanCreateCmd(cc *cmdContext) *cobra.Command {
	cmd := &cobra.Command{Use: "create VLAN NAME", Short: "create a VLAN", Args: cobra.ExactArgs(2)}
	wf := addWriteFlags(cmd)
	cmd.RunE = func(_ *cobra.Command, args []string) error {
		vlan, err := parseIntArg(args[0], "vlan")
		if err != nil {
			return cc.usageError("%s", err)
		}
		name := args[1]
		description := fmt.Sprintf("create VLAN %d named %s", vlan, pyRepr(name))
		return cc.runWrite(wf, description, "", func(ctx context.Context, sw *netgearswitch.Switch) error {
			return sw.CreateVlan(ctx, vlan, name, netgearswitch.Write{Force: wf.force})
		})
	}
	return cmd
}

const vlanDeleteHelp = `Delete a VLAN.

It needs --force if a protected port is a member of the VLAN or has it as its
PVID, and always over NSDP.

What a switch does with ports that still have the VLAN as their PVID is not known,
on any model or backend. Give them another PVID first ("gngsw pvid PORT VLAN"), or
look at "gngsw pvids" afterwards.

On the web UI of the GSM7252PS a delete takes some 8 to 18 seconds.`

func newVlanDeleteCmd(cc *cmdContext) *cobra.Command {
	cmd := &cobra.Command{Use: "delete VLAN", Short: "delete a VLAN", Long: vlanDeleteHelp, Args: cobra.ExactArgs(1)}
	wf := addWriteFlags(cmd)
	cmd.RunE = func(_ *cobra.Command, args []string) error {
		vlan, err := parseIntArg(args[0], "vlan")
		if err != nil {
			return cc.usageError("%s", err)
		}
		description := fmt.Sprintf("delete VLAN %d", vlan)
		return cc.runWrite(wf, description, "", func(ctx context.Context, sw *netgearswitch.Switch) error {
			return sw.DeleteVlan(ctx, vlan, netgearswitch.Write{Force: wf.force})
		})
	}
	return cmd
}

// --- ip: bare read, or `ip set ADDRESS NETMASK GATEWAY` -----------------

func newIPCmd(cc *cmdContext) *cobra.Command {
	ip := &cobra.Command{
		Use:   "ip",
		Short: "show or set the management IP",
		Args:  cobra.NoArgs,
		RunE: func(_ *cobra.Command, _ []string) error {
			return runRead(cc, func(ctx context.Context, sw *netgearswitch.Switch) (netgearswitch.MgmtIPConfig, error) {
				return sw.GetMgmtIP(ctx)
			}, fmtx.MgmtIPText)
		},
	}
	ip.AddCommand(newIPSetCmd(cc))
	return ip
}

func newIPSetCmd(cc *cmdContext) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "set ADDRESS NETMASK GATEWAY",
		Short: "set the management IP",
		Args:  cobra.ExactArgs(3),
	}
	wf := addWriteFlags(cmd)
	cmd.RunE = func(_ *cobra.Command, args []string) error {
		address, netmask, gateway := args[0], args[1], args[2]
		description := fmt.Sprintf("set mgmt IP %s netmask %s gw %s", address, netmask, gateway)
		warning := "WARNING: a wrong management-IP change can strand the switch."
		wf.refuses = func(_ *netgearswitch.Switch, backend model.Backend) error {
			switch backend {
			case model.BackendHTTP:
				description += " and turn DHCP off"
				warning += " Over the web UI it also turns DHCP off."
			case model.BackendNSDP: // leaves DHCP as it is
			default:
				warning += " What the switch does with DHCP then is not known."
			}
			if !wf.force && !wf.dryRun {
				return nil // the library asks for force first
			}
			return mgmtip.Check(address, netmask, gateway)
		}
		sw, err := cc.getSwitchToWrite(wf)
		if err != nil {
			return cc.libraryError(err)
		}
		defer cc.closeSwitch(sw)
		return cc.runWriteWithSwitch(sw, wf, description, warning, func(ctx context.Context, sw *netgearswitch.Switch) error {
			return sw.SetMgmtIP(ctx, address, netmask, gateway, netgearswitch.Write{Force: wf.force})
		})
	}
	return cmd
}

// --- hostname: bare read, or `hostname set NAME` -------------------------

func newHostnameCmd(cc *cmdContext) *cobra.Command {
	hostname := &cobra.Command{
		Use:   "hostname",
		Short: "show or set the switch's host name",
		Args:  cobra.NoArgs,
		RunE: func(_ *cobra.Command, _ []string) error {
			return runRead(cc, func(ctx context.Context, sw *netgearswitch.Switch) (string, error) {
				return sw.GetHostname(ctx)
			}, fmtx.HostnameText)
		},
	}
	hostname.AddCommand(newHostnameSetCmd(cc))
	return hostname
}

func newHostnameSetCmd(cc *cmdContext) *cobra.Command {
	cmd := &cobra.Command{Use: "set NAME", Short: "set the switch's host name", Args: cobra.ExactArgs(1)}
	wf := addWriteFlags(cmd)
	cmd.RunE = func(_ *cobra.Command, args []string) error {
		name := args[0]
		description := fmt.Sprintf("set hostname to %s", pyRepr(name))
		return cc.runWrite(wf, description, "", func(ctx context.Context, sw *netgearswitch.Switch) error {
			return sw.SetHostname(ctx, name, netgearswitch.Write{Force: wf.force})
		})
	}
	return cmd
}

// --- syslog: bare read, or `syslog {set,add,remove}` ---------------------

func newSyslogCmd(cc *cmdContext) *cobra.Command {
	syslog := &cobra.Command{
		Use:   "syslog",
		Short: "show remote-logging config, or turn it on/off",
		Args:  cobra.NoArgs,
		RunE: func(_ *cobra.Command, _ []string) error {
			return runRead(cc, func(ctx context.Context, sw *netgearswitch.Switch) (netgearswitch.SyslogConfig, error) {
				return sw.GetSyslog(ctx)
			}, fmtx.SyslogText)
		},
	}
	syslog.AddCommand(newSyslogSetCmd(cc), newSyslogAddCmd(cc), newSyslogRemoveCmd(cc))
	return syslog
}

func newSyslogSetCmd(cc *cmdContext) *cobra.Command {
	cmd := &cobra.Command{Use: "set on|off", Short: "turn remote logging on or off", Args: cobra.ExactArgs(1)}
	wf := addWriteFlags(cmd)
	cmd.RunE = func(_ *cobra.Command, args []string) error {
		state := args[0]
		if state != "on" && state != "off" {
			return cc.usageError("invalid state %q: must be 'on' or 'off'", state)
		}
		description := fmt.Sprintf("turn remote logging %s", state)
		return cc.runWrite(wf, description, "", func(ctx context.Context, sw *netgearswitch.Switch) error {
			return sw.SetSyslogEnabled(ctx, state == "on", netgearswitch.Write{Force: wf.force})
		})
	}
	return cmd
}

func newSyslogAddCmd(cc *cmdContext) *cobra.Command {
	cmd := &cobra.Command{Use: "add ADDRESS", Short: "add a remote syslog collector", Args: cobra.ExactArgs(1)}
	var port, severity int
	cmd.Flags().IntVar(&port, "port", 514, "collector UDP port (default: 514)")
	cmd.Flags().IntVar(&severity, "severity", 6, "forward messages at or above this severity (0 emergency .. 7 debug; default: 6 info)")
	wf := addWriteFlags(cmd)
	cmd.RunE = func(_ *cobra.Command, args []string) error {
		address := args[0]
		if severity < 0 || severity > 7 {
			return cc.usageError("invalid --severity %d: must be 0-7", severity)
		}
		description := fmt.Sprintf("add syslog collector %s (port %d, severity %d)", address, port, severity)
		return cc.runWrite(wf, description, "", func(ctx context.Context, sw *netgearswitch.Switch) error {
			return sw.AddSyslogCollector(ctx, address, port, severity, netgearswitch.Write{Force: wf.force})
		})
	}
	return cmd
}

func newSyslogRemoveCmd(cc *cmdContext) *cobra.Command {
	cmd := &cobra.Command{Use: "remove ADDRESS", Short: "remove a remote syslog collector", Args: cobra.ExactArgs(1)}
	wf := addWriteFlags(cmd)
	cmd.RunE = func(_ *cobra.Command, args []string) error {
		address := args[0]
		description := fmt.Sprintf("remove syslog collector %s", address)
		return cc.runWrite(wf, description, "", func(ctx context.Context, sw *netgearswitch.Switch) error {
			return sw.RemoveSyslogCollector(ctx, address, netgearswitch.Write{Force: wf.force})
		})
	}
	return cmd
}
