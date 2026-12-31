package main

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"regexp"
	"strings"

	netgearswitch "github.com/mithro/go-netgear-switch-library"
	"github.com/mithro/go-netgear-switch-library/cmd/internal/fmtx"
	"github.com/mithro/go-netgear-switch-library/cmd/internal/safety"
	"github.com/mithro/go-netgear-switch-library/internal/access"
	"github.com/mithro/go-netgear-switch-library/model"
	"github.com/spf13/cobra"
)

const accessHelp = `
It works over SNMP on the GSM7252PS, S3300 and M4300s, and with --backend ssh,
telnet or console on the GSM7252PS and M4300s, also where SNMP does not work yet.
Over SNMP it follows the text of NETGEAR's MIB, and else its manuals and a sample of
another maker's switch. Nobody has tried any of it on a real switch.`

const hiddenNamesHelp = `
If the switch hides the names over SNMP, most changes are refused; try --backend ssh,
telnet or console. On the S3300 its web UI is another way, which nobody has recorded for
this; every login there saves the configuration.
`

const cliNamesHelp = `
With --backend ssh, telnet or console the name can have only letters, digits, ".", "-"
and "_", and not be the start of "ipaddress", "ipmask", "mode", "no", "ro", "rw", "su"
or "view". A new community can be open to everybody for a moment, until the second
command takes it out of service. By its manual the switch logs every command by default, so the name can get into its log and to its
syslog servers.
`

// cliNamesWarning comes before the question, for a change on the switch's command line.
const cliNamesWarning = "WARNING: the switch may log the command, with the name of the community, and send it to its syslog servers."

const ownCommunityHelp = `
With --backend ssh, telnet or console this program knows only the communities that it was
given by a flag, a file or the environment. It does not ask for one there, so the one
that you type at its prompt for SNMP is not guarded.
`

const positionHelp = `
Before the question the list is read, and the question shows what is at the position. If
the list changed until the answer, nothing is sent. Positions move: on the command line,
removing a community moves those after it up by one, and over SNMP the numbers can be
others. With --yes nothing is shown first, so run snmp-access just before; to remove
several, start with the highest position, or use --name-file.
`

const telnetNamesWarning = "WARNING: telnet sends the names of all communities without encryption."

const savingHelp = `
The change is not saved until "gngsw save-config", on the M4300s with
--backend ssh, telnet or console, so a restart should undo it
until then. On the S3300 the next login to its web UI, by anybody, saves it too, and
whether an SNMP write does is not known.
`

func newSNMPAccessCmd(cc *cmdContext) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "snmp-access",
		Short: "show who may use SNMP: communities, without their names, and SNMPv3 users",
		Long: `Show the SNMP communities, with their access, the addresses that may use them
and their state, and the SNMPv3 users.

The name of a community is its password, so only its length is shown. With
--show-names the names are printed: mind who sees the terminal, and logs.
"any address" means no restriction, which the switch keeps as 0.0.0.0. "unknown"
under "this connection" can mean that the switch does not show the names as they are.

On the command line of the switch the position is the place in the list, which can
differ from SNMP, so give the same --backend for a change. The SNMPv3 users are not
read there. Telnet sends the names of all communities without encryption.
` + hiddenNamesHelp + accessHelp,
		Args: noName("snmp-access takes no arguments", 0),
	}
	var showNames bool
	cmd.Flags().BoolVar(&showNames, "show-names", false, "print the names of the communities, which are secrets")
	cmd.RunE = func(*cobra.Command, []string) error {
		if showNames {
			return runRead(cc, func(ctx context.Context, sw *netgearswitch.Switch) (fmtx.NamedSNMPAccess, error) {
				access, err := sw.GetSNMPAccess(ctx)
				return fmtx.WithNames(access), err
			}, fmtx.NamedSNMPAccessText)
		}
		return runRead(cc, func(ctx context.Context, sw *netgearswitch.Switch) (netgearswitch.SNMPAccess, error) {
			return sw.GetSNMPAccess(ctx)
		}, fmtx.SNMPAccessText)
	}
	return cmd
}

func newSNMPCommunityCmd(cc *cmdContext) *cobra.Command {
	cmd := &cobra.Command{
		Use: "snmp-community", Short: "add, change or remove an SNMP community",
		Args: noName("snmp-community needs add, change or remove", 0),
		RunE: func(*cobra.Command, []string) error {
			return cc.usageError("snmp-community needs add, change or remove; snmp-access lists the communities")
		},
	}
	cmd.AddCommand(newSNMPCommunityAddCmd(cc), newSNMPCommunityChangeCmd(cc), newSNMPCommunityRemoveCmd(cc))
	return cmd
}

// noName is a check for commands where somebody can type the name of a community by
// mistake. Cobra's own checks repeat an argument in the error.
func noName(text string, most int) cobra.PositionalArgs {
	return func(_ *cobra.Command, args []string) error {
		if len(args) > most {
			return errors.New(text + "; the name of a community goes in a file, see --name-file")
		}
		return nil
	}
}

const changePositionText = "give only the position of the community"

const (
	accessFlagHelp    = "what the community may do: read-only (ro) or read-write (rw)"
	allowFromFlagHelp = "who may use it: \"any\" for every address, an IPv4 address, or a network such as 192.0.2.0/24"
	nameFileFlagHelp  = "file holding the name of the community; - is a line of standard input"
	inactiveFlagHelp  = "take a community that is not active, such as one that a failed command left behind"
)

func newSNMPCommunityAddCmd(cc *cmdContext) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "add",
		Short: "add an SNMP community, whose name comes from a file or standard input",
		Long: `Add an SNMP community and read it back. Its name, of up to 16 characters, comes
from a file or standard input. It crosses the network without encryption, except
over SSH.

Over SNMP the switch makes a new community read-only, for every address and out of
service, as its MIB says. It is turned on only when its settings were read back.
If that fails, the error says what is left behind and how to finish or remove it.
` + cliNamesHelp + savingHelp + accessHelp,
		Args: noName("add takes no arguments", 0),
	}
	var nameFile, access, allowFrom string
	cmd.Flags().Var(fileFlag{&nameFile}, "name-file", nameFileFlagHelp)
	cmd.Flags().StringVar(&access, "access", string(model.SNMPReadOnly), accessFlagHelp)
	cmd.Flags().StringVar(&allowFrom, "allow-from", "", allowFromFlagHelp)
	for _, flag := range []string{"name-file", "allow-from"} {
		_ = cmd.MarkFlagRequired(flag)
	}
	wf := addWriteFlags(cmd)
	cmd.RunE = func(*cobra.Command, []string) error {
		settings, err := communitySettings(access, allowFrom)
		if err != nil {
			return cc.usageError("%s", err)
		}
		if settings.Access == "" || settings.AllowFrom == "" {
			return cc.usageError("--access and --allow-from must not be empty")
		}
		description := fmt.Sprintf("add an SNMP community (%s)", settingsText(settings))
		return cc.runCommunityWrite(wf, nameFile, nil, func(string) string { return description }, openSettingsWarning(settings, false),
			func(ctx context.Context, sw *netgearswitch.Switch, ref model.SNMPCommunityRef) (model.SNMPCommunityResult, error) {
				return sw.AddSNMPCommunity(ctx, ref.Name, settings, netgearswitch.Write{Force: wf.force})
			})
	}
	return cmd
}

func newSNMPCommunityChangeCmd(cc *cmdContext) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "change POSITION",
		Short: "change what an SNMP community may do, or from where",
		Long: `Change the access of an SNMP community, who may use it, or both, and read it
back. POSITION is the one that "snmp-access" shows;
--name-file FILE can take its place. What is not given stays. For a moment, nobody
can use the community. If the switch stops answering in between, it can stay so; the
error then says how to finish the change.

Over SNMP the write community that this program itself uses is refused, with --force
too, since nothing could turn it on again: use another one for that, or --backend ssh,
telnet or console, where it needs --force. So is every change over SNMP if it is not
known which one that is, as on a switch that hides the names. The read community that
it uses, and taking write access or addresses away from the last read-write one, need
--force (exit code 4 without it).
` + ownCommunityHelp + positionHelp + cliNamesHelp + hiddenNamesHelp + savingHelp + accessHelp,
		Args: noName(changePositionText, 1),
	}
	var nameFile, access, allowFrom string
	var inactive bool
	cmd.Flags().Var(fileFlag{&nameFile}, "name-file", nameFileFlagHelp)
	cmd.Flags().StringVar(&access, "access", "", accessFlagHelp)
	cmd.Flags().StringVar(&allowFrom, "allow-from", "", allowFromFlagHelp)
	cmd.Flags().BoolVar(&inactive, "inactive", false, inactiveFlagHelp+", and turn it on")
	wf := addWriteFlags(cmd)
	cmd.RunE = func(_ *cobra.Command, args []string) error {
		settings, err := communitySettings(access, allowFrom)
		if err != nil {
			return cc.usageError("%s", err)
		}
		if settings.Empty() && !inactive {
			return cc.usageError("give --access, --allow-from or both")
		}
		position, which, err := communityPosition(args, nameFile)
		if err != nil {
			return cc.usageError("%s", err)
		}
		return cc.runCommunityWrite(wf, nameFile, &model.SNMPCommunityRef{Position: position, Inactive: inactive},
			func(shown string) string {
				return fmt.Sprintf("change %s (%s)", cmp.Or(shown, which), settingsText(settings))
			},
			strings.TrimSpace("WARNING: nobody can use the community for a moment.\n"+openSettingsWarning(settings, true)),
			func(ctx context.Context, sw *netgearswitch.Switch, ref model.SNMPCommunityRef) (model.SNMPCommunityResult, error) {
				return sw.ChangeSNMPCommunity(ctx, ref, settings, netgearswitch.Write{Force: wf.force})
			})
	}
	return cmd
}

func newSNMPCommunityRemoveCmd(cc *cmdContext) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "remove POSITION",
		Short: "remove an SNMP community",
		Long: `Remove an SNMP community and read the list back. POSITION is the one that
"snmp-access" shows; --name-file FILE can take its place.

The communities that this program itself uses, and the last read-write one, need
--force (exit code 4 without it). Over SNMP, after the write community that it uses,
the list cannot be read back, so the outcome is not known, which is an error.
` + ownCommunityHelp + positionHelp + cliNamesHelp + hiddenNamesHelp + savingHelp + accessHelp,
		Args: noName(changePositionText, 1),
	}
	var nameFile string
	var inactive bool
	cmd.Flags().Var(fileFlag{&nameFile}, "name-file", nameFileFlagHelp)
	cmd.Flags().BoolVar(&inactive, "inactive", false, inactiveFlagHelp)
	wf := addWriteFlags(cmd)
	cmd.RunE = func(_ *cobra.Command, args []string) error {
		position, which, err := communityPosition(args, nameFile)
		if err != nil {
			return cc.usageError("%s", err)
		}
		return cc.runCommunityWrite(wf, nameFile, &model.SNMPCommunityRef{Position: position, Inactive: inactive},
			func(shown string) string { return "remove " + cmp.Or(shown, which) }, "WARNING: who uses it loses access to the switch over SNMP.",
			func(ctx context.Context, sw *netgearswitch.Switch, ref model.SNMPCommunityRef) (model.SNMPCommunityResult, error) {
				return sw.RemoveSNMPCommunity(ctx, ref, netgearswitch.Write{Force: wf.force})
			})
	}
	return cmd
}

// communitySettings checks what the two flags hold.
func communitySettings(access, allowFrom string) (model.SNMPCommunitySettings, error) {
	s := model.SNMPCommunitySettings{Access: model.SNMPAccessMode(access), AllowFrom: allowFrom}
	switch access {
	case "ro":
		s.Access = model.SNMPReadOnly
	case "rw":
		s.Access = model.SNMPReadWrite
	}
	if s.Access != "" {
		if err := s.Access.Check(); err != nil {
			return s, err
		}
	}
	if s.AllowFrom != "" {
		if _, _, err := model.ParseSNMPAllowFrom(s.AllowFrom); err != nil {
			return s, err
		}
	}
	return s, nil
}

func settingsText(s model.SNMPCommunitySettings) string {
	var parts []string
	if s.Access != "" {
		parts = append(parts, string(s.Access))
	}
	switch s.AllowFrom {
	case "":
	case model.AnySNMPAddress:
		parts = append(parts, "from any address")
	default:
		parts = append(parts, "from "+s.AllowFrom)
	}
	if len(parts) == 0 {
		return "turn it on"
	}
	return strings.Join(parts, ", ")
}

// openSettingsWarning says before the question what the settings give away. In a change,
// one that is missing is not known yet.
func openSettingsWarning(s model.SNMPCommunitySettings, change bool) string {
	const (
		danger = "anybody who can reach the switch and knows or guesses its name can change the switch."
		knows  = "who knows or guesses its name can change the switch."
	)
	rw, open := s.Access == model.SNMPReadWrite, s.AllowFrom == model.AnySNMPAddress
	switch {
	case rw && open:
		return "WARNING: it will be read-write and open to every address, so " + danger
	case change && rw && s.AllowFrom == "":
		return "WARNING: it will be read-write. Anybody at the addresses that it allows, which can be every one (see snmp-access), " + knows
	case change && open && s.Access == "":
		return "WARNING: it will be open to every address. If it is read-write (see snmp-access), " + danger
	case rw:
		return "WARNING: it will be read-write from " + s.AllowFrom + ", so anybody there " + knows
	case change && s.AllowFrom != "" && s.Access == "":
		return "WARNING: if it is read-write (see snmp-access), anybody at " + s.AllowFrom + " " + knows
	case change && s.Empty():
		return "WARNING: it will be turned on as it is. If it is read-write, anybody at the addresses that it allows, which can be every one (see snmp-access), " + knows
	}
	return ""
}

// communityPosition returns the position, or nil if the name comes from a file.
func communityPosition(args []string, nameFile string) (position *int, which string, err error) {
	if (len(args) == 1) == (nameFile != "") {
		return nil, "", errors.New("give either the position of the community or --name-file")
	}
	if nameFile != "" {
		return nil, "the SNMP community that --name-file names", nil
	}
	// A name typed here by mistake must not be repeated.
	n, err := parseIntArg(args[0], "position")
	if err != nil || n < 0 {
		return nil, "", errors.New("the position of the community must be a number from snmp-access; its name goes in a file, see --name-file")
	}
	return &n, fmt.Sprintf("the SNMP community at position %d", n), nil
}

// communityTool is how the library names the next step, as in
// "change_snmp_community with position 3, inactive, access "read-only"".
var communityTool = regexp.MustCompile(`(change|remove)_snmp_community with position (\d+|POSITION)(, inactive)?(?:, access "([a-z-]+)")?(?:, allow_from "([^" ]+)")?(?:, backend "([a-z]+)")?`)

// communityWords turns the names of the library into those of the commands.
func communityWords(text string) string {
	text = communityTool.ReplaceAllStringFunc(text, func(found string) string {
		m := communityTool.FindStringSubmatch(found)
		command := "gngsw "
		if m[6] != "" {
			command += "--backend " + m[6] + " "
		}
		command += "snmp-community " + m[1] + " " + m[2]
		if m[3] != "" {
			command += " --inactive"
		}
		if m[4] != "" {
			command += " --access " + m[4]
		}
		if m[5] != "" {
			command += " --allow-from " + m[5]
		}
		return `"` + command + `"`
	})
	return strings.NewReplacer("get_snmp_access", `"gngsw snmp-access"`, "save_config saves", `"gngsw save-config" saves`,
		"force=true", "--force", "say so with inactive", "say so with --inactive").Replace(text)
}

// runCommunityWrite asks, makes the change and prints its result. chosen is nil for a new
// community. Otherwise the list is read before the question, and describe gets what it has
// for the chosen one, or "" if nobody is asked.
func (cc *cmdContext) runCommunityWrite(wf *writeFlags, nameFile string, chosen *model.SNMPCommunityRef, describe func(shown string) string, warning string,
	change func(context.Context, *netgearswitch.Switch, model.SNMPCommunityRef) (model.SNMPCommunityResult, error)) error {
	sw, err := cc.getSwitch()
	if err != nil {
		return cc.libraryError(err)
	}
	defer cc.closeSwitch(sw)
	cc.words = communityWords
	ref, shown := model.SNMPCommunityRef{}, ""
	if chosen != nil {
		ref = *chosen
	}
	var result model.SNMPCommunityResult
	write := func(ctx context.Context, sw *netgearswitch.Switch) (err error) {
		result, err = change(ctx, sw, ref)
		return err
	}
	if err := cc.refusedUnread(sw, write); err != nil {
		return cc.libraryError(err)
	}
	var name model.SNMPCommunityName
	if nameFile != "" {
		secret, err := cc.readSecret("--name-file", nameFile)
		if err != nil {
			return cc.libraryError(err)
		}
		name = model.NewSNMPCommunityName(secret)
		if err := name.Check(); err != nil {
			return cc.libraryError(err)
		}
	}
	ref.Name = name
	if err := refused(sw, write); err != nil {
		return cc.libraryError(err)
	}
	backend, _ := sw.ResolveBackend() // the change itself reports an error
	if backend == netgearswitch.BackendTelnet {
		// Before the list is read, which sends the names already.
		_, _ = fmt.Fprintln(cc.app.Stderr, telnetNamesWarning)
	}
	if chosen != nil && !wf.dryRun && !wf.yes {
		if err := cc.reading(func(ctx context.Context) error {
			list, err := sw.GetSNMPAccess(ctx)
			if err != nil {
				return err
			}
			c, err := access.Choose(list.Communities, ref, "Another backend may be another way")
			ref.Listed, shown = list.Communities, c.String()
			return err
		}); err != nil {
			return cc.libraryError(err)
		}
	}
	switch backend {
	case netgearswitch.BackendSSH, netgearswitch.BackendTelnet, netgearswitch.BackendConsole:
		warning = strings.TrimSpace(warning + "\n" + cliNamesWarning)
	}
	approved, code, err := safety.Approve(cc.streams(), safety.WriteRequest{
		DryRun: wf.dryRun, AssumeYes: wf.yes, Host: sw.Host(), Description: describe(shown), Warning: warning,
	})
	if err != nil {
		return cc.libraryError(err)
	}
	if !approved {
		cc.code = code
		return nil
	}
	const risk = ", which can leave the community out of service or unfinished"
	interrupted, err := interruptibleRisk(cc.app.Stderr, risk, func(ctx context.Context) (err error) {
		result, err = change(ctx, sw, ref)
		return err
	})
	if err != nil {
		if interrupted { // err says what happened, or that nothing was sent
			err = fmt.Errorf("interrupted: %w", err)
		}
		return cc.libraryError(err)
	}
	for i := range result.Warnings {
		result.Warnings[i] = communityWords(result.Warnings[i])
	}
	if err := fmtx.Emit(cc.app.Stdout, result, cc.flags.asJSON, fmtx.SNMPCommunityText); err != nil {
		return cc.libraryError(err)
	}
	if interrupted { // the report above is the outcome
		return cc.libraryError(errors.New("interrupted, but the command had ended already, as reported"))
	}
	cc.code = safety.ExitOK
	return nil
}
