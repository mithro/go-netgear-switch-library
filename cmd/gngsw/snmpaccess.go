package main

import (
	"context"
	"errors"
	"fmt"
	"strings"

	netgearswitch "github.com/mithro/go-netgear-switch-library"
	"github.com/mithro/go-netgear-switch-library/cmd/internal/fmtx"
	"github.com/mithro/go-netgear-switch-library/cmd/internal/safety"
	"github.com/mithro/go-netgear-switch-library/model"
	"github.com/spf13/cobra"
)

const accessHelp = `
It works over SNMP on the GSM7252PS, S3300 and M4300s, and follows the text of
NETGEAR's MIB. Nobody has tried it on a real switch.`

func newSNMPAccessCmd(cc *cmdContext) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "snmp-access",
		Short: "show who may use SNMP: communities, without their names, and SNMPv3 users",
		Long: `Show the SNMP communities, with their access, the addresses that may use them
and their state, and the SNMPv3 users.

The name of a community is its password, so only its length is shown. With
--show-names the names are printed: mind who sees the terminal, and logs.
"any address" means no restriction, which the switch keeps as 0.0.0.0.
` + accessHelp,
		Args: cobra.NoArgs,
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
		Use: "snmp-community", Short: "add, change or remove an SNMP community", Args: cobra.NoArgs,
		RunE: func(*cobra.Command, []string) error {
			return cc.usageError("snmp-community needs add, change or remove; snmp-access lists the communities")
		},
	}
	cmd.AddCommand(newSNMPCommunityAddCmd(cc), newSNMPCommunityChangeCmd(cc), newSNMPCommunityRemoveCmd(cc))
	return cmd
}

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
from a file or standard input. It crosses the network without encryption.

The switch makes a new community read-only, for every address and out of
service, as its MIB says. It is turned on only when its settings were read back.
If that fails, the error says what is left behind and how to remove it.

The change is not saved until "save-config" (GSM7252PS and S3300), so a restart
should undo it.
` + accessHelp,
		Args: cobra.NoArgs,
	}
	var nameFile, access, allowFrom string
	cmd.Flags().Var(fileFlag{&nameFile}, "name-file", nameFileFlagHelp)
	cmd.Flags().StringVar(&access, "access", "", accessFlagHelp)
	cmd.Flags().StringVar(&allowFrom, "allow-from", "", allowFromFlagHelp)
	for _, flag := range []string{"name-file", "access", "allow-from"} {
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
		warning := ""
		if settings.Access == model.SNMPReadWrite && settings.AllowFrom == model.AnySNMPAddress {
			warning = "WARNING: it will be read-write and open to every address, so anybody who can reach the switch " +
				"and knows or guesses its name can change the switch."
		}
		return cc.runCommunityWrite(wf, nameFile, description, warning,
			func(ctx context.Context, sw *netgearswitch.Switch, name model.SNMPCommunityName) (model.SNMPCommunityResult, error) {
				return sw.AddSNMPCommunity(ctx, name, settings, netgearswitch.Write{Force: wf.force})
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
can use the community.

The write community that this program itself uses is refused, with --force too,
since nothing could turn it on again: use another one for that. The read community
that it uses, and taking write access or addresses away from the last read-write
one, need --force (exit code 4 without it).

The change is not saved until "save-config" (GSM7252PS and S3300), so a restart
should undo it.
` + accessHelp,
		Args: cobra.MaximumNArgs(1),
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
		if settings == (model.SNMPCommunitySettings{}) && !inactive {
			return cc.usageError("give --access, --allow-from or both")
		}
		position, which, err := communityPosition(args, nameFile)
		if err != nil {
			return cc.usageError("%s", err)
		}
		return cc.runCommunityWrite(wf, nameFile, fmt.Sprintf("change %s (%s)", which, settingsText(settings)),
			"WARNING: nobody can use the community for a moment.",
			func(ctx context.Context, sw *netgearswitch.Switch, name model.SNMPCommunityName) (model.SNMPCommunityResult, error) {
				ref := model.SNMPCommunityRef{Position: position, Name: name, Inactive: inactive}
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
--force (exit code 4 without it). After the write community that it uses, the list
cannot be read back, so the outcome is not known, which is an error.

The change is not saved until "save-config" (GSM7252PS and S3300), so a restart
should undo it.
` + accessHelp,
		Args: cobra.MaximumNArgs(1),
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
		return cc.runCommunityWrite(wf, nameFile, "remove "+which, "WARNING: who uses it loses access to the switch over SNMP.",
			func(ctx context.Context, sw *netgearswitch.Switch, name model.SNMPCommunityName) (model.SNMPCommunityResult, error) {
				ref := model.SNMPCommunityRef{Position: position, Name: name, Inactive: inactive}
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

// communityPosition returns the position, or 0 if the name comes from a file.
func communityPosition(args []string, nameFile string) (position int, which string, err error) {
	if (len(args) == 1) == (nameFile != "") {
		return 0, "", errors.New("give either the position of the community or --name-file")
	}
	if nameFile != "" {
		return 0, "the SNMP community that --name-file names", nil
	}
	// A name typed here by mistake must not be repeated.
	if position, err = parseIntArg(args[0], "position"); err != nil || position < 1 {
		return 0, "", errors.New("the position of the community must be a number from 1; its name goes in a file, see --name-file")
	}
	return position, fmt.Sprintf("the SNMP community at position %d", position), nil
}

// runCommunityWrite asks, makes the change and prints its result.
func (cc *cmdContext) runCommunityWrite(wf *writeFlags, nameFile, description, warning string,
	change func(context.Context, *netgearswitch.Switch, model.SNMPCommunityName) (model.SNMPCommunityResult, error)) error {
	sw, err := cc.getSwitch()
	if err != nil {
		return cc.libraryError(err)
	}
	defer cc.closeSwitch(sw)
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
	approved, code, err := safety.Approve(cc.streams(), safety.WriteRequest{
		DryRun: wf.dryRun, AssumeYes: wf.yes, Host: sw.Host(), Description: description, Warning: warning,
	})
	if err != nil {
		return cc.libraryError(err)
	}
	if !approved {
		cc.code = code
		return nil
	}
	var result model.SNMPCommunityResult
	interrupted, err := interruptible(cc.app.Stderr, func(ctx context.Context) (err error) {
		result, err = change(ctx, sw, name)
		return err
	})
	if err != nil {
		if interrupted {
			err = safety.CancelledWrite(err)
		}
		return cc.libraryError(err)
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
