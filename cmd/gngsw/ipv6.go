package main

import (
	"context"
	"errors"
	"strconv"
	"strings"

	netgearswitch "github.com/mithro/go-netgear-switch-library"
	"github.com/mithro/go-netgear-switch-library/cmd/internal/fmtx"
	"github.com/mithro/go-netgear-switch-library/cmd/internal/safety"
	"github.com/mithro/go-netgear-switch-library/model"
	"github.com/spf13/cobra"
)

const ip6WriteHelp = `
It works with --backend ssh, telnet or console on the GSM7252PS, by commands from
NETGEAR's manual that nobody has recorded on a switch, and with --backend http on the
GS728TPP, except for "ip6 set", by the requests of its own page. Elsewhere it is refused,
and the error says what is missing.

--force is needed (exit code 4 without it) only for what this program's own connection
needs: the address that it goes to and its prefix, the gateway if this computer is in
another network, or IPv6 as a whole. It is also needed for a new address whose prefix
covers this computer, if that probably comes over a gateway. If the connection is not
known, as on a console or through a tunnel, or goes to an address that the switch does
not list, only a warning says so, after the change; but turning IPv6 off over such an
address needs --force. A relay on another computer that is reached over IPv4 is not
noticed, nor are others who are connected.

An address or gateway that the switch only learnt cannot be configured while it is there,
not with --force either.

On the GSM7252PS the change is not saved: a restart undoes it, unless "save-config" is
used. The GS728TPP seems to save it at once. An error that says NOT KNOWN, or that the
change could not be read back, came after it was sent: look with "ip6" before trying again.
`

func newIP6Cmd(cc *cmdContext) *cobra.Command {
	cmd := &cobra.Command{
		Use: "ip6", Short: "show or change the management interface's IPv6 addresses and gateway", Args: cobra.NoArgs,
		Long: `Show the IPv6 side of the management interface: whether IPv6 is on, the addresses, the
gateways, and whether DHCPv6 and autoconfiguration are on. "-" is what the switch does not
show. SNMP, the default, does not serve this: use --backend ssh or telnet on the GSM7252PS
and M4300s, telnet on the S3300 and http on the GS728TPP. "gngsw ip" has the IPv4 address.`,
		RunE: func(*cobra.Command, []string) error {
			get := func(ctx context.Context, sw *netgearswitch.Switch) (netgearswitch.IPv6Config, error) {
				return sw.GetIPv6Config(ctx)
			}
			if err := cc.refusedFirst(func(ctx context.Context, sw *netgearswitch.Switch) error {
				_, err := get(ctx, sw)
				return err
			}); err != nil {
				return cc.libraryError(err)
			}
			return runRead(cc, get, fmtx.IPv6Text)
		},
	}
	cmd.AddCommand(newIP6SetCmd(cc), newIP6AddressCmd(cc, true), newIP6AddressCmd(cc, false), newIP6GatewayCmd(cc), newIP6DelGatewayCmd(cc))
	return cmd
}

func newIP6SetCmd(cc *cmdContext) *cobra.Command {
	cmd := &cobra.Command{Use: "set on|off", Short: "turn IPv6 on the management interface on or off (GSM7252PS only)", Args: cobra.ExactArgs(1),
		Long: "Turn IPv6 on the management interface on or off, and read it back.\n" + ip6WriteHelp}
	wf := addWriteFlags(cmd)
	cmd.RunE = func(_ *cobra.Command, args []string) error {
		if args[0] != "on" && args[0] != "off" {
			return cc.usageError("invalid state %q: must be 'on' or 'off'", args[0])
		}
		warning := ""
		if args[0] == "off" {
			warning = "WARNING: whoever reaches the switch over IPv6 is cut off."
		}
		return cc.runIP6Write(wf, "turn IPv6 "+args[0], warning, func(ctx context.Context, sw *netgearswitch.Switch, w netgearswitch.Write) (netgearswitch.IPv6ChangeResult, error) {
			return sw.SetIPv6Enabled(ctx, args[0] == "on", w)
		})
	}
	return cmd
}

func newIP6AddressCmd(cc *cmdContext, add bool) *cobra.Command {
	cmd := &cobra.Command{Use: "add ADDRESS/LENGTH", Short: "add an IPv6 address to the management interface", Args: cobra.ExactArgs(1),
		Long: "Add an IPv6 address, such as 2001:db8::2/64, to the management interface, and read it\nback. The others stay.\n" + ip6WriteHelp}
	description, warning := "add the IPv6 address ", ""
	change := (*netgearswitch.Switch).SetIPv6Address
	if !add {
		cmd.Use, cmd.Short = "del ADDRESS/LENGTH", "remove an IPv6 address from the management interface"
		cmd.Long = "Remove one IPv6 address, such as 2001:db8::2/64, from the management interface, and\nread the rest back. One that the switch made itself or learnt cannot be removed.\n" + ip6WriteHelp
		description, warning = "remove the IPv6 address ", "WARNING: whoever reaches the switch at this address is cut off."
		change = (*netgearswitch.Switch).DeleteIPv6Address
	}
	wf := addWriteFlags(cmd)
	cmd.RunE = func(_ *cobra.Command, args []string) error {
		address, text, _ := strings.Cut(args[0], "/")
		length, err := strconv.Atoi(text)
		if err != nil {
			return cc.usageError("%q must be an IPv6 address with the length of its prefix, such as 2001:db8::2/64", args[0])
		}
		return cc.runIP6Write(wf, description+args[0], warning, func(ctx context.Context, sw *netgearswitch.Switch, w netgearswitch.Write) (netgearswitch.IPv6ChangeResult, error) {
			return change(sw, ctx, address, length, w)
		})
	}
	return cmd
}

const gatewayWarning = "WARNING: whoever reaches the switch over IPv6 from another network can be cut off."

func newIP6GatewayCmd(cc *cmdContext) *cobra.Command {
	cmd := &cobra.Command{Use: "gateway ADDRESS", Short: "set the management interface's IPv6 gateway", Args: cobra.ExactArgs(1),
		Long: "Set the default router for IPv6, in place of the one that was set, and read it\nback. That the GSM7252PS replaces it is assumed; a warning names any others.\n" + ip6WriteHelp}
	wf := addWriteFlags(cmd)
	cmd.RunE = func(_ *cobra.Command, args []string) error {
		return cc.runIP6Write(wf, "set the IPv6 gateway "+args[0], gatewayWarning, func(ctx context.Context, sw *netgearswitch.Switch, w netgearswitch.Write) (netgearswitch.IPv6ChangeResult, error) {
			return sw.SetIPv6Gateway(ctx, args[0], w)
		})
	}
	return cmd
}

func newIP6DelGatewayCmd(cc *cmdContext) *cobra.Command {
	cmd := &cobra.Command{Use: "del-gateway", Short: "remove the management interface's IPv6 gateway", Args: cobra.NoArgs,
		Long: "Remove the default router for IPv6 that was set. One that the switch learnt stays.\n" + ip6WriteHelp}
	wf := addWriteFlags(cmd)
	cmd.RunE = func(*cobra.Command, []string) error {
		return cc.runIP6Write(wf, "remove the IPv6 gateway", gatewayWarning, func(ctx context.Context, sw *netgearswitch.Switch, w netgearswitch.Write) (netgearswitch.IPv6ChangeResult, error) {
			return sw.DeleteIPv6Gateway(ctx, w)
		})
	}
	return cmd
}

// runIP6Write asks, makes the change and shows what the switch has then.
func (cc *cmdContext) runIP6Write(wf *writeFlags, description, warning string,
	change func(context.Context, *netgearswitch.Switch, netgearswitch.Write) (model.IPv6ChangeResult, error)) error {
	var result model.IPv6ChangeResult
	run := func(ctx context.Context, sw *netgearswitch.Switch) (err error) {
		result, err = change(ctx, sw, netgearswitch.Write{Force: wf.force})
		return err
	}
	if err := cc.refusedFirst(run); err != nil {
		return cc.libraryError(err)
	}
	sw, err := cc.getSwitch()
	if err != nil {
		return cc.libraryError(err)
	}
	defer cc.closeSwitch(sw)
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
	interrupted, err := interruptible(cc.app.Stderr, func(ctx context.Context) error { return run(ctx, sw) })
	if err != nil {
		if interrupted {
			err = safety.CancelledWrite(err)
		}
		return cc.libraryError(err)
	}
	if err := fmtx.Emit(cc.app.Stdout, result, cc.flags.asJSON, func(r model.IPv6ChangeResult) string { return fmtx.IPv6ChangeText(description, r) }); err != nil {
		return cc.libraryError(err)
	}
	if interrupted { // the report above is the outcome
		if result.Changed {
			return cc.libraryError(errors.New("interrupted, but the change had already been made"))
		}
		return cc.libraryError(errors.New("interrupted; nothing was sent, because the switch was as asked already"))
	}
	cc.code = safety.ExitOK
	return nil
}
