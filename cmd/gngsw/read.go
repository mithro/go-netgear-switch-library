// read.go: gngsw's pure-read subcommands (no positional/write flags at
// all), mirroring main.py's `read_cmd` registrations plus `_cmd_models`.
// Every handler below is the same three-step shape Python's own read
// handlers share (fmt.emit(ctx, get_switch().get_X(), fmt.x_table)): build
// the switch, call exactly one facade method, hand the result to
// fmtx.Emit alongside the matching table/JSON renderer.

package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"

	netgearswitch "github.com/mithro/go-netgear-switch-library"
	"github.com/mithro/go-netgear-switch-library/cmd/internal/events"
	"github.com/mithro/go-netgear-switch-library/cmd/internal/fmtx"
	"github.com/mithro/go-netgear-switch-library/cmd/internal/safety"
	"github.com/spf13/cobra"
)

// runRead is the shared body every pure-read subcommand's RunE delegates
// to: build the switch (cmdContext.getSwitch), call get, emit the result
// via fmtx.Emit (JSON or tableFn depending on --json), and record the
// resolved exit code -- mirroring main.py's
// `fmt.emit(ctx, get_switch().get_x(), fmt.x_table); return EXIT_OK` shape
// exactly, generic over every read method's own result type T.
func runRead[T any](cc *cmdContext, get func(ctx context.Context, sw *netgearswitch.Switch) (T, error), tableFn func(T) string) error {
	sw, err := cc.getSwitch()
	if err != nil {
		return cc.libraryError(err)
	}
	defer cc.closeSwitch(sw)

	var v T
	err = cc.reading(func(ctx context.Context) (err error) {
		v, err = get(ctx, sw)
		return err
	})
	if err != nil {
		return cc.libraryError(err)
	}
	if err := fmtx.Emit(cc.app.Stdout, v, cc.flags.asJSON, tableFn); err != nil {
		return cc.libraryError(err)
	}
	cc.code = safety.ExitOK
	return nil
}

// reading runs a read. On a console Ctrl-C must end it in good order, or the session there
// stays open. Everywhere else it ends the program.
func (cc *cmdContext) reading(read func(context.Context) error) error {
	if cc.flags.backend != string(netgearswitch.BackendConsole) {
		return read(context.Background())
	}
	_, err := interruptible(cc.app.Stderr, read)
	return err
}

// newModelsCmd is `gngsw models`, mirroring main.py's _cmd_models: this is
// the one "read" command that never touches a switch at all -- it lists
// the model registry.
func newModelsCmd(cc *cmdContext) *cobra.Command {
	return &cobra.Command{
		Use:   "models",
		Short: "list the known switch models",
		Args:  cobra.NoArgs,
		RunE: func(_ *cobra.Command, _ []string) error {
			rows := fmtx.ModelRows(netgearswitch.Models())
			if err := fmtx.Emit(cc.app.Stdout, rows, cc.flags.asJSON, fmtx.ModelsText); err != nil {
				return cc.libraryError(err)
			}
			cc.code = safety.ExitOK
			return nil
		},
	}
}

// newSupportCmd is `gngsw support MODEL`, which only Go has. It needs no switch.
func newSupportCmd(cc *cmdContext) *cobra.Command {
	return &cobra.Command{
		Use:   "support MODEL",
		Short: "show what a model can do over each backend, and why not",
		Long: "Show which operations this library supports for a model over each backend, why not where\n" +
			"it does not, and what is known about the others. It asks no switch.\n\n" +
			"\"yes\" means that this library does it, not that it was tried on a real switch.\n" +
			"\"unverified\" means that it refuses, because nothing captured from a switch shows that it\n" +
			"would be right.\n\n" +
			"The commands https-certificate and ssh-host-key are not listed, as they use no backend,\n" +
			"nor is identify, which always uses SNMP.",
		Args: cobra.ExactArgs(1),
		RunE: func(_ *cobra.Command, args []string) error {
			var only *netgearswitch.Backend
			if cc.flags.backend != "" {
				b := netgearswitch.Backend(cc.flags.backend)
				only = &b
			}
			rows, err := fmtx.SupportRows(args[0], only)
			if errors.Is(err, netgearswitch.ErrUnknownModel) {
				err = fmt.Errorf("%w (\"gngsw models\" lists them)", err)
			}
			if err != nil {
				return cc.libraryError(err)
			}
			width := 0
			if isTerminal(cc.app.Stdout) {
				width = 80
			}
			text := func(rows []fmtx.SupportRow) string { return fmtx.SupportText(rows, width) }
			if err := fmtx.Emit(cc.app.Stdout, rows, cc.flags.asJSON, text); err != nil {
				return cc.libraryError(err)
			}
			cc.code = safety.ExitOK
			return nil
		},
	}
}

// isTerminal reports whether w is a character device, as a terminal is, and not a
// file or a pipe.
func isTerminal(w io.Writer) bool {
	f, ok := w.(interface{ Stat() (os.FileInfo, error) }) // an *os.File
	if !ok {
		return false
	}
	info, err := f.Stat()
	return err == nil && info.Mode()&os.ModeCharDevice != 0
}

// readCommands lists every pure-read subcommand's constructor, mirroring
// main.py's build_parser() sequence of read_cmd(...) calls one-for-one
// (name, facade method, renderer, help text) -- registered from root.go's
// newRootCmd in this exact order. newSNMPAccessCmd, newIP6Cmd and the last four are Go's own.
var readCommands = []func(cc *cmdContext) *cobra.Command{
	newPortsCmd, newStatsCmd, newVlansCmd, newPvidsCmd, newLLDPCmd, newMacsCmd,
	newSensorsCmd, newPoeBudgetCmd, newUsersCmd, newServicesCmd, newEventsCmd, newSNMPAccessCmd, newIP6Cmd, newShowCmd, newIdentifyCmd, newNSDPDeviceCmd,
	newHTTPSCertificateCmd, newSSHHostKeyCmd, newHostKeyStatusCmd, newCertificateStatusCmd,
}

func newIP6Cmd(cc *cmdContext) *cobra.Command {
	return &cobra.Command{
		Use: "ip6", Short: "show the management interface's IPv6 addresses and gateways", Args: cobra.NoArgs,
		Long: "Show the IPv6 side of the management interface: whether IPv6 is on, the addresses, the\ngateways, and whether DHCPv6 and autoconfiguration are on. \"-\" is what the switch does not\nshow. " +
			"SNMP, the default, does not serve this: use --backend ssh or telnet on the GSM7252PS\nand M4300s, telnet on the S3300 and http on the GS728TPP. It only shows; \"gngsw ip\" has the\nIPv4 address.",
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
}

func newPortsCmd(cc *cmdContext) *cobra.Command {
	return &cobra.Command{
		Use: "ports", Short: "show port status", Args: cobra.NoArgs,
		Long: "Show the status of every port.\n\nAdmin is \"unknown\" where the switch does not say whether a port is turned on, which is\nso for every port over NSDP. In JSON, admin_unknown is then true and admin_enabled means\nnothing. Any word of the switch that says more follows, as in \"unknown (NA)\", and is\nadmin_text in JSON. \"disabled (D-Disable)\" is a port that the switch turned off itself.\n\nJSON also has the duplex, flow control and configured speed, or null where the switch does\nnot tell.",
		RunE: func(*cobra.Command, []string) error {
			return runRead(cc, func(ctx context.Context, sw *netgearswitch.Switch) ([]netgearswitch.PortStatus, error) {
				return sw.GetPorts(ctx)
			}, fmtx.PortsTable)
		},
	}
}

func newStatsCmd(cc *cmdContext) *cobra.Command {
	return &cobra.Command{
		Use: "stats", Short: "show port RX/TX counters", Args: cobra.NoArgs,
		Long: "Show the traffic and error counters of every port.\n\nRxPackets and TxPackets are all packets without errors. Over SNMP, by the standard,\nTxPackets also has packets that were not sent, and RxPackets leaves out dropped ones.\n\nRxErrors are the packets received with any error, and RxFCSErrors those of them with a\nwrong checksum (CRC) and a normal length. The command line counts fragments, jabbers and\nalignment errors apart from it. The Plus switches (GS110EMX, GS105PE, GS305EP) count only\nRxFCSErrors, and whether that includes those is not known. The managed ones show it on the\ncommand line, and over SNMP if the switch has the table, but not over HTTP, so watch both\ncolumns. \"-\" means that the switch does not tell. A switch that does not count something\nmay also say 0.\n\nJSON also has the unicast, multicast and broadcast packets, discards, other kinds of errors,\ncollisions and how often the link went down.",
		RunE: func(*cobra.Command, []string) error {
			return runRead(cc, func(ctx context.Context, sw *netgearswitch.Switch) ([]netgearswitch.PortStats, error) {
				return sw.GetStats(ctx)
			}, fmtx.StatsTable)
		},
	}
}

func newVlansCmd(cc *cmdContext) *cobra.Command {
	return &cobra.Command{
		Use: "vlans", Short: "show VLANs", Args: cobra.NoArgs,
		RunE: func(*cobra.Command, []string) error {
			return runRead(cc, func(ctx context.Context, sw *netgearswitch.Switch) ([]netgearswitch.VLANInfo, error) {
				return sw.GetVLANs(ctx)
			}, fmtx.VlansTable)
		},
	}
}

func newPvidsCmd(cc *cmdContext) *cobra.Command {
	return &cobra.Command{
		Use: "pvids", Short: "show per-port PVIDs", Args: cobra.NoArgs,
		RunE: func(*cobra.Command, []string) error {
			return runRead(cc, func(ctx context.Context, sw *netgearswitch.Switch) ([]netgearswitch.Pvid, error) {
				return sw.GetPVIDs(ctx)
			}, fmtx.PvidsTable)
		},
	}
}

func newLLDPCmd(cc *cmdContext) *cobra.Command {
	return &cobra.Command{
		Use: "lldp", Short: "show LLDP neighbours", Args: cobra.NoArgs,
		Long: "Show the LLDP neighbours.\n\nThe command line of a switch cuts long names and puts \"...\" there; SNMP and the web\npages give all of it. In JSON, remote_sys_name_cut is then true.\n\nJSON also has the kinds of the chassis and port ID, the neighbour's description of\nitself, its capabilities and its management addresses, or null where the switch does not\ntell. SNMP is the only backend with all of them.\n\nA neighbour chooses what it says, so do not trust it. Over the command line of a switch,\none neighbour can invent others, on other ports too; SNMP does not have that fault.",
		RunE: func(*cobra.Command, []string) error {
			return runRead(cc, func(ctx context.Context, sw *netgearswitch.Switch) ([]netgearswitch.LLDPNeighbor, error) {
				return sw.GetLLDP(ctx)
			}, fmtx.LldpTable)
		},
	}
}

func newMacsCmd(cc *cmdContext) *cobra.Command {
	return &cobra.Command{
		Use: "macs", Short: "show the MAC/FDB table", Args: cobra.NoArgs,
		RunE: func(*cobra.Command, []string) error {
			return runRead(cc, func(ctx context.Context, sw *netgearswitch.Switch) ([]netgearswitch.MacEntry, error) {
				return sw.GetMACs(ctx)
			}, fmtx.MacsTable)
		},
	}
}

func newSensorsCmd(cc *cmdContext) *cobra.Command {
	return &cobra.Command{
		Use: "sensors", Short: "show sensors", Args: cobra.NoArgs,
		RunE: func(*cobra.Command, []string) error {
			return runRead(cc, func(ctx context.Context, sw *netgearswitch.Switch) ([]netgearswitch.Sensor, error) {
				return sw.GetSensors(ctx)
			}, fmtx.SensorsTable)
		},
	}
}

func newUsersCmd(cc *cmdContext) *cobra.Command {
	return &cobra.Command{
		Use: "users", Short: "show local login accounts", Args: cobra.NoArgs,
		RunE: func(*cobra.Command, []string) error {
			return runRead(cc, func(ctx context.Context, sw *netgearswitch.Switch) ([]netgearswitch.SwitchUser, error) {
				return sw.GetUsers(ctx)
			}, fmtx.UsersTable)
		},
	}
}

func newServicesCmd(cc *cmdContext) *cobra.Command {
	return &cobra.Command{
		Use: "services", Short: "show which management services are enabled", Args: cobra.NoArgs,
		RunE: func(*cobra.Command, []string) error {
			return runRead(cc, func(ctx context.Context, sw *netgearswitch.Switch) ([]netgearswitch.ServiceStatus, error) {
				return sw.GetServices(ctx)
			}, fmtx.ServicesTable)
		},
	}
}

func newShowCmd(cc *cmdContext) *cobra.Command {
	return &cobra.Command{
		Use: "show", Short: "show a full switch snapshot", Args: cobra.NoArgs,
		RunE: func(*cobra.Command, []string) error {
			return runRead(cc, func(ctx context.Context, sw *netgearswitch.Switch) (netgearswitch.SwitchData, error) {
				return sw.Snapshot(ctx)
			}, fmtx.SnapshotText)
		},
	}
}

func newIdentifyCmd(cc *cmdContext) *cobra.Command {
	return &cobra.Command{
		Use: "identify", Short: "detect the switch's real model over SNMP", Args: cobra.NoArgs,
		RunE: func(*cobra.Command, []string) error {
			cc.flags.needsSNMP = true
			cc.uses = netgearswitch.BackendSNMP
			return runRead(cc, func(ctx context.Context, sw *netgearswitch.Switch) (netgearswitch.DetectedModel, error) {
				return sw.Identify(ctx)
			}, fmtx.DetectedModelText)
		},
	}
}

func newNSDPDeviceCmd(cc *cmdContext) *cobra.Command {
	return &cobra.Command{
		Use: "nsdp-device", Short: "show the raw NSDP device record (NSDP-capable models only)", Args: cobra.NoArgs,
		RunE: func(*cobra.Command, []string) error {
			return runRead(cc, func(ctx context.Context, sw *netgearswitch.Switch) (netgearswitch.NsdpDevice, error) {
				return sw.NSDPDevice(ctx)
			}, fmtx.NsdpDeviceText)
		},
	}
}

func newPoeBudgetCmd(cc *cmdContext) *cobra.Command {
	return &cobra.Command{
		Use: "poe-budget",
		Short: "show how much PoE power the switch can supply and is supplying " +
			"(the unit of the GS728TPP, and of the M4300-16X's command line, is not confirmed)",
		Args: cobra.NoArgs,
		RunE: func(*cobra.Command, []string) error {
			return runRead(cc, func(ctx context.Context, sw *netgearswitch.Switch) ([]netgearswitch.PoEBudget, error) {
				return sw.GetPoEBudget(ctx)
			}, fmtx.PoeBudgetTable)
		},
	}
}

// newEventsCmd is `gngsw events`, mirroring main.py's _cmd_events.
func newEventsCmd(cc *cmdContext) *cobra.Command {
	var port, limit int
	cmd := &cobra.Command{
		Use: "events",
		Short: "show the switch's own event log (link, PoE, spanning tree), " +
			"newest first; takes about 5 s, with --port up to 20 s",
		Args: cobra.NoArgs,
	}
	cmd.Flags().IntVar(&port, "port", 0, "only events whose message names this port number")
	cmd.Flags().IntVar(&limit, "limit", 50, "show at most N events")
	cmd.RunE = func(*cobra.Command, []string) error {
		if limit < 1 {
			return cc.usageError("argument --limit: '%d' is not at least 1", limit)
		}
		var selected *int
		if cmd.Flags().Changed("port") {
			selected = &port
		}
		return runRead(cc, func(ctx context.Context, sw *netgearswitch.Switch) (netgearswitch.EventLog, error) {
			return events.Read(ctx, sw, nil, selected, limit)
		}, fmtx.EventLogText)
	}
	return cmd
}

// closeSwitch ends sw's sessions. A failure is a warning, not the command's
// result: the operation itself has already succeeded or been reported.
func (cc *cmdContext) closeSwitch(sw *netgearswitch.Switch) {
	if warning := sw.LogoutWarning(); warning != "" {
		defer say(cc.app.Stderr, "warning: ", warning)
	}
	// Ctrl-C must not cut the logout of a console short.
	if err := cc.reading(func(context.Context) error { return sw.Close() }); err != nil {
		say(cc.app.Stderr, "warning: ", err.Error())
	}
}
