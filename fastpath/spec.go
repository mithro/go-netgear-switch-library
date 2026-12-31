// spec.go ports src/netgear_switch/protocols/cli/commands.py -- the
// per-model FASTPATH device-CLI command specs -- pure data (which command
// string each op sends, per model) plus the small set of templating
// methods that build the final command string for a per-port/per-VLAN op.
// See package fastpath's doc comment (doc.go) for the package overview.
//
// Ported field-for-field from the pinned
// python-netgear-switch-library @ b26eb1f,
// src/netgear_switch/protocols/cli/commands.py (441 lines). Field mapping
// notes (Python -> Go), mirroring the conventions already established by
// webui.HTTPModelSpec (see that package's doc comment):
//
//   - Every `str | None` field on the Python CliModelSpec dataclass becomes
//     a plain Go string, with "" standing in for Python's None -- none of
//     these fields (command templates) can legitimately be the empty
//     string, so "" is an unambiguous sentinel. This applies to
//     UplinkIfaceTemplate and SwitchportGeneralCmd.
//   - `int | None` (FirstUplinkPort) becomes *int, since 0 is not "unset"
//     for a port number and nil is the only unambiguous "not set" value --
//     the same reasoning webui.HTTPModelSpec.WebPort already uses.
//   - `tuple[str, ...]` (MgmtIPExecCmds / MgmtIPConfigCmds) becomes
//     []string. Every CliModelSpec value in this file is a package-level
//     var populated once and never mutated after init -- treat every slice
//     field as read-only, exactly as the Python frozen dataclass enforces
//     at runtime there.
//   - The Python `_CliCmdOverrides` TypedDict (commands.py:236-244) --
//     "typed so ** splatting into CliModelSpec cannot touch telnet_port or
//     any other int field" -- becomes the M4300Overrides struct below: a
//     small, explicitly-typed value with exactly its 4 fields, applied via
//     applyM4300Overrides rather than untyped map splatting, preserving the
//     same compile-time guarantee the dossier calls for (§1.4).

package fastpath

import (
	"fmt"
	"net"
	"strconv"
	"strings"

	"github.com/mithro/go-netgear-switch-library/model"
)

// cliBackends mirrors Python CLI_BACKENDS (commands.py:60): the three
// transports that all speak the identical FASTPATH shell protocol. A model
// with ANY of these three backends uses the CliModelSpec machinery.
// BackendConsole is included for parity with the Python frozenset even
// though (per model/registry.go's own doc comment) no model in this
// registry currently carries it.
var cliBackends = []model.Backend{model.BackendSSH, model.BackendTelnet, model.BackendConsole}

// hasCLIBackend reports whether m carries any of cliBackends, mirroring
// Python's `CLI_BACKENDS & model.backends` truthiness check.
func hasCLIBackend(m *model.SwitchModel) bool {
	for _, b := range cliBackends {
		if m.HasBackend(b) {
			return true
		}
	}
	return false
}

// CliModelSpec holds the commands one model's FASTPATH firmware understands.
// Get it from [CLISpec]. The *Cmd fields are templates with placeholders such
// as {vlan}; the methods fill them in. The values returned by this package are
// shared, so treat them as read-only.
type CliModelSpec struct {
	// ModelKey is the canonical registry key, such as "gsm7252ps".
	ModelKey string
	// Captured reports whether the output formats come from a transcript of a
	// real switch.
	Captured bool
	// ReadsVerified reports whether the Python project checked the read commands
	// against hardware. The root package does not use the CLI of a model where
	// it is false.
	ReadsVerified bool
	// WritesVerified is the same for writes. The root package requires
	// ReadsVerified as well, because writes are confirmed by reading back.
	WritesVerified bool

	// TelnetPort is the TCP port of the telnet server: 60000 on gsm7228ps, 23
	// on the others.
	TelnetPort int

	// EnableCmd enters privileged mode; pass it in [ShellDriverConfig].
	EnableCmd string
	// PagingOffCmd turns off output paging; pass it in [ShellDriverConfig].
	PagingOffCmd string

	// VersionCmd shows model and firmware; used by [Reader.Identify].
	VersionCmd string
	// PortStatusCmd shows the state and settings of all ports.
	PortStatusCmd string
	// VlanBriefCmd lists VLAN IDs and names: "show vlan brief" on gsm7252ps,
	// "show vlan" on the others.
	VlanBriefCmd string
	// VlanDetailCmd shows the member ports of one {vlan}; see
	// [CliModelSpec.VlanDetail].
	VlanDetailCmd string
	// PvidCmd shows the PVID of all ports.
	PvidCmd string
	// MacTableCmd shows the MAC address table.
	MacTableCmd string
	// LldpCmd shows the LLDP neighbours of all ports.
	LldpCmd string
	// PoeCmd shows the PoE state of all ports. It is set even on m4300-24x,
	// which has no PoE.
	PoeCmd string
	// PoeBudgetCmd shows the PoE power available and in use. It is empty on
	// m4300-24x, which has no PoE. For m4300-16x its output is known only from the
	// manual, whose sample gives no unit.
	PoeBudgetCmd string
	// PoeConfigCmd shows how the PoE ports are configured, for [Writer.SetPoEConfig].
	// Its output is known only from the manuals. It is empty on gsm7228ps, for which
	// none was found, and on m4300-24x, which has no PoE. Python has no such field.
	PoeConfigCmd string
	// SNMPCommunityCmd lists the SNMP communities, with their names, which are secrets. Its
	// output is known only from the manual of another maker's switch, see
	// [Reader.GetSNMPAccess]. It is empty on gsm7228ps, for which no manual was found.
	// Python has no such field.
	SNMPCommunityCmd string
	// EnvironmentCmd shows temperatures, fans and power supplies.
	EnvironmentCmd string
	// NetworkCmd shows the management address: "show ip management" on the
	// M4300s, "show network" on the others.
	NetworkCmd string
	// InterfaceStatsCmd shows the counters of one {iface}; see
	// [CliModelSpec.InterfaceStats].
	InterfaceStatsCmd string
	// UsersCmd shows the local login accounts.
	UsersCmd string
	// HTTPServiceCmd shows the state of both the HTTP and the HTTPS server.
	HTTPServiceCmd string
	// TelnetServiceCmd shows the state of the telnet server. It is "show
	// telnetcon"; "show telnet" describes the switch's outgoing telnet client.
	TelnetServiceCmd string
	// SSHServiceCmd shows the state of the SSH server.
	SSHServiceCmd string
	// HostsCmd shows the host name. It is "show hosts" because that agrees with
	// the SNMP sysName; the name in "show running-config" can differ on real
	// switches.
	HostsCmd string
	// LoggingCmd shows whether remote logging is on, and its local port.
	LoggingCmd string
	// LoggingHostsCmd shows the table of syslog collectors.
	LoggingHostsCmd string

	// IfaceTemplate is the interface name of a {port}: "1/0/{port}", or
	// "1/g{port}" on gsm7228ps. Use [CliModelSpec.Iface] to format one.
	IfaceTemplate string
	// UplinkIfaceTemplate is the interface name for ports from FirstUplinkPort
	// up: "1/xg{port}" on gsm7228ps. Empty means that IfaceTemplate covers all
	// ports.
	UplinkIfaceTemplate string
	// FirstUplinkPort is the lowest port that uses UplinkIfaceTemplate: 49 on
	// gsm7228ps, nil on the others.
	FirstUplinkPort *int

	// VlanDatabaseCmd enters the mode in which VLANs are created and deleted.
	VlanDatabaseCmd string
	// VlanCreateCmd creates {vlan}.
	VlanCreateCmd string
	// VlanNameCmd names {vlan} as {name}.
	VlanNameCmd string
	// VlanDeleteCmd deletes {vlan}.
	VlanDeleteCmd string
	// ConfigureCmd enters global configuration mode.
	ConfigureCmd string
	// InterfaceCmd enters the configuration mode of one {iface}.
	InterfaceCmd string
	// SwitchportGeneralCmd puts a port in general mode, which VLAN membership
	// and PVID commands need to take effect. It is empty on gsm7252ps, whose
	// firmware has no switchport modes and rejects the command.
	SwitchportGeneralCmd string
	// FilteringShowsTrunk reports whether captures show that PvidCmd tells a
	// trunk from a general-mode port: ingress filtering is on for the one and off
	// for the other. Where it is false, a port with tagged VLANs may be a trunk.
	// Python has no such field.
	FilteringShowsTrunk bool
	// VlanParticipationCmd adds a port to {vlan} or removes it, with {action}
	// "include" or "exclude".
	VlanParticipationCmd string
	// VlanTaggingCmd makes a port send {vlan} tagged.
	VlanTaggingCmd string
	// VlanNoTaggingCmd makes a port send {vlan} untagged.
	VlanNoTaggingCmd string
	// VlanPvidCmd sets a port's PVID to {vlan}.
	VlanPvidCmd string
	// PortDescriptionCmd labels a port with {text}, in single quotes as the
	// firmware itself writes it (read from "show running-config" on a
	// GSM7252PS, 10.1.5.22, 2026-08-03).
	PortDescriptionCmd string
	// PortNoDescriptionCmd removes a port's label.
	PortNoDescriptionCmd string
	// PortDescriptionShowCmd shows the label of one {iface}. "show port all"
	// has no description column.
	PortDescriptionShowCmd string
	// PortSpeedAutoCmd turns auto-negotiation on. The Python project ran it on a
	// GSM7252PS (10.1.5.22 port 1/0/8, 2026-08-03).
	PortSpeedAutoCmd string
	// PortSpeedForcedCmd forces {rate} and {duplex}. The Python project ran
	// "speed 100 full-duplex" on the same port and date as PortSpeedAutoCmd.
	// Which rates a port accepts depends on its hardware.
	PortSpeedForcedCmd string
	// PortFlowControlCmd turns on IEEE 802.3x flow control. The Python project
	// ran "flowcontrol" and PortNoFlowControlCmd on a GSM7252PS (10.1.5.22 port
	// 1/0/8, 2026-08-03). An M4300 gets the "flowcontrol symmetric" of its manual,
	// where the word is not optional. Neither form was recorded on one.
	PortFlowControlCmd string
	// PortNoFlowControlCmd turns flow control off.
	PortNoFlowControlCmd string
	// ExitCmd leaves one level of configuration mode.
	ExitCmd string
	// PoeEnableCmd turns PoE on for a port.
	PoeEnableCmd string
	// PoeDisableCmd turns PoE off for a port.
	PoeDisableCmd string
	// PoeResetCmd power-cycles a port's PoE.
	PoeResetCmd string
	// PortEnableCmd brings a port up administratively.
	PortEnableCmd string
	// PortDisableCmd takes a port down administratively.
	PortDisableCmd string
	// HostnameConfigCmd sets the host name to {name}, in global configuration
	// mode.
	HostnameConfigCmd string
	// LoggingSyslogCmd turns remote logging on. All four models print this line
	// in "show running-config" (read 2026-08-05).
	LoggingSyslogCmd string
	// LoggingNoSyslogCmd turns remote logging off. It is inferred from the
	// usual "no" form rather than read from a switch.
	LoggingNoSyslogCmd string
	// LoggingHostAddCmd adds a syslog collector. {kind} is ipv4, ipv6 or dns,
	// and {severity} is a word such as "info". The form matches "show
	// running-config" on all four models (read 2026-08-05).
	LoggingHostAddCmd string
	// LoggingHostRemoveCmd removes the collector with table index {index}. The
	// "no logging host" form is rejected (measured on a GSM7252PS, 2026-08-05).
	LoggingHostRemoveCmd string
	// MgmtIPExecCmds sets the management address from privileged mode. It is
	// nil on the M4300s, which use MgmtIPConfigCmds; every model has exactly
	// one of the two.
	MgmtIPExecCmds []string
	// MgmtIPConfigCmds sets the management address from global configuration
	// mode. It is nil on gsm7252ps and gsm7228ps.
	MgmtIPConfigCmds []string
	// ServiceWriteSource is the NETGEAR manual that has the commands of
	// [Writer.SetService], [Writer.SetPoEConfig] and [Writer.AddSNMPCommunity], with the firmware it is for and
	// that of the switch whose output was captured. None of these commands was
	// recorded on a switch. It is empty where no manual was found, which is on
	// gsm7228ps. Python has no such field.
	ServiceWriteSource string
	// ReloadCmd reboots the switch, after one or two questions; see
	// [Session].RunReload.
	ReloadCmd string
}

// formatOne replaces the single placeholder "{name}" in tmpl with value.
// Every CliModelSpec command template has each placeholder name appear at
// most once, so a single non-overlapping replace is exact (mirrors Python's
// str.format(name=value) for that placeholder).
func formatOne(tmpl, name, value string) string {
	return strings.Replace(tmpl, "{"+name+"}", value, 1)
}

// VlanDetail returns the command that shows the member ports of vlan.
func (s *CliModelSpec) VlanDetail(vlan int) string {
	return formatOne(s.VlanDetailCmd, "vlan", strconv.Itoa(vlan))
}

// Iface returns the interface name of a physical port, counted from 1: "1/0/7"
// on most models; "1/g7" or, from port 49, "1/xg49" on gsm7228ps. The port
// number is not range-checked.
func (s *CliModelSpec) Iface(port int) string {
	if s.UplinkIfaceTemplate != "" && s.FirstUplinkPort != nil && port >= *s.FirstUplinkPort {
		return formatOne(s.UplinkIfaceTemplate, "port", strconv.Itoa(port))
	}
	return formatOne(s.IfaceTemplate, "port", strconv.Itoa(port))
}

// InterfaceStats returns the command that shows the counters of port.
func (s *CliModelSpec) InterfaceStats(port int) string {
	return formatOne(s.InterfaceStatsCmd, "iface", s.Iface(port))
}

// VlanCreate returns the command that creates vlan, for VLAN database mode.
func (s *CliModelSpec) VlanCreate(vlan int) string {
	return formatOne(s.VlanCreateCmd, "vlan", strconv.Itoa(vlan))
}

// VlanName returns the command that names vlan, for VLAN database mode. name is
// inserted without quoting.
func (s *CliModelSpec) VlanName(vlan int, name string) string {
	out := formatOne(s.VlanNameCmd, "vlan", strconv.Itoa(vlan))
	return formatOne(out, "name", name)
}

// VlanDelete returns the command that deletes vlan, for VLAN database mode.
func (s *CliModelSpec) VlanDelete(vlan int) string {
	return formatOne(s.VlanDeleteCmd, "vlan", strconv.Itoa(vlan))
}

// Interface returns the command that enters the configuration mode of port.
func (s *CliModelSpec) Interface(port int) string {
	return formatOne(s.InterfaceCmd, "iface", s.Iface(port))
}

// VlanParticipation returns the interface command that adds the port to vlan,
// or removes it if include is false.
func (s *CliModelSpec) VlanParticipation(vlan int, include bool) string {
	action := "exclude"
	if include {
		action = "include"
	}
	out := formatOne(s.VlanParticipationCmd, "action", action)
	return formatOne(out, "vlan", strconv.Itoa(vlan))
}

// VlanTagging returns the interface command that makes the port send vlan
// tagged or untagged.
func (s *CliModelSpec) VlanTagging(vlan int, tagged bool) string {
	cmd := s.VlanNoTaggingCmd
	if tagged {
		cmd = s.VlanTaggingCmd
	}
	return formatOne(cmd, "vlan", strconv.Itoa(vlan))
}

// VlanPvid returns the interface command that sets the port's PVID to vlan.
func (s *CliModelSpec) VlanPvid(vlan int) string {
	return formatOne(s.VlanPvidCmd, "vlan", strconv.Itoa(vlan))
}

// PortDescription returns the interface command that labels a port with text,
// or removes the label if text is empty. text is placed between single quotes
// without escaping.
func (s *CliModelSpec) PortDescription(text string) string {
	if text == "" {
		return s.PortNoDescriptionCmd
	}
	return formatOne(s.PortDescriptionCmd, "text", text)
}

// PortDescriptionShow returns the command that shows the label of port.
func (s *CliModelSpec) PortDescriptionShow(port int) string {
	return formatOne(s.PortDescriptionShowCmd, "iface", s.Iface(port))
}

// fastpathRate renders mbps the way FASTPATH spells a port rate in a
// "speed" command, mirroring Python's module-level fastpath_rate
// (commands.py:81-90): sub-gigabit rates go as bare Mbit/s ("100"), gigabit
// multiples take the "G" suffix ("10000" -> "10G"), and so does 2500, which the
// manual of the M4300 writes "2.5G" and Python "2500". Not a lookup table --
// this is a formatting rule applied to whatever rate the caller asks for,
// including one this firmware doesn't have; the device's own "% Invalid
// input" is what surfaces for that, through the writer's
// treat-any-output-as-failure convention.
func fastpathRate(mbps int) string {
	switch {
	case mbps == 2500:
		return "2.5G"
	case mbps >= 1000 && mbps%1000 == 0:
		return fmt.Sprintf("%dG", mbps/1000)
	}
	return strconv.Itoa(mbps)
}

// PortSpeed returns the interface command that applies speed. Rates are written
// as FASTPATH expects them: "100" for 100 Mbit/s, "2.5G" for 2500. The rate is
// not checked against what the port supports.
//
// Build speed with [model.AutoPortSpeed] or [model.ForcedPortSpeed]. A
// PortSpeed without auto-negotiation and with a nil SpeedMbps, which includes
// the zero value, panics.
func (s *CliModelSpec) PortSpeed(speed model.PortSpeed) string {
	if speed.Autonegotiate {
		return s.PortSpeedAutoCmd
	}
	rate := fastpathRate(*speed.SpeedMbps)
	duplex := "half"
	if speed.FullDuplex != nil && *speed.FullDuplex {
		duplex = "full"
	}
	out := formatOne(s.PortSpeedForcedCmd, "rate", rate)
	return formatOne(out, "duplex", duplex)
}

// PortFlowControl returns the interface command that turns flow control on or
// off.
func (s *CliModelSpec) PortFlowControl(enabled bool) string {
	if enabled {
		return s.PortFlowControlCmd
	}
	return s.PortNoFlowControlCmd
}

// PoeAdmin returns the interface command that turns PoE on or off.
func (s *CliModelSpec) PoeAdmin(on bool) string {
	if on {
		return s.PoeEnableCmd
	}
	return s.PoeDisableCmd
}

// PortAdmin returns the interface command that enables or disables the port.
func (s *CliModelSpec) PortAdmin(enabled bool) string {
	if enabled {
		return s.PortEnableCmd
	}
	return s.PortDisableCmd
}

// HostnameConfig returns the global configuration command that sets the host
// name. name is inserted without quoting.
func (s *CliModelSpec) HostnameConfig(name string) string {
	return formatOne(s.HostnameConfigCmd, "name", name)
}

// LoggingSyslog returns the global configuration command that turns remote
// logging on or off.
func (s *CliModelSpec) LoggingSyslog(enabled bool) string {
	if enabled {
		return s.LoggingSyslogCmd
	}
	return s.LoggingNoSyslogCmd
}

// addressKind returns the address-KIND token a `logging host` line carries:
// ipv4/ipv6/dns, mirroring Python's module-level address_kind
// (commands.py:62-75). The live line is `logging host "10.1.5.1" ipv4 514
// info` -- the kind is an explicit argument, not something the firmware
// infers, so it is derived here from the address. Dispatches on whether
// address contains a colon FIRST (mirroring Python's ipaddress.ip_address,
// which picks its parser family the same way) rather than trying
// net.ParseIP alone: an IPv4-mapped IPv6 literal like "::ffff:1.2.3.4"
// parses successfully as an IPv4 address via net.ParseIP.To4(), which would
// silently disagree with Python's ipv6 answer for the identical string.
// Anything that does not parse as a literal IP -- including a bare hostname
// -- is "dns", matching the host table's own column header ("IP
// Address/Hostname").
//
// A leading-zero IPv4 octet ("010.1.1.1") is ambiguous and Python's
// ipaddress.ip_address REJECTS it outright (ValueError -> "dns"; see
// address_kind's own try/except, commands.py:66-78, pin b26eb1f). This
// already matches here WITHOUT any extra check: net.ParseIP has rejected
// leading zeros in IPv4 literals since Go 1.17 (this module requires Go
// 1.26), so it already returns nil for "010.1.1.1" and this falls through
// to "dns" -- verified by TestAddressKind's leading-zero cases.
func addressKind(address string) string {
	if strings.Contains(address, ":") {
		if net.ParseIP(address) != nil {
			return "ipv6"
		}
		return "dns"
	}
	if net.ParseIP(address) != nil {
		return "ipv4"
	}
	return "dns"
}

// LoggingHostAdd returns the global configuration command that adds a syslog
// collector. address may be an IPv4 or IPv6 address or a host name; the kind is
// worked out from it. severity is the syslog number, 0 (emergency) to 7
// (debug), and anything else is an error.
func (s *CliModelSpec) LoggingHostAdd(address string, port, severity int) (string, error) {
	word, err := model.SyslogSeverityWord(severity)
	if err != nil {
		return "", err
	}
	out := formatOne(s.LoggingHostAddCmd, "kind", addressKind(address))
	out = formatOne(out, "port", strconv.Itoa(port))
	out = formatOne(out, "severity", word)
	// Last, so that nothing in the address is taken for a placeholder.
	return formatOne(out, "address", address), nil
}

// LoggingHostRemove returns the global configuration command that removes a
// syslog collector. index is the switch's own table index
// ([model.SyslogServer].Index), which has gaps after removals and is not the
// position in a slice.
func (s *CliModelSpec) LoggingHostRemove(index int) string {
	return formatOne(s.LoggingHostRemoveCmd, "index", strconv.Itoa(index))
}

// MgmtIP returns the commands that set the management address. Exactly one
// result is non-empty: execCmds is for privileged mode, configCmds for global
// configuration mode.
func (s *CliModelSpec) MgmtIP(address, netmask, gateway string) (execCmds, configCmds []string) {
	fill := func(tmpl string) string {
		out := formatOne(tmpl, "address", address)
		out = formatOne(out, "netmask", netmask)
		return formatOne(out, "gateway", gateway)
	}
	for _, c := range s.MgmtIPExecCmds {
		execCmds = append(execCmds, fill(c))
	}
	for _, c := range s.MgmtIPConfigCmds {
		configCmds = append(configCmds, fill(c))
	}
	return execCmds, configCmds
}

// M4300Overrides lists the [CliModelSpec] fields in which the M4300 switches
// differ from the default FASTPATH commands.
type M4300Overrides struct {
	// VlanBriefCmd replaces [CliModelSpec].VlanBriefCmd.
	VlanBriefCmd string
	// NetworkCmd replaces [CliModelSpec].NetworkCmd.
	NetworkCmd string
	// MgmtIPExecCmds replaces [CliModelSpec].MgmtIPExecCmds.
	MgmtIPExecCmds []string
	// MgmtIPConfigCmds replaces [CliModelSpec].MgmtIPConfigCmds.
	MgmtIPConfigCmds []string
	// PortFlowControlCmd replaces [CliModelSpec].PortFlowControlCmd.
	PortFlowControlCmd string
}

// M4300OverridesValue holds the commands used for m4300-24x and m4300-16x.
// FASTPATH 12.0.13.8 on the M4300 renamed "show vlan brief" to "show vlan" and
// "show network" to "show ip management", and sets the management address with
// "ip management address" and "ip default-gateway" instead of "network parms".
// It is applied when the package is initialised, so changing it later has no
// effect.
var M4300OverridesValue = M4300Overrides{
	VlanBriefCmd:   "show vlan",
	NetworkCmd:     "show ip management",
	MgmtIPExecCmds: nil, // () -- this image rejects "network parms" outright
	MgmtIPConfigCmds: []string{
		"ip management address {address} {netmask}",
		"ip default-gateway {gateway}",
	},
	PortFlowControlCmd: "flowcontrol symmetric", // from the manual; see the field
}

// applyM4300Overrides sets exactly the M4300Overrides fields on s,
// leaving every other field at whatever newCliModelSpec already set,
// mirroring Python's `CliModelSpec(..., **_M4300_OVERRIDES)` splat.
func applyM4300Overrides(s *CliModelSpec) {
	s.VlanBriefCmd = M4300OverridesValue.VlanBriefCmd
	s.NetworkCmd = M4300OverridesValue.NetworkCmd
	s.MgmtIPExecCmds = M4300OverridesValue.MgmtIPExecCmds
	s.MgmtIPConfigCmds = M4300OverridesValue.MgmtIPConfigCmds
	s.PortFlowControlCmd = M4300OverridesValue.PortFlowControlCmd
}

// newCliModelSpec builds a CliModelSpec with every field set to the Python
// CliModelSpec dataclass's default value (commands.py:63-173), for the
// given model_key/captured/reads_verified -- the 3 fields every one of the
// 4 model constructors below supplies explicitly. Per-model callers then
// override only the fields their model's own CliModelSpec(...) call names.
func newCliModelSpec(modelKey string, captured, readsVerified bool) CliModelSpec {
	return CliModelSpec{
		ModelKey:       modelKey,
		Captured:       captured,
		ReadsVerified:  readsVerified,
		WritesVerified: true,
		TelnetPort:     23,

		EnableCmd:    "enable",
		PagingOffCmd: "terminal length 0",

		VersionCmd:        "show version",
		PortStatusCmd:     "show port all",
		VlanBriefCmd:      "show vlan brief",
		VlanDetailCmd:     "show vlan {vlan}",
		PvidCmd:           "show vlan port all",
		MacTableCmd:       "show mac-addr-table",
		LldpCmd:           "show lldp remote-device all",
		PoeCmd:            "show poe port info all",
		EnvironmentCmd:    "show environment",
		NetworkCmd:        "show network",
		InterfaceStatsCmd: "show interface ethernet {iface}",

		UsersCmd:         "show users",
		HTTPServiceCmd:   "show ip http",
		TelnetServiceCmd: "show telnetcon",
		SSHServiceCmd:    "show ip ssh",
		HostsCmd:         "show hosts",
		LoggingCmd:       "show logging",
		LoggingHostsCmd:  "show logging hosts",

		IfaceTemplate:       "1/0/{port}",
		UplinkIfaceTemplate: "", // None
		FirstUplinkPort:     nil,

		VlanDatabaseCmd:        "vlan database",
		VlanCreateCmd:          "vlan {vlan}",
		VlanNameCmd:            "vlan name {vlan} {name}",
		VlanDeleteCmd:          "no vlan {vlan}",
		ConfigureCmd:           "configure",
		InterfaceCmd:           "interface {iface}",
		SwitchportGeneralCmd:   "switchport mode general",
		VlanParticipationCmd:   "vlan participation {action} {vlan}",
		VlanTaggingCmd:         "vlan tagging {vlan}",
		VlanNoTaggingCmd:       "no vlan tagging {vlan}",
		VlanPvidCmd:            "vlan pvid {vlan}",
		PortDescriptionCmd:     "description '{text}'",
		PortNoDescriptionCmd:   "no description",
		PortDescriptionShowCmd: "show port description {iface}",
		PortSpeedAutoCmd:       "speed auto",
		PortSpeedForcedCmd:     "speed {rate} {duplex}-duplex",
		PortFlowControlCmd:     "flowcontrol",
		PortNoFlowControlCmd:   "no flowcontrol",
		ExitCmd:                "exit",
		PoeEnableCmd:           "poe",
		PoeDisableCmd:          "no poe",
		PoeResetCmd:            "poe reset",
		PortEnableCmd:          "no shutdown",
		PortDisableCmd:         "shutdown",
		HostnameConfigCmd:      "hostname {name}",
		LoggingSyslogCmd:       "logging syslog",
		LoggingNoSyslogCmd:     "no logging syslog",
		LoggingHostAddCmd:      `logging host "{address}" {kind} {port} {severity}`,
		LoggingHostRemoveCmd:   "logging host remove {index}",
		MgmtIPExecCmds:         []string{"network parms {address} {netmask} {gateway}"},
		MgmtIPConfigCmds:       nil, // ()
		ReloadCmd:              "reload",
	}
}

// The four CliModelSpec instances, EXHAUSTIVE per dossier §1.6
// (commands.py:282-351): gsm7252ps, m4300-24x, m4300-16x, gsm7228ps. No 5th
// CLI model exists in the pinned source -- every other registered model
// lacks BackendSSH/BackendTelnet/BackendConsole entirely (see
// model/registry.go). "s3300" is a registry ALIAS for gsm7228ps (see
// model.GetModel), not a separate spec -- it resolves to gsm7228psSpec via
// the same _SPECS entry, exactly as Python's get_model() aliasing does.

// gsm7252psSpec: real captured transcript, live CLI<->SNMP cross-verified.
// switchport_general_cmd="" (None): this XE image has NO switchport-mode
// concept at all ("switchport mode ?" -> "% Unrecognized command").
// Everything else is the base default (commands.py:282-287).
var gsm7252psSpec = func() CliModelSpec {
	s := newCliModelSpec("gsm7252ps", true, true)
	s.SwitchportGeneralCmd = ""
	s.ServiceWriteSource = "NETGEAR 202-11054-02 (November 2012) for version 10.0; the switch we know has 10.0.0.53"
	s.PoeBudgetCmd = "show poe"
	s.PoeConfigCmd = "show poe port configuration all"
	s.SNMPCommunityCmd = snmpCommunityCmd
	return s
}()

const snmpCommunityCmd = "show snmpcommunity"

const m4300ServiceSource = "NETGEAR 202-11997-09 (March 2026) for version 12.0.15 and earlier; "

// m430024xSpec: real captured transcript, live CLI-verified. Takes exactly
// the M4300Overrides fields; everything else (including
// SwitchportGeneralCmd and IfaceTemplate) stays the base default
// (commands.py:298-300). PoE is absent on this SKU.
var m430024xSpec = func() CliModelSpec {
	s := newCliModelSpec("m4300-24x", true, true)
	s.ServiceWriteSource = m4300ServiceSource + "the switch we know has 12.0.13.8"
	applyM4300Overrides(&s)
	s.SNMPCommunityCmd = snmpCommunityCmd
	s.FilteringShowsTrunk = true
	return s
}()

// m430016xSpec: real captured transcript, live CLI-verified (PoE included).
// Same M4300Overrides as m430024xSpec (commands.py:313-315).
var m430016xSpec = func() CliModelSpec {
	s := newCliModelSpec("m4300-16x", true, true)
	s.ServiceWriteSource = m4300ServiceSource + "the switch we know has 12.0.19.15, which is NEWER than the manual"
	s.PoeBudgetCmd = "show poe"
	s.PoeConfigCmd = "show poe port configuration all"
	applyM4300Overrides(&s)
	s.SNMPCommunityCmd = snmpCommunityCmd
	s.FilteringShowsTrunk = true
	return s
}()

// gsm7228psSpec (the S3300-52X): real captured telnet transcript (port
// 60000 -- SSH is genuinely absent on this device). Takes ONLY HALF of
// M4300Overrides (VlanBriefCmd overridden to "show vlan" like the M4300s,
// but NetworkCmd stays the default "show network", NOT the M4300's "show ip
// management", and MgmtIPExecCmds stays the default privileged-EXEC
// dialect) -- so it is constructed directly, not via applyM4300Overrides.
// switchport_general_cmd stays the default "switchport mode general":
// unlike gsm7252ps, this Smart firmware DOES have switchport modes.
// Physical port naming is UNIQUE: "1/g1".."1/g48" (access, ports 1-48) and
// "1/xg49".."1/xg52" (10G uplinks, ports 49-52) -- commands.py:341-351.
var gsm7228psSpec = func() CliModelSpec {
	s := newCliModelSpec("gsm7228ps", true, true)
	// FilteringShowsTrunk stays false: the capture has filtering off on all 52
	// ports, also on 49 to 52, which are tagged in VLANs 5 and 121 and of which
	// 49 and 51 lead to other switches. Their mode was not read.
	s.TelnetPort = 60000
	s.VlanBriefCmd = "show vlan"
	s.PoeBudgetCmd = "show poe"
	// NetworkCmd deliberately left at its base default "show network" --
	// NOT overridden, unlike the M4300s.
	s.IfaceTemplate = "1/g{port}"
	s.UplinkIfaceTemplate = "1/xg{port}"
	firstUplinkPort := 49
	s.FirstUplinkPort = &firstUplinkPort
	return s
}()

// cliSpecs is the private, canonical model_key -> *CliModelSpec registry,
// mirroring Python's `_SPECS` (commands.py:353-355).
var cliSpecs = map[string]*CliModelSpec{
	gsm7252psSpec.ModelKey: &gsm7252psSpec,
	m430024xSpec.ModelKey:  &m430024xSpec,
	m430016xSpec.ModelKey:  &m430016xSpec,
	gsm7228psSpec.ModelKey: &gsm7228psSpec,
}

// CLISpecs maps canonical model keys to their command specs, one entry for each
// of the four models with a command line. Aliases such as "s3300" are not keys;
// resolve them with [model.GetModel] and use [CLISpec]. Treat the map and its
// values as read-only.
var CLISpecs = cliSpecs

// CLISpec returns the FASTPATH commands of m. A model without a command line
// gives an error wrapping [model.ErrUnsupportedCapability]. The result is
// shared; do not modify it.
func CLISpec(m *model.SwitchModel) (*CliModelSpec, error) {
	if !hasCLIBackend(m) {
		return nil, fmt.Errorf("model %q has no CLI backend: %w", m.Key, model.ErrUnsupportedCapability)
	}
	spec, ok := cliSpecs[m.Key]
	if !ok {
		return nil, fmt.Errorf("model %q has a CLI backend but no command spec: %w", m.Key, model.ErrUnsupportedCapability)
	}
	return spec, nil
}

// ScpCertProfile describes how a model takes an HTTPS certificate over SCP. Get
// it from [ScpProfile].
type ScpCertProfile struct {
	// ModelKey is the canonical registry key.
	ModelKey string
	// Crypto is "modern" (M4300) or "legacy" (gsm7252ps): the kind of SSH
	// algorithms the switch's own SSH server needs. It is information for the
	// caller; [NewSSHTransport] does not use it.
	Crypto string
	// WritememStuff is the prestuff argument for RunWriteMemory: true on
	// gsm7252ps, whose "write memory" confirmation times out quickly, false on
	// the M4300s.
	WritememStuff bool
	// VerifyPort is the HTTPS port on which to check the new certificate: 49152
	// on m4300-16x, 443 on the others. This package does not make that check.
	VerifyPort int
}

// scpCertProfiles is the private, canonical model_key -> *ScpCertProfile
// registry, mirroring Python's `_SCP_CERT_PROFILES` (commands.py:393-406).
// EXHAUSTIVE (3 of 3): only the Fully Managed FASTPATH models that take a
// certificate over "copy scp://" carry one. gsm7228ps (Smart Managed Pro)
// deliberately has NO entry -- it uses an HTTP multipart upload instead
// (webui package).
var scpCertProfiles = map[string]*ScpCertProfile{
	"m4300-24x": {ModelKey: "m4300-24x", Crypto: "modern", WritememStuff: false, VerifyPort: 443},
	"m4300-16x": {ModelKey: "m4300-16x", Crypto: "modern", WritememStuff: false, VerifyPort: 49152},
	"gsm7252ps": {ModelKey: "gsm7252ps", Crypto: "legacy", WritememStuff: true, VerifyPort: 443},
}

// ScpCertProfiles maps canonical model keys to their certificate profiles:
// m4300-24x, m4300-16x and gsm7252ps. Treat the map and its values as
// read-only.
var ScpCertProfiles = scpCertProfiles

// ScpProfile returns the SCP certificate profile of m. The error wraps
// [model.ErrUnsupportedCapability] for a model without a command line, and for
// gsm7228ps, which takes certificates through its web interface.
func ScpProfile(m *model.SwitchModel) (*ScpCertProfile, error) {
	if !hasCLIBackend(m) {
		return nil, fmt.Errorf("model %q has no CLI backend for an SCP cert deploy: %w", m.Key, model.ErrUnsupportedCapability)
	}
	profile, ok := scpCertProfiles[m.Key]
	if !ok {
		// Today this branch only ever fires for gsm7228ps (the other 3 CLI
		// models all carry a profile, dossier §1.7) -- a REAL mechanism
		// difference, not a missing Go feature: quoting the pin's own
		// justification (commands.py:365-366) verbatim so a caller sees WHY,
		// not just that the lookup failed.
		return nil, fmt.Errorf("model %q has no known copy-scp SSL-certificate deploy profile (the Smart Managed Pro line uses an HTTP multipart upload instead and is deliberately absent here): %w", m.Key, model.ErrUnsupportedCapability)
	}
	return profile, nil
}
