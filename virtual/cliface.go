// cliface.go ports src/netgear_switch/virtual/faces/cli.py's
// VirtualCliFace (421 lines) -- the normative source; that repo is
// read-only from here -- pin b26eb1f. Any discrepancy between this file and
// the Python source is a bug here, unless called out in a comment. See
// docs/superpowers/plans/2026-08-01-slice-07-dossier-cli-transport-fake.md
// §3 for the full porting dossier this mirrors.
//
// CliFace is an IN-PROCESS implementation of fastpath.Session: it
// dispatches each command string straight to a render function (reads) or
// a State mutation (writes) -- no SSH server, no socket, no host keys, no
// prompt/banner text on any wire (there is no wire). This is deliberate
// and honest, mirroring the Python module's own docstring: live SSH
// cannot be exercised from CI, and the real byte transports (session.go +
// ssh.go/telnet.go/serial.go) are transport-only, so this face proves the
// command-dispatch + parser round trip -- the part that CAN be tested --
// against the SAME VirtualSwitchState every other protocol face (SNMP
// oid_map, NSDP TLVs, HTTP pages) reads and writes. A write through this
// face (e.g. `vlan pvid`) is therefore visible over every other protocol
// too, exactly as a write on real hardware is.
//
// Two behaviours are modelled on purpose because the library's
// correctness depends on them (dossier §3.1):
//
//   - An accepted configuration command returns EMPTY output; anything
//     the switch would reject returns text. (The empty/non-empty CONTRACT
//     is live-proven on an M4300-24X; the exact wording of the rejection
//     strings below is NOT a transcription of any capture, and nothing in
//     the library parses them.)
//   - `vlan participation` / `vlan tagging` / `vlan pvid` are accepted
//     but completely INERT while the port is in `switchport mode access`
//     -- the live finding (fastpath.Writer's generalMode prelude, writer.go)
//     that makes `switchport mode general` a mandatory step of every
//     per-port CLI VLAN write. A mock that silently applied them in
//     access mode would hide exactly the bug that finding exists to
//     prevent -- see general() below.
//
// The `show` output renderers this face dispatches to (cliface_render.go)
// are a field-for-field PORT of Python's separate `virtual/cli_fastpath.py`
// module (418 lines, "the CLI analogue of virtual/web_gsm7252ps.py") --
// NOT a from-scratch design cross-checked only against the Go parsers.
// Every column/header/title/spacing choice there mirrors that source
// exactly; see that file's own doc comment for the mapping.

package virtual

import (
	"bufio"
	"context"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/mithro/go-netgear-switch-library/fastpath"
	"github.com/mithro/go-netgear-switch-library/model"
	"github.com/mithro/go-netgear-switch-library/snmp"
)

// --- Command regexes (dossier §3.2, quoted verbatim) -----------------------

var (
	cliShowVlanIDRE = regexp.MustCompile(`^show vlan (\d+)$`)
	// cliShowIfaceRE accepts ANY interface-name shape a model prints
	// ("1/0/7", "1/g7", "1/xg49") and resolves it via portForIface's exact
	// Name match against seeded State, not a hardcoded dialect regex.
	cliShowIfaceRE = regexp.MustCompile(`^show interface ethernet (\S+)$`)
	cliSetupRE     = regexp.MustCompile(`^(enable|terminal length \d+|disable)$`)
	cliCopyRE      = regexp.MustCompile(`^copy\s+(\S+)\s+(\S+)$`)

	cliConfigureRE      = regexp.MustCompile(`^config(?:ure)?(?: terminal)?$`)
	cliVlanDatabaseRE   = regexp.MustCompile(`^vlan database$`)
	cliVlanCreateRE     = regexp.MustCompile(`^vlan (\d+)$`)
	cliVlanNameRE       = regexp.MustCompile(`^vlan name (\d+) (\S+)$`)
	cliVlanDeleteRE     = regexp.MustCompile(`^no vlan (\d+)$`)
	cliInterfaceRE      = regexp.MustCompile(`^interface (\S+)$`)
	cliSwitchportModeRE = regexp.MustCompile(`^switchport mode (access|general|trunk)$`)
	cliParticipationRE  = regexp.MustCompile(`^vlan participation (include|exclude) (\d+)$`)
	cliTaggingRE        = regexp.MustCompile(`^(no )?vlan tagging (\d+)$`)
	cliPvidRE           = regexp.MustCompile(`^vlan pvid (\d+)$`)
	// cliDescriptionRE/cliNoDescriptionRE/cliPortDescriptionShowRE mirror the
	// per-port description commands (dossier: NOT mode-gated, unlike the
	// VLAN commands -- a label is cosmetic and does not depend on the
	// port's switchport mode). The single-quoted form is the firmware's
	// OWN: a live GSM7252PS (10.1.5.22, 2026-08-03) renders its labelled
	// ports in `show running-config` as `description 'eth0.rpi5-pmod'`.
	cliDescriptionRE         = regexp.MustCompile(`^description '([^']*)'$`)
	cliNoDescriptionRE       = regexp.MustCompile(`^no description$`)
	cliPortDescriptionShowRE = regexp.MustCompile(`^show port description (\S+)$`)
	// cliSpeedAutoRE/cliSpeedForcedRE mirror the per-port speed/duplex
	// commands -- TWO grammars meaning opposite things, both executed on
	// the real gsm7252ps (10.1.5.22 port 1/0/8, 2026-08-03): "speed 100
	// full-duplex" moved Physical Mode to "100 Full", "speed auto" moved
	// it back. No manual has a rate like 2500; it is 2.5G.
	cliSpeedAutoRE   = regexp.MustCompile(`^speed auto$`)
	cliSpeedForcedRE = regexp.MustCompile(`^speed (\d+(?:\.\d)?G|\d{1,3}|1000) (full|half)-duplex$`)
	// cliFlowControlRE mirrors the bare IEEE 802.3x flow-control toggle,
	// round-tripped live on gsm7252ps 10.1.5.22 port 1/0/8 (2026-08-03):
	// `flowcontrol` moved Flow Mode from Disable to Enable and added a
	// running-config line, `no flowcontrol` undid both. The manual of the M4300
	// has a word that is not optional; which forms one takes was not recorded, so
	// both are taken here, on every model.
	cliFlowControlRE  = regexp.MustCompile(`^(?:(no )?flowcontrol|flowcontrol symmetric)$`)
	cliPoeRE          = regexp.MustCompile(`^(no )?poe$`)
	cliPoeResetRE     = regexp.MustCompile(`^poe reset$`)
	cliShutdownRE     = regexp.MustCompile(`^(no )?shutdown$`)
	cliIPPattern      = `(\d+\.\d+\.\d+\.\d+)`
	cliNetworkParmsRE = regexp.MustCompile(`^network parms ` + cliIPPattern + ` ` + cliIPPattern + `(?: ` + cliIPPattern + `)?$`)
	cliIPMgmtAddrRE   = regexp.MustCompile(`^ip management address ` + cliIPPattern + ` ` + cliIPPattern + `$`)
	cliIPGatewayRE    = regexp.MustCompile(`^ip default-gateway ` + cliIPPattern + `$`)
	// cliHostnameRE mirrors the global-config `hostname <name>` command
	// (set_hostname). Not mode-gated beyond the surrounding `f.mode() ==
	// cliModeConfig` check -- a bare "hostname" (no argument) deliberately
	// does NOT match this regex, so it falls through to the catch-all
	// "Command not found" response, mirroring the real device rejecting it.
	// The captured group can carry a wrapping quote ("hostname \"x\"", a
	// real running-config's own quoted form) or not ("hostname x") -- see
	// its use below, which strips one exactly like the pin's own
	// _HOSTNAME_RE capture (cli.py:63, pin b26eb1f) plus its
	// `.strip().strip('"')` (cli.py:432) [cliface-quote-strip].
	cliHostnameRE = regexp.MustCompile(`^hostname (.+)$`)
	// cliLoggingSyslogRE mirrors the global-config remote-logging enable/
	// disable (set_syslog_enabled): `logging syslog` / `no logging
	// syslog`.
	cliLoggingSyslogRE = regexp.MustCompile(`^(no )?logging syslog$`)
	// cliLoggingHostAddRE mirrors the global-config remote-logging
	// collector-add line, VERBATIM from every FASTPATH switch's own
	// running-config (read 2026-08-05): `logging host "10.1.5.1" ipv4 514
	// info`. The address-kind token (ipv4/ipv6/dns) is captured but unused
	// here, exactly as Python's `_kind` -- the mock does not validate it
	// against the address.
	cliLoggingHostAddRE = regexp.MustCompile(`^logging host "([^"]+)" (ipv4|ipv6|dns) (\d+) (\w+)$`)
	// cliLoggingHostNegationRE mirrors `no logging host ...` in EVERY
	// spelling -- MEASURED as rejected on a live gsm7252ps (10.1.5.22,
	// 2026-08-05, "% Invalid input detected at '^' marker." in every
	// spelling tried: bare index, quoted address, unquoted address, both
	// with a trailing `ipv4`). Matched explicitly so the mock answers it
	// the way the device does, rather than falling through to the generic
	// "Command not found" and being merely accidentally-not-wrong.
	cliLoggingHostNegationRE = regexp.MustCompile(`^no logging host\b.*$`)
	// cliLoggingHostRemoveRE mirrors the removal SUBCOMMAND (NOT a
	// negation) -- `logging host remove <index>`, addressed by the table's
	// own 1-based Index column from `show logging hosts`.
	cliLoggingHostRemoveRE = regexp.MustCompile(`^logging host remove (\d+)$`)
)

// Mode names for CliFace.modes (dossier §3.3).
const (
	cliModeVlanDB    = "vlan-db"
	cliModeConfig    = "config"
	cliModeInterface = "interface"
)

// cliSwitchportModes maps the CLI's mode words to the switch's own numbers.
var cliSwitchportModes = map[string]int{
	"access":  snmp.SwitchportModeAccess,
	"trunk":   snmp.SwitchportModeTrunk,
	"general": snmp.SwitchportModeGeneral,
}

// Rejection/accept literal text (dossier §3.5). The exact wording is NOT
// ground truth (no capture of a rejected FASTPATH config command exists);
// what IS proven, and what the library relies on, is only that a rejected
// command answers with SOMETHING and an accepted one answers with
// NOTHING.
const (
	cliInvalid  = "% Invalid input detected at '^' marker."
	cliAccepted = ""
)

// cliNoForcedRate is the MEASURED refusal, and the reason this mock is not
// merely permissive: a live gsm7252ps port answered "speed 1000
// full-duplex" with cliInvalid and left Physical Mode UNCHANGED.
// 1000BASE-T requires auto-negotiation, so the firmware keeps 1000 out of
// the forced grammar while offering it in "speed auto [10] [100] [1000]
// [10G]". Which other rates a port will force is a property of its PHY, not of
// the firmware, so this mock takes them all, but for those of offersRate.
const cliNoForcedRate = "1000"

// cliHTTPSMustBeOff is what a switch answers to a certificate copy while HTTPS is
// on, as quoted in Python's cli_write.py. ASSUMED: that it comes before the
// copy's questions.
const cliHTTPSMustBeOff = "HTTP Secure-server must be disabled prior to upgrade"

func cliNoSuchVlan(vlan int) string {
	return fmt.Sprintf("ERROR: VLAN %d does not exist", vlan)
}

// CliFace is a FASTPATH command line working directly on a State, with no
// socket. It implements fastpath.Session. Construct it with NewCliFace, or get
// one from VirtualSwitch.CliSession.
//
// A configuration command that is accepted returns empty output and one that is
// refused returns text. The rule was measured on an M4300-24X; the wording of
// the refusals is not a transcript. `vlan participation`, `vlan tagging` and
// `vlan pvid` are accepted and ignored unless the port is in general mode. On
// the hardware this was seen in access mode; for trunk mode it is assumed.
//
// A CliFace keeps the command mode of one session, so do not share one between
// goroutines. Several may work on the same State.
type CliFace struct {
	state *State
	spec  *fastpath.CliModelSpec

	// modes is the command-mode stack, innermost last: nil/empty is EXEC
	// mode, [vlan-db] is the VLAN database, [config, interface] is
	// interface config mode. "exit" pops one level and "end" returns to
	// EXEC, like a real shell.
	modes []string
	// ifacePort is the port `interface <iface>` selected, while in
	// interface mode; nil when not in interface mode.
	ifacePort *int

	// boot is the one that the session belongs to, and service the one that it ends with.
	// Without them neither a restart nor turning off a service ends it.
	boot    *boot
	service string

	// over is the interface that it serves, if it has a client of its own, and hangUp closes
	// the connection. They are for State.Fault.
	over   model.Backend
	hangUp func()
}

// errSessionEnded is what a command gets if the switch had ended the session before.
var errSessionEnded = errors.New("virtual: the switch has ended this session")

// lock takes the State lock for a command of this session, unless the switch has ended it.
func (f *CliFace) lock() error {
	f.state.LockState()
	if f.boot != nil && f.boot != f.state.currentBoot() || f.service != "" && f.state.turnedOff(f.service) {
		f.state.UnlockState()
		return errSessionEnded
	}
	return nil
}

func (f *CliFace) ended() bool {
	if f.lock() != nil {
		return true
	}
	f.state.UnlockState()
	return false
}

// NewCliFace returns a session in EXEC mode over state. spec gives the model's
// show commands; see fastpath.CLISpec.
func NewCliFace(state *State, spec *fastpath.CliModelSpec) *CliFace {
	return &CliFace{state: state, spec: spec}
}

var _ fastpath.Session = (*CliFace)(nil)

// mode returns the innermost mode, or "exec" when modes is empty.
func (f *CliFace) mode() string {
	if len(f.modes) == 0 {
		return "exec"
	}
	return f.modes[len(f.modes)-1]
}

// deploy lazily creates + returns this switch's cert-deploy record.
func (f *CliFace) deploy() *ScpCertDeploySim {
	if f.state.ScpCertDeploy == nil {
		f.state.ScpCertDeploy = &ScpCertDeploySim{}
	}
	return f.state.ScpCertDeploy
}

// portForIface resolves a device interface-name string (e.g. "1/0/7",
// "1/g7", "1/xg49") to a physical port number by exact match against this
// switch's OWN seeded PortSim.Name values -- the renderer's own naming,
// not a model-keyed regex dialect, mirroring cli_fastpath.port_for_iface
// (dossier §3.2's comment on _SHOW_IFACE_RE) via the simplest mechanism
// that is ALSO exactly what the show-table renderers below emit as the
// Intf column, so a value round-trips through render then re-parse with
// zero drift.
func (f *CliFace) portForIface(iface string) (int, bool) {
	for port, sim := range f.state.Ports {
		if sim.Name == iface {
			return port, true
		}
	}
	return 0, false
}

// general reports whether port HONOURS the per-port VLAN commands
// (`vlan participation`/`vlan tagging`/`vlan pvid`) -- true only in "general"
// switchport mode. In "access" mode they are accepted but INERT, the live
// finding this whole file exists to reproduce faithfully (dossier §3.1/§3.6).
// That they are inert in "trunk" mode too is an assumption: there membership
// follows the native and allowed VLANs (see State.applySwitchport).
func (f *CliFace) general(port int) bool {
	return f.state.switchportMode(port) == snmp.SwitchportModeGeneral
}

// hasSwitchportModes reports whether this model's firmware has a
// `switchport mode` command at all. Probed live 2026-07-30: the
// gsm7252ps (XE image) answers "% Unrecognized command" to `switchport
// mode ?`, while the M4300 12.0.x images and the S3300 Smart image all
// offer access|general|trunk. Keyed on the MODEL rather than read out of
// CliModelSpec on purpose: this mock has to be an independent statement
// of what the device does, so a wrong spec is caught here instead of
// being mirrored (mirrors Python _has_switchport_modes, dossier §3.6).
func (f *CliFace) hasSwitchportModes() bool {
	return f.state.ModelKey != "gsm7252ps"
}

// usesIPManagementDialect reports whether this model's mgmt-IP write is
// the global-config `ip management address` + `ip default-gateway` pair
// (M4300 12.0.x, which reject `network parms` outright) rather than the
// older images' privileged-EXEC `network parms` (mirrors Python
// _uses_ip_management_dialect, dossier §3.6).
func (f *CliFace) usesIPManagementDialect() bool {
	return strings.HasPrefix(f.state.ModelKey, "m4300")
}

// offersRate reports whether a port can be forced to rate. Real ports offered 10, 100
// and 10G (gsm7252ps 1/0/8) and 100 and 10G (m4300-24x 1/0/15). ASSUMED: those of an
// M4300-16X also have the 2.5G and 5G of the M4300's manual.
func (f *CliFace) offersRate(rate string) bool {
	return rate != "2.5G" && rate != "5G" || f.state.ModelKey == "m4300-16x"
}

// poeCapable reports whether this SKU has PSE hardware at all -- the
// M4300-24X has none, and its firmware consequently has no `poe` command
// whatsoever (mirrors Python _poe_capable, dossier §3.6).
func (f *CliFace) poeCapable() bool {
	return f.state.mustModel().PoEPortCount > 0
}

// applyPoeAdmin switches a PSE port's admin state via the SAME
// State.ApplyPoeAdmin helper the SNMP SET path (State.ApplyWrite's
// pethPsePortAdminEnable branch) now also routes through -- see that
// method's own doc comment for the full pin citation (state.py:1135-1157)
// and the CliStatusLagReads side effect it applies identically regardless
// of backend. Kept as a thin same-file wrapper (not inlined at the call
// site) purely so `f.applyPoeAdmin(port, ...)` reads the same as it always
// has at this file's one call site.
func (f *CliFace) applyPoeAdmin(port int, on bool) {
	f.state.ApplyPoeAdmin(port, on)
}

// applyPoeReset re-arms PSE detection on port (the CLI's `poe reset`): the
// port is powered down and detection starts again, ending up DELIVERING
// only if a powered device is actually drawing power (PowerMw != 0), else
// back to SEARCHING (2) -- a reset does not conjure a PD onto an empty
// port. Unknown port: deliberate no-op.
func (f *CliFace) applyPoeReset(port int) {
	psim, exists := f.state.Poe[port]
	if !exists {
		return
	}
	psim.Admin = true
	if psim.PowerMw != 0 {
		psim.Detect = 3 // delivering
	} else {
		psim.Detect = 2 // searching
	}
}

// --- vlan database mode (dossier §3.8) --------------------------------

// vlanDBCommand handles one command inside `vlan database`, returning
// ok=false when c is not one of this mode's commands (mirrors Python
// _vlan_db_command).
func (f *CliFace) vlanDBCommand(c string) (string, bool) {
	if m := cliVlanCreateRE.FindStringSubmatch(c); m != nil {
		vid, _ := strconv.Atoi(m[1])
		// Selecting an existing VLAN is accepted too (idempotent),
		// matching a real switch: "vlan 5" on an existing VLAN 5 is not
		// an error.
		if _, exists := f.state.Vlans[vid]; !exists {
			f.state.createVlan(vid, "")
		}
		return cliAccepted, true
	}
	if m := cliVlanNameRE.FindStringSubmatch(c); m != nil {
		vid, _ := strconv.Atoi(m[1])
		name := m[2]
		vl, exists := f.state.Vlans[vid]
		if !exists {
			return cliNoSuchVlan(vid), true
		}
		vl.Name = name
		return cliAccepted, true
	}
	if m := cliVlanDeleteRE.FindStringSubmatch(c); m != nil {
		vid, _ := strconv.Atoi(m[1])
		if vid == 1 {
			return "ERROR: The default VLAN cannot be deleted", true
		}
		if _, exists := f.state.Vlans[vid]; !exists {
			return cliNoSuchVlan(vid), true
		}
		f.state.deleteVlan(vid)
		return cliAccepted, true
	}
	return "", false
}

// --- interface mode (dossier §3.7) --------------------------------------

// interfaceCommand handles one command inside `interface <iface>`,
// returning ok=false when c is not one of this mode's commands (mirrors
// Python _interface_command).
func (f *CliFace) interfaceCommand(c string, port int) (string, bool) {
	if m := cliSwitchportModeRE.FindStringSubmatch(c); m != nil {
		if !f.hasSwitchportModes() {
			return cliInvalid, true // this image has no switchport-mode concept
		}
		f.state.setSwitchportMode(port, cliSwitchportModes[m[1]])
		return cliAccepted, true
	}
	if cliPoeResetRE.MatchString(c) {
		if !f.poeCapable() {
			return cliInvalid, true
		}
		f.applyPoeReset(port)
		return cliAccepted, true
	}
	if strings.HasPrefix(c, "poe ") || c == "no poe high-power" {
		return f.poeConfigCommand(c, port), true
	}
	if m := cliPoeRE.FindStringSubmatch(c); m != nil {
		if !f.poeCapable() {
			return cliInvalid, true
		}
		f.applyPoeAdmin(port, m[1] == "") // "no poe" -> off
		return cliAccepted, true
	}
	if m := cliShutdownRE.FindStringSubmatch(c); m != nil {
		// "no shutdown" enables, "shutdown" disables. Go's FindStringSubmatch
		// yields "" for the absent optional "(no )?" group (no nil/None
		// distinction like Python's re.group(1)), so the faithful port of the
		// pin's `enabled = m.group(1) is not None` (cli.py:251) is `m[1] != ""`
		// -- "no shutdown" captures "no " (enable), bare "shutdown" captures ""
		// (disable). Using `== ""` inverts admin state.
		enabled := m[1] != ""
		sim, exists := f.state.Ports[port]
		if !exists {
			return cliInvalid, true
		}
		sim.setAdmin(enabled)
		return cliAccepted, true
	}
	if m := cliParticipationRE.FindStringSubmatch(c); m != nil {
		include := m[1] == "include"
		vid, _ := strconv.Atoi(m[2])
		if _, exists := f.state.Vlans[vid]; !exists {
			return cliNoSuchVlan(vid), true
		}
		// ACCEPTED-BUT-INERT in access mode -- the live-proven behaviour.
		if !f.general(port) {
			return cliAccepted, true
		}
		// A newly included port is UNTAGGED until "vlan tagging" says
		// otherwise (that is why the writer always sends one of the two).
		mode := model.VlanExcluded
		if include {
			mode = model.VlanUntagged
		}
		f.state.setPortVlan(vid, port, mode)
		return cliAccepted, true
	}
	if m := cliTaggingRE.FindStringSubmatch(c); m != nil {
		tagged := m[1] == ""
		vid, _ := strconv.Atoi(m[2])
		vsim, exists := f.state.Vlans[vid]
		if !exists {
			return cliNoSuchVlan(vid), true
		}
		if !f.general(port) {
			return cliAccepted, true // accepted-but-inert, as above
		}
		if !vsim.Member[port] {
			return cliAccepted, true // nothing to tag; the switch may remember it, not modelled
		}
		mode := model.VlanUntagged
		if tagged {
			mode = model.VlanTagged
		}
		f.state.setPortVlan(vid, port, mode)
		return cliAccepted, true
	}
	if m := cliPvidRE.FindStringSubmatch(c); m != nil {
		vid, _ := strconv.Atoi(m[1])
		if _, exists := f.state.Vlans[vid]; !exists {
			return cliNoSuchVlan(vid), true
		}
		if !f.general(port) {
			return cliAccepted, true // accepted-but-inert, as above
		}
		f.state.Pvids[port] = vid
		return cliAccepted, true
	}
	if m := cliFlowControlRE.FindStringSubmatch(c); m != nil {
		// Configured state only: the link is not renegotiated, exactly as
		// observed on the live DOWN port whose Flow Mode still moved.
		f.state.Ports[port].FlowControl = m[1] == "" // "no flowcontrol" -> off
		return cliAccepted, true
	}
	if cliSpeedAutoRE.MatchString(c) {
		f.state.Ports[port].PhysicalMode = "Auto"
		return cliAccepted, true
	}
	if m := cliSpeedForcedRE.FindStringSubmatch(c); m != nil {
		rate, duplex := m[1], m[2]
		if rate == cliNoForcedRate || !f.offersRate(rate) {
			return cliInvalid, true // measured: the switch has no forced 1000
		}
		// Physical Mode ONLY. The negotiated rate (Speed, rendered in the
		// Physical Status column) is untouched, because forcing the
		// configuration of a DOWN port negotiates nothing -- exactly what
		// the live port did.
		f.state.Ports[port].PhysicalMode = rate + " " + strings.ToUpper(duplex[:1]) + duplex[1:]
		return cliAccepted, true
	}
	if m := cliDescriptionRE.FindStringSubmatch(c); m != nil {
		if m[1] != "" {
			text := m[1]
			f.state.Ports[port].Description = &text
		} else {
			f.state.Ports[port].Description = nil
		}
		return cliAccepted, true
	}
	if cliNoDescriptionRE.MatchString(c) {
		f.state.Ports[port].Description = nil
		return cliAccepted, true
	}
	return "", false
}

// --- mode entry/exit + every configuration command (dossier §3.4) --------

// configCommand handles mode entry/exit and every configuration command,
// returning ok=false when c is not a config command at all (meaning: try
// the show dispatch instead), mirroring Python _config_command.
func (f *CliFace) configCommand(c string) (string, bool) {
	if c == "exit" {
		if len(f.modes) > 0 {
			f.modes = f.modes[:len(f.modes)-1]
			if f.mode() != cliModeInterface {
				f.ifacePort = nil
			}
		}
		return cliAccepted, true
	}
	if c == "end" {
		f.modes = nil
		f.ifacePort = nil
		return cliAccepted, true
	}
	if cliVlanDatabaseRE.MatchString(c) {
		// Reachable from EXEC and from global config mode on real
		// FASTPATH.
		if f.mode() == "exec" || f.mode() == cliModeConfig {
			f.modes = append(f.modes, cliModeVlanDB)
			return cliAccepted, true
		}
		return cliInvalid, true
	}
	if cliConfigureRE.MatchString(c) {
		if f.mode() == "exec" {
			f.modes = append(f.modes, cliModeConfig)
			return cliAccepted, true
		}
		return cliInvalid, true
	}
	if m := cliNetworkParmsRE.FindStringSubmatch(c); m != nil {
		// Privileged EXEC only, and only on the images that HAVE it: the
		// M4300 12.0.x rejects "network parms" in every mode (probed
		// live).
		if f.mode() != "exec" || f.usesIPManagementDialect() {
			return cliInvalid, true
		}
		f.state.Mgmt.Address = m[1]
		f.state.Mgmt.Netmask = m[2]
		if m[3] != "" {
			f.state.Mgmt.Gateway = m[3]
		}
		f.state.Mgmt.Mode = "static"
		return cliAccepted, true
	}
	if m := cliNetworkIPv6RE.FindStringSubmatch(c); m != nil {
		return f.networkIPv6(m[1] != "", m[2], m[3]), true
	}
	if f.mode() == cliModeVlanDB {
		return f.vlanDBCommand(c)
	}
	if f.mode() == cliModeConfig {
		if m := cliHostnameRE.FindStringSubmatch(c); m != nil {
			// strip('"') after strip(): a wrapping quote from a real
			// running-config's own `hostname "x"` form must not become part
			// of the stored name, mirroring the pin's
			// m.group(1).strip().strip('"') exactly (cli.py:432, pin
			// b26eb1f) [cliface-quote-strip]. Inert today: no writer this
			// codebase builds sends a quoted hostname.
			f.state.Hostname = strings.Trim(strings.TrimSpace(m[1]), `"`)
			return cliAccepted, true
		}
		if m := cliLoggingSyslogRE.FindStringSubmatch(c); m != nil {
			// AdminMode is the device's own enum, 1=enabled / 2=not.
			if m[1] == "" {
				f.state.Syslog.AdminMode = 1
			} else {
				f.state.Syslog.AdminMode = 2
			}
			return cliAccepted, true
		}
		if m := cliLoggingHostAddRE.FindStringSubmatch(c); m != nil {
			address, word := m[1], m[4]
			severity, err := model.SyslogSeverity(word)
			if err != nil {
				return cliInvalid, true // a word this firmware would not accept
			}
			port, convErr := strconv.Atoi(m[3])
			if convErr != nil {
				return cliInvalid, true
			}
			// A real switch appends a SECOND row for an address it already
			// has rather than replacing the first -- which is exactly why
			// fastpath.Writer.AddSyslogCollector refuses a duplicate before
			// sending anything. The mock reproduces the append so that
			// refusal has something real to prevent.
			//
			// A NEW index, never a renumbering: real FASTPATH hands out the
			// next free slot and leaves existing rows where they are,
			// which is how the table becomes sparse after a removal.
			next := 0
			for _, col := range f.state.Syslog.Collectors {
				if col.Index > next {
					next = col.Index
				}
			}
			next++
			f.state.Syslog.Collectors = append(f.state.Syslog.Collectors, SyslogCollectorSim{
				Host:     address,
				Port:     port,
				Severity: severity,
				Status:   1,
				Index:    next,
			})
			return cliAccepted, true
		}
		if cliLoggingHostNegationRE.MatchString(c) {
			return cliInvalid, true // removal is a subcommand, not a negation
		}
		if m := cliLoggingHostRemoveRE.FindStringSubmatch(c); m != nil {
			index, convErr := strconv.Atoi(m[1])
			if convErr != nil {
				return cliInvalid, true
			}
			pos := -1
			for i, col := range f.state.Syslog.Collectors {
				if col.Index == index {
					pos = i
					break
				}
			}
			if pos < 0 {
				// The device's own words, measured on 10.1.5.13.
				return fmt.Sprintf("Error! Logging Host with index of %d is non-existent.", index), true
			}
			// Survivors KEEP their index -- that is what makes the table
			// sparse, and what a position-based remover gets wrong.
			f.state.Syslog.Collectors = append(f.state.Syslog.Collectors[:pos], f.state.Syslog.Collectors[pos+1:]...)
			return cliAccepted, true
		}
		if m := cliInterfaceRE.FindStringSubmatch(c); m != nil {
			port, ok := f.portForIface(m[1])
			if !ok {
				return cliInvalid, true // no such interface on this switch
			}
			f.ifacePort = &port
			f.modes = append(f.modes, cliModeInterface)
			return cliAccepted, true
		}
		if m := cliIPMgmtAddrRE.FindStringSubmatch(c); m != nil {
			if !f.usesIPManagementDialect() {
				return cliInvalid, true // older images have no "ip management"
			}
			f.state.Mgmt.Address = m[1]
			f.state.Mgmt.Netmask = m[2]
			f.state.Mgmt.Mode = "static"
			return cliAccepted, true
		}
		if m := cliIPGatewayRE.FindStringSubmatch(c); m != nil {
			if !f.usesIPManagementDialect() {
				return cliInvalid, true
			}
			f.state.Mgmt.Gateway = m[1]
			return cliAccepted, true
		}
		return "", false
	}
	if f.mode() == cliModeInterface && f.ifacePort != nil {
		return f.interfaceCommand(c, *f.ifacePort)
	}
	return "", false
}

// --- dispatch (dossier §3.5/§3.7) ---------------------------------------

func (f *CliFace) httpsOn() bool { return f.serviceOn("https") }
func (f *CliFace) sshOn() bool   { return f.serviceOn("ssh") }

func (f *CliFace) serviceOn(name string) bool {
	f.state.LockState()
	defer f.state.UnlockState()
	return f.state.Services[name].Enabled
}

// cliServiceRE matches the commands that turn a service on or off.
//
// FROM THE MANUALS (NETGEAR 202-11054-02 for the GSM7252PS, 202-11997-09 for the
// M4300s), never recorded on a switch. ASSUMED: that an accepted one prints nothing
// and asks nothing, that they fail in configuration mode, and that open SSH sessions
// go on. The manuals say that turning telnet off ends all telnet sessions.
var cliServiceRE = regexp.MustCompile(`^(no )?ip (http server|http secure-server|telnet server enable|ssh server enable)$`)

var cliServiceNames = map[string]string{
	"http server": "http", "http secure-server": "https", "telnet server enable": "telnet", "ssh server enable": "ssh",
}

// serviceCommand handles those commands. No manual covers the S3300's firmware, so
// there it knows only the HTTPS pair, which the certificate deployment assumes.
func (f *CliFace) serviceCommand(c string) (string, bool) {
	m := cliServiceRE.FindStringSubmatch(c)
	if m == nil {
		return "", false
	}
	on, name := m[1] == "", cliServiceNames[m[2]]
	if f.state.ModelKey == "gsm7228ps" && name != "https" {
		return "", false
	}
	if f.mode() != "exec" {
		return cliInvalid, true
	}
	service := f.state.Services[name]
	service.Enabled = on
	f.state.Services[name] = service
	if name == "https" {
		d := f.deploy()
		d.HTTPSEnabled = d.HTTPSEnabled || on
		d.HTTPSDisabled = d.HTTPSDisabled || !on
		d.Commands = append(d.Commands, c)
	}
	return cliAccepted, true
}

// cliHostKeyRE matches the commands that generate or delete an SSH host key.
//
// FROM THE MANUALS, as for cliServiceRE, which also put them in configuration mode. That a
// key can be generated only with SSH off is from the user manual of the M4300. ASSUMED:
// what the switch answers if it is on, that deleting then is refused too, that generating
// replaces a key without a question, that an accepted command prints nothing, and that
// deleting a key that is not there is accepted.
//
// The fake's SSH server does not use these keys; see WithSSHHostKey. It goes back to that
// one if a key that was copied is replaced or deleted.
var cliHostKeyRE = regexp.MustCompile(`^(no )?crypto key generate (rsa|dsa)$`)

func (f *CliFace) hostKeyCommand(c string) (string, bool) {
	m := cliHostKeyRE.FindStringSubmatch(c)
	if m == nil || f.state.ModelKey == "gsm7228ps" {
		return "", false
	}
	if f.mode() != cliModeConfig {
		return cliInvalid, true
	}
	ssh := f.state.Services["ssh"]
	if ssh.Enabled {
		return cliSSHMustBeOff, true
	}
	word := strings.ToUpper(m[2])
	if word == "RSA" {
		f.state.sshHostKey = nil
	}
	if m[1] == "" {
		if ssh.Present == "" {
			ssh.Present = "None"
		}
		ssh.Generating = word
	} else {
		switch ssh.Present {
		case "Both":
			ssh.Present = map[string]string{"RSA": "DSA", "DSA": "RSA"}[word]
		case word:
			ssh.Present = "None"
		}
	}
	f.state.Services["ssh"] = ssh
	return cliAccepted, true
}

// certificateCommand handles the commands that generate or delete the HTTPS certificate.
//
// FROM THE MANUALS (NETGEAR 202-11054-02 for the GSM7252PS, 202-11814-02 for the M4300s),
// which also put them in configuration mode. ASSUMED: that they work with HTTPS on too, that
// generating replaces a certificate without a question, that an accepted command prints
// nothing, and that deleting a certificate that is not there is accepted.
//
// The HTTPS server presents the new certificate at once, and none after a deletion.
func (f *CliFace) certificateCommand(c string) (string, bool) {
	generate := c == "crypto certificate generate"
	if !generate && c != "no crypto certificate generate" || f.state.ModelKey == "gsm7228ps" {
		return "", false
	}
	if f.mode() != cliModeConfig {
		return cliInvalid, true
	}
	https := f.state.Services["https"]
	if generate {
		if https.Present == "" {
			https.Present = noCertificate
			if f.state.webCertificate != nil {
				https.Present = hasCertificate
			}
		}
		https.Generating = hasCertificate
	} else {
		https.Present, https.Generating, f.state.webCertificate = noCertificate, "", nil
	}
	f.state.Services["https"] = https
	return cliAccepted, true
}

// run is the actual per-command dispatcher Run/RunSCPCopy/RunWriteMemory
// delegate to, mirroring Python VirtualCliFace.run.
func (f *CliFace) run(command string) string {
	c := strings.TrimSpace(command)
	if c == "" || cliSetupRE.MatchString(c) { // Enter alone only gets a new prompt
		return ""
	}
	if out, handled := f.serviceCommand(c); handled {
		return out
	}
	if out, handled := f.hostKeyCommand(c); handled {
		return out
	}
	if out, handled := f.certificateCommand(c); handled {
		return out
	}
	if out, handled := f.communityCommand(c); handled {
		return out
	}
	// Configuration commands (and mode changes) first: a config command is
	// never also a "show" command, and a mis-moded one must be REJECTED
	// rather than silently applied -- that is what proves the writer
	// really entered "vlan database"/"configure" before issuing it.
	if out, handled := f.configCommand(c); handled {
		return out
	}
	// "show" commands answer in any mode, exactly as on real hardware.
	switch c {
	case f.spec.VersionCmd:
		return f.renderVersion()
	case f.spec.PortStatusCmd:
		return f.renderPorts()
	}
	if m := cliPortDescriptionShowRE.FindStringSubmatch(c); m != nil {
		return f.renderPortDescription(m[1])
	}
	switch c {
	case f.spec.VlanBriefCmd:
		return f.renderVlanBrief()
	case f.spec.PvidCmd:
		return f.renderPvids()
	case f.spec.MacTableCmd:
		return f.renderMacTable()
	case f.spec.LldpCmd:
		return f.renderLLDP()
	case f.spec.PoeCmd:
		return f.renderPoE()
	case f.spec.PoeBudgetCmd:
		return f.renderPoEBudget()
	case f.spec.PoeConfigCmd:
		return f.renderPoEConfig()
	case f.spec.SNMPCommunityCmd:
		return f.renderCommunities()
	case f.spec.EnvironmentCmd:
		return f.renderEnvironment()
	case f.spec.NetworkCmd:
		return f.renderNetwork()
	case f.spec.HostsCmd:
		return f.renderHosts()
	case f.spec.LoggingHostsCmd:
		return f.renderLoggingHosts()
	case f.spec.LoggingCmd:
		return f.renderLogging()
	case "show logging buffered":
		return f.state.renderLogBuffer()
	case f.spec.UsersCmd:
		return f.renderUsers()
	case f.spec.HTTPServiceCmd:
		return f.renderHTTPService()
	case f.spec.TelnetServiceCmd:
		return f.renderTelnetService()
	case f.spec.SSHServiceCmd:
		return f.renderSSHService()
	}
	if m := cliShowVlanIDRE.FindStringSubmatch(c); m != nil {
		vid, _ := strconv.Atoi(m[1])
		return f.renderVlanDetail(vid)
	}
	if m := cliShowIfaceRE.FindStringSubmatch(c); m != nil {
		port, ok := f.portForIface(m[1])
		if !ok {
			return cliInvalid
		}
		return f.renderInterfaceCounters(port)
	}
	return "Command not found / Incomplete command. Use ? to list commands."
}

// --- fastpath.Session --------------------------------------------------

// Run executes one command and returns its output. A command the switch would
// reject returns text and a nil error. The error is non-nil only when ctx is
// already done; ctx is not consulted after the command starts. As with a real
// session, a byte that is not ASCII is read as Latin-1.
//
// Run holds the State lock while it works, so the caller must not hold it.
func (f *CliFace) Run(ctx context.Context, command string) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	out, err := f.answer(command)
	return latin1(out), err
}

// answer is what the switch sends, byte by byte.
func (f *CliFace) answer(command string) (string, error) {
	if err := f.lock(); err != nil {
		return "", err
	}
	defer f.state.UnlockState()
	return f.run(command), nil
}

// latin1 reads bytes as the library's client does (fastpath.ShellDriver).
func latin1(bytes string) string {
	out := make([]rune, len(bytes))
	for i := range len(bytes) {
		out[i] = rune(bytes[i])
	}
	return string(out)
}

// The words of the fake about a copied SSH host key. The success and the refusal of a bad
// file are what a user reported of an M4100. ASSUMED: all else.
const (
	cliKeyCopied    = "Host key file transfer operation completed successfully."
	cliKeyNotValid  = "Key file not valid!"
	cliNoFile       = "Error during file transfer: file not found"
	cliSSHMustBeOff = "SSH must be disabled first."
)

const hostKeyDest = "nvram:sshkey-rsa2"

// copyHostKey is RunSCPCopy for an SSH host key. ASSUMED: that a key which is not PEM of
// the kind PKCS#1 without a passphrase is refused, and that one is replaced without a
// question. The caller holds the State lock.
func (f *CliFace) copyHostKey(source string) (string, error) {
	ssh := f.state.Services["ssh"]
	if ssh.Enabled {
		return "", fmt.Errorf("%w: %s", fastpath.ErrCliCommandRejected, cliSSHMustBeOff)
	}
	file, ok := f.state.ScpFiles[source]
	if !ok {
		return "", fmt.Errorf("%w: %s", fastpath.ErrCliCommandRejected, cliNoFile)
	}
	block, _ := pem.Decode([]byte(file))
	if block == nil || block.Type != "RSA PRIVATE KEY" || len(block.Headers) > 0 {
		return "", fmt.Errorf("%w: %s", fastpath.ErrCliCommandRejected, cliKeyNotValid)
	}
	key, err := x509.ParsePKCS1PrivateKey(block.Bytes)
	if err != nil {
		return "", fmt.Errorf("%w: %s", fastpath.ErrCliCommandRejected, cliKeyNotValid)
	}
	f.state.sshHostKey = key
	switch ssh.Present {
	case "DSA":
		ssh.Present = "Both"
	case "None":
		ssh.Present = "RSA"
	}
	f.state.Services["ssh"] = ssh
	return cliKeyCopied, nil
}

// RunSCPCopy records a `copy <source> <dest>` command in State.ScpCertDeploy
// and reports success. The HTTPS server then presents the file, see State.ScpFiles.
// The password is ignored.
// An SSH host key, for nvram:sshkey-rsa2, is not recorded: it has to be in State.ScpFiles,
// SSH has to be off, and the SSH server presents it once SSH is on again.
// While the switch's HTTPS service is on, or if the command is malformed, it
// returns an error wrapping [fastpath.ErrCliCommandRejected]. It takes the
// State lock.
func (f *CliFace) RunSCPCopy(ctx context.Context, command, _ string) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	if err := f.lock(); err != nil {
		return "", err
	}
	defer f.state.UnlockState()
	trimmed := strings.TrimSpace(command)
	m := cliCopyRE.FindStringSubmatch(trimmed)
	if m == nil {
		return "", fmt.Errorf("%w: %% Invalid input: expected 'copy <src> <dest>'", fastpath.ErrCliCommandRejected)
	}
	source, dest := m[1], m[2]
	if dest == hostKeyDest && f.state.ModelKey != "gsm7228ps" {
		return f.copyHostKey(source)
	}
	if f.state.Services["https"].Enabled {
		return "", fmt.Errorf("%w: %s", fastpath.ErrCliCommandRejected, cliHTTPSMustBeOff)
	}
	d := f.deploy()
	d.Commands = append(d.Commands, trimmed)
	d.Copies = append(d.Copies, ScpCopy{Source: source, Dest: dest})
	if dest == "nvram:sslpem-server" {
		if file, ok := f.state.ScpFiles[source]; ok {
			f.state.installCertificate(file, file)
		} else if made, err := selfSigned("copied by SCP"); err == nil {
			f.state.presentCertificate(made)
		}
	}
	return fmt.Sprintf("Data transfer complete. bytes transferred to %s", dest), nil
}

func (f *CliFace) saveQuestion() string {
	f.state.LockState()
	defer f.state.UnlockState()
	return f.state.SaveConfig.Question
}

// RunWriteMemory executes a command that asks for confirmation. "write memory"
// saves the configuration at once, see State.Unsaved, and sets Saved in
// State.ScpCertDeploy; State.SaveConfig can make it fail. It refuses "reload", which
// is for RunReload. The last argument, which says how the confirmation is sent, has no
// effect. It takes the State lock.
func (f *CliFace) RunWriteMemory(ctx context.Context, command string, _ bool) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	if err := f.lock(); err != nil {
		return "", err
	}
	defer f.state.UnlockState()
	c := strings.TrimSpace(command)
	if c == "reload" {
		return "", fmt.Errorf("%w: reload is for RunReload", fastpath.ErrCliCommandRejected)
	}
	d := f.deploy()
	d.Commands = append(d.Commands, c)
	answer, worked := f.state.savedByCLI()
	if !worked {
		return "", fmt.Errorf("%w: %s", fastpath.ErrCliCommandRejected, answer)
	}
	d.Saved = true
	return answer, nil
}

// RunReload holds the dialogue that the SSH and telnet faces hold, see ReloadSim,
// with the library's own client. In the faces the session ends with a reboot; this
// one carries on, so that a test need not make another. It takes the State lock.
func (f *CliFace) RunReload(ctx context.Context, command string) error {
	client, server := net.Pipe()
	done := make(chan struct{})
	go func() {
		defer close(done)
		defer func() { _ = server.Close() }()
		cliListenerLoop(ctx, server, bufio.NewReader(server), f, "in-process")
	}()
	// A net.Pipe holds nothing, and the face may still be printing when the
	// client answers. A terminal line lets both happen at once.
	typed := make(chan string, 8)
	go func() {
		for text := range typed {
			_, _ = io.WriteString(client, text) // fails once the face has hung up
		}
	}()
	driver := fastpath.NewShellDriver(pipeTransport{client, typed}, fastpath.ShellDriverConfig{})
	defer func() {
		close(typed)
		_ = driver.Close()
		<-done
	}()
	if err := driver.Setup(ctx); err != nil {
		return err
	}
	return driver.RunReload(ctx, command)
}

// pipeTransport gives up on a silent face after a second.
type pipeTransport struct {
	net.Conn
	typed chan<- string
}

func (t pipeTransport) Write(p []byte) (int, error) {
	t.typed <- string(p)
	return len(p), nil
}

func (t pipeTransport) Read(p []byte) (int, error) {
	_ = t.SetReadDeadline(time.Now().Add(time.Second))
	return t.Conn.Read(p)
}

// Close does nothing and returns nil.
func (f *CliFace) Close() error {
	return nil
}

// --- prompt-rendering accessors (Task 12, dossier §7.7) -------------------
//
// Mode/InterfaceName are pure getters over state this file already
// maintains for dispatch -- added so the real-socket listeners
// (virtual/sshface.go, virtual/telnetface.go) can render a mode-appropriate
// FASTPATH prompt after each command without duplicating any accept/reject
// or mode-transition logic: those listeners drive commands purely through
// Run (this file's own dispatch decides every mode change), then ask this
// face what mode it ended up in. No behavior lives here beyond exposing the
// existing modes/ifacePort fields.

// Mode returns the current command mode: "exec", "vlan-db", "config" or
// "interface".
func (f *CliFace) Mode() string {
	return f.mode()
}

// InterfaceName returns the name, such as "1/0/7", of the port selected with
// `interface`. It returns "" and false outside interface mode. It takes the
// State lock.
func (f *CliFace) InterfaceName() (string, bool) {
	if f.ifacePort == nil {
		return "", false
	}
	f.state.LockState()
	defer f.state.UnlockState()
	sim, ok := f.state.Ports[*f.ifacePort]
	if !ok {
		return "", false
	}
	return sim.Name, true
}
