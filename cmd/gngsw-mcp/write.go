// write.go: the write tools, registered ONLY when writesEnabled(env)
// (see server.go's BuildServer), mirroring server.py's
// `_register_write_tools` one-for-one. Every disruptive op still requires
// the caller to pass force=true -- the same rail the CLI and library
// enforce -- forwarded unchanged to the facade as netgearswitch.Write.Force.
//
// upload_certificate/upload_certificate_scp deliberately take NO `backend`
// field: mirroring server.py's own comment on both tools verbatim, offering
// a backend knob there would be a knob that does nothing (principle 1) --
// upload_certificate IS the web UI's HTTP mechanism and upload_certificate_scp
// IS the separate CLI/SCP mechanism; a caller picks between them by NAME,
// not by parameter.

package main

import (
	"context"
	"fmt"
	"math"
	"strconv"
	"strings"

	netgearswitch "github.com/mithro/go-netgear-switch-library"
	"github.com/mithro/go-netgear-switch-library/cmd/internal/fmtx"
	"github.com/mithro/go-netgear-switch-library/cmd/internal/safety"
	"github.com/mithro/go-netgear-switch-library/model"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// runWrite is the shared body every write tool (other than the two
// certificate-upload tools) delegates to: resolve the switch, parse
// `backend`, run action, shape the outcome via writeResult -- mirroring
// server.py's `sw = resolver(...); chosen = _as_backend(backend); return
// _write(name, lambda: sw.method(..., backend=chosen))` shape exactly.
func runWrite(ctx context.Context, env EnvFunc, sel selectorFields, backendName *string, opName string, action func(ctx context.Context, sw *netgearswitch.Switch, backend *model.Backend) error) (*mcp.CallToolResult, any, error) {
	return runWarnedWrite(ctx, env, sel, backendName, opName, noWarnings, action)
}

func noWarnings(*netgearswitch.Switch, *model.Backend, error) []string { return nil }

// runWarnedWrite is runWrite with the warnings of warn in the result, if there are any.
// warn gets the error of action.
func runWarnedWrite(ctx context.Context, env EnvFunc, sel selectorFields, backendName *string, opName string, warn func(sw *netgearswitch.Switch, backend *model.Backend, err error) []string, action func(ctx context.Context, sw *netgearswitch.Switch, backend *model.Backend) error) (*mcp.CallToolResult, any, error) {
	return runWriteFor(ctx, env, sel, backendName, opName, warn, action, func(warnings []string) any {
		return withWarnings(writeResult(opName, nil), warnings)
	})
}

// runWriteFor is runWarnedWrite for a tool with a result of its own, which done makes if
// action succeeds. It gets all the warnings: those of warn, then those about the console.
func runWriteFor(ctx context.Context, env EnvFunc, sel selectorFields, backendName *string, opName string, warn func(sw *netgearswitch.Switch, backend *model.Backend, err error) []string, action func(ctx context.Context, sw *netgearswitch.Switch, backend *model.Backend) error, done func(warnings []string) any) (*mcp.CallToolResult, any, error) {
	ctx, end, err := beginWrite(ctx, opName)
	if err != nil {
		return nil, nil, err
	}
	defer end()
	sw, err := resolveSwitch(env, sel)
	if err != nil {
		return nil, nil, err
	}
	defer closeSwitch(sw)

	backend, err := parseBackendName(backendName)
	if err != nil {
		return nil, nil, err
	}
	opErr := action(ctx, sw, backend)
	if opErr != nil && ctx.Err() != nil {
		opErr = safety.CancelledWrite(opErr)
	}
	warnings := append(warn(sw, backend, opErr), endConsole(sw, backend)...)
	if opErr != nil {
		return jsonResult(withWarnings(writeResult(opName, opErr), warnings))
	}
	return jsonResult(done(warnings))
}

func withWarnings(result map[string]any, warnings []string) map[string]any {
	if len(warnings) > 0 {
		result["warnings"] = warnings
	}
	return result
}

// endConsole logs out of the console, if that is backend, and returns what the user should
// know of it. Other sessions are left to closeSwitch, which only writes to the log.
func endConsole(sw *netgearswitch.Switch, backend *model.Backend) (warnings []string) {
	if backend == nil || *backend != netgearswitch.BackendConsole {
		return nil
	}
	if warning := sw.LogoutWarning(); warning != "" {
		warnings = append(warnings, warning)
	}
	if err := sw.Close(); err != nil {
		warnings = append(warnings, err.Error())
	}
	return warnings
}

// runCertificateUpload is runWrite's twin for upload_certificate/
// upload_certificate_scp, which never parse or forward a backend at all. The result
// also has the warnings of check, if any.
func runCertificateUpload(ctx context.Context, env EnvFunc, sel selectorFields, opName string, check func(sw *netgearswitch.Switch) ([]string, error), action func(ctx context.Context, sw *netgearswitch.Switch) error) (*mcp.CallToolResult, any, error) {
	ctx, end, err := beginWrite(ctx, opName)
	if err != nil {
		return nil, nil, err
	}
	defer end()
	sw, err := resolveSwitch(env, sel)
	if err != nil {
		return nil, nil, err
	}
	defer closeSwitch(sw)

	opErr := action(ctx, sw)
	if opErr != nil && ctx.Err() != nil {
		opErr = safety.CancelledWrite(opErr)
	}
	warnings, err := check(sw)
	if err != nil {
		warnings = nil
	}
	return jsonResult(withWarnings(writeResult(opName, opErr), warnings))
}

// registerWriteTools registers every write tool, in server.py's own
// registration order.
func registerWriteTools(s *mcp.Server, env EnvFunc) {
	registerSetPVID(s, env)
	registerSetPortDescription(s, env)
	registerSetPortSpeed(s, env)
	registerAddSyslogCollector(s, env)
	registerRemoveSyslogCollector(s, env)
	registerSetFlowControl(s, env)
	registerSetHostname(s, env)
	registerSetSyslogEnabled(s, env)
	registerSetPortEnabled(s, env)
	registerSetPoE(s, env)
	registerSetPoEConfig(s, env)
	registerSetVlanMembership(s, env)
	registerCreateVlan(s, env)
	registerDeleteVlan(s, env)
	registerCyclePoE(s, env)
	registerClearPoEFault(s, env)
	registerSetService(s, env)
	registerChangeSNMPCommunity(s, env)
	registerRemoveSNMPCommunity(s, env)
	registerIPv6WriteTools(s, env)
	registerHostKeyTools(s, env)
	registerCertificateTools(s, env)
	registerSaveConfig(s, env)
	registerSetMgmtIP(s, env)
	registerUploadCertificate(s, env)
	registerUploadCertificateSCP(s, env)
	registerUploadHostKeySCP(s, env)
}

// protectedDoc ends the description of a write that is refused on a protected
// port, and protectedOffDoc that of one which most backends refuse only when it
// turns the port, or its PoE, off.
const (
	protectedDoc    = " A protected port needs force=true; other ports do not."
	poeConfigDoc    = " A protected port needs force=true for every change."
	protectedOffDoc = " Turning off a protected port needs force=true, and over HTTP so does turning it on."
)

// trunkDoc is protectedDoc for the two writes that can put a port in general mode.
const trunkDoc = " A protected port needs force=true. So does a trunk port over ssh, telnet or the console on the M4300s and " +
	"S3300: there the write puts the port in switchport mode general, which can take it out of its other VLANs " +
	"and cut off the network behind it. On the S3300 that means every port that is tagged in a VLAN. " +
	"Not recognised, and so not refused: a trunk that carries only its native VLAN, and a member of a LAG. " +
	"Those, and access ports, can leave their old VLAN. " +
	"Do not use force=true on a trunk unless the user has agreed to that."

// --- set_pvid ---------------------------------------------------------

type setPVIDIn struct {
	Port  int  `json:"port" jsonschema:"port number"`
	Vlan  int  `json:"vlan" jsonschema:"VLAN id to set as this port's PVID"`
	Force bool `json:"force,omitempty" jsonschema:"override protected-port and other force-gates"`
	selectorFields
	backendField
}

func registerSetPVID(s *mcp.Server, env EnvFunc) {
	addTool(s, &mcp.Tool{
		Name: "set_pvid",
		Description: "Set a port's PVID (native VLAN). Disruptive." + trunkDoc + " No other backend checks whether the port is a trunk, and on the gsm7252ps none does. " +
			"Over http on the gsm7252ps, a member of a LAG is refused, also with force, and the port need not be in the VLAN: untagged traffic then goes to the new VLAN at once. " +
			"List uplinks in protected_ports, and pass any 'warnings' on to the user.",
	}, func(ctx context.Context, _ *mcp.CallToolRequest, in setPVIDIn) (*mcp.CallToolResult, any, error) {
		warn := func(sw *netgearswitch.Switch, backend *model.Backend, err error) []string {
			if warning := safety.TrunkNotChecked(in.Port, in.Vlan, err); warning != "" && safety.WebPVIDUnchecked(sw, backend) {
				return []string{warning}
			}
			return nil
		}
		return runWarnedWrite(ctx, env, in.selectorFields, in.Backend, "set_pvid", warn, func(ctx context.Context, sw *netgearswitch.Switch, backend *model.Backend) error {
			return sw.SetPVID(ctx, in.Port, in.Vlan, netgearswitch.Write{Force: in.Force, Backend: backend})
		})
	})
}

// --- set_port_description ----------------------------------------------

type setPortDescriptionIn struct {
	Port        int    `json:"port" jsonschema:"port number"`
	Description string `json:"description" jsonschema:"port description; an empty string clears it"`
	Force       bool   `json:"force,omitempty" jsonschema:"override protected-port and other force-gates"`
	selectorFields
	backendField
}

func registerSetPortDescription(s *mcp.Server, env EnvFunc) {
	addTool(s, &mcp.Tool{
		Name: "set_port_description",
		Description: "Set a port's description. Pass an empty string to clear it. The default backend sends the description alone. " +
			"Over http, on the S3300 (up to 64 characters), GS110EMX (20) and GS305EP (16), the request carries the port's other settings too, " +
			"was never tried on a real switch, and does not take & < > \" ' \\ and %. There a GS110EMX port with a fixed speed is refused, " +
			"and a GS305EP port whose PoE priority is not low.",
	}, func(ctx context.Context, _ *mcp.CallToolRequest, in setPortDescriptionIn) (*mcp.CallToolResult, any, error) {
		return runWrite(ctx, env, in.selectorFields, in.Backend, "set_port_description", func(ctx context.Context, sw *netgearswitch.Switch, backend *model.Backend) error {
			return sw.SetPortDescription(ctx, in.Port, in.Description, netgearswitch.Write{Force: in.Force, Backend: backend})
		})
	})
}

// --- set_port_speed -----------------------------------------------------

type setPortSpeedIn struct {
	Port   int    `json:"port" jsonschema:"port number"`
	Rate   string `json:"rate" jsonschema:"'auto', or a forced rate spelled as the switch spells it ('100', '2.5G', '10G')"`
	Duplex string `json:"duplex,omitempty" default:"\"full\"" jsonschema:"'full' (default) or 'half'; ignored for rate 'auto'"`
	Force  bool   `json:"force,omitempty" jsonschema:"override protected-port and other force-gates"`
	selectorFields
	backendField
}

// parsePortRate mirrors server.py's set_port_speed inline rate parse:
// "auto" (case/whitespace-insensitive) -> AutoPortSpeed(); else the token
// upper-cased, "G" meaning *1000 -- e.g. "100" -> 100Mbit, "10G" ->
// 10000Mbit. ok is false when rate is neither, mirroring the ValueError
// branch server.py catches around its own int() conversion.
func parsePortRate(rate string) (mbps int, ok bool) {
	token := strings.ToUpper(strings.TrimSpace(rate))
	if token == "2.5G" { // the only rate that is no whole number of G
		return 2500, true
	}
	if strings.HasSuffix(token, "G") {
		n, err := strconv.Atoi(strings.TrimSuffix(token, "G"))
		if err != nil || n < 1 || n > math.MaxInt/1000 {
			return 0, false
		}
		return n * 1000, true
	}
	n, err := strconv.Atoi(token)
	if err != nil || n < 1 {
		return 0, false
	}
	return n, true
}

// portChangeNote is what a change of a port's speed or flow control does besides.
const portChangeNote = "A member of a LAG is refused without force, over SNMP, the command line and the web UIs of the managed switches, and over SNMP any port is if the switch shows no member of any LAG; the others do not " +
	"show membership. On a GSM7252PS, S3300 or M4300 name a backend (ssh, telnet, http or snmp; the error lists those of the model). Without one it is refused, " +
	"since a change over SNMP, the default there, follows Netgear's MIB and was never tried on a real switch. Over the web UI of a GS305EP the request also sends the priority 0, which may set the port's PoE priority to low, " +
	"so a port with another PoE priority is refused."

func registerSetPortSpeed(s *mcp.Server, env EnvFunc) {
	addTool(s, &mcp.Tool{
		Name: "set_port_speed",
		Description: "Force a port's speed/duplex, or restore auto-negotiation. rate is \"auto\", or a forced rate " +
			"spelled as the switch spells it (\"100\", \"2.5G\", \"10G\"). Over SNMP only 10 and 100 can be forced, an M4300 has no 10, and a fibre port takes neither. Over the command line 1000 cannot be FORCED -- 1000BASE-T requires " +
			"auto-negotiation. Disruptive: the link of the port drops, and stays down if the other end does not match; " +
			"if the switch is reached through this port, you may be locked out. " +
			"A forced rate that the port has already is not sent again. \"auto\" is always sent: a port that negotiates from a " +
			"limited list of speeds shows auto too, and nothing shows afterwards whether such a list is gone. " +
			"On an M4300 \"auto\" was never tried over the command line; its manual may want a list of speeds after it. " + portChangeNote,
	}, func(ctx context.Context, _ *mcp.CallToolRequest, in setPortSpeedIn) (*mcp.CallToolResult, any, error) {
		// Mirrors server.py: the rate is parsed BEFORE resolving the switch,
		// and an unparseable rate returns a structured (non-error) result
		// DIRECTLY -- note this shape has NO "op" key, unlike every other
		// structured-error result in this package (server.py's own
		// `{"ok": False, "error": ...}` literal, distinct from `_write`'s
		// shapes).
		duplex := in.Duplex
		if duplex == "" {
			duplex = "full"
		}
		var speed netgearswitch.PortSpeed
		if strings.ToLower(strings.TrimSpace(in.Rate)) == "auto" {
			speed = netgearswitch.AutoPortSpeed()
		} else {
			mbps, ok := parsePortRate(in.Rate)
			if !ok {
				return jsonResult(map[string]any{
					"ok":    false,
					"error": fmt.Sprintf("not a port rate: %s (try 'auto', '100', '2.5G', '10G')", pyRepr(in.Rate)),
				})
			}
			speed = netgearswitch.ForcedPortSpeed(mbps, duplex == "full")
		}
		return runWrite(ctx, env, in.selectorFields, in.Backend, "set_port_speed", func(ctx context.Context, sw *netgearswitch.Switch, backend *model.Backend) error {
			return sw.SetPortSpeed(ctx, in.Port, speed, netgearswitch.Write{Force: in.Force, Backend: backend})
		})
	})
}

// --- add_syslog_collector / remove_syslog_collector ---------------------

type addSyslogCollectorIn struct {
	HostAddress string `json:"host_address" jsonschema:"remote syslog collector address (where logs are SENT; distinct from the switch selector 'host')"`
	// Port is *int (not int), mirroring Severity below: server.py's
	// `port: int = 514` is a plain Python default parameter, which FastMCP
	// binds straight through -- the 514 default applies ONLY when a caller
	// OMITS `port` from the call entirely, never when they pass an explicit
	// `0` (Python has no way to distinguish "not given" from "given as the
	// zero value" other than a sentinel/Optional, and this parameter uses
	// neither, so an explicit 0 reaches sw.add_syslog_collector(port=0)
	// unchanged). A plain `int` here would collapse both cases (omitted,
	// and explicitly 0) onto the same Go zero value, silently over-riding a
	// caller's explicit `"port": 0` to 514 -- exactly the bug this pointer
	// avoids.
	Port     *int `json:"port,omitempty" default:"514" jsonschema:"collector UDP port (default: 514)"`
	Severity *int `json:"severity,omitempty" default:"6" jsonschema:"forward messages at or above this severity (0 emergency .. 7 debug; default: 6 info)"`
	Force    bool `json:"force,omitempty" jsonschema:"override protected-port and other force-gates"`
	selectorFields
	backendField
}

// addSyslogCollectorPort resolves add_syslog_collector's `port` argument,
// mirroring Python's `port: int = 514` FastMCP binding exactly: nil (the
// field was OMITTED from the call) defaults to 514; any non-nil value
// (INCLUDING a pointer to 0) passes through unchanged -- an explicit
// `"port": 0` must never collapse onto the same default 514 an omitted
// `port` gets. Pulled out as its own function so this exact defaulting
// arithmetic is unit-testable without a live switch (see write_test.go).
func addSyslogCollectorPort(port *int) int {
	if port != nil {
		return *port
	}
	return 514
}

func registerAddSyslogCollector(s *mcp.Server, env EnvFunc) {
	addTool(s, &mcp.Tool{
		Name: "add_syslog_collector",
		Description: "Add a remote syslog collector (FASTPATH CLI only). host_address is where logs are SENT; host " +
			"stays the switch selector. severity is the standard syslog number, 0 emergency to 7 debug, and the " +
			"switch forwards messages at or above it.",
	}, func(ctx context.Context, _ *mcp.CallToolRequest, in addSyslogCollectorIn) (*mcp.CallToolResult, any, error) {
		port := addSyslogCollectorPort(in.Port)
		severity := 6
		if in.Severity != nil {
			severity = *in.Severity
		}
		return runWrite(ctx, env, in.selectorFields, in.Backend, "add_syslog_collector", func(ctx context.Context, sw *netgearswitch.Switch, backend *model.Backend) error {
			return sw.AddSyslogCollector(ctx, in.HostAddress, port, severity, netgearswitch.Write{Force: in.Force, Backend: backend})
		})
	})
}

type removeSyslogCollectorIn struct {
	HostAddress string `json:"host_address" jsonschema:"remote syslog collector address to remove"`
	Force       bool   `json:"force,omitempty" jsonschema:"override protected-port and other force-gates"`
	selectorFields
	backendField
}

func registerRemoveSyslogCollector(s *mcp.Server, env EnvFunc) {
	addTool(s, &mcp.Tool{
		Name:        "remove_syslog_collector",
		Description: "Remove a remote syslog collector. Served over the FASTPATH CLI, SNMP, and HTTP on the M4300 only.",
	}, func(ctx context.Context, _ *mcp.CallToolRequest, in removeSyslogCollectorIn) (*mcp.CallToolResult, any, error) {
		return runWrite(ctx, env, in.selectorFields, in.Backend, "remove_syslog_collector", func(ctx context.Context, sw *netgearswitch.Switch, backend *model.Backend) error {
			return sw.RemoveSyslogCollector(ctx, in.HostAddress, netgearswitch.Write{Force: in.Force, Backend: backend})
		})
	})
}

// --- set_flow_control -----------------------------------------------------

type setFlowControlIn struct {
	Port    int  `json:"port" jsonschema:"port number"`
	Enabled bool `json:"enabled" jsonschema:"true to turn flow control on, false to turn it off"`
	Force   bool `json:"force,omitempty" jsonschema:"override protected-port and other force-gates"`
	selectorFields
	backendField
}

func registerSetFlowControl(s *mcp.Server, env EnvFunc) {
	addTool(s, &mcp.Tool{
		Name: "set_flow_control",
		Description: "Turn IEEE 802.3x flow control on or off for a port. Served over the command line, the web UI of most models, and SNMP on the GSM7252PS, S3300 and M4300. On an S3300 off may set asymmetric over SNMP, if its firmware has the values of the other models, and then reads as off. " +
			"Disruptive: the link may drop for a moment, and pause frames change how it behaves under congestion. " +
			"Nothing is sent if it is so already. On an M4300, on means symmetric, and a port that is set to asymmetric counts as on. " + portChangeNote,
	}, func(ctx context.Context, _ *mcp.CallToolRequest, in setFlowControlIn) (*mcp.CallToolResult, any, error) {
		return runWrite(ctx, env, in.selectorFields, in.Backend, "set_flow_control", func(ctx context.Context, sw *netgearswitch.Switch, backend *model.Backend) error {
			return sw.SetFlowControl(ctx, in.Port, in.Enabled, netgearswitch.Write{Force: in.Force, Backend: backend})
		})
	})
}

// --- set_hostname -----------------------------------------------------

type setHostnameIn struct {
	Name  string `json:"name" jsonschema:"new host name"`
	Force bool   `json:"force,omitempty" jsonschema:"override protected-port and other force-gates"`
	selectorFields
	backendField
}

func registerSetHostname(s *mcp.Server, env EnvFunc) {
	addTool(s, &mcp.Tool{
		Name:        "set_hostname",
		Description: "Set the switch's host name. Reversible by writing the old name back.",
	}, func(ctx context.Context, _ *mcp.CallToolRequest, in setHostnameIn) (*mcp.CallToolResult, any, error) {
		return runWrite(ctx, env, in.selectorFields, in.Backend, "set_hostname", func(ctx context.Context, sw *netgearswitch.Switch, backend *model.Backend) error {
			return sw.SetHostname(ctx, in.Name, netgearswitch.Write{Force: in.Force, Backend: backend})
		})
	})
}

// --- set_syslog_enabled --------------------------------------------------

type setSyslogEnabledIn struct {
	Enabled bool `json:"enabled" jsonschema:"true to turn remote logging on, false to turn it off"`
	Force   bool `json:"force,omitempty" jsonschema:"override protected-port and other force-gates"`
	selectorFields
	backendField
}

func registerSetSyslogEnabled(s *mcp.Server, env EnvFunc) {
	addTool(s, &mcp.Tool{
		Name:        "set_syslog_enabled",
		Description: "Turn remote logging on or off. Does not change the collector list.",
	}, func(ctx context.Context, _ *mcp.CallToolRequest, in setSyslogEnabledIn) (*mcp.CallToolResult, any, error) {
		return runWrite(ctx, env, in.selectorFields, in.Backend, "set_syslog_enabled", func(ctx context.Context, sw *netgearswitch.Switch, backend *model.Backend) error {
			return sw.SetSyslogEnabled(ctx, in.Enabled, netgearswitch.Write{Force: in.Force, Backend: backend})
		})
	})
}

// --- set_port_enabled -----------------------------------------------------

type setPortEnabledIn struct {
	Port    int  `json:"port" jsonschema:"port number"`
	Enabled bool `json:"enabled" jsonschema:"true to administratively enable the port, false to disable it"`
	Force   bool `json:"force,omitempty" jsonschema:"override protected-port and other force-gates"`
	selectorFields
	backendField
}

func registerSetPortEnabled(s *mcp.Server, env EnvFunc) {
	addTool(s, &mcp.Tool{
		Name: "set_port_enabled",
		Description: "Administratively enable/disable a port. Disabling is disruptive." + protectedOffDoc +
			" On a gs110emx, enabling a port that is off also sets its speed to auto; one that is on is left as it is.",
	}, func(ctx context.Context, _ *mcp.CallToolRequest, in setPortEnabledIn) (*mcp.CallToolResult, any, error) {
		return runWrite(ctx, env, in.selectorFields, in.Backend, "set_port_enabled", func(ctx context.Context, sw *netgearswitch.Switch, backend *model.Backend) error {
			return sw.SetPortEnabled(ctx, in.Port, in.Enabled, netgearswitch.Write{Force: in.Force, Backend: backend})
		})
	})
}

// --- set_poe -----------------------------------------------------------

type setPoEIn struct {
	Port  int  `json:"port" jsonschema:"port number"`
	On    bool `json:"on" jsonschema:"true to turn PoE on, false to turn it off"`
	Force bool `json:"force,omitempty" jsonschema:"override protected-port and other force-gates"`
	selectorFields
	backendField
}

func registerSetPoE(s *mcp.Server, env EnvFunc) {
	addTool(s, &mcp.Tool{
		Name:        "set_poe",
		Description: "Turn a port's PoE on/off. Turning it off is disruptive." + protectedOffDoc,
	}, func(ctx context.Context, _ *mcp.CallToolRequest, in setPoEIn) (*mcp.CallToolResult, any, error) {
		return runWrite(ctx, env, in.selectorFields, in.Backend, "set_poe", func(ctx context.Context, sw *netgearswitch.Switch, backend *model.Backend) error {
			return sw.SetPoE(ctx, in.Port, in.On, netgearswitch.Write{Force: in.Force, Backend: backend})
		})
	})
}

// --- set_poe_config ----------------------------------------------------

type setPoEConfigIn struct {
	Port          int                             `json:"port" jsonschema:"port number"`
	Priority      *netgearswitch.PoEPriority      `json:"priority,omitempty" jsonschema:"low|medium|high|critical"`
	PowerMode     *netgearswitch.PoEPowerMode     `json:"power_mode,omitempty" jsonschema:"such as 802.3af|legacy|pre-802.3at|802.3at"`
	LimitType     *netgearswitch.PoELimitType     `json:"limit_type,omitempty" jsonschema:"none|class|user; name power_limit_mw too when changing to user"`
	PowerLimitMw  *int                            `json:"power_limit_mw,omitempty" jsonschema:"power limit in milliwatts; needs the limit type user"`
	DetectionType *netgearswitch.PoEDetectionType `json:"detection_type,omitempty" jsonschema:"such as 802.3af 4point only"`
	Force         bool                            `json:"force,omitempty" jsonschema:"override protected-port and other force-gates"`
	selectorFields
	backendField
}

func registerSetPoEConfig(s *mcp.Server, env EnvFunc) {
	addTool(s, &mcp.Tool{
		Name: "set_poe_config",
		Description: "Change a port's PoE priority, power mode, limit type, power limit or detection type; the settings that " +
			"are not named stay. The words are those of get_poe. Over snmp, the default of the managed models, the " +
			"priority can be changed, but not on the GS728TPP. The limit type, power limit and detection type go over snmp only with " +
			"backend=snmp, since nobody has seen these columns on a switch; get_poe over snmp does not show them, " +
			"so read them with get_poe and backend http. The power mode does not go over snmp. Use backend http " +
			"for the rest. The GSM7252PS and M4300-16X take " +
			"them over ssh, telnet and the console too, one command per setting: if it stops half way, the error says how the port is now, " +
			"so read that before calling again. Never tried on a real switch. " +
			"Can be disruptive: a device on the port can lose its power, so read get_poe afterwards. A new limit below what the port " +
			"delivers now, or a change to the mode 802.3af (Disable on the GSM7252PS) on a port that delivers more than 15.4 W, is refused " +
			"without force; the GS305EP does not check this." + poeConfigDoc,
	}, func(ctx context.Context, _ *mcp.CallToolRequest, in setPoEConfigIn) (*mcp.CallToolResult, any, error) {
		return runWrite(ctx, env, in.selectorFields, in.Backend, "set_poe_config", func(ctx context.Context, sw *netgearswitch.Switch, backend *model.Backend) error {
			return sw.SetPoEConfig(ctx, in.Port, netgearswitch.PoEConfig{
				Priority: in.Priority, PowerMode: in.PowerMode, LimitType: in.LimitType,
				PowerLimitMw: in.PowerLimitMw, DetectionType: in.DetectionType,
			}, netgearswitch.Write{Force: in.Force, Backend: backend})
		})
	})
}

// --- set_vlan_membership -------------------------------------------------

// vlanModes maps set_vlan_membership's mode string to netgearswitch.VlanMode,
// mirroring server.py's `VlanMode(mode)` enum conversion.
var vlanModes = map[string]netgearswitch.VlanMode{
	"untagged": netgearswitch.VlanUntagged,
	"tagged":   netgearswitch.VlanTagged,
	"excluded": netgearswitch.VlanExcluded,
}

type setVlanMembershipIn struct {
	Vlan  int    `json:"vlan" jsonschema:"VLAN id"`
	Port  int    `json:"port" jsonschema:"port number"`
	Mode  string `json:"mode" jsonschema:"membership mode: tagged|untagged|excluded"`
	Force bool   `json:"force,omitempty" jsonschema:"override protected-port and other force-gates"`
	selectorFields
	backendField
}

func registerSetVlanMembership(s *mcp.Server, env EnvFunc) {
	addTool(s, &mcp.Tool{
		Name: "set_vlan_membership",
		Description: "Set a port's membership in a VLAN (mode: tagged|untagged|excluded). " +
			"Disruptive." + trunkDoc,
	}, func(ctx context.Context, _ *mcp.CallToolRequest, in setVlanMembershipIn) (*mcp.CallToolResult, any, error) {
		// Mirrors server.py: the mode is validated BEFORE resolving the
		// switch, and an invalid mode returns `_write`'s own {"error":...,
		// "op":...} shape directly (as a normal, non-error result).
		mode, ok := vlanModes[in.Mode]
		if !ok {
			return jsonResult(map[string]any{
				"error": fmt.Sprintf("invalid mode %s: use tagged|untagged|excluded", pyRepr(in.Mode)),
				"op":    "set_vlan_membership",
			})
		}
		return runWrite(ctx, env, in.selectorFields, in.Backend, "set_vlan_membership", func(ctx context.Context, sw *netgearswitch.Switch, backend *model.Backend) error {
			return sw.SetVlanMembership(ctx, in.Vlan, in.Port, mode, netgearswitch.Write{Force: in.Force, Backend: backend})
		})
	})
}

// --- create_vlan / delete_vlan -------------------------------------------

type createVlanIn struct {
	Vlan  int    `json:"vlan" jsonschema:"VLAN id to create"`
	Name  string `json:"name" jsonschema:"VLAN name"`
	Force bool   `json:"force,omitempty" jsonschema:"override protected-port and other force-gates"`
	selectorFields
	backendField
}

func registerCreateVlan(s *mcp.Server, env EnvFunc) {
	addTool(s, &mcp.Tool{
		Name:        "create_vlan",
		Description: "Create a VLAN with no member ports. Never needs force.",
	}, func(ctx context.Context, _ *mcp.CallToolRequest, in createVlanIn) (*mcp.CallToolResult, any, error) {
		return runWrite(ctx, env, in.selectorFields, in.Backend, "create_vlan", func(ctx context.Context, sw *netgearswitch.Switch, backend *model.Backend) error {
			return sw.CreateVlan(ctx, in.Vlan, in.Name, netgearswitch.Write{Force: in.Force, Backend: backend})
		})
	})
}

type deleteVlanIn struct {
	Vlan  int  `json:"vlan" jsonschema:"VLAN id to delete"`
	Force bool `json:"force,omitempty" jsonschema:"override protected-port and other force-gates"`
	selectorFields
	backendField
}

func registerDeleteVlan(s *mcp.Server, env EnvFunc) {
	addTool(s, &mcp.Tool{
		Name: "delete_vlan",
		Description: "Delete a VLAN. Disruptive. Needs force=true if a protected port is a member or has the VLAN as its PVID, " +
			"and always over NSDP. What a switch does with ports that still have the VLAN as their PVID is not known, on any " +
			"model or backend: move them with set_pvid first, or check get_pvids afterwards.",
	}, func(ctx context.Context, _ *mcp.CallToolRequest, in deleteVlanIn) (*mcp.CallToolResult, any, error) {
		return runWrite(ctx, env, in.selectorFields, in.Backend, "delete_vlan", func(ctx context.Context, sw *netgearswitch.Switch, backend *model.Backend) error {
			return sw.DeleteVlan(ctx, in.Vlan, netgearswitch.Write{Force: in.Force, Backend: backend})
		})
	})
}

// --- cycle_poe / clear_poe_fault -----------------------------------------

// poeCycleDoc is what cycle_poe and clear_poe_fault leave to the caller.
const poeCycleDoc = " Over the http backend it does not check that the port came back, except on the GS728TPP: " +
	"read get_poe afterwards. The GS305EP has only that backend, and its PoE was never tried on a real one."

type cyclePoEIn struct {
	Port  int  `json:"port" jsonschema:"port number"`
	Force bool `json:"force,omitempty" jsonschema:"override protected-port and other force-gates"`
	selectorFields
	backendField
}

func registerCyclePoE(s *mcp.Server, env EnvFunc) {
	addTool(s, &mcp.Tool{
		Name: "cycle_poe",
		Description: "Power-cycle a port's PoE (off, wait, on) -- reboots the attached powered device. " +
			"Disruptive." + poeCycleDoc + protectedDoc,
	}, func(ctx context.Context, _ *mcp.CallToolRequest, in cyclePoEIn) (*mcp.CallToolResult, any, error) {
		return runWrite(ctx, env, in.selectorFields, in.Backend, "cycle_poe", func(ctx context.Context, sw *netgearswitch.Switch, backend *model.Backend) error {
			return sw.CyclePoE(ctx, in.Port, netgearswitch.Write{Force: in.Force, Backend: backend})
		})
	})
}

type clearPoEFaultIn struct {
	Port  int  `json:"port" jsonschema:"port number"`
	Force bool `json:"force,omitempty" jsonschema:"override protected-port and other force-gates"`
	selectorFields
	backendField
}

func registerClearPoEFault(s *mcp.Server, env EnvFunc) {
	addTool(s, &mcp.Tool{
		Name:        "clear_poe_fault",
		Description: "Clear a port's latched PoE fault by cycling its power. Disruptive." + poeCycleDoc + protectedDoc,
	}, func(ctx context.Context, _ *mcp.CallToolRequest, in clearPoEFaultIn) (*mcp.CallToolResult, any, error) {
		return runWrite(ctx, env, in.selectorFields, in.Backend, "clear_poe_fault", func(ctx context.Context, sw *netgearswitch.Switch, backend *model.Backend) error {
			return sw.ClearPoEFault(ctx, in.Port, netgearswitch.Write{Force: in.Force, Backend: backend})
		})
	})
}

// --- set_service --------------------------------------------------------

type setServiceIn struct {
	Service string `json:"service" jsonschema:"http, https, ssh or telnet"`
	Enabled bool   `json:"enabled" jsonschema:"true to turn the service on, false to turn it off"`
	Force   bool   `json:"force,omitempty" jsonschema:"allow a change that could lock everybody out"`
	selectorFields
	backendField
}

type setServiceOutcome struct {
	OK bool   `json:"ok"`
	Op string `json:"op"`
	model.SetServiceResult
}

func registerSetService(s *mcp.Server, env EnvFunc) {
	const name = "set_service"
	addTool(s, &mcp.Tool{
		Name: name,
		Description: "Turn http, https, ssh or telnet access to the switch on or off, and read it back. Needs backend " +
			"\"ssh\", \"telnet\" or \"console\"; GSM7252PS, M4300-24X and M4300-16X only. The commands come from NETGEAR's manuals and " +
			"nobody has recorded them on a switch. Refused without force=true: turning off the service that the call " +
			"itself goes over, and the last one that lets anybody in, as far as the switch says. The check and the command " +
			"are two steps: do not turn off two services at the same time, since that can lock everybody out. The refusal says what would be lost; do not use force=true " +
			"unless the user has agreed to that. With it the session may end before the state is read back, which is " +
			"an error saying that something is NOT KNOWN: do not repeat the call, use get_services over another backend. " +
			"Turning a service on creates no certificate or host keys. Pass the returned 'warnings' on to the user. " +
			"Nothing is saved: a restart of the switch brings the old state back, unless save_config is used. SNMP cannot be turned on or off, and neither can NSDP: with service \"nsdp\" the error says where a person finds it in the web UI.",
	}, func(ctx context.Context, _ *mcp.CallToolRequest, in setServiceIn) (*mcp.CallToolResult, any, error) {
		var result model.SetServiceResult
		return runWriteFor(ctx, env, in.selectorFields, in.Backend, name, noWarnings, func(ctx context.Context, sw *netgearswitch.Switch, backend *model.Backend) (err error) {
			result, err = sw.SetService(ctx, model.Service(in.Service), in.Enabled, netgearswitch.Write{Force: in.Force, Backend: backend})
			return err
		}, func(warnings []string) any {
			result.Warnings = append(result.Warnings, warnings...)
			return setServiceOutcome{OK: true, Op: name, SetServiceResult: result}
		})
	})
}

// --- save_config --------------------------------------------------------

type saveConfigIn struct {
	Force bool `json:"force,omitempty" jsonschema:"accepted like on every write tool, and has no effect here"`
	selectorFields
	backendField
}

// saveConfigOutcome is save_config's result: ok is true only for a confirmed
// save.
type saveConfigOutcome struct {
	OK bool   `json:"ok"`
	Op string `json:"op"`
	// Outcome tells a save that nothing showed from a failure, which has "error".
	Outcome string `json:"outcome"`
	fmtx.SaveConfigReport
	// Warnings are about the console, see endConsole.
	Warnings []string `json:"warnings,omitempty"`
}

func registerSaveConfig(s *mcp.Server, env EnvFunc) {
	const name = "save_config"
	addTool(s, &mcp.Tool{
		Name: name,
		Description: "Save the running configuration to non-volatile memory. Stores EVERYTHING currently running, including " +
			"others' unsaved changes. Over SNMP on the GSM7252PS and S3300 (the SET was accepted on both on 2026-12-12, " +
			"status 3, 2, 3); with backend ssh, telnet or console on these and the M4300s, which NEED the backend named " +
			"(S3300: no ssh, and that it knows the command, write memory, is assumed). No one restarted a switch to see the saved configuration (write_verified stays " +
			"false). Returns what was observed: 'confirmed' (and 'ok') is true only when the SNMP status " +
			"changed around the request and ended complete, or, over ssh, telnet or the console, when the switch said that it saved " +
			"and nothing that puts it in doubt, or said nothing at all, AND its log has a new line about it. " +
			"'outcome' is 'confirmed' or 'not_confirmed'; a failure has 'error' and no 'outcome'. 'not_confirmed' is NOT a " +
			"failure: the save may have run, and nothing showed that it did; 'unconfirmed' says why. Over ssh, telnet or the console it is the normal end on " +
			"the M4300s and the GSM7252PS: 'said' has the switch's answer, and saving again shows " +
			"nothing more, so do not repeat it. Nor on the S3300 over telnet: it was seen to log only the saves of web " +
			"logins, so saving again may show nothing more. BUT if there is 'also_said', the switch said something that puts " +
			"the save in doubt: it may have FAILED, so show that text to the user. If an 'error' says NOT KNOWN, do not save again either: ask the user.",
	}, func(ctx context.Context, _ *mcp.CallToolRequest, in saveConfigIn) (*mcp.CallToolResult, any, error) {
		ctx, end, err := beginWrite(ctx, name)
		if err != nil {
			return nil, nil, err
		}
		defer end()
		sw, err := resolveSwitch(env, in.selectorFields)
		if err != nil {
			return nil, nil, err
		}
		defer closeSwitch(sw)

		backend, err := parseBackendName(in.Backend)
		if err != nil {
			return nil, nil, err
		}
		result, err := sw.SaveConfig(ctx, netgearswitch.Write{Force: in.Force, Backend: backend})
		if err != nil {
			// If cancelled, err says whether a save was requested.
			return jsonResult(withWarnings(writeResult(name, err), endConsole(sw, backend)))
		}
		outcome := "not_confirmed"
		if result.Confirmed {
			outcome = "confirmed"
		}
		return jsonResult(saveConfigOutcome{OK: result.Confirmed, Op: name, Outcome: outcome, SaveConfigReport: fmtx.NewSaveConfigReport(result), Warnings: endConsole(sw, backend)})
	})
}

// --- set_mgmt_ip -----------------------------------------------------

type setMgmtIPIn struct {
	Address string `json:"address" jsonschema:"static management IP address"`
	Netmask string `json:"netmask" jsonschema:"management IP netmask"`
	Gateway string `json:"gateway" jsonschema:"management IP gateway"`
	Force   bool   `json:"force,omitempty" jsonschema:"override protected-port and other force-gates"`
	selectorFields
	backendField
}

func registerSetMgmtIP(s *mcp.Server, env EnvFunc) {
	addTool(s, &mcp.Tool{
		Name: "set_mgmt_ip",
		Description: "Set the switch's static management IP, netmask and gateway. HIGHLY disruptive -- changing " +
			"this can make the switch unreachable at its current address. Over HTTP the same request also turns DHCP off; " +
			"NSDP leaves DHCP as it is; what a switch does with DHCP over the command line or SNMP is not known. Needs force=true.",
	}, func(ctx context.Context, _ *mcp.CallToolRequest, in setMgmtIPIn) (*mcp.CallToolResult, any, error) {
		return runWrite(ctx, env, in.selectorFields, in.Backend, "set_mgmt_ip", func(ctx context.Context, sw *netgearswitch.Switch, backend *model.Backend) error {
			return sw.SetMgmtIP(ctx, in.Address, in.Netmask, in.Gateway, netgearswitch.Write{Force: in.Force, Backend: backend})
		})
	})
}

// --- upload_certificate / upload_certificate_scp -------------------------

type uploadCertificateIn struct {
	CertPEM string `json:"cert_pem" jsonschema:"PEM certificate text, the switch's own first and then its chain; chain certificates that are only in key_pem are not sent"`
	KeyPEM  string `json:"key_pem" jsonschema:"PEM private-key text"`
	Force   bool   `json:"force,omitempty" jsonschema:"override protected-port and other force-gates"`
	selectorFields
}

func registerUploadCertificate(s *mcp.Server, env EnvFunc) {
	addTool(s, &mcp.Tool{
		Name: "upload_certificate",
		Description: "Upload an HTTPS SSL server certificate + private key (both PEM text) to the switch. " +
			"Implemented for gsm7228ps/S3300 and gs728tpp (RSA keys only); a model whose mechanism is known but not " +
			"yet implemented reports that honestly. HIGHLY disruptive -- replaces the running certificate, and the " +
			"private key crosses the network unencrypted, unless the server is set to use the web UI of an S3300 " +
			"over HTTPS; even then whatever answers at the address gets the key, unless the inventory pins the " +
			"certificate. Needs force=true. The files are checked first, and " +
			"afterwards the certificate that the switch presents: 'error' also when it presents another one or " +
			"could not be asked. According to the manuals these switches take a certificate only while HTTPS is off, but " +
			"an S3300 with HTTPS on said that it had taken one; this does not check it. If the switch refuses, HTTPS has " +
			"to be turned off and the upload repeated, which is up to the user. With HTTPS off, 'error' says that the " +
			"switch accepted it and that it could not be read, as expected; the next step is to turn HTTPS on and call " +
			"get_https_certificate. Pass any 'warnings' on to the user. Deliberately " +
			"takes NO 'backend' parameter: this op is the web UI's certificate upload specifically, and " +
			"upload_certificate_scp is the separate CLI/SCP mechanism. " + webLoginNote + ".",
	}, func(ctx context.Context, _ *mcp.CallToolRequest, in uploadCertificateIn) (*mcp.CallToolResult, any, error) {
		return runCertificateUpload(ctx, env, in.selectorFields, "upload_certificate", func(sw *netgearswitch.Switch) ([]string, error) {
			return sw.CheckCertificateAndKey(in.CertPEM, in.KeyPEM)
		}, func(ctx context.Context, sw *netgearswitch.Switch) error {
			return sw.UploadCertificate(ctx, in.CertPEM, in.KeyPEM, in.Force)
		})
	})
}

type uploadCertificateSCPIn struct {
	SCPSource   string `json:"scp_source" jsonschema:"SCP source the switch pulls the staged PEM from (user@host[:port])"`
	SCPPassword string `json:"scp_password" jsonschema:"password for the SCP source"`
	RemoteDir   string `json:"remote_dir" jsonschema:"directory on the SCP source holding the staged PEM(s)"`
	Chain       bool   `json:"chain,omitempty" jsonschema:"also copy the CA-chain PEM to nvram:sslpem-root"`
	CertPEM     string `json:"cert_pem,omitempty" jsonschema:"copy of the staged PEM certificate, WITHOUT the private key, to check and to compare with what the switch presents afterwards"`
	Force       bool   `json:"force,omitempty" jsonschema:"override protected-port and other force-gates"`
	selectorFields
}

func registerUploadCertificateSCP(s *mcp.Server, env EnvFunc) {
	addTool(s, &mcp.Tool{
		Name: "upload_certificate_scp",
		Description: "Deploy an HTTPS SSL certificate over SCP to a FASTPATH switch (M4300/GSM7252PS): the switch " +
			"pulls the PEM the CALLER has already staged on scp_source (user@host[:port]) under remote_dir. Only " +
			"these FASTPATH models; every other model reports unsupported. HIGHLY disruptive -- replaces the " +
			"running certificate (toggles the secure web server, which is on afterwards even if it was off) and saves " +
			"the whole running configuration. Needs force=true. Afterwards it compares the certificate that the " +
			"switch presents with cert_pem, or without that only with the one before: 'error' also when it is not " +
			"the new one or could not be read. If 'error' says that the certificate was copied and that whether the " +
			"configuration was saved is NOT KNOWN, or that it was not saved, do not upload it again: 'error' also says " +
			"whether the new certificate is in use. Show the user the switch's answer; they can save with write memory " +
			"on the switch's own command line. Pass any 'warnings' on to the user. " +
			"Takes NO 'backend' parameter: this IS the CLI/SCP mechanism, the sibling of the web UI's upload_certificate.",
	}, func(ctx context.Context, _ *mcp.CallToolRequest, in uploadCertificateSCPIn) (*mcp.CallToolResult, any, error) {
		return runCertificateUpload(ctx, env, in.selectorFields, "upload_certificate_scp", func(sw *netgearswitch.Switch) ([]string, error) {
			return netgearswitch.CheckCertificate(in.CertPEM, sw.Host())
		}, func(ctx context.Context, sw *netgearswitch.Switch) error {
			return sw.UploadCertificateSCP(ctx, netgearswitch.SCPCertificate{
				Source: in.SCPSource, Password: in.SCPPassword, RemoteDir: in.RemoteDir, Chain: in.Chain, CertPEM: in.CertPEM,
			}, in.Force)
		})
	})
}
