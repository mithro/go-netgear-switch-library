// reader.go: CliReader -- the FASTPATH CLI read facade, wiring each read
// op's command(s) (spec.go, Task 1) through a live Session (session.go +
// ssh.go/telnet.go/serial.go, Tasks 5-7) to the right parser (parse.go,
// Tasks 3-4). Ported field-for-field from the pinned
// python-netgear-switch-library @ b26eb1f,
// src/netgear_switch/cli_read.py (107 lines), dossier §3 (§3.1-§3.11). Any
// discrepancy between this file and the pin is a bug in this file, not a
// deliberate deviation, unless called out in a comment.
//
// Parallel to snmp/reader.go, nsdp/reader.go and webui/reader.go: maps
// FASTPATH's parsed CLI output onto the SAME shared model types so a caller
// sees one uniform shape regardless of backend. Reader's eleven Get*
// methods (GetPorts/GetStats/GetVLANs/GetPVIDs/GetLLDP/GetMACs/GetPoE/
// GetSensors/GetMgmtIP/GetUsers/GetServices) satisfy the root package's
// BackendReader interface verbatim -- see dispatch.go there. Identify is a
// further read op (dossier §3.10) --
// like Switch.Identify (switch.go) and snmp.ReadSystemInfo, it is NOT part
// of BackendReader (model detection is inherently backend-specific
// plumbing a future fastpath backend wiring, out of this task's scope,
// would call directly).
//
// Unlike webui.NewReader, construction here is NOT gated on
// CliModelSpec.ReadsVerified -- the module docstring of the pinned
// cli_read.py says so explicitly ("Unlike HttpReader, construction is NOT
// gated on reads_verified"); that gate lives in the facade dispatch layer
// (Python's cli_reads_supported/SyncSwitch._reader_for), out of scope for
// this package.

package fastpath

import (
	"context"
	"fmt"
	"slices"
	"strings"

	"github.com/mithro/go-netgear-switch-library/model"
)

// unsupportedReadOp wraps model.ErrUnsupportedCapability naming modelKey
// and op, mirroring Python cli_read.py's module-level `_unsupported`
// helper (dossier §3, "cli_read.py:1004-1005": `f"model {model_key!r} CLI
// does not expose {op}"`).
func unsupportedReadOp(modelKey, op string) error {
	return fmt.Errorf("model %q CLI does not expose %s: %w", modelKey, op, model.ErrUnsupportedCapability)
}

// Reader reads a switch's state and settings with "show" commands on one
// [Session]. Its methods return the same model types as the other backends. A
// Reader does not own its session: the caller closes it. Like the session, it
// is not safe for concurrent use.
//
// Errors from the session are returned unchanged. If the switch refuses a
// command or its output is not what the command is known to print, the error
// wraps [ErrCliCommandRejected] and quotes the switch. If it is not a refusal, the
// error also wraps [ErrCliWrongAnswer], and the session should be replaced.
type Reader struct {
	session Session
	spec    *CliModelSpec
	model   *model.SwitchModel
}

// NewReader returns a Reader for a switch of model m. It sends nothing. A model
// without a command line gives an error wrapping
// [model.ErrUnsupportedCapability]. [CliModelSpec].ReadsVerified is not
// checked.
func NewReader(session Session, m *model.SwitchModel) (*Reader, error) {
	spec, err := CLISpec(m)
	if err != nil {
		return nil, err
	}
	return &Reader{session: session, spec: spec, model: m}, nil
}

// show runs a read command and returns its output, which must have the shape
// this package parses. What does not is most likely a refusal such as "% Invalid
// input", and must not be read as a switch that has nothing to report. The
// error quotes the switch.
func (r *Reader) show(ctx context.Context, command string, expected func(text string) bool) (string, error) {
	text, err := r.session.Run(ctx, command)
	if err != nil {
		return "", err
	}
	if !expected(text) {
		return "", errAnswer(text, "%q did not return the expected output; the switch said: %q", command, truncateWords(text, 200))
	}
	return text, nil
}

// hasColumns returns a check for a table, with or without rows, whose header names
// all of columns. The names are those that no table of another command has together,
// and that every capture spells alike.
func hasColumns(columns ...string) func(text string) bool {
	return func(text string) bool {
		names := headerColumns(text, "")
		return !slices.ContainsFunc(columns, func(c string) bool { return !slices.Contains(names, c) })
	}
}

// The tables that show expects. Every switch has ports and VLAN 1, so a list
// without any is refused too. The MAC and LLDP tables have rows in every capture,
// the switch's own address and all its ports; ASSUMED: that they print their header
// also when they have none. "show logging hosts" was seen to do so.
var (
	hasPortColumns     = hasColumns("Intf", "Type")
	hasPVIDColumns     = hasColumns("Interface", "GVRP")
	hasVLANListColumns = hasColumns("VLAN ID", "VLAN Name")
	isVLANPage         = hasColumns("Interface", "Current", "Configured", "Tagging")
	isMACTable         = hasColumns("MAC Address", "IfIndex")
	isLLDPTable        = hasColumns("RemID", "Chassis ID")
	isSyslogHosts      = hasColumns("Index", "IP Address/Hostname")
)

// isPortTable also takes a table with values that are not known, for parsePortRows to
// name them.
func isPortTable(text string) bool {
	ports, _, err := parsePortRows(text)
	return hasPortColumns(text) && (len(ports) > 0 || err != nil)
}

func isPVIDTable(text string) bool { return hasPVIDColumns(text) && len(parsePVIDs(text)) > 0 }

func isVLANList(text string) bool { return hasVLANListColumns(text) && len(parseVLANBrief(text)) > 0 }

// isLogging looks for the lines that parseSyslog needs.
func isLogging(text string) bool {
	fields := colonFields(text)
	_, hasEnabled := fields["Syslog Logging"]
	_, hasPort := fields["Logging Client Local Port"]
	return hasEnabled && hasPort
}

// isUserTable looks for a part of the first column's name, which has two header
// lines. No output of "show users" was saved, only quoted in the Python library.
func isUserTable(text string) bool {
	names := headerColumns(text, "")
	return len(names) > 1 && strings.Contains(names[0], "User Name")
}

// isEnvironment looks for the title of the first table, since the title runs into
// the header.
func isEnvironment(text string) bool {
	return len(headerColumns(text, "Temperature Sensors:")) > 0
}

// hasLabel returns a check for a "Label..... value" line with one of labels. A
// colon after the label is ignored, as in parseServices.
func hasLabel(labels ...string) func(text string) bool {
	return func(text string) bool {
		for label := range labelledValues(text) {
			if slices.Contains(labels, strings.TrimRight(label, ": ")) {
				return true
			}
		}
		return false
	}
}

// GetPorts returns the state and settings of each physical port, with one
// command. Name is the interface name, such as "1/0/7". SpeedMbps and
// FullDuplex are the negotiated values and are nil while the link is down;
// SpeedConfig and FlowControl are settings and are reported either way.
// Description is always nil, because this command does not show it. A link status
// of unknown meaning is an error wrapping [ErrCliCommandRejected], and so is a table
// in which no port has a known admin mode.
func (r *Reader) GetPorts(ctx context.Context) ([]model.PortStatus, error) {
	return allLinksKnown(r.portRows(ctx))
}

// portRows is GetPorts for a caller that does not need the link of every port. See
// parsePortRows.
func (r *Reader) portRows(ctx context.Context) ([]model.PortStatus, map[int]error, error) {
	text, err := r.show(ctx, r.spec.PortStatusCmd, isPortTable)
	if err != nil {
		return nil, nil, err
	}
	return parsePortRows(text)
}

// GetStats returns the traffic counters of each physical port. It sends one
// command per port plus one to list the ports, one after another, so it is slow
// on a large switch; prefer SNMP where available. The ports are those the
// switch reports, not the model's nominal count.
//
// A counter the switch does not show is nil. That the S3300 shows the same ones as the
// GSM7252PS and the M4300 is assumed. If a command fails, the counters already read are discarded.
// The switch does not say which port its counters belong to, so an answer that
// belongs to another port cannot be noticed.
func (r *Reader) GetStats(ctx context.Context) ([]model.PortStats, error) {
	ports, _, err := r.portRows(ctx) // for their numbers only
	if err != nil {
		return nil, err
	}
	out := make([]model.PortStats, 0, len(ports))
	for _, port := range ports {
		text, err := r.show(ctx, r.spec.InterfaceStats(port.Port), hasLabel(
			counterRxBytesLabel, counterTxBytesLabel, counterRxPacketsLabel,
			counterTxPacketsLabel, counterRxErrorsLabel, counterTxErrorsLabel))
		if err != nil {
			return nil, err
		}
		out = append(out, parseInterfaceCounters(text, port.Port))
	}
	return out, nil
}

// GetVLANs returns all VLANs with their names and member ports. It sends one
// command to list the VLANs and one more for each. Membership is the current
// state, and only physical ports are listed, not link aggregation groups. It
// fails if the switch answers with another VLAN than the one asked for.
func (r *Reader) GetVLANs(ctx context.Context) ([]model.VLANInfo, error) {
	vlans, _, err := r.readVLANs(ctx)
	return vlans, err
}

// GetVLAN is [Reader.GetVLANs] for one VLAN, with two commands. It returns nil if
// the switch does not have the VLAN, and an error if it shows another one.
func (r *Reader) GetVLAN(ctx context.Context, vlan int) (*model.VLANInfo, error) {
	brief, err := r.show(ctx, r.spec.VlanBriefCmd, isVLANList)
	if err != nil {
		return nil, err
	}
	for _, row := range parseVLANBrief(brief) {
		if row.vlan != vlan {
			continue
		}
		detail, err := r.showVLAN(ctx, vlan)
		if err != nil {
			return nil, err
		}
		info := parseVLANDetail(detail, &row.name)
		return &info, nil
	}
	return nil, nil
}

// showVLAN returns the page of vlan, and an error if the switch shows another one.
func (r *Reader) showVLAN(ctx context.Context, vlan int) (string, error) {
	text, err := r.show(ctx, r.spec.VlanDetail(vlan), func(text string) bool {
		return vlanHeaderRE.MatchString(text) && isVLANPage(text)
	})
	if err != nil {
		return "", err
	}
	if err := checkVLANPage(text, vlan); err != nil {
		return "", err
	}
	return text, nil
}

// vlanOutput is the switch's own text behind a VLAN table. The parsers skip what
// they do not understand; guardTrunk needs to notice it.
type vlanOutput struct {
	brief string
	pages []vlanPage
}

// vlanPage is the answer to "show vlan <asked>".
type vlanPage struct {
	asked int
	text  string
}

// readVLANs is GetVLANs that also returns the text.
func (r *Reader) readVLANs(ctx context.Context) ([]model.VLANInfo, vlanOutput, error) {
	var output vlanOutput
	briefText, err := r.show(ctx, r.spec.VlanBriefCmd, isVLANList)
	if err != nil {
		return nil, output, err
	}
	output.brief = briefText
	brief := parseVLANBrief(briefText)
	out := make([]model.VLANInfo, 0, len(brief))
	for _, row := range brief {
		detailText, err := r.showVLAN(ctx, row.vlan)
		if err != nil {
			return nil, output, err
		}
		output.pages = append(output.pages, vlanPage{row.vlan, detailText})
		name := row.name
		out = append(out, parseVLANDetail(detailText, &name))
	}
	return out, output, nil
}

// GetPVIDs returns the configured PVID of each physical port, with one command.
func (r *Reader) GetPVIDs(ctx context.Context) ([]model.Pvid, error) {
	text, err := r.show(ctx, r.spec.PvidCmd, isPVIDTable)
	if err != nil {
		return nil, err
	}
	return parsePVIDs(text), nil
}

// GetMACs returns the MAC address table, with one command. Port is the switch's
// interface index. That equals the port number for physical ports; higher
// values are link aggregation groups and the switch's own CPU. Addresses are in
// upper case. Output without the table's header is an error.
//
// A model without a MAC table would give an error wrapping
// [model.ErrUnsupportedCapability]; all models with a command line have one.
func (r *Reader) GetMACs(ctx context.Context) ([]model.MacEntry, error) {
	if !r.model.HasMACTable() {
		return nil, unsupportedReadOp(r.model.Key, "a MAC/FDB table")
	}
	text, err := r.show(ctx, r.spec.MacTableCmd, isMACTable)
	if err != nil {
		return nil, err
	}
	return parseMacTable(text), nil
}

// GetLLDP returns the LLDP neighbours seen on physical ports, with one command.
// RemotePortDesc is always nil, because this command does not show it; SNMP
// does. Output without the table's header is an error.
func (r *Reader) GetLLDP(ctx context.Context) ([]model.LLDPNeighbor, error) {
	text, err := r.show(ctx, r.spec.LldpCmd, isLLDPTable)
	if err != nil {
		return nil, err
	}
	return parseLLDP(text), nil
}

// GetSensors returns temperatures in degrees Celsius, then fan speeds in RPM,
// then power supplies, with one command. A power supply's Value is 1 when the
// switch calls it operational and 0 otherwise. A fan without a speed reading is
// left out.
func (r *Reader) GetSensors(ctx context.Context) ([]model.Sensor, error) {
	text, err := r.show(ctx, r.spec.EnvironmentCmd, isEnvironment)
	if err != nil {
		return nil, err
	}
	return parseEnvironment(text), nil
}

// GetMgmtIP returns the switch's management address settings, with one command.
// Fields the switch does not show are nil, and Mode is then
// [model.IPModeUnknown]. Output without an address line is an error.
func (r *Reader) GetMgmtIP(ctx context.Context) (model.MgmtIPConfig, error) {
	text, err := r.show(ctx, r.spec.NetworkCmd, hasLabel("IP Address"))
	if err != nil {
		return model.MgmtIPConfig{}, err
	}
	return parseMgmtIP(text), nil
}

// GetUsers returns the local login accounts, with one command. AccessMode is
// the switch's own wording, which varies between firmwares ("Privilege-15",
// "Read/Write"). Privileged is the normalised form, nil if the wording is not
// known.
func (r *Reader) GetUsers(ctx context.Context) ([]model.SwitchUser, error) {
	text, err := r.show(ctx, r.spec.UsersCmd, isUserTable)
	if err != nil {
		return nil, err
	}
	return parseUsers(text), nil
}

// GetServices returns the state of the HTTP, HTTPS, telnet and SSH servers, in
// that order, with three commands. Port is nil where the firmware does not show
// it, as for SSH on gsm7252ps. If a state is missing or is neither on nor off,
// the whole call fails with an error wrapping [ErrCliCommandRejected].
func (r *Reader) GetServices(ctx context.Context) ([]model.ServiceStatus, error) {
	states, err := r.services(ctx)
	return states.list, err
}

func (r *Reader) services(ctx context.Context) (serviceStates, error) {
	httpText, err := r.show(ctx, r.spec.HTTPServiceCmd, hasLabel("HTTP Mode (Unsecure)"))
	if err != nil {
		return serviceStates{}, err
	}
	telnetText, err := r.show(ctx, r.spec.TelnetServiceCmd, hasLabel("Telnet Server Admin Mode"))
	if err != nil {
		return serviceStates{}, err
	}
	sshText, err := r.show(ctx, r.spec.SSHServiceCmd, hasLabel("Administrative Mode"))
	if err != nil {
		return serviceStates{}, err
	}
	list, err := parseServices(httpText, telnetText, sshText)
	if err != nil {
		return serviceStates{}, err
	}
	states := serviceStates{list: list, entries: map[model.Service][]entry{
		model.ServiceHTTP:   readEntries(model.ServiceHTTP, httpText),
		model.ServiceHTTPS:  readEntries(model.ServiceHTTPS, httpText),
		model.ServiceTelnet: readEntries(model.ServiceTelnet, telnetText),
		model.ServiceSSH:    readEntries(model.ServiceSSH, sshText),
	}}
	if word, _ := serviceField(sshText, generatingLabel); word != "" {
		if types, known := model.ParseSSHKeyTypes(word); !known {
			states.oddGenerating = truncateWords(word, 200)
		} else if len(types) > 0 {
			states.generating = keyNames(types)
		}
	}
	if word, _ := serviceField(httpText, makingCertificateLabel); word != "" {
		if making := certificateWord(word); making == nil {
			states.oddCertificate = truncateWords(word, 200)
		} else {
			states.makingCertificate = *making
		}
	}
	states.letIn(model.Service(CarriedBy(r.session)))
	return states, nil
}

// GetHostname returns the switch's host name from "show hosts", which agrees
// with the SNMP sysName. If the output has no host name field, the error wraps
// [ErrCliCommandRejected].
func (r *Reader) GetHostname(ctx context.Context) (string, error) {
	text, err := r.session.Run(ctx, r.spec.HostsCmd)
	if err != nil {
		return "", err
	}
	return parseHostname(text)
}

// GetSyslog returns the remote logging settings and the list of collectors,
// with two commands. Each collector's Index is the switch's own table index.
// Unrecognised "show logging" output gives an error wrapping
// [ErrCliCommandRejected]; an unknown severity word is an error too.
func (r *Reader) GetSyslog(ctx context.Context) (model.SyslogConfig, error) {
	loggingText, err := r.show(ctx, r.spec.LoggingCmd, isLogging)
	if err != nil {
		return model.SyslogConfig{}, err
	}
	hostsText, err := r.show(ctx, r.spec.LoggingHostsCmd, isSyslogHosts)
	if err != nil {
		return model.SyslogConfig{}, err
	}
	return parseSyslog(loggingText, hostsText)
}

// Identify reports which registered model the switch says it is, with one
// command. It compares against every registered model, not only the one given
// to [NewReader]. Key is nil if none matches. SysObjectID is always nil,
// because the command line does not show it.
func (r *Reader) Identify(ctx context.Context) (model.DetectedModel, error) {
	text, err := r.show(ctx, r.spec.VersionCmd, hasLabel("System Description", "Machine Model"))
	if err != nil {
		return model.DetectedModel{}, err
	}
	return parseVersion(text, model.Models()), nil
}

// GetEventLog always returns an error wrapping
// [model.ErrUnsupportedCapability]. Reading the switch's event log is not
// implemented for the CLI; use a backend that supports it.
func (r *Reader) GetEventLog(_ context.Context) (model.EventLog, error) {
	return model.EventLog{}, fmt.Errorf("model %q: this backend does not expose the switch's own event log: %w",
		r.model.Key, model.ErrUnsupportedCapability)
}
