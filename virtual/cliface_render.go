// cliface_render.go ports src/netgear_switch/virtual/cli_fastpath.py
// (418 lines) -- the normative source; that repo is read-only from here --
// pin b26eb1f. Any discrepancy between this file and the Python source is a
// bug here, unless called out in a comment.
//
// "Render FASTPATH CLI `show` output from a VirtualSwitchState. The CLI
// analogue of `virtual/web_gsm7252ps.py`: pure functions turning device
// state into the exact fixed-width text shapes the `protocols.cli.parse`
// parsers consume, so a VirtualSwitch answers the FASTPATH CLI like real
// hardware. Only PHYSICAL ports (ifIndex <= the model's port_count) are
// ever printed -- the CPU/LAG pseudo-interfaces in state never appear on a
// `show port all` / `show vlan` page, exactly as on the real switch."
// (cli_fastpath.py:1-8)

package virtual

import (
	"fmt"
	"sort"
	"strconv"
	"strings"
)

// physPorts returns the physical ports this switch prints on a `show port
// all`/`show vlan <id>`/`show vlan port all` page: every port key present
// in State.Ports whose ifIndex is within [1, model.PortCount] -- NOT an
// IfType check -- mirroring Python `_phys_ports` (cli_fastpath.py:28-30)
// exactly. Every seeded pseudo-interface (CPU/LAG/VLAN-routing rows) has
// an ifIndex well above PortCount, so this range check drops them the
// same way the Python source's does.
func (f *CliFace) physPorts() []int {
	portCount := f.state.mustModel().PortCount
	var out []int
	for p := range f.state.Ports {
		if p >= 1 && p <= portCount {
			out = append(out, p)
		}
	}
	sort.Ints(out)
	return out
}

// iface is the ifName the CLI prints for port, mirroring Python `_iface`
// (cli_fastpath.py:33-42): the seeded PortSim.Name when present and
// non-empty (so gsm7228ps renders "1/gN"/"1/xgN" exactly as seeded),
// falling back to the "1/0/N" form for a port with no seeded name (e.g.
// an LLDP local port absent from State.Ports).
func (f *CliFace) iface(port int) string {
	if sim, ok := f.state.Ports[port]; ok && sim.Name != "" {
		return sim.Name
	}
	return fmt.Sprintf("1/0/%d", port)
}

// isM4300 reports whether this is the M4300 FASTPATH image, whose `show
// poe`/`show environment` column shapes differ from the gsm7252ps image
// (no PoE Temperature column; the PSU sub-table is headed "Power
// Modules:" not "Power supplies:"), mirroring Python `_is_m4300`
// (cli_fastpath.py:60-66). Identical predicate to usesIPManagementDialect
// (cliface.go) -- kept as a separate, identically-named method here for
// direct correspondence with the ported source.
func (f *CliFace) isM4300() bool {
	return f.usesIPManagementDialect()
}

// cliDotted renders one "Label........... value" line. In all captures in
// fastpath/testdata/cli the label and its dots fill 47 columns, before a space and the
// value, but for the first line of "show poe". (Python's fake fills 46.)
func cliDotted(label, value string) string {
	return cliDottedTo(47, label, value)
}

func cliDottedTo(columns int, label, value string) string {
	return label + strings.Repeat(".", max(2, columns-len(label))) + " " + value
}

// cliTable renders headers + a "----" ruler + rows as FASTPATH's
// fixed-width table shape, mirroring Python `_table` (cli_fastpath.py:
// 74-81) EXACTLY: each cell is left-justified to its column's width
// (Python str.ljust -- a cell whose content already meets or exceeds the
// width is left UNCHANGED, no forced trailing padding), and cells are
// joined with a SINGLE space (not two). No leading or trailing blank
// line -- unlike a byte-for-byte real-hardware transcript (whose leading
// blank line is an artifact of the real device's command-echo/prompt
// framing that this in-process mock never produces), this is exactly what
// cli_fastpath.py itself returns.
func cliTable(headers []string, widths []int, rows [][]string) string {
	ljust := func(s string, w int) string {
		if len(s) >= w {
			return s
		}
		return s + strings.Repeat(" ", w-len(s))
	}
	line := func(cells []string) string {
		parts := make([]string, len(widths))
		for i, w := range widths {
			cell := ""
			if i < len(cells) {
				cell = cells[i]
			}
			parts[i] = ljust(cell, w)
		}
		return strings.Join(parts, " ")
	}
	lines := make([]string, 0, len(rows)+2)
	lines = append(lines, line(headers))
	dashes := make([]string, len(widths))
	for i, w := range widths {
		dashes[i] = strings.Repeat("-", w)
	}
	lines = append(lines, strings.Join(dashes, " "))
	for _, row := range rows {
		lines = append(lines, line(row))
	}
	return strings.Join(lines, "\n")
}

// cliMacHex formats raw MAC-shaped bytes as "XX:XX:XX:XX:XX:XX", mirroring
// Python `_mac_text` (cli_fastpath.py:84-87) -- the str-vs-bytes branch
// there exists only because Python's LldpSim.chassis is a `str` of raw
// latin-1-valued characters while NsdpMac/MacBytes are `bytes`; Go's raw
// byte slice covers both uniformly.
func cliMacHex(raw []byte) string {
	parts := make([]string, len(raw))
	for i, b := range raw {
		parts[i] = fmt.Sprintf("%02X", b)
	}
	return strings.Join(parts, ":")
}

// cliSpeedText mirrors Python `_speed_text` (cli_fastpath.py:90-93): "1G
// Full" for a multiple of 1000 Mbps >= 1000, else "<mbps> Full".
func cliSpeedText(mbps int) string {
	if mbps >= 1000 && mbps%1000 == 0 {
		return fmt.Sprintf("%dG Full", mbps/1000)
	}
	return fmt.Sprintf("%d Full", mbps)
}

// --- show version / show network (cli_fastpath.py:99-127) ------------------

// renderVersion mirrors Python `render_version` (cli_fastpath.py:99-112).
func (f *CliFace) renderVersion() string {
	sm := f.state.mustModel()
	descr := f.state.SysDescr
	if descr == "" {
		descr = fmt.Sprintf("NETGEAR %s Managed Switch", sm.DisplayName)
	}
	modelName := f.state.ModelName
	if modelName == "" {
		modelName = sm.DisplayName
	}
	return strings.Join([]string{
		"Switch: 1",
		"",
		cliDotted("System Description", descr),
		cliDotted("Machine Model", modelName),
		cliDotted("Serial Number", f.state.Serial),
		cliDotted("Burned In MAC Address", cliMacHex(f.state.NsdpMac[:])),
		cliDotted("Software Version", f.state.Firmware),
	}, "\n")
}

// renderNetwork mirrors Python `render_network` (cli_fastpath.py:115-127).
// Deliberately ALWAYS uses the "Configured IPv4 Protocol" label -- even on
// M4300, whose real firmware labels this "Method" (parse.go's parseMgmtIP
// tries that as a fallback) -- because the ported source itself never
// branches on model here; only the CLI COMMAND name differs by model
// (spec.NetworkCmd), not this renderer's output shape.
func (f *CliFace) renderNetwork() string {
	proto := "None"
	if f.state.Mgmt.Mode == "dhcp" {
		proto = "DHCP"
	}
	return strings.Join(append([]string{
		cliDotted("Interface Status", "Up"),
		cliDotted("IP Address", f.state.Mgmt.Address),
		cliDotted("Subnet Mask", f.state.Mgmt.Netmask),
		cliDotted("Default Gateway", f.state.Mgmt.Gateway),
		cliDotted("Burned In MAC Address", cliMacHex(f.state.NsdpMac[:])),
		cliDotted("Configured IPv4 Protocol", proto),
		cliDotted("Management VLAN ID", "1"),
	}, f.renderNetworkIPv6()...), "\n")
}

// --- show hosts -------------------------------------------------------------

// renderHosts mirrors Python `render_hosts` (cli_fastpath.py:133-165),
// transcribed from real output captured 2026-08-02 from m4300-24x
// (10.1.5.13), m4300-16x (10.1.5.20) and gsm7252ps (10.1.5.22). All three
// label the name exactly "Host name", and the resolver and static-mapping
// sections around it are reproduced because the reader has to pick one
// field out of them -- a mock emitting only the wanted line would not
// exercise that at all. The trailing static-mapping tables are the empty
// form all three returned; none had a host-to-address mapping configured.
func (f *CliFace) renderHosts() string {
	return strings.Join([]string{
		cliDotted("Host name", f.state.Hostname),
		cliDotted("Default domain", "Domain name is not configured"),
		cliDotted("Default domain list", "Domain Name List is not configured"),
		cliDotted("Domain Name Lookup", "Enabled"),
		cliDotted("Number of retries", "2"),
		cliDotted("Retry timeout period", "3"),
		cliDotted("Name servers (Preference order)", "10.1.5.1"),
		"",
		"Configured host name-to-address mapping:",
		"",
		" Host                                Addresses",
		"------------------------ ----------------------",
		"No host name is configured to IP address",
		"",
		" Host                   Total   Elapsed    Type        Addresses",
		"---------------------- -------  -------    ----        --------------",
		"No hostname is mapped to an IP address",
	}, "\n")
}

// --- show logging / show logging hosts ---------------------------------

// cliSyslogSeverityWords maps a severity number to the word `show logging
// hosts` prints, mirroring Python cli_fastpath._SEVERITY_WORDS. Only the
// canonical spelling, so 6 renders "info" and never "informational" --
// what the live m4300-24x/gsm7252ps/gsm7228ps tables all print (2026-08-05).
//
// Written out rather than reusing model.SyslogSeverityWords, so this mock
// is an INDEPENDENT source: a renderer that shared the reader's own table
// could only ever agree with it (the same reasoning virtual's HTTP syslog
// renderer applies to its own severity-word map).
var cliSyslogSeverityWords = map[int]string{
	0: "emergency",
	1: "alert",
	2: "critical",
	3: "error",
	4: "warning",
	5: "notice",
	6: "info",
	7: "debug",
}

// cliSyslogSeverityWord returns cliSyslogSeverityWords[severity], or the bare
// number stringified when severity is outside 0-7 -- mirroring Python's
// `_SEVERITY_WORDS.get(c.severity, str(c.severity))`.
func cliSyslogSeverityWord(severity int) string {
	if w, ok := cliSyslogSeverityWords[severity]; ok {
		return w
	}
	return strconv.Itoa(severity)
}

// renderLogging mirrors Python `render_logging` (cli_fastpath.py:514-546),
// transcribed from real output captured 2026-08-05. The scalar block the
// reader picks two fields out of, reproduced with its neighbours because a
// mock emitting only "Syslog Logging" and "Logging Client Local Port"
// would not exercise colonFields at all -- and it is the reason the whole
// block is colon-separated rather than dotted-leader, unlike `show
// hosts`/`show network`.
//
// The surrounding counters and the console/buffered rows are the shape all
// four switches returned; the gsm7228ps additionally prints two Persistent
// Logging rows, which is why the reader takes named fields rather than
// offsets.
func (f *CliFace) renderLogging() string {
	adminWord := "disabled"
	if f.state.Syslog.AdminMode == 1 {
		adminWord = "enabled"
	}
	return strings.Join([]string{
		fmt.Sprintf("Logging Client Local Port           : %d", f.state.Syslog.LocalPort),
		"Logging Client Source Interface     : serviceport",
		"CLI Command Logging                 : disabled",
		"Console Logging                     : disabled",
		"Console Logging Severity Filter     : error",
		"Buffered Logging                    : enabled",
		"Buffered Logging Severity Filter    : notice",
		"",
		"Syslog Logging                      : " + adminWord,
		"",
		"Log Messages Received               : 9850",
		"Log Messages Dropped                : 0",
		"Log Messages Relayed                : 118",
	}, "\n")
}

// renderLoggingHosts mirrors Python `render_logging_hosts` (cli_fastpath.py:
// 549-574), transcribed from real output captured 2026-08-05. Header and
// ruler are byte-for-byte what m4300-24x, gsm7252ps and gsm7228ps all
// printed. The INDEX column is 1-based and positional -- it is what `no
// logging host <index>` addresses, and the reason a removal has to look
// the row up rather than name the address.
//
// A switch with NO collectors prints the header and ruler and nothing
// else, which is what makes "empty" distinguishable from "could not ask".
func (f *CliFace) renderLoggingHosts() string {
	lines := []string{
		"Index   IP Address/Hostname     Severity    Port   Status  Mode   Auth    Cert#",
		"----- ------------------------ ---------- ------ --------- ----- -------- -----",
	}
	for _, c := range f.state.Syslog.Collectors {
		word := cliSyslogSeverityWord(c.Severity)
		status := "Active"
		if c.Status != 1 {
			status = "Inactive"
		}
		// c.Index, NOT the loop position. The real table's Index column is
		// SPARSE -- 1 and 3 with nothing at 2, measured on m4300-24x
		// 10.1.5.13 -- and a mock that renumbered densely could never
		// expose the position-for-index bug that shipped.
		lines = append(lines, fmt.Sprintf("%-5d %-24s %-10s %-6d %-9s udp", c.Index, c.Host, word, c.Port, status))
	}
	return strings.Join(lines, "\n")
}

// --- show port all (cli_fastpath.py:133-163) --------------------------------

// renderPorts mirrors Python `render_ports` (cli_fastpath.py:171-204):
// NINE columns -- Intf/Type/Admin/Physical(Mode)/Physical(Status)/
// Link(Status)/Link(Trap)/LACP(Mode)/Flow(Mode). Link Trap and LACP Mode are
// FIXED constants ("Enable"/"Enable"), never derived from State -- the
// ported source itself never models them. Physical Mode comes from
// PortSim.physicalMode() (defaults to "Auto") and Flow Mode from
// PortSim.FlowControl -- FROM STATE, not hardcoded, so this face can show a
// speed/flow-control write at all.
//
// On the M4300 dialect ONLY, a tenth "Stack Capable" column is appended,
// always "Yes" for a physical port -- MEASURED real-hardware shape (see
// testdata/cli/m4300_24x_show_port_all.txt: every physical-port row reads
// "Yes", every lag/vlan pseudo-row reads "No", and this face only ever
// renders physical rows here). Python's own mock never modelled this column
// at all -- a real gap on that side, not something this port narrows for
// its own sake: without it, no virtual-fake round-trip exercises
// fastpath.parsePortStatus's BY-HEADER-NAME Flow Mode lookup, the exact
// column-position hazard that column caused on real M4300 firmware (see
// parsePortStatus's doc comment).
func (f *CliFace) renderPorts() string {
	headers := []string{"Intf", "Type", "Admin", "Physical", "Physical", "Link", "Link", "LACP", "Flow"}
	widths := []int{9, 6, 9, 10, 10, 6, 7, 6, 7}
	stackCapable := f.isM4300()
	if stackCapable {
		headers = append(headers, "Stack")
		widths = append(widths, 8)
	}
	var rows [][]string
	for _, p := range f.physPorts() {
		sim := f.state.Ports[p]
		physStatus := ""
		if sim.Link && sim.Speed != 0 {
			physStatus = cliSpeedText(sim.Speed)
		}
		admin := "Disable"
		if sim.Admin {
			admin = "Enable"
		}
		link := "Down"
		if sim.Link {
			link = "Up"
		}
		flow := "Disable"
		if sim.FlowControl {
			flow = "Enable"
		}
		kind := ""
		if sim.InLAG {
			kind = "PC Mbr"
		}
		row := []string{
			f.iface(p), kind, admin, sim.physicalMode(), physStatus, link, "Enable", "Enable", flow,
		}
		if stackCapable {
			row = append(row, "Yes")
		}
		rows = append(rows, row)
	}
	return cliTable(headers, widths, rows)
}

// --- show vlan brief / show vlan <id> (cli_fastpath.py:169-200) ------------

// vlanListMaximum is the "Maximum VLAN Entries" value captured on each model whose
// VLAN list starts with the number of VLANs. The GSM7252PS prints no such lines.
var vlanListMaximum = map[string]int{"m4300-24x": 4093, "m4300-16x": 1024, "gsm7228ps": 256}

// renderVlanBrief mirrors Python `render_vlan_brief` (cli_fastpath.py:
// 169-177), which does not print the two lines above the table.
func (f *CliFace) renderVlanBrief() string {
	headers := []string{"VLAN ID", "VLAN Name", "VLAN Type"}
	widths := []int{7, 32, 19}
	var rows [][]string
	for _, vid := range sortedIntKeys(f.state.Vlans) {
		vtype := "Static"
		if vid == 1 {
			vtype = "Default"
		}
		rows = append(rows, []string{strconv.Itoa(vid), f.state.Vlans[vid].Name, vtype})
	}
	above := ""
	if maximum, ok := vlanListMaximum[f.spec.ModelKey]; ok {
		above = fmt.Sprintf("Maximum VLAN Entries........................... %d\n"+
			"VLAN Entries Currently in Use.................. %d\n\n", maximum, len(rows))
	}
	return above + cliTable(headers, widths, rows)
}

// renderVlanDetail mirrors Python `render_vlan_detail` (cli_fastpath.py:
// 180-200), except for a ConfiguredOnly port: that is "Exclude"/"Include"/
// "Untagged" as in gsm7252ps_show_vlan_90.txt, where Python prints
// "Autodetect". The parser only reads rows whose Current is "Include".
func (f *CliFace) renderVlanDetail(vid int) string {
	vsim := f.state.Vlans[vid]
	name := ""
	vtype := "Static"
	if vid == 1 {
		vtype = "Default"
	}
	if vsim != nil {
		name = vsim.Name
	}
	header := []string{
		fmt.Sprintf("VLAN ID: %d", vid),
		fmt.Sprintf("VLAN Name: %s", name),
		"VLAN Type: " + vtype,
		"",
	}
	headers := []string{"Interface", "Current", "Configured", "Tagging"}
	widths := []int{10, 8, 11, 8}
	var member, untagged, configuredOnly map[int]bool
	if vsim != nil {
		member, untagged, configuredOnly = vsim.Member, vsim.Untagged, vsim.ConfiguredOnly
	}
	var rows [][]string
	for _, p := range f.physPorts() {
		var current, configured, tagging string
		if member[p] {
			current, configured = "Include", "Include"
			tagging = "Tagged"
			if untagged[p] {
				tagging = "Untagged"
			}
		} else {
			current, configured, tagging = "Exclude", "Autodetect", "Untagged"
			if configuredOnly[p] {
				configured = "Include"
			}
		}
		rows = append(rows, []string{f.iface(p), current, configured, tagging})
	}
	return strings.Join(header, "\n") + "\n" + cliTable(headers, widths, rows)
}

// --- show vlan port all / PVIDs (cli_fastpath.py:206-233) ------------------

// renderPvids mirrors Python `render_pvids` (cli_fastpath.py:206-233):
// EIGHT columns, of which only Interface + the first "Port" (VLAN ID
// Configured) column are consulted by the parser -- the rest (Acceptable
// Frame Types, GVRP, Default Priority) are FIXED constants, never derived
// from State.
//
// Unlike Python's, both Ingress Filtering columns follow the switchport mode, as
// in the M4300 captures: Enable for access and trunk ports, Disable for general
// ones. ASSUMED: also on the S3300, whose capture has Disable on every port, and
// that the columns change together with the mode.
func (f *CliFace) renderPvids() string {
	headers := []string{"Interface", "Port", "Port", "Acceptable", "Ingress", "Ingress", "GVRP", "Default"}
	widths := []int{9, 10, 8, 11, 10, 9, 7, 8}
	var rows [][]string
	for _, p := range f.physPorts() {
		pvid := 1
		if v, ok := f.state.Pvids[p]; ok {
			pvid = v
		}
		pvidStr := strconv.Itoa(pvid)
		current := pvidStr
		if f.state.ModelKey == "gsm7252ps" && f.state.Ports[p].InLAG {
			current = "0" // as captured
		}
		filter := enableDisable(f.state.ingressFiltering(p))
		rows = append(rows, []string{f.iface(p), pvidStr, current, "Admit All", filter, filter, "Enable", "0"})
	}
	return cliTable(headers, widths, rows)
}

// --- show mac-addr-table (cli_fastpath.py:239-248) --------------------------

// renderMacTable mirrors Python `render_mac_table` (cli_fastpath.py:
// 239-248): IfIndex is State.BridgePorts[MacSim.BridgePort] when a join
// entry exists, else MacSim.BridgePort itself (the seed's own bridge-port
// number standing in directly, for every seed with no BridgePorts join
// map at all).
func (f *CliFace) renderMacTable() string {
	headers := []string{"VLAN ID", "MAC Address", "Interface", "IfIndex", "Status"}
	widths := []int{7, 18, 21, 7, 12}
	var rows [][]string
	for _, m := range f.state.Macs {
		ifIndex := m.BridgePort
		if joined, ok := f.state.BridgePorts[m.BridgePort]; ok {
			ifIndex = joined
		}
		iface := fmt.Sprintf("1/0/%d", ifIndex)
		if sim, ok := f.state.Ports[ifIndex]; ok {
			iface = sim.Name
		}
		rows = append(rows, []string{
			strconv.Itoa(m.Vlan), cliMacHex(m.MacBytes[:]), iface, strconv.Itoa(ifIndex), "Learned",
		})
	}
	return cliTable(headers, widths, rows)
}

// --- show lldp remote-device all (cli_fastpath.py:254-269) -----------------

// renderLLDP is the table of the neighbours, whose first header line is only "Local".
// A name or port ID that is too long is cut, and the M4300-16X has two more columns,
// with a line for each of their values.
func (f *CliFace) renderLLDP() string {
	headers := []string{"Interface", "RemID", "Chassis ID", "Port ID", "System Name"}
	widths := []int{9, 8, 20, 18, 18}
	withOUIs := f.state.ModelKey == "m4300-16x"
	if withOUIs {
		headers, widths = append(headers, "OUI", "OUI Subtype"), append(widths, 11, 11)
	}
	var rows [][]string
	for _, n := range f.state.Lldp {
		row := []string{f.iface(n.LocalPort), strconv.Itoa(n.RemIdx), cliCut(n.chassisText(), 20), cliCut(n.portIDText(), 18), cliCut(n.SysName, 18)}
		if withOUIs {
			for _, oui := range n.OUIs {
				rows = append(rows, append(row, fmt.Sprintf("0x%06x", oui[0]), fmt.Sprintf("0x%02x", oui[1])))
				row = []string{"", "", "", "", ""}
			}
		}
		if row[0] != "" {
			rows = append(rows, row)
		}
	}
	title := []string{"LLDP Remote Device Summary", "", "Local"}
	return strings.Join(title, "\n") + "\n" + cliTable(headers, widths, rows)
}

// cliCut shortens a text that does not fit into its column. The captures show it of
// names, as in "sw-netgear-gsm ..."; that IDs are cut the same way is assumed.
func cliCut(text string, width int) string {
	if len(text) <= width {
		return text
	}
	return text[:width-4] + " ..."
}

// --- show poe port info all (cli_fastpath.py:275-345) -----------------------

// cliPoeStatusText is the Status-column text a real switch prints for one
// PSE port, mirroring Python `_poe_status_text` (cli_fastpath.py:275-300)
// EXACTLY, including its side effect: a positive CliStatusLagReads is
// CONSUMED (decremented) by this call, mirroring "rendering it consumes
// the lag, exactly as re-reading the table on the device eventually shows
// the new state." See PoeSim.CliStatusLagReads's own doc comment
// (state.go) for the hardware measurement this reproduces.
func cliPoeStatusText(psim *PoeSim) string {
	if psim.CliStatusLagReads > 0 {
		psim.CliStatusLagReads--
		return "Disabled"
	}
	if !psim.Admin {
		return "Disabled"
	}
	if psim.Detect == 3 {
		return "Delivering Power"
	}
	if psim.Detect == 4 || psim.Detect == 6 {
		return "Fault"
	}
	return "Searching"
}

// renderPoE is "show poe port info all". The M4300 has no Temperature column, as
// its capture. The current, voltage and temperature are not real: nothing reads
// them.
func (f *CliFace) renderPoE() string {
	m4300 := f.isM4300()
	headers := []string{"Intf", "High Power", "Max Power (mW)", "Class", "Power (mW)", "Output Current (mA)", "Output Voltage (V)"}
	widths := []int{7, 11, 15, 9, 11, 20, 19}
	if !m4300 {
		headers = append(headers, "Temperature")
		widths = append(widths, 13)
	}
	headers = append(headers, "Status", "Fault Status")
	widths = append(widths, 18, 13)

	var rows [][]string
	for _, p := range sortedIntKeys(f.state.Poe) {
		psim := f.state.Poe[p]
		status := cliPoeStatusText(psim)
		outputVoltage := "0"
		if psim.deliveredMw() != 0 {
			outputVoltage = "54"
		}
		row := []string{
			f.iface(p), yesNo(f.state.PoeConfig[p].HighPower), strconv.Itoa(f.state.PoeConfig[p].MaxPowerMw), f.state.poeClassText(p, ""),
			strconv.Itoa(psim.deliveredMw()), "0", outputVoltage,
		}
		if !m4300 {
			row = append(row, "30")
		}
		row = append(row, status, "No Error")
		rows = append(rows, row)
	}
	return cliTable(headers, widths, rows)
}

// --- show environment (cli_fastpath.py:351-394) ------------------------

// renderEnvironment mirrors Python `render_environment` (cli_fastpath.py:
// 351-394): a "Temp (C)"/"Fan Speed, RPM" leading summary pair (falling
// back to the FIXED constants "36"/"Not Supported" when State.Sensors
// carries no temperature/fan entry at all -- never derived from anything
// else), then the three sub-tables (Temperature Sensors: / Fans: / the
// M4300-vs-else PSU header), each with its full column set.
func (f *CliFace) renderEnvironment() string {
	var temps, fans, psus []SensorSim
	for _, s := range f.state.Sensors {
		switch s.Kind {
		case "temperature":
			temps = append(temps, s)
		case "fan":
			fans = append(fans, s)
		case "power":
			psus = append(psus, s)
		}
	}

	summaryTemp := "36"
	if len(temps) > 0 {
		summaryTemp = temps[0].Raw
	}
	summaryFan := "Not Supported"
	if len(fans) > 0 {
		summaryFan = fans[0].Raw
	}

	out := []string{
		cliDotted("Temp (C)", summaryTemp),
		cliDotted("Fan Speed, RPM", summaryFan),
		"",
		"Temperature Sensors:",
	}

	var tempRows [][]string
	for i, s := range temps {
		tempRows = append(tempRows, []string{"1", strconv.Itoa(i + 1), s.Instance, s.Raw, "Normal", "55"})
	}
	out = append(out, cliTable(
		[]string{"Unit", "Sensor", "Description", "Temp (C)", "State", "Max_Temp (C)"},
		[]int{4, 6, 16, 10, 14, 14},
		tempRows,
	))

	out = append(out, "", "Fans:")
	var fanRows [][]string
	for i, s := range fans {
		fanRows = append(fanRows, []string{"1", strconv.Itoa(i + 1), s.Instance, "Fixed", s.Raw, "Not Supported", "Operational"})
	}
	out = append(out, cliTable(
		[]string{"Unit", "Fan", "Description", "Type", "Speed", "Duty", "State"},
		[]int{4, 3, 14, 9, 13, 13, 14},
		fanRows,
	))

	psuHeader := "Power supplies:"
	if f.isM4300() {
		psuHeader = "Power Modules:"
	}
	out = append(out, "", psuHeader)
	var psuRows [][]string
	for i, s := range psus {
		psuRows = append(psuRows, []string{"1", strconv.Itoa(i + 1), s.Instance, "Fixed", "Operational"})
	}
	out = append(out, cliTable(
		[]string{"Unit", "Power supply", "Description", "Type", "State"},
		[]int{4, 12, 16, 10, 14},
		psuRows,
	))

	return strings.Join(out, "\n")
}

// --- show interface ethernet <iface> (cli_fastpath.py:400-418) -------------

// renderInterfaceCounters is "show interface ethernet <iface>": the lines of the
// captures that the library reads, in their words and order. The rest is left out, such
// as the packets by size and the spanning tree's counters. A nil counter shows as 0.
func (f *CliFace) renderInterfaceCounters(port int) string {
	sim := f.state.Ports[port]
	if sim == nil {
		sim = &PortSim{}
	}
	var lines []string
	for _, line := range []struct {
		label string
		value uint64
	}{
		{"Total Packets Received (Octets)", total(sim.RxOctets)},
		{},
		{"Total Packets Received Without Errors", sim.rxPackets()},
		{"Unicast Packets Received", total(sim.RxUcast)},
		{"Multicast Packets Received", total(sim.RxMcast)},
		{"Broadcast Packets Received", total(sim.RxBcast)},
		{},
		{"Receive Packets Discarded", total(sim.RxDiscards)},
		{},
		{"Total Packets Received with MAC Errors", total(sim.RxErrors)},
		{"Jabbers Received", total(sim.RxJabbers)},
		{"Fragments Received", total(sim.RxFragments)},
		{"Undersize Received", total(sim.RxTooShort)},
		{"Alignment Errors", total(sim.RxAlignmentErrors)},
		{"FCS Errors", total(sim.RxFCSErrors)},
		{},
		{"Total Packets Transmitted (Octets)", total(sim.TxOctets)},
		{},
		{"Total Packets Transmitted Successfully", sim.txPackets()},
		{"Unicast Packets Transmitted", total(sim.TxUcast)},
		{"Multicast Packets Transmitted", total(sim.TxMcast)},
		{"Broadcast Packets Transmitted", total(sim.TxBcast)},
		{},
		{"Transmit Packets Discarded", total(sim.TxDiscards)},
		{},
		{"Total Transmit Errors", total(sim.TxErrors)},
		{},
		{"Single Collision Frames", total(sim.SingleCollisions)},
		{"Multiple Collision Frames", total(sim.MultipleCollisions)},
		{},
	} {
		if line.label == "" {
			lines = append(lines, "")
			continue
		}
		lines = append(lines, cliDotted(line.label, strconv.FormatUint(line.value, 10)))
	}
	return strings.Join(append(lines, cliDotted("Time Since Counters Last Cleared", "1 day 0 hr 0 min 0 sec")), "\n")
}

// renderPortDescription mirrors Python `render_port_description`
// (cli_fastpath.py:462-491): `show port description <iface>`.
//
// Layout transcribed from live output on a GSM7252PS (10.1.5.22,
// 2026-08-03):
//
//	Interface....... 1/0/8
//	ifIndex......... 8
//	Description.....
//	MAC address..... E0:91:F5:0C:D6:DD
//	Bit Offset Val.. 8
//
// An unset description prints the label with NOTHING after it -- which is
// why the parser maps an empty value to nil rather than "". A port the
// switch does not have answers with the same rejection any unknown
// argument gets.
func (f *CliFace) renderPortDescription(iface string) string {
	var port int
	found := false
	for _, p := range f.physPorts() {
		if f.iface(p) == iface {
			port = p
			found = true
			break
		}
	}
	if !found {
		return cliInvalid
	}
	sim := f.state.Ports[port]
	mac := cliMacHex(f.state.NsdpMac[:])
	desc := ""
	if sim.Description != nil {
		desc = *sim.Description
	}
	lines := []string{
		fmt.Sprintf("Interface....... %s", iface),
		fmt.Sprintf("ifIndex......... %d", port),
		strings.TrimRight(fmt.Sprintf("Description..... %s", desc), " "),
		fmt.Sprintf("MAC address..... %s", mac),
		fmt.Sprintf("Bit Offset Val.. %d", port),
	}
	return strings.Join(lines, "\n")
}

// --- show users / show ip http / show telnetcon / show ip ssh ------------
//
// PRINCIPLE-5 NOTE: Python's virtual CLI face has NO renderer for any of
// these four commands at pin b26eb1f -- UserSim's own doc comment says so
// explicitly ("The CLI face has no `show users` yet"), and cli_fastpath.py
// has no render_users/render_services function to port. The shapes below
// are grounded in parse_users'/parse_services' own docstring transcripts
// (protocols/cli/parse.py, pin b26eb1f) rather than in an existing Python
// fake renderer -- see fastpath/parse.go's matching principle-5 note for
// the parser side of the same gap.

// cliDottedColon renders one "Label: .......... value" dotted-leader line,
// the format `show ip ssh` alone uses among every FASTPATH scalar command:
// a trailing colon BEFORE the dots (measured: "Administrative Mode:
// .......... Enabled"). Every other cliDotted call in this file omits the
// colon; see fastpath/parse.go's parseServices doc comment for why
// `show ip ssh` needs the split.
func cliDottedColon(label, value string) string {
	return cliDotted(label+":", value)
}

// cliUsersTable renders headers1/headers2/rows as FASTPATH's `show users`
// fixed-width table shape: TWO header lines (the real device wraps "User
// Name"/"SNMPv3 Access Mode"/etc. over two rows) above the ruler, mirroring
// the transcript in parse_users' own doc comment (parse.py:779-782, pin
// b26eb1f). A dedicated helper rather than a second cliTable overload: this
// is the only FASTPATH table this package renders with more than one
// header line.
func cliUsersTable(headers1, headers2 []string, widths []int, rows [][]string) string {
	ljust := func(s string, w int) string {
		if len(s) >= w {
			return s
		}
		return s + strings.Repeat(" ", w-len(s))
	}
	line := func(cells []string) string {
		parts := make([]string, len(widths))
		for i, w := range widths {
			cell := ""
			if i < len(cells) {
				cell = cells[i]
			}
			parts[i] = ljust(cell, w)
		}
		return strings.Join(parts, " ")
	}
	lines := []string{line(headers1), line(headers2)}
	dashes := make([]string, len(widths))
	for i, w := range widths {
		dashes[i] = strings.Repeat("-", w)
	}
	lines = append(lines, strings.Join(dashes, " "))
	for _, row := range rows {
		lines = append(lines, line(row))
	}
	return strings.Join(lines, "\n")
}

// renderUsers renders "show users" from f.state.Users -- see the package
// PRINCIPLE-5 note above. Column widths (24/12/11/14/10) are transcribed
// from parse_users' own docstring transcript, which is the only measured
// column-width evidence available at this pin. Most rows' SNMPv3 columns
// render blank (UserSim.SNMPv3Access/Auth/Encryption default to ""): only
// ONE row anywhere in the pinned Python source has a measured SNMPv3
// value (m4300-24x's admin row -- see SeedM4300_24X).
func (f *CliFace) renderUsers() string {
	headers1 := []string{"User", "", "SNMPv3", "SNMPv3", "SNMPv3"}
	headers2 := []string{"User Name", "Access Mode", "Access Mode", "Authentication", "Encryption"}
	widths := []int{24, 12, 11, 14, 10}
	var rows [][]string
	for _, u := range f.state.Users {
		rows = append(rows, []string{u.Name, u.CLIAccessMode, u.SNMPv3Access, u.SNMPv3Auth, u.SNMPv3Encryption})
	}
	return cliUsersTable(headers1, headers2, widths, rows)
}

// cliServicePort renders one optional port line, omitted entirely (not
// printed blank) when sim.CLIPort is nil -- mirroring the measured absence
// of an "SSH Port"/"Telnet Server Port" line on a firmware image that
// genuinely does not print one (see ServiceSim.CLIPort's doc comment).
func cliServicePort(dotted func(label, value string) string, label string, sim ServiceSim) string {
	if sim.CLIPort == nil {
		return ""
	}
	return "\n" + dotted(label, strconv.Itoa(*sim.CLIPort))
}

// cliServiceSessions renders the line with the number of sessions allowed, if any.
func cliServiceSessions(dotted func(label, value string) string, label string, sim ServiceSim) string {
	if sim.MaxSessions == nil {
		return ""
	}
	return "\n" + dotted(label, strconv.Itoa(*sim.MaxSessions))
}

// cliServicePresent renders the line about the certificate or host keys, if any.
func cliServicePresent(dotted func(label, value string) string, label string, sim ServiceSim) string {
	if sim.Present == "" {
		return ""
	}
	return "\n" + dotted(label, sim.Present)
}

// renderHTTPService renders "show ip http", which carries BOTH the plain
// and secure web servers in one command, mirroring the transcript in
// parse_services' own doc comment ("HTTP Mode (Unsecure)"/"HTTP Port"/
// "HTTP Mode (Secure)"/"Secure Port").
//
// That was captured on the gsm7252ps and m4300-24x only. ASSUMED for the
// m4300-16x and gsm7228ps, on which nobody has recorded the command.
func (f *CliFace) renderHTTPService() string {
	http := f.state.Services["http"]
	https := f.state.Services["https"]
	generating := ""
	if https.Present != "" {
		word := noCertificate
		if https.Generating != "" {
			if https.GeneratingShows > 0 {
				https.GeneratingShows--
				word = https.Generating
				f.state.Services["https"] = https
			} else if made, err := selfSigned(f.state.Mgmt.Address); err == nil {
				f.state.presentCertificate(made)
				https = f.state.Services["https"]
			}
		}
		generating = "\n" + cliDotted("Certificate Generation in Progress", word)
	}
	return cliDotted("HTTP Mode (Unsecure)", enableWord(http.Enabled)) +
		cliServicePort(cliDotted, "HTTP Port", http) +
		cliServiceSessions(cliDotted, "Maximum Allowable HTTP Sessions", http) +
		"\n" + cliDotted("HTTP Mode (Secure)", enableWord(https.Enabled)) +
		cliServicePort(cliDotted, "Secure Port", https) +
		cliServiceSessions(cliDotted, "Maximum Allowable HTTPS Sessions", https) +
		cliServicePresent(cliDotted, "Certificate Present", https) + generating
}

// enableWord is FASTPATH's long-form Enabled/Disabled spelling, used by
// `show ip http` and `show ip ssh` (see enabledText's doc comment for the
// two spellings this package's parser accepts back).
func enableWord(on bool) string {
	if on {
		return "Enabled"
	}
	return "Disabled"
}

// enableWordShort is FASTPATH's short-form Enable/Disable spelling, used by
// `show telnetcon`'s "Telnet Server Admin Mode" line (measured verbatim in
// parse_services' own doc comment).
func enableWordShort(on bool) string {
	if on {
		return "Enable"
	}
	return "Disable"
}

// renderTelnetService renders "show telnetcon" -- NOT "show telnet" -- the
// INBOUND telnet server, mirroring parse_services' own doc comment.
func (f *CliFace) renderTelnetService() string {
	telnet := f.state.Services["telnet"]
	newSessions := ""
	if telnet.NewSessions != "" {
		newSessions = "\n" + cliDotted("Allow New Telnet Sessions", telnet.NewSessions)
	}
	return cliDotted("Telnet Server Admin Mode", enableWordShort(telnet.Enabled)) +
		cliServiceSessions(cliDotted, "Maximum Number of Remote Connection Sessions", telnet) +
		cliServicePort(cliDotted, "Telnet Server Port", telnet) + newSessions
}

// renderSSHService renders "show ip ssh", whose labels carry a trailing
// colon before the dotted leader -- unlike every other FASTPATH scalar
// command (see cliDottedColon).
func (f *CliFace) renderSSHService() string {
	ssh := f.state.Services["ssh"]
	generating := ""
	if ssh.Present != "" {
		word := "None"
		if ssh.Generating != "" {
			if ssh.GeneratingShows > 0 {
				ssh.GeneratingShows--
				word = ssh.Generating
			} else {
				ssh = f.hostKeyMade(ssh)
			}
			f.state.Services["ssh"] = ssh
		}
		generating = "\n" + cliDottedColon("Key Generation In Progress", word)
	}
	return cliDottedColon("Administrative Mode", enableWord(ssh.Enabled)) +
		cliServicePort(cliDottedColon, "SSH Port", ssh) +
		cliServiceSessions(cliDottedColon, "Max SSH Sessions Allowed", ssh) +
		cliServicePresent(cliDottedColon, "Keys Present", ssh) + generating
}

// hostKeyMade puts the key that was being generated among those that are present.
func (*CliFace) hostKeyMade(ssh ServiceSim) ServiceSim {
	if ssh.Present == "None" {
		ssh.Present = ssh.Generating
	} else if ssh.Present != ssh.Generating {
		ssh.Present = "Both"
	}
	ssh.Generating = ""
	return ssh
}
