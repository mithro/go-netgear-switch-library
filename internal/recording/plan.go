// Package recording makes one careful, read-only recording of a switch: the bytes of a
// command line session, web pages, SNMP tables and an NSDP reply. What it may send is
// a fixed list ([Plan]), and a guard at each connection refuses anything else.
package recording

import (
	"fmt"
	"regexp"
	"slices"
	"strings"

	"github.com/mithro/go-netgear-switch-library/fastpath"
	"github.com/mithro/go-netgear-switch-library/model"
	"github.com/mithro/go-netgear-switch-library/nsdp"
	"github.com/mithro/go-netgear-switch-library/webui"
)

// Page is a web page to read.
type Page struct {
	Path string // with the query, without the session
	// Guessed says that the address was never seen on this model, only on a relative.
	Guessed bool
}

// Plan is all that may be sent to one switch over one interface, in this order.
type Plan struct {
	Tables   []string   // SNMP tables, read with GETNEXT
	Values   []string   // SNMP values, read with GET
	Tags     []nsdp.Tag // NSDP, all in one read
	Commands []string   // one is sent only when the one before it is done
	Pages    []Page     // read with GET
}

// tables are asked for on every SNMP model. A switch without one gives no rows.
var tables = []string{
	"1.3.6.1.2.1.1",        // system: firmware, names
	"1.3.6.1.2.1.2.2.1",    // ifTable
	"1.3.6.1.2.1.31.1.1.1", // ifXTable
	"1.3.6.1.2.1.10.7",     // EtherLike-MIB: duplex, flow control
	"1.3.6.1.2.1.26",       // MAU-MIB: speeds
	"1.3.6.1.2.1.16.1",     // RMON: counters
	"1.0.8802.1.1.2.1.4",   // LLDP: neighbours
	"1.3.6.1.2.1.105",      // PoE
	"1.3.6.1.2.1.4.34.1",   // ipAddressTable: IPv6 addresses
}

// vendorTables are below the model's vendor OID: Netgear's port table, the list of LAGs
// and that of their members, the PoE group, and the management address with IPv6.
var vendorTables = []string{".1.2.13", ".1.2.2.2", ".1.2.2.3", ".15", ".1.2.3"}

// saveStatus has the two values of SAVE-1: agentSaveConfig and agentSaveConfigStatus.
// Reading them changes nothing.
var saveStatus = []string{".1.3.1.0", ".1.3.11.0"}

// tags are those that the library reads. None is a password or an action.
var tags = []nsdp.Tag{
	nsdp.TagModel, nsdp.TagMAC, nsdp.TagHostname, nsdp.TagPortName, nsdp.TagIPAddress,
	nsdp.TagNetmask, nsdp.TagGateway, nsdp.TagFirmwareVer1, nsdp.TagDHCPMode,
	nsdp.TagPortCount, nsdp.TagSerialNumber, nsdp.TagVLANEngine, nsdp.TagPortStatus,
	nsdp.TagPortStatistics, nsdp.TagVLANMembers, nsdp.TagPortPVID, nsdp.TagQOSEngine,
	nsdp.TagPortMirroring, nsdp.TagIGMPSnooping, nsdp.TagBroadcastFiltering,
	nsdp.TagLoopDetection,
}

const (
	enableCommand = "enable"
	pagerCommand  = "terminal length 0"
	exitCommand   = "exit"
)

// showRE is what every other command must look like.
var showRE = regexp.MustCompile(`^show +[a-z0-9][a-z0-9 /-]*$`)

// The switch takes a command that is cut short, so each beginning of these counts.
func allowedCommand(line string) bool {
	if line == enableCommand || line == pagerCommand || line == exitCommand {
		return true
	}
	if !showRE.MatchString(line) {
		return false
	}
	words := strings.Fields(line)
	switch {
	case strings.HasPrefix("tech-support", words[1]):
		return false // long, and full of secrets
	case strings.HasPrefix("running-config", words[1]):
		// By the manual, "show running-config NAME.scr" writes a file.
		return len(words) == 4 && words[1] == "running-config" && words[2] == "interface"
	}
	return true
}

// denyRE has words that no address of a page to read contains.
var denyRE = regexp.MustCompile(`(?i)reboot|reload|restart|reset|factory|default|delete|clear|erase|save|upgrade|update|upload|download|logout|logoff|applyConfig|poweroff|cycle|start|copy|_rw\b|/a1\b`)

func allowedPage(path string) bool { return !denyRE.MatchString(path) }

// allowedOID says whether oid is in a table or value that this package may read, on
// any model.
func allowedOID(oid string) bool {
	below := func(base string) bool { return oid == base || strings.HasPrefix(oid, base+".") }
	if slices.ContainsFunc(tables, below) {
		return true
	}
	for _, m := range model.Models() {
		base := m.SNMPVendorBase
		if base == "" {
			continue
		}
		if slices.ContainsFunc(vendorTables, func(table string) bool { return below(base + table) }) ||
			slices.ContainsFunc(saveStatus, func(value string) bool { return oid == base+value }) {
			return true
		}
	}
	return false
}

// For returns the plan for m over backend. ports are for the commands that name one
// port; none means port 1.
func For(m *model.SwitchModel, backend model.Backend, ports []int) (Plan, error) {
	if !m.HasBackend(backend) && (backend != model.BackendConsole || !m.HasCommandLine()) {
		return Plan{}, fmt.Errorf("model %q has no %s: %w", m.Key, backend, model.ErrUnsupportedCapability)
	}
	for _, port := range ports {
		if port < 1 || port > m.PortCount {
			return Plan{}, fmt.Errorf("model %q has no port %d: %w", m.Key, port, model.ErrConfig)
		}
	}
	if len(ports) == 0 {
		ports = []int{1}
	}
	switch backend {
	case model.BackendSNMP:
		plan := Plan{Tables: slices.Clone(tables)}
		if base := m.SNMPVendorBase; base != "" {
			for _, table := range vendorTables {
				plan.Tables = append(plan.Tables, base+table)
			}
			for _, value := range saveStatus {
				plan.Values = append(plan.Values, base+value)
			}
		}
		return plan, nil
	case model.BackendNSDP:
		return Plan{Tags: slices.Clone(tags)}, nil
	case model.BackendSSH, model.BackendTelnet, model.BackendConsole:
		commands, err := commandsFor(m, ports)
		return Plan{Commands: commands}, err
	case model.BackendHTTP:
		pages, err := pagesFor(m)
		return Plan{Pages: pages}, err
	default:
		return Plan{}, fmt.Errorf("nothing is recorded over %s: %w", backend, model.ErrUnsupportedCapability)
	}
}

// longCommand is longer than a line of 80 characters, to see how a switch echoes one. No
// command that only shows something is that long by itself, so this one has spaces in it.
// If a switch does not take them it says so, which does no harm.
var longCommand = "show" + strings.Repeat(" ", 80) + "version"

func commandsFor(m *model.SwitchModel, ports []int) ([]string, error) {
	spec, err := fastpath.CLISpec(m)
	if err != nil {
		return nil, err
	}
	plan := []string{
		enableCommand,
		spec.InterfaceStats(1), // some 80 lines while the pager is on, to see it
		pagerCommand,
	}
	commands := []string{
		spec.VersionCmd, longCommand, spec.HostsCmd, "show ip http", "show telnetcon", "show ip ssh",
		spec.PortStatusCmd, spec.VlanBriefCmd, spec.VlanDetail(1), spec.PvidCmd, spec.LldpCmd, spec.NetworkCmd,
	}
	if m.PoEPortCount > 0 {
		commands = append(commands, spec.PoeBudgetCmd, spec.PoeCmd, "show poe port configuration all")
	}
	for _, port := range ports {
		name := spec.Iface(port)
		commands = append(commands,
			"show running-config interface "+name, "show interface "+name, spec.InterfaceStats(port),
			"show port description "+name, "show lldp remote-device detail "+name)
	}
	for i, command := range commands {
		if command != "" && !slices.Contains(commands[:i], command) {
			plan = append(plan, command)
		}
	}
	return append(plan, exitCommand, exitCommand), nil // out of enable, out of the session
}

// The scripts of a managed switch's web UI decide what its forms send. With them and a saved
// page a browser shows that without the switch, see SERVICES-1 in docs/hardware-findings.md.
var (
	// sharedScripts are on the GSM7252PS, S3300 and M4300-24X: the Python project has the
	// SHA-256 of each.
	sharedScripts = []string{"xui_common", "xui_submit", "xui_shed", "xui_map", "xui_load", "xui_oem", "xui_oem_util", "_xeobj_enum"}
	// siteScripts are too, except that the last one is only named by the pages of the M4300s.
	siteScripts = []string{"NetGearAppJS", "NetGearGlobalJS"}
	// helperScripts are named by the pages of the M4300s only.
	helperScripts = []string{"_xeobj_jsvars", "_xeobj_validate", "_xeobj_buttonStyles", "xui_types", "xui_error", "xui_debug"}
	// m4300Scripts are the rest that these pages name.
	m4300Scripts = []string{"sprintf", "_xeobj_refresh_profiles", "xui_jspagination"}
	// baseScripts are those of the page's frame, as jQuery, on the S3300 and M4300s.
	baseScripts = []string{"rollover", "xui_enhancements", "chosen.jquery", "jquery.nanoscroller.min"}
)

func scripts(directory string, names ...string) []string {
	paths := make([]string, len(names))
	for i, name := range names {
		paths[i] = directory + name + ".js"
	}
	return paths
}

func pagesFor(m *model.SwitchModel) ([]Page, error) {
	spec, err := webui.HTTPSpec(m)
	if err != nil {
		return nil, err
	}
	var pages []Page
	add := func(guessed bool, paths ...string) {
		for _, path := range paths {
			if path != "" && !slices.ContainsFunc(pages, func(p Page) bool { return p.Path == path }) {
				pages = append(pages, Page{path, guessed})
			}
		}
	}
	add(false, spec.DashboardPath, spec.PortConfigPath, spec.StatsPath, spec.SysinfoPath, spec.VlanConfigPath,
		spec.PoEConfigPath, spec.PoEStatusPath, spec.PoEBudgetPath, spec.LLDPPath, spec.IPv6Path)
	services := []string{spec.HTTPServicePath, spec.HTTPSServicePath, spec.SSHServicePath, spec.TelnetServicePath}
	if m.Key != "m4300-16x" { // nobody has seen them there
		add(false, services...)
	}
	if m.Key != "gs305ep" { // its reader never opens that page
		add(false, spec.PvidPath)
	}
	// A strange answer ends the recording, and another try is another login. So what was
	// never seen comes after all that was, and guessed scripts come last.
	switch m.Key {
	case "gs110emx":
		// Its pages load all three. One may name the page with the setting for NSDP.
		add(true, "/function.js", "/frame.js", "/script.js")
	case "gs105pe":
		// /plus_utility.cgi has the setting for NSDP in the firmware of the GS305E. See NSDP-1.
		add(false, "/function.js")
		add(true, "/plus_utility.cgi")
	case "gsm7252ps":
		add(false, "/ipv6Configuration.html") // its system page has a link to it
		add(false, scripts("/scripts/_xe_", "httpConfiguration", "httpsConfiguration", "sshConfiguration", "telnet",
			"portsConfiguration", "portPvidConfiguration", "vlanConfiguration")...)
		add(false, scripts("/scripts/", slices.Concat(sharedScripts, siteScripts)...)...)
		add(false, scripts("/base/js/", "rollover", "browser")...)
		add(true, scripts("/scripts/", helperScripts...)...)
	case "gsm7228ps":
		// The Python project had these from an S3300 on 2026-08-03, and a 404 for that of SSH.
		add(false, spec.VlanRowsPath, "/httpConfiguration.html", "/httpsConfiguration.html", "/telnet.html")
		add(false, scripts("/scripts/_xe_", "portsConfiguration", "portPvidConfiguration", "vlanConfiguration")...)
		add(false, scripts("/scripts/", slices.Concat(sharedScripts, siteScripts)...)...)
		add(false, scripts("/base/js/", slices.Concat(baseScripts, []string{"browser", "jquery-3.5.1.min", "jquery-ui-1.12.1.min"})...)...)
		add(true, "/ipv6Configuration.html")
		add(true, scripts("/scripts/_xe_", "httpsConfiguration", "telnet")...)
		add(true, scripts("/scripts/", helperScripts...)...)
	case "m4300-24x", "m4300-16x":
		add(false, scripts("/v1/scripts/", slices.Concat(sharedScripts, helperScripts, m4300Scripts)...)...)
		add(false, scripts("/v1/base/js/", slices.Concat(baseScripts, []string{"nav_nls", "sprintf"})...)...)
		if m.Key == "m4300-24x" {
			add(false, scripts("/v1/scripts/", siteScripts...)...)
			add(false, scripts("/v1/base/js/", "browser", "jquery-1.12.4.min", "jquery-ui-1.10.3.custom")...)
		} else {
			add(false, scripts("/v1/base/js/", "jquery-3.6.0.min", "jquery-ui-1.13.1.min")...)
		}
		add(true, services...)
		add(true, "/v1/vlanConfiguration.html")
		if m.PoEPortCount > 0 {
			add(true, "/v1/poeConfiguration.html")
		}
		// The 16X's pages name them with a version behind, or not in full. On the 24X they
		// were added above.
		add(true, scripts("/v1/scripts/", siteScripts...)...)
		add(true, scripts("/v1/base/js/", "browser")...)
	}
	return pages, nil
}

// Lines says what the plan sends, one line each.
func (p Plan) Lines() []string {
	var lines []string
	for _, oid := range p.Tables {
		lines = append(lines, "GETNEXT for each row below "+oid)
	}
	for _, oid := range p.Values {
		lines = append(lines, "GET "+oid)
	}
	if len(p.Tags) > 0 {
		names := make([]string, len(p.Tags))
		for i, tag := range p.Tags {
			names[i] = fmt.Sprintf("%04x", uint16(tag))
		}
		lines = append(lines, "one read of the tags "+strings.Join(names, " "))
	}
	lines = append(lines, p.Commands...)
	for _, page := range p.Pages {
		line := "GET " + page.Path
		if page.Guessed {
			line += "   (guessed address: the switch may not have it)"
		}
		lines = append(lines, line)
	}
	return lines
}

// Requests is the number of entries in the plan. An SNMP table takes one request for
// each row.
func (p Plan) Requests() int {
	n := len(p.Tables) + len(p.Values) + len(p.Commands) + len(p.Pages)
	if len(p.Tags) > 0 {
		n++
	}
	return n
}
