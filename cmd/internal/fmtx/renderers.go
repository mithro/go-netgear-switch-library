package fmtx

import (
	"fmt"
	"strconv"
	"strings"
	"unicode"

	"github.com/mithro/go-netgear-switch-library/model"
)

// PortsTable returns the port states as a table.
func PortsTable(ports []model.PortStatus) string {
	rows := make([][]string, len(ports))
	for i, p := range ports {
		rows[i] = []string{
			strconv.Itoa(p.Port),
			strOrDash(p.Name),
			linkWord(p.LinkUp),
			adminWord(p),
			intOrDash(p.SpeedMbps),
			strOrDash(p.Description),
		}
	}
	return table([]string{"Port", "Name", "Link", "Admin", "Speed", "Description"}, rows)
}

// adminWord says whether a port is turned on, or "unknown" where that is not known,
// with the switch's own word if it says more, as in "unknown (NA)".
func adminWord(p model.PortStatus) string {
	word := enabledWord(p.AdminEnabled)
	if p.AdminUnknown {
		word = "unknown"
	}
	if p.AdminText != "" {
		word += " (" + p.AdminText + ")"
	}
	return word
}

// VlansTable returns the VLANs as a table.
func VlansTable(vlans []model.VLANInfo) string {
	rows := make([][]string, len(vlans))
	for i, v := range vlans {
		rows[i] = []string{
			strconv.Itoa(v.VlanID),
			strOrDash(v.Name),
			formatPorts(v.UntaggedPorts),
			formatPorts(v.TaggedPorts),
		}
	}
	return table([]string{"VLAN", "Name", "Untagged", "Tagged"}, rows)
}

// PvidsTable returns the default VLAN of each port as a table.
func PvidsTable(pvids []model.Pvid) string {
	rows := make([][]string, len(pvids))
	for i, p := range pvids {
		rows[i] = []string{strconv.Itoa(p.Port), strconv.Itoa(p.Vlan)}
	}
	return table([]string{"Port", "PVID"}, rows)
}

// LldpTable returns the LLDP neighbours as a table.
func LldpTable(neighbors []model.LLDPNeighbor) string {
	rows := make([][]string, len(neighbors))
	for i, n := range neighbors {
		rows[i] = []string{
			strconv.Itoa(n.LocalPort),
			strOrDash(n.RemoteSysName),
			strOrDash(n.RemotePortID),
			strOrDash(n.RemotePortDesc),
			strOrDash(n.RemoteChassisID),
		}
	}
	return table([]string{"Port", "Neighbor", "RemotePortId", "RemotePortDesc", "ChassisID"}, rows)
}

// MacsTable returns the MAC address table as text.
func MacsTable(entries []model.MacEntry) string {
	rows := make([][]string, len(entries))
	for i, e := range entries {
		rows[i] = []string{e.Mac, strconv.Itoa(e.Port), intOrDash(e.VlanID)}
	}
	return table([]string{"MAC", "Port", "VLAN"}, rows)
}

// StatsTable returns the port counters as a table.
func StatsTable(stats []model.PortStats) string {
	rows := make([][]string, len(stats))
	for i, s := range stats {
		rows[i] = []string{
			strconv.Itoa(s.Port),
			uint64OrDash(s.RxBytes),
			uint64OrDash(s.TxBytes),
			uint64OrDash(s.RxPackets),
			uint64OrDash(s.TxPackets),
			uint64OrDash(s.RxErrors),
			uint64OrDash(s.RxFCSErrors),
			uint64OrDash(s.TxErrors),
		}
	}
	return table([]string{"Port", "RxBytes", "TxBytes", "RxPackets", "TxPackets", "RxErrors", "RxFCSErrors", "TxErrors"}, rows)
}

// SensorsTable returns the sensor readings as a table, with values rounded to
// six significant digits.
func SensorsTable(sensors []model.Sensor) string {
	rows := make([][]string, len(sensors))
	for i, s := range sensors {
		rows[i] = []string{s.Name, s.Kind, pyG(s.Value), s.Unit}
	}
	return table([]string{"Sensor", "Kind", "Value", "Unit"}, rows)
}

// UsersTable returns the login accounts as a table.
func UsersTable(users []model.SwitchUser) string {
	rows := make([][]string, len(users))
	for i, u := range users {
		rows[i] = []string{u.Name, u.AccessMode, boolOrDash(u.Privileged)}
	}
	return table([]string{"user", "access mode", "privileged"}, rows)
}

// ServicesTable returns the management services as a table.
func ServicesTable(services []model.ServiceStatus) string {
	rows := make([][]string, len(services))
	for i, s := range services {
		rows[i] = []string{s.Name, pyBool(s.Enabled), intOrDash(s.Port)}
	}
	return table([]string{"service", "enabled", "port"}, rows)
}

// SyslogText returns the remote logging settings, followed by a table of
// collectors or "collectors: none".
func SyslogText(cfg model.SyslogConfig) string {
	head := []string{
		fmt.Sprintf("enabled:    %s", pyBool(cfg.Enabled)),
		fmt.Sprintf("local port: %d", cfg.LocalPort),
	}
	if len(cfg.Servers) == 0 {
		return strings.Join(append(head, "collectors: none"), "\n")
	}
	rows := make([][]string, len(cfg.Servers))
	for i, s := range cfg.Servers {
		rows[i] = []string{s.Host, strconv.Itoa(s.Port), strconv.Itoa(s.Severity), pyBool(s.Active)}
	}
	rendered := table([]string{"collector", "port", "severity", "active"}, rows)
	return strings.Join(append(head, "collectors:", rendered), "\n")
}

// EventLogText returns the event log, newest first. The age is "-" where it
// could not be computed from the switch's clock.
func EventLogText(log model.EventLog) string {
	head := fmt.Sprintf("events logged since the switch started: %d", log.Total)
	if len(log.Events) == 0 {
		return head + "\nno events"
	}
	rows := make([][]string, len(log.Events))
	for i, e := range log.Events {
		age := "-"
		if e.AgeSeconds != nil {
			age = strconv.FormatInt(*e.AgeSeconds, 10)
		}
		rows[i] = []string{age, e.TimeText, strings.TrimRightFunc(e.Message, unicode.IsSpace)}
	}
	return head + "\n" + table([]string{"age (s)", "time (as the switch states it)", "event"}, rows)
}

// DetectedModelText returns the result of identifying a switch. The key is
// "(unmatched)" when the switch is not a registered model.
func DetectedModelText(d model.DetectedModel) string {
	key := "(unmatched)"
	if d.Key != nil && *d.Key != "" {
		key = *d.Key
	}
	return strings.Join([]string{
		fmt.Sprintf("key:           %s", key),
		fmt.Sprintf("sys_descr:     %s", strOrDash(d.SysDescr)),
		fmt.Sprintf("sys_object_id: %s", strOrDash(d.SysObjectID)),
	}, "\n")
}

// NsdpDeviceText returns the main fields of an NSDP device record. The JSON
// output has the rest: ports, VLANs, QoS and mirroring.
func NsdpDeviceText(d model.NsdpDevice) string {
	return strings.Join([]string{
		fmt.Sprintf("model:    %s", d.Model),
		fmt.Sprintf("mac:      %s", d.Mac),
		fmt.Sprintf("hostname: %s", strOrDash(d.Hostname)),
		fmt.Sprintf("ip:       %s", strOrDash(d.IP)),
		fmt.Sprintf("netmask:  %s", strOrDash(d.Netmask)),
		fmt.Sprintf("gateway:  %s", strOrDash(d.Gateway)),
		fmt.Sprintf("firmware: %s", strOrDash(d.FirmwareVersion)),
		fmt.Sprintf("serial:   %s", strOrDash(d.SerialNumber)),
		fmt.Sprintf("ports:    %s", intOrDash(d.PortCount)),
	}, "\n")
}

// MgmtIPText returns the management address settings.
func MgmtIPText(cfg model.MgmtIPConfig) string {
	return strings.Join([]string{
		fmt.Sprintf("mode:    %s", string(cfg.Mode)),
		fmt.Sprintf("address: %s", strOrDash(cfg.Address)),
		fmt.Sprintf("netmask: %s", strOrDash(cfg.Netmask)),
		fmt.Sprintf("gateway: %s", strOrDash(cfg.Gateway)),
		fmt.Sprintf("mac:     %s", strOrDash(cfg.BaseMac)),
	}, "\n")
}

// IPv6Text returns the IPv6 side of the management interface, with a line for each
// address and gateway.
func IPv6Text(cfg model.IPv6Config) string {
	onOff := func(v *bool) string {
		switch {
		case v == nil:
			return "-"
		case *v:
			return "on"
		}
		return "off"
	}
	lines := []string{
		"ipv6:       " + onOff(cfg.Enabled),
		"interface:  " + strOrDash(cfg.Interface),
		"dhcpv6:     " + onOff(cfg.DHCP),
		"autoconfig: " + onOff(cfg.Autoconfig),
	}
	if len(cfg.Addresses) == 0 {
		lines = append(lines, "address:    none")
	}
	for _, a := range cfg.Addresses {
		line := fmt.Sprintf("address:    %s/%d (%s", a.Address, a.PrefixLen, a.Scope)
		switch {
		case a.Origin != nil:
			line += ", " + *a.Origin
		case a.OriginText != nil:
			line += fmt.Sprintf(", the switch says %q", *a.OriginText)
		}
		lines = append(lines, line+")")
	}
	if len(cfg.Gateways) == 0 {
		lines = append(lines, "gateway:    none")
	}
	for _, g := range cfg.Gateways {
		lines = append(lines, "gateway:    "+g)
	}
	return strings.Join(lines, "\n")
}

// HostnameText returns name unchanged. It exists to be passed to [Emit].
func HostnameText(name string) string { return name }

// SnapshotText returns a snapshot with one section for each kind of data. The
// management address section is left out when the backend could not read it.
func SnapshotText(data model.SwitchData) string {
	sections := []string{
		fmt.Sprintf("# %s @ %s", data.Model, data.Host),
		"## Ports", PortsTable(data.Ports),
		"## PoE", PoeTable(data.PoE),
		"## VLANs", VlansTable(data.Vlans),
		"## PVIDs", PvidsTable(data.Pvids),
		"## LLDP", LldpTable(data.Lldp),
		"## MACs", MacsTable(data.Macs),
		"## Sensors", SensorsTable(data.Sensors),
	}
	if data.MgmtIP != nil {
		sections = append(sections, "## Mgmt IP", MgmtIPText(*data.MgmtIP))
	}
	return strings.Join(sections, "\n")
}
