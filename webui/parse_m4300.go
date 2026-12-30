package webui

// Ported field-for-field from
// src/netgear_switch/protocols/http/parse.py at pin b26eb1f in
// python-netgear-switch-library (frozen snapshot worktree
// go-port-pin-b26eb1f). Any discrepancy between this file and that pin is a
// bug in this file, not a deliberate deviation, unless called out in a
// comment.
//
// This file carries the HTMLDialectM4300 dialect's own parsers -- source
// lines 540-838 (_CHEETAH_CELL_RE, parse_cheetah_rows,
// parse_m4300_port_status/stats/pvids/vlans/macs/sysinfo/sensors) -- plus
// _FASTPATH_IFACE_RE/_expand_port_list (source lines 665-699), which are
// shared with parse_xe.go's XE_FASTPATH/S3300 vlan-member-list parsers
// (both dialects render the SAME "1/0/N - 1/0/M, lag K" egress-list syntax).
// GROUNDED in real M4300-24X captures (webui/testdata/http/m4300_*.html),
// live cross-verified against SNMP on 10.1.5.13 (dossier D-HTTP-P §2.6).
//
// # Cheetah field-comment addressing
//
// Every M4300 /v1 data cell is a hidden input whose NAME encodes the row
// INSTANCE, immediately followed by an HTML comment naming the field
// SEMANTICALLY:
//
//	<TD ... id=1_2_10><INPUT xid=1_2_10 TYPE=hidden NAME=1.0.24.v_1_2_10
//	     VALUE="Link Up">Link Up</TD><!-- baseport_LinkStatus2 -->
//
// This is the opposite addressing scheme from parse_xe.go's XE_FASTPATH
// dialect (coordinate-only, no comment) -- M4300 cells are immune to column
// reorder because they address BY NAME, not by position.

import (
	"html"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/mithro/go-netgear-switch-library/internal/adminmode"
	"github.com/mithro/go-netgear-switch-library/model"
)

// unescapeHTML wraps stdlib html.UnescapeString. Every exported parser in
// this file and its XE_FASTPATH/GoAhead siblings takes its raw page text as
// a parameter literally named "html" (mirroring Python's html: str, and the
// existing ParsePortStatus(html string) convention) -- calling html.
// UnescapeString directly inside such a function would try to call a method
// on the shadowing string parameter instead of the stdlib package, so every
// call site in these three files goes through this indirection instead.
func unescapeHTML(s string) string {
	return html.UnescapeString(s)
}

// sortedPortSet renders a port-number set as a canonical ascending slice
// (never nil, even when empty), matching model.VLANInfo's "Port sets are
// canonical: sorted ascending, never nil" contract.
func sortedPortSet(ports map[int]bool) []int {
	out := make([]int, 0, len(ports))
	for p := range ports {
		out = append(out, p)
	}
	sort.Ints(out)
	return out
}

// cheetahCellRE mirrors Python parse._CHEETAH_CELL_RE.
var cheetahCellRE = regexp.MustCompile(`(?i)NAME=([0-9.]+)\.v_[0-9_]+ VALUE="([^"]*)"[^<]*(?:</TD>)?<!-- (\w+) -->`)

// ParseCheetahRows returns the table rows of an M4300 page in page order. Each
// row maps the field name in the page's comments, such as "baseport_AdminMode",
// to its text. A page without such cells gives an empty slice.
func ParseCheetahRows(htmlStr string) []map[string]string {
	order := make([]string, 0)
	rows := make(map[string]map[string]string)
	for _, m := range cheetahCellRE.FindAllStringSubmatch(htmlStr, -1) {
		instance, value, field := m[1], m[2], m[3]
		row, ok := rows[instance]
		if !ok {
			row = make(map[string]string)
			rows[instance] = row
			order = append(order, instance)
		}
		row[field] = strings.TrimSpace(unescapeHTML(value))
	}
	out := make([]map[string]string, 0, len(order))
	for _, inst := range order {
		out = append(out, rows[inst])
	}
	return out
}

// cheetahInt mirrors Python parse._cheetah_int: the leading -?\d+ of
// row[field], or ok=false if field is absent from row or carries no digits.
func cheetahInt(row map[string]string, field string) (int, bool) {
	v, ok := row[field]
	if !ok {
		return 0, false
	}
	return parseIntCell(v)
}

// m4300PortFromRow is the port-number fallback shared by
// ParseM4300Stats/ParseM4300PVIDs: baseport_ifIndex when present, else the
// trailing component of baseinterfaceListing_Interfaces (this page keys
// some rows by interface name instead of ifIndex). Mirrors Python's
// `_int(name.rsplit("/", 1)[-1]) if "/" in name else _int(name)` exactly --
// using the WHOLE name instead of only its last "/"-separated segment would
// misread "1/0/24" as unit "1", not port 24.
func m4300PortFromRow(r map[string]string) (int, bool) {
	if port, ok := cheetahInt(r, "baseport_ifIndex"); ok {
		return port, true
	}
	name := r["baseinterfaceListing_Interfaces"]
	seg := name
	if idx := strings.LastIndex(name, "/"); idx >= 0 {
		seg = name[idx+1:]
	}
	return parseIntCell(seg)
}

// ParseM4300PortStatus parses the M4300 port page (portsConfiguration.html).
// Port is the interface index, as over SNMP, and Name is the interface name,
// such as "1/0/1". SpeedMbps is nil on a port that is down. FullDuplex is nil where
// the page does not name it, as for "1000 Mbps". The page has no description.
func ParseM4300PortStatus(htmlStr string) ([]model.PortStatus, error) {
	var rows []map[string]string
	for _, r := range ParseCheetahRows(htmlStr) {
		if _, ok := r["baseport_LinkStatus2"]; ok {
			rows = append(rows, r)
		}
	}
	if len(rows) == 0 {
		return nil, errUnexpectedPage("portsConfiguration.html: no baseport_* cells found")
	}
	out := make([]model.PortStatus, 0, len(rows))
	for _, r := range rows {
		port, ok := cheetahInt(r, "baseport_ifIndex")
		if !ok {
			return nil, errUnexpectedPage("portsConfiguration.html: row without baseport_ifIndex")
		}
		linkUp, err := managedLink("portsConfiguration.html", port, r["baseport_LinkStatus2"])
		if err != nil {
			return nil, err
		}
		var name *string
		if v := r["baseinterfaceListing_Interfaces"]; v != "" {
			name = model.Ptr(v)
		}
		status := model.PortStatus{
			Port:        port,
			Name:        name,
			LinkUp:      linkUp,
			FlowControl: textFlowControl(r["baseport_FlowControlMode"]),
			SpeedConfig: columnsSpeedSetting(r["baseport_PortSpeed"], r["baseport_PortDuplex"]),
		}
		if linkUp {
			if v, ok := speedTextToMbps(r["baseport_PhysicalStatus"]); ok {
				status.SpeedMbps = &v
			}
			status.FullDuplex = textDuplex(r["baseport_PhysicalStatus"])
		}
		adminmode.Set(&status, adminmode.Word(r["baseport_AdminMode"]))
		out = append(out, status)
	}
	if err := adminmode.Check(out); err != nil {
		return nil, errUnexpectedPage("portsConfiguration.html: %v", err)
	}
	return out, nil
}

// ParseM4300Stats parses the M4300 counter page (portStatistics.html). The page
// counts frames, so it fills the packet and error counters and leaves RxBytes
// and TxBytes nil.
func ParseM4300Stats(htmlStr string) ([]model.PortStats, error) {
	var rows []map[string]string
	for _, r := range ParseCheetahRows(htmlStr) {
		if _, ok := r["basePortStats_TotalFramesRx"]; ok {
			rows = append(rows, r)
		}
	}
	if len(rows) == 0 {
		return nil, errUnexpectedPage("portStatistics.html: no basePortStats_* cells found")
	}
	out := make([]model.PortStats, 0, len(rows))
	for _, r := range rows {
		port, ok := m4300PortFromRow(r)
		if !ok {
			return nil, errUnexpectedPage("portStatistics.html: row without an identifiable port")
		}
		var rxPkts, txPkts, rxErrs, txErrs *uint64
		if v, ok := cheetahInt(r, "basePortStats_TotalFramesRx"); ok {
			rxPkts = model.Ptr(uint64(v))
		}
		if v, ok := cheetahInt(r, "basePortStats_TotalFramesTx"); ok {
			txPkts = model.Ptr(uint64(v))
		}
		if v, ok := cheetahInt(r, "basePortStats_TotalErrorFramesRx"); ok {
			rxErrs = model.Ptr(uint64(v))
		}
		if v, ok := cheetahInt(r, "basePortStats_TotalErrorFramesTx"); ok {
			txErrs = model.Ptr(uint64(v))
		}
		out = append(out, model.PortStats{
			Port:      port,
			RxPackets: rxPkts,
			TxPackets: txPkts,
			RxErrors:  rxErrs,
			TxErrors:  txErrs,
		})
	}
	return out, nil
}

// ParseM4300PVIDs parses the M4300 PVID page (portPvidConfiguration.html). Rows
// without a port and a PVID are skipped.
func ParseM4300PVIDs(htmlStr string) ([]model.Pvid, error) {
	var rows []map[string]string
	for _, r := range ParseCheetahRows(htmlStr) {
		if _, ok := r["SwitchingVlanPortConfig_Pvid"]; ok {
			rows = append(rows, r)
		}
	}
	if len(rows) == 0 {
		return nil, errUnexpectedPage("portPvidConfiguration.html: no SwitchingVlanPortConfig_Pvid cells")
	}
	out := make([]model.Pvid, 0, len(rows))
	for _, r := range rows {
		port, portOK := m4300PortFromRow(r)
		pvid, pvidOK := cheetahInt(r, "SwitchingVlanPortConfig_Pvid")
		if !portOK || !pvidOK {
			continue
		}
		out = append(out, model.Pvid{Port: port, Vlan: pvid})
	}
	if len(out) == 0 {
		return nil, errUnexpectedPage("portPvidConfiguration.html: no (port, pvid) pair could be parsed")
	}
	return out, nil
}

// fastpathIfaceRE mirrors Python parse._FASTPATH_IFACE_RE: a bare
// "unit/slot/port" interface name, shared by BOTH FASTPATH web dialects
// (M4300 Cheetah /v1 and the GSM7252PS/S3300 XE pages) -- both render
// physical interfaces as "1/0/7" and non-physical ones as "lag 3"/"vlan 5".
var fastpathIfaceRE = regexp.MustCompile(`(\d+)/(\d+)/(\d+)`)

// fastpathIfaceFullMatch emulates Python's fastpathIfaceRE.fullmatch(s):
// Go's regexp has no fullmatch primitive, so this searches once and then
// verifies the match consumed the entire (already-trimmed) string.
func fastpathIfaceFullMatch(s string) []string {
	m := fastpathIfaceRE.FindStringSubmatch(s)
	if m == nil || m[0] != s {
		return nil
	}
	return m
}

// isTempLimitRE mirrors Python parse._IS_TEMP_LIMIT_RE: the M4300
// temperature block mixes a live reading ("MAC 53 C") with the box's static
// datasheet THRESHOLD ("Max Operating Temperature 81 C"); returning the
// threshold as a Sensor would make a "hottest sensor" alarm read 81C
// forever, so limit rows are excluded.
var isTempLimitRE = regexp.MustCompile(`(?i)\b(max|maximum|threshold|limit)\b`)

// expandPortList mirrors Python parse._expand_port_list: M4300/GSM7252PS
// FASTPATH egress-list syntax ("1/0/1 - 1/0/2, 1/0/5, lag 1 - lag 128") ->
// the set of PHYSICAL port numbers, sorted ascending. Only unit/slot/port
// entries are physical; "lag N" entries are link-aggregation groups and are
// SKIPPED (expanding them once turned "lag 1 - lag 128" into 128 phantom
// ports on a 24-port switch). A range expands only when both ends share
// (unit, slot) and p1 <= p2. Mirrors source lines 677-699.
func expandPortList(raw string) []int {
	ports := make(map[int]bool)
	for _, part := range strings.Split(raw, ",") {
		ends := fastpathIfaceRE.FindAllStringSubmatch(part, -1)
		if len(ends) == 0 {
			continue // "lag N" and any other non-physical interface
		}
		if strings.Contains(part, "-") && len(ends) == 2 {
			u1, s1, p1 := ends[0][1], ends[0][2], ends[0][3]
			u2, s2, p2 := ends[1][1], ends[1][2], ends[1][3]
			pi1, err1 := strconv.Atoi(p1)
			pi2, err2 := strconv.Atoi(p2)
			if u1 == u2 && s1 == s2 && err1 == nil && err2 == nil && pi1 <= pi2 {
				for p := pi1; p <= pi2; p++ {
					ports[p] = true
				}
				continue
			}
		}
		for _, e := range ends {
			if p, err := strconv.Atoi(e[3]); err == nil {
				ports[p] = true
			}
		}
	}
	return sortedPortSet(ports)
}

// ParseM4300Vlans parses the M4300 VLAN page (vlanStatus.html). It fills
// MemberPorts with physical ports only. The page does not say which are tagged,
// so TaggedPorts and UntaggedPorts are empty; [ParseFastpathMembership] has
// them.
func ParseM4300Vlans(htmlStr string) ([]model.VLANInfo, error) {
	var rows []map[string]string
	for _, r := range ParseCheetahRows(htmlStr) {
		if _, ok := r["SwitchingVlanStaticConfig_VlanIndex"]; ok {
			rows = append(rows, r)
		}
	}
	if len(rows) == 0 {
		return nil, errUnexpectedPage("vlanStatus.html: no SwitchingVlanStaticConfig_VlanIndex cells")
	}
	out := make([]model.VLANInfo, 0, len(rows))
	for _, r := range rows {
		vid, ok := cheetahInt(r, "SwitchingVlanStaticConfig_VlanIndex")
		if !ok {
			continue
		}
		var name *string
		if v := r["SwitchingVlanStaticConfig_VlanName"]; v != "" {
			name = model.Ptr(v)
		}
		out = append(out, model.VLANInfo{
			VlanID:        vid,
			Name:          name,
			MemberPorts:   expandPortList(r["SwitchingVlanCurrentConfig_VlanCurrentEgressPortList"]),
			TaggedPorts:   []int{},
			UntaggedPorts: []int{},
		})
	}
	if len(out) == 0 {
		return nil, errUnexpectedPage("vlanStatus.html: no VLAN row could be parsed")
	}
	return out, nil
}

// m4300MacTotalRE finds basicAddressTable.html's page-level scalar stating
// the TRUE FDB size (SwitchingFdbStats_ActiveAddrEntries), outside the
// row-instance cells parse_cheetah_rows groups.
var m4300MacTotalRE = regexp.MustCompile(`NAME=v_1_1_1 VALUE="(\d+)"`)

// ParseM4300Macs parses the M4300 MAC address table (basicAddressTable.html).
// Only entries learned on a physical port are returned: those on a lag or vlan
// interface and on the service port, "0/15/1", are left out.
//
// The switch shows a long table in pages. If it reports more entries than this
// page holds, the result is an error wrapping [model.ErrHTTPUnexpectedPage] and
// not a partial table; use SNMP to read it all.
func ParseM4300Macs(htmlStr string) ([]model.MacEntry, error) {
	var rows []map[string]string
	for _, r := range ParseCheetahRows(htmlStr) {
		if _, ok := r["SwitchingmacAddrGroup_MacAddress"]; ok {
			rows = append(rows, r)
		}
	}
	if len(rows) == 0 {
		return nil, errUnexpectedPage("basicAddressTable.html: no SwitchingmacAddrGroup_MacAddress cells found")
	}
	out := make([]model.MacEntry, 0, len(rows))
	for _, r := range rows {
		mac := strings.ToUpper(strings.TrimSpace(r["SwitchingmacAddrGroup_MacAddress"]))
		if mac == "" {
			continue
		}
		iface := fastpathIfaceFullMatch(strings.TrimSpace(r["SwitchingmacAddrGroup_Intf"]))
		if iface == nil || iface[2] != "0" {
			continue // lag N / vlan N / the 0/15/1 service port: no physical port
		}
		port, err := strconv.Atoi(iface[3])
		if err != nil {
			continue
		}
		var vlanID *int
		if v, ok := cheetahInt(r, "SwitchingmacAddrGroup_vlanIndex"); ok {
			vlanID = model.Ptr(v)
		}
		out = append(out, model.MacEntry{Mac: mac, Port: port, VlanID: vlanID})
	}
	if m := m4300MacTotalRE.FindStringSubmatch(htmlStr); m != nil {
		total, err := strconv.Atoi(m[1])
		if err == nil && total > len(rows) {
			return nil, errUnexpectedPage(
				"basicAddressTable.html: the switch reports %d FDB entries but this page renders only %d -- "+
					"the web UI paginates the MAC table. Use the SNMP backend for the complete FDB rather than a silently truncated page.",
				total, len(rows))
		}
	}
	return out, nil
}

var (
	m4300MgmtAddrRE = regexp.MustCompile(`(?is)IPv4 Management Address</td>.*?>([0-9.]+)\s*/\s*([0-9.]+)<`)
	m4300MgmtMacRE  = regexp.MustCompile(`System MAC Address</td>\s*<td[^>]*>\s*([0-9A-Fa-f:]{17})`)
)

// ParseM4300Sysinfo parses the M4300 system page (sysInfo.html) for the base
// MAC address, the management address and the netmask. Mode is
// [model.IPModeUnknown] and Gateway nil, because the page has neither.
// [ParseXUIMgmtIP] reads the page that does.
func ParseM4300Sysinfo(htmlStr string) (model.MgmtIPConfig, error) {
	var addr, netmask *string
	if m := m4300MgmtAddrRE.FindStringSubmatch(htmlStr); m != nil {
		addr, netmask = model.Ptr(m[1]), model.Ptr(m[2])
	}
	macM := m4300MgmtMacRE.FindStringSubmatch(htmlStr)
	if addr == nil && macM == nil {
		return model.MgmtIPConfig{}, errUnexpectedPage(
			"sysInfo.html: neither IPv4 Management Address nor System MAC Address found")
	}
	var baseMac *string
	if macM != nil {
		baseMac = model.Ptr(strings.ToUpper(macM[1]))
	}
	return model.MgmtIPConfig{
		Mode:    model.IPModeUnknown,
		Address: addr,
		Netmask: netmask,
		Gateway: nil,
		BaseMac: baseMac,
	}, nil
}

var m4300SensorRE = regexp.MustCompile(`<td[^>]*>([A-Za-z ]{2,28})</td>\s*<td[^>]*>\s*(\d+)\s*&#8451;`)

// ParseM4300Sensors returns the temperatures on the M4300 system page
// (sysInfo.html), in degrees Celsius. Limits listed among them are left out.
// Fans are left out too, since the page gives only "OK" for them; their speed
// is available over SNMP. A page without temperatures gives an empty slice.
func ParseM4300Sensors(htmlStr string) []model.Sensor {
	out := make([]model.Sensor, 0)
	for _, m := range m4300SensorRE.FindAllStringSubmatch(htmlStr, -1) {
		label, celsius := m[1], m[2]
		if isTempLimitRE.MatchString(label) {
			continue
		}
		v, err := strconv.ParseFloat(celsius, 64)
		if err != nil {
			continue
		}
		out = append(out, model.Sensor{
			Name:  strings.TrimSpace(label),
			Kind:  "temperature",
			Value: v,
			Unit:  "C",
		})
	}
	return out
}
