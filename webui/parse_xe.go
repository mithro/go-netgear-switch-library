package webui

// Ported field-for-field from
// src/netgear_switch/protocols/http/parse.py at pin b26eb1f in
// python-netgear-switch-library (frozen snapshot worktree
// go-port-pin-b26eb1f). Any discrepancy between this file and that pin is a
// bug in this file, not a deliberate deviation, unless called out in a
// comment.
//
// This file carries three related things, all sharing the same
// coordinate-addressed "XE" hidden-input cell grid:
//
//   - HTMLDialectXEFastpath (gsm7252ps) parsers -- source lines 841-1598:
//     _XE_CELL_RE/parse_xe_rows, port_status/stats/pvids/vlans/macs/poe/
//     lldp, and the "format (B)" plain label/value sysInfo.html readers
//     (labelled_values/mgmt_ip/sensors). Cells here carry NO trailing
//     field-name comment (contrast parse_m4300.go's Cheetah dialect) --
//     only a numeric COLUMN COORDINATE ("1_2_10"), scraped once per page
//     from that page's own visible header row and hardcoded as a constant.
//   - HTMLDialectS3300 (gsm7228ps) parsers for the three pages that diverge
//     from the gsm7252ps sibling (shifted MAC-table columns + escaped
//     "1/gN"/"1/xgN" ifNames, a sysInfo page carrying only the base MAC) --
//     source lines 1069-1296. Every OTHER S3300 read (ports/stats/pvids/
//     poe/lldp) reuses the XE_FASTPATH functions in this same file
//     UNCHANGED -- see parse_xe_port_status et al.'s doc comments.
//   - The FASTPATH "VLAN Membership" page parser, parse_fastpath_membership
//     (source lines 1719-2046) -- the single most intricate parser in the
//     reference, shared by ALL FOUR managed models (gsm7252ps, gsm7228ps,
//     m4300-24x, m4300-16x), plus the full generic XUI form-page helpers
//     (source lines 2048-2306): ParseXUIMgmtIP, and (added by Task 4, once
//     webui/types.go's XuiListPage/XuiFormPage existed for them to return)
//     ParseXUIListPage/ParseXUIFormPage -- the row-repeating/flat page
//     readers the eventual Writer's echo-back (forms.go's
//     XuiRowApplyForm/XuiFormApplyForm) depends on.

import (
	"fmt"
	"html"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/mithro/go-netgear-switch-library/internal/adminmode"
	"github.com/mithro/go-netgear-switch-library/internal/lldp"
	"github.com/mithro/go-netgear-switch-library/model"
)

// ---------------------------------------------------------------------------
// XE_FASTPATH cell grid (gsm7252ps; shared verbatim by most S3300 reads)
// ---------------------------------------------------------------------------

// xeCellRE mirrors Python parse._XE_CELL_RE.
var xeCellRE = regexp.MustCompile(`(?i)NAME=(\d+(?:\.\d+)+)\.v_(\d+_\d+_\d+) VALUE="([^"]*)"`)

// ParseXERows returns the table rows of a managed switch's page in page order.
// Each row maps the column number, such as "1_2_10", to its text. Fields
// outside a table row are left out. A page without rows gives an empty slice.
func ParseXERows(htmlStr string) []map[string]string {
	order := make([]string, 0)
	rows := make(map[string]map[string]string)
	for _, m := range xeCellRE.FindAllStringSubmatch(htmlStr, -1) {
		instance, coord, value := m[1], m[2], m[3]
		row, ok := rows[instance]
		if !ok {
			row = make(map[string]string)
			rows[instance] = row
			order = append(order, instance)
		}
		row[coord] = strings.TrimSpace(unescapeHTML(value))
	}
	out := make([]map[string]string, 0, len(order))
	for _, inst := range order {
		out = append(out, rows[inst])
	}
	return out
}

// xeTableRows is ParseXERows for a page with texts that somebody else chose. The
// GSM7252PS may not escape a quote, and then a text can add cells of its own. A cell is
// called 1.<row>.<rows>, and every captured page has each row and each cell once, so
// that anything else is an error.
func xeTableRows(page, htmlStr string) ([]map[string]string, error) {
	seen := make(map[string]bool)
	for _, m := range xeCellRE.FindAllStringSubmatch(htmlStr, -1) {
		cell := m[1] + ".v_" + m[2]
		if seen[cell] {
			return nil, errUnexpectedPage("%s: the cell %s is there twice; a text on the page may have added one", page, cell)
		}
		seen[cell] = true
		seen[m[1]] = true
	}
	rows := ParseXERows(htmlStr)
	for i := range rows {
		if name := fmt.Sprintf("1.%d.%d", i, len(rows)); !seen[name] {
			return nil, errUnexpectedPage("%s: %d rows of cells, but none is called %s; a text on the page may have added one", page, len(rows), name)
		}
	}
	return rows, nil
}

// xeSmartIfaceRE mirrors Python parse._XE_SMART_IFACE_RE: the S3300-52X
// Smart-firmware physical port name ("1/g7" ports 1-48, "1/xg49" uplinks
// 49-52) -- the trailing integer IS the port number, verified against SNMP.
var xeSmartIfaceRE = regexp.MustCompile(`1/x?g(\d+)`)

func xeSmartIfaceFullMatch(s string) []string {
	m := xeSmartIfaceRE.FindStringSubmatch(s)
	if m == nil || m[0] != s {
		return nil
	}
	return m
}

// xePortFromIface mirrors Python parse._xe_port_from_iface: "1/0/7"
// (M4300/GSM7252PS) -> 7, or "1/g7"/"1/xg49" (S3300-52X Smart firmware) ->
// 7/49. Only a full physical-port name yields a port; "lag 3"/"vlan 5" etc
// yield ok=false.
func xePortFromIface(text string) (int, bool) {
	t := strings.TrimSpace(text)
	if m := fastpathIfaceFullMatch(t); m != nil {
		port, err := strconv.Atoi(m[3])
		return port, err == nil
	}
	if m := xeSmartIfaceFullMatch(t); m != nil {
		port, err := strconv.Atoi(m[1])
		return port, err == nil
	}
	return 0, false
}

// portsConfiguration.html column map, from the capture's own header row.
const (
	xePortIface      = "1_2_1"
	xePortAdmin      = "1_2_6"
	xePortPhysStatus = "1_2_9"
	xePortLink       = "1_2_10"
	xePortIfindex    = "1_2_13"

	// The GSM7252PS alone has this one, with the speed and the duplex in it.
	xePortPhysMode = "1_2_8"

	// The S3300 alone has these.
	s3300PortDescription = "1_2_2"
	s3300PortAutoneg     = "1_2_7"
	s3300PortSpeed       = "1_2_17"
	s3300PortDuplex      = "1_2_18"
	s3300PortFlow        = "1_2_20"
)

// ParseXEPortStatus parses the gsm7252ps or gsm7228ps port page
// (portsConfiguration.html). Port is the interface index, as over SNMP.
// SpeedMbps is the negotiated speed, or nil on a port that is down. FullDuplex is
// nil where the page does not name it, as for "1000 Mbps". The gsm7252ps has no
// column for the description or for flow control.
func ParseXEPortStatus(htmlStr string) ([]model.PortStatus, error) {
	all, err := xeTableRows("portsConfiguration.html", htmlStr)
	if err != nil {
		return nil, err
	}
	var rows []map[string]string
	for _, r := range all {
		if _, ok := r[xePortLink]; ok {
			rows = append(rows, r)
		}
	}
	if len(rows) == 0 {
		return nil, errUnexpectedPage("portsConfiguration.html: no XE port rows (no v_%s link-status cells) found", xePortLink)
	}
	out := make([]model.PortStatus, 0, len(rows))
	for _, r := range rows {
		name := r[xePortIface]
		port, ok := 0, false
		if v, present := r[xePortIfindex]; present {
			port, ok = parseIntCell(v)
		}
		if !ok {
			port, ok = xePortFromIface(name)
		}
		if !ok {
			return nil, errUnexpectedPage("portsConfiguration.html: row without an identifiable port: %v", r)
		}
		linkUp, err := managedLink("portsConfiguration.html", port, r[xePortLink])
		if err != nil {
			return nil, err
		}
		var namePtr *string
		if name != "" {
			namePtr = model.Ptr(name)
		}
		var description *string
		if v := r[s3300PortDescription]; v != "" {
			description = &v
		}
		setting := textSpeedSetting(r[xePortPhysMode])
		if speed, ok := r[s3300PortSpeed]; ok {
			setting = columnsSpeedSetting(r[s3300PortAutoneg], speed, r[s3300PortDuplex])
		}
		status := model.PortStatus{
			Port:        port,
			Name:        namePtr,
			LinkUp:      linkUp,
			Description: description,
			FlowControl: textFlowControl(r[s3300PortFlow]),
			SpeedConfig: setting,
		}
		if linkUp {
			if v, ok := speedTextToMbps(r[xePortPhysStatus]); ok {
				status.SpeedMbps = &v
			}
			status.FullDuplex = textDuplex(r[xePortPhysStatus])
		}
		adminmode.Set(&status, adminmode.Word(r[xePortAdmin]))
		out = append(out, status)
	}
	if err := adminmode.Check(out); err != nil {
		return nil, errUnexpectedPage("portsConfiguration.html: %v", err)
	}
	return out, nil
}

// managedLink reads the Link Status of a managed switch's port page.
func managedLink(page string, port int, text string) (bool, error) {
	switch strings.ToLower(strings.TrimSpace(text)) {
	case "link up":
		return true, nil
	case "link down":
		return false, nil
	default:
		return false, errUnexpectedPage("%s: port %d has the link status %q, want Link Up or Link Down", page, port, text)
	}
}

// portStatistics.html column map, from the capture's own header row.
const (
	xeStatsIface  = "1_1_103"
	xeStatsRxPkts = "1_1_2"
	xeStatsRxErrs = "1_1_3"
	xeStatsTxPkts = "1_1_5"
	xeStatsTxErrs = "1_1_6"

	xeStatsBroadcast  = "1_1_4"
	xeStatsCollisions = "1_1_7"
	xeStatsLinkDown   = "1_1_19" // not on the gsm7252ps
)

// ParseXEStats parses the gsm7252ps or gsm7228ps counter page
// (portStatistics.html). The page counts packets, so RxBytes and TxBytes are
// nil. Interfaces that are not physical ports are left out.
func ParseXEStats(htmlStr string) ([]model.PortStats, error) {
	var rows []map[string]string
	for _, r := range ParseXERows(htmlStr) {
		if _, ok := r[xeStatsIface]; !ok {
			continue
		}
		if _, ok := r[xeStatsRxPkts]; !ok {
			continue
		}
		rows = append(rows, r)
	}
	if len(rows) == 0 {
		return nil, errUnexpectedPage("portStatistics.html: no XE counter rows (no v_%s interface cells) found", xeStatsIface)
	}
	out := make([]model.PortStats, 0, len(rows))
	for _, r := range rows {
		port, ok := xePortFromIface(r[xeStatsIface])
		if !ok {
			continue // a non-physical interface (lag/vlan) has no port number
		}
		out = append(out, model.PortStats{
			Port:      port,
			RxPackets: uint64CellPtr(r[xeStatsRxPkts]),
			TxPackets: uint64CellPtr(r[xeStatsTxPkts]),
			RxErrors:  uint64CellPtr(r[xeStatsRxErrs]),
			TxErrors:  uint64CellPtr(r[xeStatsTxErrs]),

			RxBroadcast:    uint64CellPtr(r[xeStatsBroadcast]),
			Collisions:     uint64CellPtr(r[xeStatsCollisions]),
			LinkDownEvents: uint64CellPtr(r[xeStatsLinkDown]),
		})
	}
	if len(out) == 0 {
		return nil, errUnexpectedPage("portStatistics.html: no physical-port counter row could be parsed")
	}
	return out, nil
}

// portPvidConfiguration.html column map, from the capture's own header row.
const (
	xePvidIface      = "1_2_1"
	xePvidConfigured = "1_2_4"
)

// ParseXEPVIDs parses the gsm7252ps or gsm7228ps PVID page
// (portPvidConfiguration.html). It returns the configured PVID, which is what
// SNMP reports, and not the one in the page's "current" column.
func ParseXEPVIDs(htmlStr string) ([]model.Pvid, error) {
	out := make([]model.Pvid, 0)
	for _, r := range ParseXERows(htmlStr) {
		ifaceText, ok1 := r[xePvidIface]
		pvidText, ok2 := r[xePvidConfigured]
		if !ok1 || !ok2 {
			continue
		}
		port, portOK := xePortFromIface(ifaceText)
		pvid, pvidOK := parseIntCell(pvidText)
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

// vlanStatus.html column map, from the capture's own header row.
const (
	xeVlanID      = "1_1_1"
	xeVlanName    = "1_1_2"
	xeVlanType    = "1_1_3"
	xeVlanMembers = "1_1_4"
)

// expandS3300PortList mirrors Python parse._expand_s3300_port_list:
// S3300-52X egress-list syntax ("1/g1 - 1/g40, 1/xg49 - 1/xg52, lag 1 -
// lag 26"), where a range may even MIX the two physical prefixes
// ("1/g48 - 1/xg52") -> the set of PHYSICAL port numbers, sorted ascending.
// "lag N" is skipped exactly as expandPortList skips it. Mirrors source
// lines 1069-1091.
func expandS3300PortList(raw string) []int {
	ports := make(map[int]bool)
	for _, part := range strings.Split(raw, ",") {
		ends := xeSmartIfaceRE.FindAllStringSubmatch(part, -1)
		if len(ends) == 0 {
			continue
		}
		if strings.Contains(part, "-") && len(ends) == 2 {
			p1, err1 := strconv.Atoi(ends[0][1])
			p2, err2 := strconv.Atoi(ends[1][1])
			if err1 == nil && err2 == nil && p1 <= p2 {
				for p := p1; p <= p2; p++ {
					ports[p] = true
				}
				continue
			}
		}
		for _, e := range ends {
			if p, err := strconv.Atoi(e[1]); err == nil {
				ports[p] = true
			}
		}
	}
	return sortedPortSet(ports)
}

// xeVlanRows is the shared body of ParseXEVlans/ParseS3300Vlans, differing
// only in how the Member Ports cell is expanded. An empty member cell is
// real (a VLAN with no members), so an empty slice is reported rather than
// treated as a parse failure; neither page distinguishes tagged from
// untagged, so those stay empty. Mirrors Python parse._xe_vlan_rows (source
// lines 1094-1125).
func xeVlanRows(htmlStr string, expand func(string) []int) ([]model.VLANInfo, error) {
	rows, err := xeTableRows("vlanStatus.html", htmlStr)
	if err != nil {
		return nil, err
	}
	out := make([]model.VLANInfo, 0)
	for _, r := range rows {
		vidText, ok1 := r[xeVlanID]
		_, ok2 := r[xeVlanType]
		membersText, ok3 := r[xeVlanMembers]
		if !ok1 || !ok2 || !ok3 {
			continue
		}
		vid, ok := parseIntCell(vidText)
		if !ok {
			continue
		}
		var name *string
		if v := r[xeVlanName]; v != "" {
			name = model.Ptr(v)
		}
		out = append(out, model.VLANInfo{
			VlanID:        vid,
			Name:          name,
			MemberPorts:   expand(membersText),
			TaggedPorts:   []int{},
			UntaggedPorts: []int{},
		})
	}
	if len(out) == 0 {
		return nil, errUnexpectedPage("vlanStatus.html: no XE VLAN row could be parsed")
	}
	return out, nil
}

// ParseXEVlans parses the gsm7252ps VLAN page (vlanStatus.html). It fills
// MemberPorts with physical ports only. The page does not say which are tagged,
// so TaggedPorts and UntaggedPorts are empty; [ParseFastpathMembership] has
// them.
func ParseXEVlans(htmlStr string) ([]model.VLANInfo, error) {
	return xeVlanRows(htmlStr, expandPortList)
}

// ParseS3300Vlans is [ParseXEVlans] for the gsm7228ps, which names its ports
// "1/g7" and "1/xg49".
func ParseS3300Vlans(htmlStr string) ([]model.VLANInfo, error) {
	return xeVlanRows(htmlStr, expandS3300PortList)
}

// basicAddressTable.html column map (gsm7252ps), from the capture's own
// header row, plus the page-level scalar stating the true FDB size.
const (
	xeMacVlan = "1_2_1"
	xeMacAddr = "1_2_3"
	xeMacPort = "1_2_4"
)

var (
	xeMacTotalRE = regexp.MustCompile(`NAME=v_1_1_1 VALUE="(\d+)"`)
	macTextRE    = regexp.MustCompile(`(?:[0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}`)
)

func macTextFullMatch(s string) bool {
	m := macTextRE.FindString(s)
	return m != "" && m == s
}

// ParseXEMacs parses the gsm7252ps MAC address table (basicAddressTable.html).
// Entries not learned on a physical port are left out, which includes the
// switch's own address. A table that continues on further pages is an error, as
// in [ParseM4300Macs].
func ParseXEMacs(htmlStr string) ([]model.MacEntry, error) {
	var rows []map[string]string
	for _, r := range ParseXERows(htmlStr) {
		if _, ok := r[xeMacAddr]; !ok {
			continue
		}
		if _, ok := r[xeMacPort]; !ok {
			continue
		}
		rows = append(rows, r)
	}
	if len(rows) == 0 {
		return nil, errUnexpectedPage("basicAddressTable.html: no XE MAC rows (no v_%s address cells) found", xeMacAddr)
	}
	out := make([]model.MacEntry, 0, len(rows))
	for _, r := range rows {
		mac := strings.ToUpper(strings.TrimSpace(r[xeMacAddr]))
		if !macTextFullMatch(mac) {
			continue
		}
		iface := fastpathIfaceFullMatch(strings.TrimSpace(r[xeMacPort]))
		if iface == nil || iface[2] != "0" {
			continue // "lag N" or a service/CPU interface (e.g. 0/5/1)
		}
		port, err := strconv.Atoi(iface[3])
		if err != nil {
			continue
		}
		var vlanID *int
		if v, ok := parseIntCell(r[xeMacVlan]); ok {
			vlanID = model.Ptr(v)
		}
		out = append(out, model.MacEntry{Mac: mac, Port: port, VlanID: vlanID})
	}
	if err := checkMacPagination(htmlStr, len(rows)); err != nil {
		return nil, err
	}
	return out, nil
}

func checkMacPagination(htmlStr string, rendered int) error {
	m := xeMacTotalRE.FindStringSubmatch(htmlStr)
	if m == nil {
		return nil
	}
	total, err := strconv.Atoi(m[1])
	if err != nil || total <= rendered {
		return nil
	}
	return errUnexpectedPage(
		"basicAddressTable.html: the switch reports %d FDB entries but this page renders only %d -- "+
			"the web UI paginates the MAC table. Use the SNMP backend for the complete FDB rather than a silently truncated page.",
		total, rendered)
}

// S3300-52X basicAddressTable.html column map: the Smart-Managed-Pro
// firmware SHIFTS the columns relative to the gsm7252ps XE page (VLAN is
// v_1_2_2, not v_1_2_1) and HTML-entity-escapes the port ifName
// ("1&#x2F;xg51" -- ParseXERows already unescapes each cell).
const (
	s3300MacVlan = "1_2_2"
	s3300MacAddr = "1_2_3"
	s3300MacPort = "1_2_4"
)

// ParseS3300Macs is [ParseXEMacs] for the gsm7228ps, whose table has different
// columns and port names.
func ParseS3300Macs(htmlStr string) ([]model.MacEntry, error) {
	var rows []map[string]string
	for _, r := range ParseXERows(htmlStr) {
		if _, ok := r[s3300MacAddr]; !ok {
			continue
		}
		if _, ok := r[s3300MacPort]; !ok {
			continue
		}
		rows = append(rows, r)
	}
	if len(rows) == 0 {
		return nil, errUnexpectedPage("basicAddressTable.html: no S3300 MAC rows (no v_%s address cells) found", s3300MacAddr)
	}
	out := make([]model.MacEntry, 0, len(rows))
	for _, r := range rows {
		mac := strings.ToUpper(strings.TrimSpace(r[s3300MacAddr]))
		if !macTextFullMatch(mac) {
			continue
		}
		port, ok := xePortFromIface(r[s3300MacPort])
		if !ok {
			continue // CPU/management interface ("c1"): not a physical port
		}
		var vlanID *int
		if v, ok := parseIntCell(r[s3300MacVlan]); ok {
			vlanID = model.Ptr(v)
		}
		out = append(out, model.MacEntry{Mac: mac, Port: port, VlanID: vlanID})
	}
	if err := checkMacPagination(htmlStr, len(rows)); err != nil {
		return nil, err
	}
	return out, nil
}

var s3300BaseMacRE = regexp.MustCompile(`Base MAC Address</td>\s*<td[^>]*>\s*([0-9A-Fa-f:]{17})`)

// ParseS3300Mgmt parses the gsm7228ps system page (sysInfo.html). Only BaseMac
// is filled; [ParseXUIMgmtIP] reads the page with the address.
func ParseS3300Mgmt(htmlStr string) (model.MgmtIPConfig, error) {
	m := s3300BaseMacRE.FindStringSubmatch(htmlStr)
	if m == nil {
		return model.MgmtIPConfig{}, errUnexpectedPage("sysInfo.html: no Base MAC Address cell found")
	}
	return model.MgmtIPConfig{
		Mode:    model.IPModeUnknown,
		BaseMac: model.Ptr(strings.ToUpper(m[1])),
	}, nil
}

// lldpRemoteInventory.html column map, from the capture's own header row.
// Shared unchanged by gsm7252ps, gsm7228ps and both M4300 SKUs.
const (
	xeLLDPLocalIface  = "1_1_1"
	xeLLDPChassisKind = "1_1_6" // hidden, as in "MAC Address"
	xeLLDPChassis     = "1_1_7"
	xeLLDPSysName     = "1_1_8"
	xeLLDPPortID      = "1_1_9"
	xeLLDPMgmtAddress = "1_1_15"
)

// ParseXELLDP parses the LLDP neighbour page (lldpRemoteInventory.html) of any
// of the four managed models. The page has no port description, no kind of port ID, no
// system description and no capabilities, so those are nil. Having no neighbours is not
// an error. A page with a cell twice, or whose rows are not as many as its cells say, is
// one: on the GSM7252PS a quote in a neighbour's text may add cells.
func ParseXELLDP(htmlStr string) ([]model.LLDPNeighbor, error) {
	rows, err := xeTableRows("lldpRemoteInventory.html", htmlStr)
	if err != nil {
		return nil, err
	}
	var neighbours []map[string]string
	for _, r := range rows {
		if _, ok := r[xeLLDPLocalIface]; !ok {
			return nil, errUnexpectedPage("lldpRemoteInventory.html: a row without a local port (v_%s)", xeLLDPLocalIface)
		}
		neighbours = append(neighbours, r)
	}
	if len(neighbours) == 0 && !strings.Contains(strings.ToLower(htmlStr), "lldp") {
		return nil, errUnexpectedPage("lldpRemoteInventory.html: no XE LLDP rows and no LLDP table found")
	}
	out := make([]model.LLDPNeighbor, 0, len(neighbours))
	for _, r := range neighbours {
		port, ok := xePortFromIface(r[xeLLDPLocalIface])
		if !ok {
			continue
		}
		var sysName, chassis, chassisKind, portID *string
		var addresses []string // nil if the page has no such cell
		if v := r[xeLLDPSysName]; v != "" {
			sysName = model.Ptr(v)
		}
		if v := r[xeLLDPChassis]; v != "" {
			chassis = model.Ptr(v)
		}
		if v := r[xeLLDPChassisKind]; v != "" {
			chassisKind = model.Ptr(lldp.KindFromWords(v))
			if lldp.IsMAC(*chassisKind) && chassis != nil {
				chassis = model.Ptr(strings.ToUpper(*chassis))
			}
		}
		if v, ok := r[xeLLDPMgmtAddress]; ok {
			addresses = []string{}
			if v != "" {
				addresses = append(addresses, v)
			}
		}
		if v := r[xeLLDPPortID]; v != "" {
			portID = model.Ptr(v)
		}
		out = append(out, model.LLDPNeighbor{
			LocalPort:       port,
			RemoteSysName:   sysName,
			RemotePortDesc:  nil, // no such column on this page
			RemoteChassisID: chassis,
			RemotePortID:    portID,

			RemoteChassisIDKind: chassisKind,
			RemoteMgmtAddresses: addresses,
		})
	}
	return out, nil
}

// ---------------------------------------------------------------------------
// gsm7252ps/gsm7228ps sysInfo.html: format (B), plain label/value tables.
// Not XE-generated: this page carries no v_ cells at all -- its values are
// plain table cells (a bold LABEL cell followed by its value cell(s)).
// ---------------------------------------------------------------------------

var (
	xeLabelRowRE   = regexp.MustCompile(`(?is)<td[^>]*class="[^"]*font10Bold[^"]*"[^>]*>(.*?)</td>\s*<td[^>]*>(.*?)(?:</td>|$)`)
	xeInputValueRE = regexp.MustCompile(`(?i)<INPUT[^>]*VALUE="([^"]*)"`)
	xeTrRE         = regexp.MustCompile(`(?is)<tr[^>]*>(.*?)</tr>`)
)

// xeText mirrors Python parse._xe_text: a sysInfo value cell's text is the
// <INPUT VALUE="..."> content if the cell is an editable field (System
// Name/Location/Contact), else its tag-stripped text.
func xeText(cellHTML string) string {
	if m := xeInputValueRE.FindStringSubmatch(cellHTML); m != nil {
		return strings.TrimSpace(unescapeHTML(m[1]))
	}
	return strings.TrimSpace(unescapeHTML(tagRE.ReplaceAllString(cellHTML, "")))
}

// ParseXELabelledValues returns the labelled values on a gsm7252ps system page
// (sysInfo.html) by label. Where a label has a value for each unit, the first
// is returned. A page without labels gives an empty map.
func ParseXELabelledValues(htmlStr string) map[string]string {
	out := make(map[string]string)
	for _, m := range xeLabelRowRE.FindAllStringSubmatch(htmlStr, -1) {
		label := strings.TrimSpace(unescapeHTML(tagRE.ReplaceAllString(m[1], "")))
		if label == "" {
			continue
		}
		out[label] = xeText(m[2])
	}
	return out
}

// xeSysinfoSection mirrors Python parse._xe_sysinfo_section: the slice of
// sysInfo.html belonging to one status table, from its own
// tbhdr('Title',...) script call to the next one (or EOF) -- keeps the
// three same-shaped tables (Temperature/FAN/Device Status) apart.
func xeSysinfoSection(htmlStr, title string) string {
	marker := "tbhdr('" + title + "'"
	start := strings.Index(htmlStr, marker)
	if start < 0 {
		return ""
	}
	rest := htmlStr[start+1:]
	if nxt := strings.Index(rest, "tbhdr('"); nxt >= 0 {
		return htmlStr[start : start+1+nxt]
	}
	return htmlStr[start:]
}

// xeStatusRow is one DATA row of a sysInfo.html status table: a label
// (column 0) and its per-unit values (columns 1..N).
type xeStatusRow struct {
	Label  string
	Values []string
}

// xeStatusRows mirrors Python parse._xe_status_rows: one (label, per-unit
// values) pair per DATA row of a status table section, dropping the header
// row (messageTableHeader cell class).
func xeStatusRows(section string) []xeStatusRow {
	var out []xeStatusRow
	for _, m := range xeTrRE.FindAllStringSubmatch(section, -1) {
		rowHTML := m[1]
		if strings.Contains(rowHTML, "messageTableHeader") {
			continue
		}
		c := cells(rowHTML)
		if len(c) < 2 || c[0] == "" {
			continue
		}
		out = append(out, xeStatusRow{Label: c[0], Values: c[1:]})
	}
	return out
}

// xeSensorName mirrors Python parse._xe_sensor_name: the bare page label on
// unit 1, suffixed "unit N" on any other (a stacked switch).
func xeSensorName(label string, unit int) string {
	if unit == 1 {
		return label
	}
	return fmt.Sprintf("%s unit %d", label, unit)
}

var (
	xeHealthyText = map[string]bool{"ok": true, "operational": true}
	xeAbsentText  = map[string]bool{"": true, "na": true, "n/a": true, "not supported": true, "-": true}
	xePowerRows   = map[string]bool{"RPS": true, "Power Module": true}
)

// xeStateSensors mirrors Python parse._xe_state_sensors: FAN/Device-Status
// rows report health AS TEXT, never a number, so they are reported with
// unit="state" (1.0 healthy, 0.0 any other REPORTED state); a slot that
// reports nothing at all is SKIPPED, not reported as 0.0.
func xeStateSensors(section, kind string, only map[string]bool) []model.Sensor {
	out := make([]model.Sensor, 0)
	for _, row := range xeStatusRows(section) {
		label, values := row.Label, row.Values
		if only != nil && !only[label] {
			continue
		}
		for i, raw := range values {
			unit := i + 1
			text := strings.ToLower(strings.TrimSpace(raw))
			if xeAbsentText[text] {
				continue
			}
			v := 0.0
			if xeHealthyText[text] {
				v = 1.0
			}
			out = append(out, model.Sensor{
				Name:  xeSensorName(label, unit),
				Kind:  kind,
				Value: v,
				Unit:  "state",
			})
		}
	}
	return out
}

// ParseXESensors returns the sensors on a gsm7252ps system page (sysInfo.html):
// temperatures in degrees Celsius, and fans and power supplies with the unit
// "state", 1 for healthy and 0 for any other reported state. Sensors shown as
// not available are left out. On a stack, names from the second unit on end in
// "unit N". A page without sensors gives an empty slice.
func ParseXESensors(htmlStr string) []model.Sensor {
	out := make([]model.Sensor, 0)
	for _, row := range xeStatusRows(xeSysinfoSection(htmlStr, "Temperature Status")) {
		label, values := row.Label, row.Values
		for i, raw := range values {
			unit := i + 1
			celsius, ok := parseIntCell(raw)
			if !ok {
				continue // "N/A" -- absent, not zero
			}
			out = append(out, model.Sensor{
				Name:  xeSensorName(label, unit),
				Kind:  "temperature",
				Value: float64(celsius),
				Unit:  "C",
			})
		}
	}
	out = append(out, xeStateSensors(xeSysinfoSection(htmlStr, "FAN Status"), "fan", nil)...)
	out = append(out, xeStateSensors(xeSysinfoSection(htmlStr, "Device Status"), "power", xePowerRows)...)
	return out
}

var xeMgmtIfaceRE = regexp.MustCompile(`^\s*([0-9.]+)\s*/\s*([0-9.]+)`)

// ParseXEMgmtIP parses the gsm7252ps system page (sysInfo.html) for the base
// MAC address, the management address and the netmask. Mode is
// [model.IPModeUnknown] and Gateway nil, because the page has neither.
// [ParseXUIMgmtIP] reads the page that does.
func ParseXEMgmtIP(htmlStr string) (model.MgmtIPConfig, error) {
	fields := ParseXELabelledValues(htmlStr)
	var addr, netmask *string
	if m := xeMgmtIfaceRE.FindStringSubmatch(fields["IPv4 Network Interface"]); m != nil {
		addr, netmask = model.Ptr(m[1]), model.Ptr(m[2])
	}
	mac := strings.ToUpper(strings.TrimSpace(fields["System MAC Address"]))
	if !macTextFullMatch(mac) {
		mac = ""
	}
	if addr == nil && mac == "" {
		return model.MgmtIPConfig{}, errUnexpectedPage(
			"sysInfo.html: neither IPv4 Network Interface nor System MAC Address found")
	}
	var baseMac *string
	if mac != "" {
		baseMac = model.Ptr(mac)
	}
	return model.MgmtIPConfig{
		Mode:    model.IPModeUnknown,
		Address: addr,
		Netmask: netmask,
		BaseMac: baseMac,
	}, nil
}

// ---------------------------------------------------------------------------
// FASTPATH "VLAN Membership" page -- parse_fastpath_membership (NEW at
// 1841111). The single most intricate parser in the reference; shared by
// ALL FOUR managed models (gsm7252ps, gsm7228ps, m4300-24x, m4300-16x).
// ---------------------------------------------------------------------------

// FastpathMembership is the membership of one VLAN on a managed switch, from
// [ParseFastpathMembership] or [Reader.ReadFastpathMembership].
//
// The page has two views, and they can differ. TaggedPorts and UntaggedPorts
// are the current state. Configured is the configuration, which is what a write
// changes. On one gsm7252ps, ports 50 and 51 were configured into VLAN 1 but
// currently excluded from it.
type FastpathMembership struct {
	// VlanID is the VLAN the page shows, or nil if none is selected.
	VlanID *int
	// VlanIDs lists every VLAN the page offers, in ascending order.
	VlanIDs []int
	// Name is the name of the VLAN, or nil if it has none.
	Name *string
	// VlanType is the type of the VLAN in the switch's own words, or nil.
	VlanType *string
	// TaggedPorts lists the physical ports that are currently tagged members.
	TaggedPorts []int
	// UntaggedPorts lists the physical ports that are currently untagged
	// members.
	UntaggedPorts []int
	// HiddenMem is the configured membership as the form sends it: codes
	// separated by commas, 1 tagged, 2 untagged, 3 excluded. Plus switches use
	// 1 and 2 the other way round.
	HiddenMem string
	// PortSlots maps a physical port to its position in HiddenMem, counted from
	// 0. It is read from the page, because LAGs have positions too and the
	// order depends on the firmware.
	PortSlots map[int]int
	// Configured maps a physical port to its configured mode.
	Configured map[int]model.VlanMode
	// Fields holds every field of the form, for posting it back.
	Fields map[string]string
	// Action is the path the page posts its form to.
	Action string
}

// fastpathMemToMode mirrors Python parse._FASTPATH_MEM_TO_MODE: the
// hiddenMem wire code, 1=Tagged/2=Untagged/3=Excluded -- THE INVERSE of the
// Plus-class 8021qMembe.cgi map (wireToMode, parse_standard.go:
// 1=Untagged/2=Tagged/3=Excluded). NEVER share these two maps.
var fastpathMemToMode = map[string]model.VlanMode{
	"1": model.VlanTagged,
	"2": model.VlanUntagged,
	"3": model.VlanExcluded,
}

var modeToFastpathMem = map[model.VlanMode]string{
	model.VlanTagged:   "1",
	model.VlanUntagged: "2",
	model.VlanExcluded: "3",
}

var (
	fastpathMemActionRE = regexp.MustCompile(`(?i)<form\s+method="?post"?\s+ACTION="([^"]*vlan_port_cfg_rw\.html)"`)
	inputRE             = regexp.MustCompile(`(?i)<input\b([^>]*)>`)
	bareAttrRE          = regexp.MustCompile(`([\w.-]+)(\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+)))?`)
	selectRE            = regexp.MustCompile(`(?is)<select\b([^>]*)>(.*?)</select>`)
	optionRE            = regexp.MustCompile(`(?i)<option\b([^>]*)>`)
	vlanIDSelectRE      = regexp.MustCompile(`(?is)<select[^>]*name="vlanId"[^>]*>(.*?)</select>`)
)

// Grid style A -- gsm7252ps (older XE firmware): a per-cell
// toggleImageFirst(this,<0-based slot>,0,'img_unit<N>',<interface number>)
// handler followed by the cell image whose *_[btu].gif suffix carries the
// state.
var (
	fastpathGridARE     = regexp.MustCompile(`(?s)toggleImageFirst\(this,(\d+),\d+,'img_unit\d+',(\d+)\).*?<img src="/base/images/(?:grey|blue)_([btu])\.gif" name="imx"`)
	fastpathGridTableRE = regexp.MustCompile(`(?is)<table[^>]*id="unit\d+tb"[^>]*>(.*?)</table>`)
	fastpathGridLabelRE = regexp.MustCompile(`<td[^>]*>\s*([A-Za-z]+)\s*</td>`)
)

// Grid style B -- gsm7228ps/S3300 + both M4300s (newer jQuery firmware):
// the cell carries the interface's ifName in aid and a
// togImg(this,<1-based slot>,0,"hiddenMem") handler; the state is in the
// image filename.
var fastpathGridBRE = regexp.MustCompile(`aid='port-([^']+)'[^>]*?src='[^']*/switch_([a-z]+?)(?:_bottom)?_[a-z]+\.png'[^>]*?name='imx'[^>]*?togImg\(this,(\d+),\d+,"hiddenMem"\)`)

var fastpathImgToMode = map[string]model.VlanMode{
	"t":        model.VlanTagged,
	"u":        model.VlanUntagged,
	"b":        model.VlanExcluded,
	"tagged":   model.VlanTagged,
	"untagged": model.VlanUntagged,
	"blank":    model.VlanExcluded,
}

// tagAttrs mirrors Python parse._tag_attrs: the attribute map of one tag's
// inner text, lower-cased keys. Valueless (boolean) attributes are recorded
// with an empty value -- real firmware writes
// <OPTION class="selectfield" value="4" SELECTED>, so a key=value-only
// scrape would read the page as having NO selected VLAN. First occurrence
// wins for a bare attribute; last occurrence wins for a valued one --
// exactly Python's setdefault-vs-assign asymmetry.
func tagAttrs(raw string) map[string]string {
	out := make(map[string]string)
	for _, m := range bareAttrRE.FindAllStringSubmatch(raw, -1) {
		key := strings.ToLower(m[1])
		if m[2] == "" {
			if _, exists := out[key]; !exists {
				out[key] = ""
			}
			continue
		}
		switch {
		case m[3] != "":
			out[key] = m[3]
		case m[4] != "":
			out[key] = m[4]
		case m[5] != "":
			out[key] = m[5]
		default:
			out[key] = ""
		}
	}
	return out
}

var (
	fastpathPhysicalUSPRE   = regexp.MustCompile(`^(\d+)/(\d+)/(\d+)$`)
	fastpathPhysicalSmartRE = regexp.MustCompile(`^(\d+)/x?g(\d+)$`)
)

// fastpathPhysicalPort mirrors Python parse._fastpath_physical_port: the
// physical port number in a FASTPATH ifName, or ok=false if it is not a
// physical port. Unit 0 marks a non-physical interface (LAGs render as
// "0/<slot>/<n>") -- a bare \d+/\d+/\d+ match would wrongly turn "0/3/64"
// into "port 64", the same class of bug _expand_port_list's lag-skip
// guards against.
func fastpathPhysicalPort(ifname string) (int, bool) {
	text := strings.TrimSpace(unescapeHTML(ifname))
	if m := fastpathPhysicalUSPRE.FindStringSubmatch(text); m != nil {
		unit, _ := strconv.Atoi(m[1])
		slot, _ := strconv.Atoi(m[2])
		port, err := strconv.Atoi(m[3])
		if err == nil && unit != 0 && slot == 0 {
			return port, true
		}
		return 0, false
	}
	if m := fastpathPhysicalSmartRE.FindStringSubmatch(text); m != nil {
		port, err := strconv.Atoi(m[2])
		return port, err == nil
	}
	return 0, false
}

// fastpathIfaceList mirrors Python parse._fastpath_iface_list: a
// hiddenTagged/hiddenUnTagged value (a comma-separated ifName list,
// HTML-entity-escaped and sometimes with a trailing comma) -> physical port
// numbers, sorted ascending. LAG entries are skipped.
func fastpathIfaceList(raw string) []int {
	ports := make(map[int]bool)
	for _, part := range strings.Split(unescapeHTML(raw), ",") {
		if strings.TrimSpace(part) == "" {
			continue
		}
		if port, ok := fastpathPhysicalPort(part); ok {
			ports[port] = true
		}
	}
	return sortedPortSet(ports)
}

// selectedOption returns the tagAttrs of the <option> with a "selected"
// attribute in options, falling back to the first option -- what a browser
// submits when the firmware marks none selected. nil if options is empty.
func selectedOption(options []map[string]string) map[string]string {
	for _, o := range options {
		if _, ok := o["selected"]; ok {
			return o
		}
	}
	if len(options) > 0 {
		return options[0]
	}
	return nil
}

// fastpathFormFields mirrors Python parse._fastpath_form_fields: every
// named <input>/<select> in the membership form, verbatim -- unlike
// xuiInputs, nothing is filtered (this page must be byte-faithful on
// re-POST, including the M4300-16X's CSRFToken).
func fastpathFormFields(block string) map[string]string {
	fields := make(map[string]string)
	for _, m := range inputRE.FindAllStringSubmatch(block, -1) {
		attrs := tagAttrs(m[1])
		if name, ok := attrs["name"]; ok && name != "" {
			fields[name] = attrs["value"]
		}
	}
	for _, m := range selectRE.FindAllStringSubmatch(block, -1) {
		name := tagAttrs(m[1])["name"]
		if name == "" {
			continue
		}
		var options []map[string]string
		for _, o := range optionRE.FindAllStringSubmatch(m[2], -1) {
			options = append(options, tagAttrs(o[1]))
		}
		chosen := selectedOption(options)
		if chosen != nil {
			fields[name] = chosen["value"]
		} else {
			fields[name] = ""
		}
	}
	return fields
}

// fastpathGrid mirrors Python parse._fastpath_grid: the port grid ->
// {physical port: (0-based hiddenMem slot, rendered mode)}, handling both
// firmware generations. Errors if neither shape is present -- the page
// always renders a grid on real hardware.
func fastpathGrid(block string) (map[int]int, map[int]model.VlanMode, error) {
	slots := make(map[int]int) // physical port -> 0-based hiddenMem slot
	modes := make(map[int]model.VlanMode)
	for _, m := range fastpathGridBRE.FindAllStringSubmatch(block, -1) {
		name, state, slot1Text := m[1], m[2], m[3]
		port, ok := fastpathPhysicalPort(name)
		mode, known := fastpathImgToMode[state]
		if !ok || !known {
			continue
		}
		slot1, err := strconv.Atoi(slot1Text)
		if err != nil {
			continue
		}
		// 1-BASED on this firmware: rollover.js's togImg() computes
		// j = (index - 1) * 2 into the comma-separated hiddenMem string.
		slots[port] = slot1 - 1
		modes[port] = mode
	}
	if len(slots) > 0 {
		return slots, modes, nil
	}
	for _, tm := range fastpathGridTableRE.FindAllStringSubmatch(block, -1) {
		table := tm[1]
		label := fastpathGridLabelRE.FindStringSubmatch(table)
		if label == nil || !strings.EqualFold(label[1], "port") {
			continue // the LAG pseudo-unit table, or a table with no row label
		}
		for _, gm := range fastpathGridARE.FindAllStringSubmatch(table, -1) {
			slot0Text, intfText, state := gm[1], gm[2], gm[3]
			mode, known := fastpathImgToMode[state]
			if !known {
				continue
			}
			slot0, err1 := strconv.Atoi(slot0Text)
			intf, err2 := strconv.Atoi(intfText)
			if err1 != nil || err2 != nil {
				continue
			}
			// 0-BASED on this firmware: toggleImage() computes j = 2*index.
			slots[intf] = slot0
			modes[intf] = mode
		}
	}
	if len(slots) == 0 {
		return nil, nil, errUnexpectedPage(
			"vlan_port_cfg.html: no port-membership grid could be parsed (neither the toggleImageFirst/grey_*.gif nor the togImg/switch_*.png shape)")
	}
	return slots, modes, nil
}

func isASCIIDigits(s string) bool {
	if s == "" {
		return false
	}
	for _, r := range s {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}

// fastpathVlanSelect mirrors Python parse._fastpath_vlan_select: the
// vlanId <select> -> (currently-shown VLAN, every VLAN offered). Scoped to
// that ONE select on purpose -- the page also carries an unrelated
// name="select" Group-Operation menu. Case-INSENSITIVE SELECTED match
// (real firmware writes the attribute bare and the tag uppercase).
func fastpathVlanSelect(block string) (*int, []int, error) {
	m := vlanIDSelectRE.FindStringSubmatch(block)
	if m == nil {
		return nil, nil, errUnexpectedPage(
			`vlan_port_cfg.html: no <select name="vlanId"> -- cannot tell which VLAN this page is showing`)
	}
	var selected *int
	ids := make(map[int]bool)
	for _, om := range optionRE.FindAllStringSubmatch(m[1], -1) {
		attrs := tagAttrs(om[1])
		value := attrs["value"]
		if !isASCIIDigits(value) {
			continue
		}
		v, _ := strconv.Atoi(value)
		ids[v] = true
		if _, ok := attrs["selected"]; ok {
			selected = model.Ptr(v)
		}
	}
	sorted := make([]int, 0, len(ids))
	for v := range ids {
		sorted = append(sorted, v)
	}
	sort.Ints(sorted)
	return selected, sorted, nil
}

var (
	fastpathErrFlagRE = regexp.MustCompile(`(?i)name="err_flag"[^>]*value="([^"]*)"`)
	fastpathErrMsgRE  = regexp.MustCompile(`(?i)name="err_msg"[^>]*value="([^"]*)"`)
)

// ParseFastpathErr returns the error message on a managed switch's page after a
// write. ok is false if the page reports no error. The status of such a page is
// 200 either way, so this is the only sign of a refusal.
func ParseFastpathErr(htmlStr string) (string, bool) {
	flag := fastpathErrFlagRE.FindStringSubmatch(htmlStr)
	if flag == nil {
		return "", false
	}
	trimmed := strings.TrimSpace(flag[1])
	if trimmed == "" || trimmed == "0" {
		return "", false
	}
	msg := fastpathErrMsgRE.FindStringSubmatch(htmlStr)
	text := ""
	if msg != nil {
		text = strings.TrimSpace(unescapeHTML(msg[1]))
	}
	if text != "" {
		return text, true
	}
	return fmt.Sprintf("err_flag=%s with no err_msg", flag[1]), true
}

// ParseFastpathMembership parses the VLAN membership page (vlan_port_cfg.html)
// of any of the four managed models. The page states each port's configuration
// twice, and a disagreement between the two is an error.
func ParseFastpathMembership(htmlStr string) (FastpathMembership, error) {
	loc := fastpathMemActionRE.FindStringSubmatchIndex(htmlStr)
	if loc == nil {
		return FastpathMembership{}, errUnexpectedPage(
			"vlan_port_cfg.html: no <form ACTION=...vlan_port_cfg_rw.html> -- this is not the FASTPATH VLAN Membership page")
	}
	actionRaw := htmlStr[loc[2]:loc[3]]
	block := htmlStr[loc[1]:]
	fields := fastpathFormFields(block)
	hiddenMem, ok := fields["hiddenMem"]
	if !ok {
		return FastpathMembership{}, errUnexpectedPage("vlan_port_cfg.html: form carries no hiddenMem field")
	}
	codes := strings.Split(hiddenMem, ",")
	slots, rendered, err := fastpathGrid(block)
	if err != nil {
		return FastpathMembership{}, err
	}
	ports := make([]int, 0, len(slots))
	for p := range slots {
		ports = append(ports, p)
	}
	sort.Ints(ports)
	portSlots := make(map[int]int, len(ports))
	configured := make(map[int]model.VlanMode, len(ports))
	for _, port := range ports {
		slot := slots[port]
		if slot >= len(codes) {
			return FastpathMembership{}, errUnexpectedPage(
				"vlan_port_cfg.html: port %d's grid slot %d is past the end of hiddenMem (%d codes)", port, slot, len(codes))
		}
		mode, known := fastpathMemToMode[codes[slot]]
		if !known {
			return FastpathMembership{}, errUnexpectedPage(
				"vlan_port_cfg.html: unknown hiddenMem code %q at slot %d (port %d)", codes[slot], slot, port)
		}
		if mode != rendered[port] {
			return FastpathMembership{}, errUnexpectedPage(
				"vlan_port_cfg.html: port %d renders as %s but hiddenMem slot %d says %s -- grid/hiddenMem mismatch, refusing to trust the slot mapping",
				port, rendered[port], slot, mode)
		}
		portSlots[port] = slot
		configured[port] = mode
	}
	selected, vlanIDs, err := fastpathVlanSelect(block)
	if err != nil {
		return FastpathMembership{}, err
	}
	var name, vlanType *string
	if v := unescapeHTML(fields["vlan_name"]); v != "" {
		name = model.Ptr(v)
	}
	if v := unescapeHTML(fields["vlan_type"]); v != "" {
		vlanType = model.Ptr(v)
	}
	return FastpathMembership{
		VlanID:        selected,
		VlanIDs:       vlanIDs,
		Name:          name,
		VlanType:      vlanType,
		TaggedPorts:   fastpathIfaceList(fields["hiddenTagged"]),
		UntaggedPorts: fastpathIfaceList(fields["hiddenUnTagged"]),
		HiddenMem:     hiddenMem,
		PortSlots:     portSlots,
		Configured:    configured,
		Fields:        fields,
		Action:        unescapeHTML(actionRaw),
	}, nil
}

// FastpathHiddenMemWith returns page.HiddenMem with the code of port changed to
// mode and everything else, LAGs included, left alone. It returns an error
// wrapping [model.ErrHTTPUnexpectedPage] if the page does not show port.
func FastpathHiddenMemWith(page FastpathMembership, port int, mode model.VlanMode) (string, error) {
	slot, ok := page.PortSlots[port]
	if !ok {
		ports := make([]int, 0, len(page.PortSlots))
		for p := range page.PortSlots {
			ports = append(ports, p)
		}
		sort.Ints(ports)
		return "", errNoPort("vlan_port_cfg.html", port, ports)
	}
	codes := strings.Split(page.HiddenMem, ",")
	codes[slot] = modeToFastpathMem[mode]
	return strings.Join(codes, ","), nil
}

// ---------------------------------------------------------------------------
// FASTPATH "XE"/Cheetah XUI generic form pages (source lines 2048-2306).
// Every one of these pages carries TWO <FORM>s: the first (.../a0) is the
// applet/redirect form and holds no data; the SECOND (.../a1) is the
// read+write form everything here is scoped to. ParseXUIListPage/
// ParseXUIFormPage return the XuiListPage/XuiFormPage row-repeating/flat
// types (webui/types.go) the eventual Writer's echo-back (forms.go's
// XuiRowApplyForm/XuiFormApplyForm) consumes; ParseXUIMgmtIP needs only the
// flat field map, not either wrapper type.
// ---------------------------------------------------------------------------

var xuiFormRE = regexp.MustCompile(`(?i)<FORM\b[^>]*ACTION="([^"]*/a1)"`)

// xuiFormBlock mirrors Python parse._xui_form_block: (action, inner HTML) of
// the page's SECOND <FORM ACTION=".../a1">, or an error -- scoping to this
// form specifically matters because the first form (/a0) carries
// applet_port/applet_unit/dbgopt fields that must never leak into a read.
// action is the captured ACTION="..." target (unescaped, matching Python's
// unescape(m.group(1))) -- ParseXUIMgmtIP discards it (it has no use for the
// write-form target), but ParseXUIListPage/ParseXUIFormPage need it.
func xuiFormBlock(htmlStr, page string) (action, block string, err error) {
	loc := xuiFormRE.FindStringSubmatchIndex(htmlStr)
	if loc == nil {
		return "", "", errUnexpectedPage(
			`%s: no <FORM ACTION="...(/a1)"> -- this is not a FASTPATH XUI write page (wrong URL, or the session bounced to the login page)`, page)
	}
	return unescapeHTML(htmlStr[loc[2]:loc[3]]), htmlStr[loc[1]:], nil
}

// xuiInputsWithCheckboxes mirrors Python parse._xui_inputs: ({name: value},
// [checkbox names]) for one XUI form block, deliberately NOT unescaped (each
// caller unescapes only the fields it actually consumes) and deliberately
// NOT fastpathFormFields -- two kinds must be separated out or an echoed
// body would say something the browser never says:
//   - DISABLED inputs (every button) are dropped -- a browser never submits
//     them, the firmware enables the one clicked button itself.
//   - a checkbox carries no `value` attribute, so echoing it as "" would
//     silently SELECT that row; row selection is the one thing these pages
//     key their writes off, so it is returned separately.
func xuiInputsWithCheckboxes(block string) (fields map[string]string, checkboxes []string) {
	fields = make(map[string]string)
	for _, m := range inputRE.FindAllStringSubmatch(block, -1) {
		attrs := tagAttrs(m[1])
		name := attrs["name"]
		if name == "" {
			continue
		}
		if _, disabled := attrs["disabled"]; disabled {
			continue
		}
		if strings.EqualFold(attrs["type"], "checkbox") {
			checkboxes = append(checkboxes, name)
			continue
		}
		fields[name] = attrs["value"]
	}
	for _, m := range selectRE.FindAllStringSubmatch(block, -1) {
		attrs := tagAttrs(m[1])
		name := attrs["name"]
		if name == "" {
			continue
		}
		if _, disabled := attrs["disabled"]; disabled {
			continue
		}
		var options []map[string]string
		for _, o := range optionRE.FindAllStringSubmatch(m[2], -1) {
			options = append(options, tagAttrs(o[1]))
		}
		chosen := selectedOption(options)
		if chosen != nil {
			fields[name] = chosen["value"]
		} else {
			fields[name] = ""
		}
	}
	return fields, checkboxes
}

// xuiInputs is xuiInputsWithCheckboxes without the checkbox list, for
// callers (ParseXUIMgmtIP) that have no use for row selection.
func xuiInputs(block string) map[string]string {
	fields, _ := xuiInputsWithCheckboxes(block)
	return fields
}

// xuiRowRE mirrors Python parse._XUI_ROW_RE: the repeating rows of a list
// page. `p="1.35.520"` is the row's coordinate attribute; the field NAMES
// use the "1.35.52." prefix (same digits, no trailing column index), which
// is why the prefix is taken from a field name (xuiRowFieldRE) rather than
// from `p` itself.
var xuiRowRE = regexp.MustCompile(`(?is)<TR\s+p="[\d.]+"[^>]*>(.*?)</TR>`)

// xuiRowFieldRE mirrors Python parse._XUI_ROW_FIELD_RE: a row-instance data
// field name, capturing the "<unit>.<row0>.<count>." prefix separately from
// the bare "v_<a>_<b>_<c>" column.
var xuiRowFieldRE = regexp.MustCompile(`^((?:\d+\.)+)(v_\d+_\d+_\d+)$`)

// xuiHiddenNames mirrors Python parse._XUI_HIDDEN_NAMES: the trailing
// "redirection elements" block every XUI form ends with.
var xuiHiddenNames = [...]string{"submit_flag", "submit_target", "err_flag", "err_msg", "clazz_information"}

// xuiButtonsDivRE mirrors Python parse._XUI_BUTTONS_DIV_RE: the page's
// buttons live in their own trailing <div id="xuiButtonsDiv">. Scoped to
// that div ON PURPOSE rather than matched by name shape: the button fields
// are named v_2_1_N/v_3_1_N depending on the page, and on gsm7228ps's
// ipConfiguration.html v_2_1_1 is NOT a button at all -- it is the
// Management VLAN ID data field. A name-shaped guess would have classified
// a real setting as a button and dropped it from every echoed body.
var xuiButtonsDivRE = regexp.MustCompile(`(?is)<div id="xuiButtonsDiv"[^>]*>(.*?)</div>`)

// xuiTokenRE mirrors Python parse._XUI_TOKEN_RE: page-level fields that are
// NOT data cells and must ride along on every apply. Today that is exactly
// the per-page CSRFToken the AV-era M4300-16X issues and whose absence it
// answers with 403; matched by name rather than by "not a v_* field" so a
// future data field cannot be swept in by accident.
var xuiTokenRE = regexp.MustCompile(`(?i)^CSRFToken$`)

// xuiNavRowRE mirrors Python parse._XUI_NAV_ROW_RE: the page's
// list-NAVIGATION rows -- the "Go To Port" bars the firmware emits above and
// below the table, marked class=deftestme.
var xuiNavRowRE = regexp.MustCompile(`(?is)<TR\b[^>]*\bclass=["']?deftestme["']?[^>]*>(.*?)</TR>`)

// xuiPageFieldRE mirrors Python parse._XUI_PAGE_FIELD_RE: a page-level
// (unprefixed) data field name, e.g. "v_1_1_1". Deliberately excludes the
// global "apply to all rows" row's "v_g_1_2_*" twins -- echoing those back
// is itself refused (live 2026-07-30 on gsm7252ps 10.1.5.22: a PoE apply
// that carried them answered err_flag=1, because the global row's cells
// render EMPTY and the firmware tries to apply them to every port).
var xuiPageFieldRE = regexp.MustCompile(`^v_\d+_\d+_\d+$`)

// xuiTemplateRE mirrors Python parse._XUI_TEMPLATE_RE: the page's blank ADD
// row, named "v_g_<table>_<tr>_<col>" with NO instance prefix -- e.g.
// "v_g_2_1_1", not "g_2_1_1", which is why a search for the latter used to
// read as "this page has no template row" (it cost two rounds of "needs a
// browser capture" to find, per Python's own doc comment on this field).
var xuiTemplateRE = regexp.MustCompile(`^v_g_(\d+)_(\d+)_(\d+)$`)

// xuiButtons mirrors Python parse._xui_buttons: the page's button fields ->
// their labels ("v_2_1_2" -> "APPLY"). Kept even though the inputs are
// rendered DISABLED (so a browser would not submit them), because the
// firmware's own xuiProcessButtonActions calls xuiShed(3, ...) to ENABLE the
// clicked button before form.submit() -- so the real POST does carry
// exactly one of these, with the label as its value. The labels are NOT
// interchangeable between models: the same v_2_1_3 reads "RESET" on
// gsm7252ps/gsm7228ps and "Power Cycle Port(s)" on both M4300s (live
// 2026-07-30), which is why the value is echoed from the page instead of
// being a constant.
func xuiButtons(htmlStr string) map[string]string {
	div := xuiButtonsDivRE.FindStringSubmatch(htmlStr)
	if div == nil {
		return map[string]string{}
	}
	out := make(map[string]string)
	for _, m := range inputRE.FindAllStringSubmatch(div[1], -1) {
		attrs := tagAttrs(m[1])
		if name := attrs["name"]; name != "" {
			out[name] = unescapeHTML(attrs["value"])
		}
	}
	return out
}

// xuiRowNameRE is the name of anything in a row: <unit>.<row0>.<count>.<cell>. The
// checkbox has one too, as in "1.0.14.gecb302".
var xuiRowNameRE = regexp.MustCompile(`^(\d+\.\d+\.(\d+)\.)`)

// checkXUIRows compares rows with the names of the fields in block, the whole form.
// Each name has the number of rows on the page in it, and each row a prefix of its own.
// Both held on every page captured from the gsm7252ps, gsm7228ps and both M4300s, 32 with
// 1 to 243 rows. They show a row that xuiRowRE did not find, or that was cut off.
//
// A page without any such name passes: an empty table looks like that. The number is that
// of the rows shown, so a table that the switch itself splits over pages goes unnoticed.
func checkXUIRows(page, block string, rows []XuiRow) error {
	seen := map[string]bool{}
	for _, row := range rows {
		if seen[row.Prefix] {
			return errUnexpectedPage("%s: two rows have the prefix %q", page, row.Prefix)
		}
		seen[row.Prefix] = true
		for name := range row.Fields {
			if m := xuiRowNameRE.FindStringSubmatch(name); m != nil && m[1] != row.Prefix {
				return errUnexpectedPage("%s: the row %q also has the field %q of another", page, row.Prefix, name)
			}
		}
	}
	for _, re := range []*regexp.Regexp{inputRE, selectRE} {
		for _, tag := range re.FindAllStringSubmatch(block, -1) {
			name := tagAttrs(tag[1])["name"]
			m := xuiRowNameRE.FindStringSubmatch(name)
			if m == nil {
				continue
			}
			if m[2] != strconv.Itoa(len(rows)) {
				return errUnexpectedPage("%s: %d table rows could be read, but the name of the field %q says that there are %s", page, len(rows), name, m[2])
			}
			if !seen[m[1]] {
				return errUnexpectedPage("%s: the field %q belongs to a table row that could not be read", page, name)
			}
		}
	}
	return nil
}

var inputOrSelectRE = regexp.MustCompile(`(?is)<(?:input|select)\b([^>]*)>`)

// xuiRowPrefix returns the prefix of the first name on the page that is a field of the
// row, or "" if the row has none.
func xuiRowPrefix(block string, fields map[string]string) string {
	for _, tag := range inputOrSelectRE.FindAllStringSubmatch(block, -1) {
		name := tagAttrs(tag[1])["name"]
		if _, ok := fields[name]; !ok {
			continue // a checkbox, or disabled
		}
		if m := xuiRowFieldRE.FindStringSubmatch(name); m != nil {
			return m[1]
		}
	}
	return ""
}

// ParseXUIListPage parses a table page of a managed switch into a form that can
// be posted back with [XuiRowApplyForm]. page is a name for use in error
// messages and may be empty. A table without rows is not an error: the
// m4300-24x has a PoE page with none. A page with another number of rows than its
// field names say is one, wrapping [model.ErrHTTPUnexpectedPage].
func ParseXUIListPage(htmlStr, page string) (XuiListPage, error) {
	if page == "" {
		page = "XUI list page"
	}
	action, block, err := xuiFormBlock(htmlStr, page)
	if err != nil {
		return XuiListPage{}, err
	}
	rows := make([]XuiRow, 0)
	for _, m := range xuiRowRE.FindAllStringSubmatch(block, -1) {
		rowFields, checkboxes := xuiInputsWithCheckboxes(m[1])
		prefix := xuiRowPrefix(m[1], rowFields)
		if prefix == "" {
			continue // a spacer/label row, not a data row
		}
		var checkbox *string
		for _, cb := range checkboxes {
			if strings.HasPrefix(cb, prefix) {
				c := cb
				checkbox = &c
				break
			}
		}
		fields := make(map[string]string, len(rowFields))
		for k, v := range rowFields {
			fields[k] = unescapeHTML(v)
		}
		rows = append(rows, XuiRow{Prefix: prefix, Checkbox: checkbox, Fields: fields})
	}
	if err := checkXUIRows(page, block, rows); err != nil {
		return XuiListPage{}, err
	}
	formFields, _ := xuiInputsWithCheckboxes(xuiRowRE.ReplaceAllString(block, ""))
	nav := make(map[string]string)
	var navDisabled []string
	for _, m := range xuiNavRowRE.FindAllStringSubmatch(block, -1) {
		rowFields, _ := xuiInputsWithCheckboxes(m[1])
		for n, v := range rowFields {
			if xuiPageFieldRE.MatchString(n) {
				nav[n] = unescapeHTML(v)
			}
		}
		for _, input := range inputRE.FindAllStringSubmatch(m[1], -1) {
			attrs := tagAttrs(input[1])
			if _, disabled := attrs["disabled"]; disabled && xuiPageFieldRE.MatchString(attrs["name"]) {
				navDisabled = append(navDisabled, attrs["name"])
			}
		}
	}
	hidden := make(map[string]string)
	for _, n := range xuiHiddenNames {
		if v, ok := formFields[n]; ok {
			hidden[n] = v // NOT unescaped -- matches Python's dict comprehension here (unlike tokens/row fields/nav)
		}
	}
	tokens := make(map[string]string)
	template := make(map[string]string)
	for n, v := range formFields {
		if xuiTokenRE.MatchString(n) {
			tokens[n] = unescapeHTML(v)
		}
		if xuiTemplateRE.MatchString(n) {
			template[n] = unescapeHTML(v)
		}
	}
	return XuiListPage{
		Action:      action,
		Hidden:      hidden,
		Buttons:     xuiButtons(block),
		Rows:        rows,
		Tokens:      tokens,
		Nav:         nav,
		NavDisabled: navDisabled,
		Template:    template,
	}, nil
}

// ParseXUIFormPage parses a page of a managed switch that has single fields
// into a form that can be posted back with [XuiFormApplyForm]. page is a name
// for use in error messages and may be empty.
func ParseXUIFormPage(htmlStr, page string) (XuiFormPage, error) {
	if page == "" {
		page = "XUI page"
	}
	action, block, err := xuiFormBlock(htmlStr, page)
	if err != nil {
		return XuiFormPage{}, err
	}
	fields, _ := xuiInputsWithCheckboxes(block)
	hidden := make(map[string]string, len(xuiHiddenNames))
	for _, n := range xuiHiddenNames {
		if v, ok := fields[n]; ok {
			hidden[n] = v // NOT unescaped, popped straight from fields -- see ParseXUIListPage
			delete(fields, n)
		}
	}
	out := make(map[string]string, len(fields))
	for k, v := range fields {
		out[k] = unescapeHTML(v)
	}
	return XuiFormPage{
		Action:  action,
		Hidden:  hidden,
		Buttons: xuiButtons(block),
		Fields:  out,
	}, nil
}

var xuiIPMode = map[string]model.IPMode{
	"none":    model.IPModeStatic,
	"manual":  model.IPModeStatic,
	"disable": model.IPModeStatic,
	"dhcp":    model.IPModeDHCP,
	"enable":  model.IPModeDHCP,
	"bootp":   model.IPModeDHCP,
}

// ParseXUIMgmtIP parses the management address page of a managed switch. The
// four field names come from [XuiMgmtIPFields]. page is a name for use in error
// messages and may be empty.
//
// Mode is static or DHCP (BOOTP counts as DHCP), or [model.IPModeUnknown] for
// any other value. BaseMac is always nil, because it is on the system page.
func ParseXUIMgmtIP(htmlStr string, addressField, netmaskField, gatewayField, modeField, page string) (model.MgmtIPConfig, error) {
	if page == "" {
		page = "XUI management-IP page"
	}
	_, block, err := xuiFormBlock(htmlStr, page)
	if err != nil {
		return model.MgmtIPConfig{}, err
	}
	fields := xuiInputs(block)
	var missing []string
	for _, f := range []string{addressField, netmaskField, gatewayField} {
		if _, ok := fields[f]; !ok {
			missing = append(missing, f)
		}
	}
	if len(missing) > 0 {
		return model.MgmtIPConfig{}, errUnexpectedPage(
			"%s: no %v field(s) -- wrong management-IP page for this model?", page, missing)
	}
	mode, known := xuiIPMode[strings.ToLower(strings.TrimSpace(unescapeHTML(fields[modeField])))]
	if !known {
		mode = model.IPModeUnknown
	}
	addr := strings.TrimSpace(unescapeHTML(fields[addressField]))
	netmask := strings.TrimSpace(unescapeHTML(fields[netmaskField]))
	gateway := strings.TrimSpace(unescapeHTML(fields[gatewayField]))
	out := model.MgmtIPConfig{Mode: mode}
	if addr != "" {
		out.Address = model.Ptr(addr)
	}
	if netmask != "" {
		out.Netmask = model.Ptr(netmask)
	}
	if gateway != "" {
		out.Gateway = model.Ptr(gateway)
	}
	return out, nil
}

// ---------------------------------------------------------------------------
// Page-level XUI scalars (userManagement.html / the four service pages)
// ---------------------------------------------------------------------------

// xeScalarRE mirrors Python parse._XE_SCALAR_RE: a page-level XUI scalar
// carries NO instance prefix (NAME=v_1_1_1), which is exactly why
// ParseXERows skips it -- it is not a table row. The service pages read
// these by coordinate instead.
var xeScalarRE = regexp.MustCompile(`(?i)NAME=v_(\d+_\d+_\d+) VALUE="([^"]*)"`)

// parseXEScalars mirrors Python parse_xe_rows's sibling read for page-level
// scalars: `dict(_XE_SCALAR_RE.findall(html))`. Deliberately NOT trimmed or
// unescaped here -- exactly like the Python dict comprehension it mirrors --
// so every caller applies whatever normalisation its own field needs (an
// admin-mode value is lower-cased/trimmed by the caller; a port value is
// parsed by parseIntCell, which already tolerates surrounding whitespace).
func parseXEScalars(htmlStr string) map[string]string {
	out := make(map[string]string)
	for _, m := range xeScalarRE.FindAllStringSubmatch(htmlStr, -1) {
		out[m[1]] = m[2]
	}
	return out
}

// checkedRadio returns the value the browser would show SELECTED for radio
// group name: the LAST checked radio in document order, mirroring Python
// _checked_radio/_radio_group (parse.py:1636-1666). ok=false when the page
// carries no radio of this name at all.
//
// THE RADIO TRAP (measured verbatim on m4300-24x httpConfiguration.html):
// every plain-form service page marks BOTH radios of the group "checked",
// spelled two different ways --
//
//	<INPUT type="radio" name="httpAdmin" ... value="Disable" ... checked="checked" disabled="disabled" >
//	<INPUT type="radio" name="httpAdmin" ... value="Enable"  ... disabled="disabled" CHECKED>
//
// A browser applies them in document order, so the LAST one wins and the
// true state is Enable -- self-evidencing here, since the page was fetched
// OVER HTTP, so HTTP cannot be disabled. Taking the FIRST match would report
// every one of these switches as having the service off.
//
// Reuses inputRE+tagAttrs (the same generic <input> attribute-map scrape
// xuiInputsWithCheckboxes/xuiButtons already use) rather than a dedicated
// lookahead-based regex: Go's RE2 engine has no lookahead support, and
// extract-tag-then-inspect-attributes is the established equivalent
// elsewhere in this file.
func checkedRadio(htmlStr, name string) (string, bool) {
	value, found := "", false
	for _, m := range inputRE.FindAllStringSubmatch(htmlStr, -1) {
		attrs := tagAttrs(m[1])
		if !strings.EqualFold(attrs["type"], "radio") || attrs["name"] != name {
			continue
		}
		v, hasValue := attrs["value"]
		if !hasValue {
			continue
		}
		if _, checked := attrs["checked"]; checked {
			value, found = v, true
		}
	}
	return value, found
}

// plainFormValue returns a plain named text input's VALUE=, or ok=false if
// the page has none, mirroring Python _plain_form_value (parse.py:
// 1672-1687). Same tagAttrs-based approach as checkedRadio, for the same
// RE2-has-no-lookahead reason.
func plainFormValue(htmlStr, name string) (string, bool) {
	for _, m := range inputRE.FindAllStringSubmatch(htmlStr, -1) {
		attrs := tagAttrs(m[1])
		if attrs["name"] != name {
			continue
		}
		if v, ok := attrs["value"]; ok {
			return v, true
		}
	}
	return "", false
}

// ---------------------------------------------------------------------------
// userManagement.html -> local login accounts
// ---------------------------------------------------------------------------

// The login-account grid's coordinates, transcribed from each page's OWN
// header row (LIVE-CAPTURED 2026-08-03 from gsm7252ps 10.1.5.22 and m4300-24x
// 10.1.5.13, whose pages are the same XUI row grid -- mirrors Python
// _USER_NAME/_USER_ACCESS_MODE, parse.py:1771-1772). Deliberately NOT
// userConfiguration.html, which is the SNMPv3 user page on every managed
// model and carries no login accounts at all -- reading it here would report
// SNMPv3 credentials as logins.
const (
	xuiUserNameCoord       = "1_1_2" // "User Name"   -> admin / guest
	xuiUserAccessModeCoord = "1_1_5" // "Access Mode" -> Super User / Read Only
)

// ParseXUIHostname returns the host name from the system information page of a
// gsm7252ps, gsm7228ps or m4300-24x: the input "sysName" of its form, captured from all
// three. It is empty if the switch has not been named; a page without the input is an
// error. ASSUMED: that the switch escapes a quote in the name. No captured name has one.
func ParseXUIHostname(htmlStr string) (string, error) {
	var names []string
	for _, tag := range htmlTags(htmlStr) {
		value, ok := tag.attrs["value"]
		if ok && tag.name == "input" && tag.attrs["name"] == "sysName" {
			names = append(names, html.UnescapeString(value))
		}
	}
	if len(names) != 1 {
		return "", errUnexpectedPage("sysInfo.html: %d inputs with the name of the switch, not one", len(names))
	}
	return names[0], nil
}

// ParseXUIUsers parses the login accounts page (userManagement.html) of a
// gsm7252ps or M4300. AccessMode is the page's own wording, such as "Super
// User", which can differ from what the CLI says. Passwords are not read. A
// page without accounts is an error, because the client itself logged in with
// one.
func ParseXUIUsers(htmlStr string) ([]model.SwitchUser, error) {
	rows, err := xeTableRows("userManagement.html", htmlStr)
	if err != nil {
		return nil, err
	}
	var users []model.SwitchUser
	for _, row := range rows {
		name := strings.TrimSpace(row[xuiUserNameCoord])
		if name == "" {
			continue
		}
		access := strings.TrimSpace(row[xuiUserAccessModeCoord])
		users = append(users, model.SwitchUser{
			Name:       name,
			AccessMode: access,
			// Preserved verbatim: this page says "Super User" where the same
			// switch's own CLI says "Read/Write" or "Privilege-15".
			Privileged: model.PrivilegedAccess(access),
		})
	}
	if len(users) == 0 {
		return nil, errUnexpectedPage(
			"userManagement.html: no user rows on page (a switch always has at least the account this request authenticated as)")
	}
	return users, nil
}

// ---------------------------------------------------------------------------
// The four management-service pages (http / https / ssh / telnet)
// ---------------------------------------------------------------------------

// ServiceNames lists the services in the order [Reader.GetServices] returns
// them. Treat it as read-only.
var ServiceNames = []string{"http", "https", "ssh", "telnet"}

// serviceFields is where one service's admin state and port live, in EITHER
// page shape, mirroring Python _ServiceFields (parse.py:1693-1704).
type serviceFields struct {
	// XUIAdmin is the XUI scalar coordinate carrying Enable/Disable.
	XUIAdmin string
	// XUIPort is the XUI scalar coordinate carrying the port, where the
	// page prints one. "" = the page never prints a port for this service.
	XUIPort string
	// Radio is the plain-form radio group name carrying Enable/Disable. ""
	// = no plain-form fallback measured for this service (ssh/telnet).
	Radio string
	// FormPort is the plain-form text input carrying the port. "" = none.
	FormPort string
}

// serviceFieldsTable is per service, transcribed from the live pages named
// above (LIVE-MEASURED 2026-08-03 on gsm7252ps 10.1.5.22, gsm7228ps
// 10.1.5.11 and m4300-24x 10.1.5.13), mirroring Python _SERVICE_FIELDS
// (parse.py:1709-1725). These pages come in TWO shapes, and the shapes are
// MIXED WITHIN A SINGLE MODEL, so the parser cannot be keyed by model or by
// HTMLDialect, only per service:
//
//	gsm7252ps  http/https/ssh/telnet  all four XUI labelled scalars
//	m4300-24x  http/https             PLAIN named form (radios + text inputs)
//	           ssh/telnet             XUI
var serviceFieldsTable = map[string]serviceFields{
	// "HTTP Access". The XUI page prints NO port row, so XUIPort is "" and
	// the port stays nil there rather than being defaulted to 80.
	"http": {XUIAdmin: "1_1_1", XUIPort: "", Radio: "httpAdmin", FormPort: "httpPort"},
	// "HTTPS Admin Mode" + "HTTPS Port" (443 on every switch measured).
	"https": {XUIAdmin: "1_1_1", XUIPort: "1_4_1", Radio: "sslAdmin", FormPort: "httpsPort"},
	// "SSH Admin Mode". v_1_10_1 is the SSH Port -- present on m4300
	// ("22"), ABSENT on gsm7252ps, which is exactly what
	// model.ServiceStatus.Port's doc comment already records. No
	// plain-form SSH page has been seen, so there is no radio fallback.
	"ssh": {XUIAdmin: "1_1_1", XUIPort: "1_10_1", Radio: "", FormPort: ""},
	// "Telnet Server Admin Mode" -- note the 2_x coordinate: this page's
	// first section is the authentication lists, not the admin state.
	"telnet": {XUIAdmin: "2_5_1", XUIPort: "", Radio: "", FormPort: ""},
}

// ParseServicePage parses the page of one management service of a gsm7252ps or
// M4300. service is one of [ServiceNames]. Port is nil if the page shows none.
// A page without the on/off setting, or with another word there, is an error; it is
// not reported as a disabled service.
func ParseServicePage(htmlStr, service string) (model.ServiceStatus, error) {
	fields := serviceFieldsTable[service]
	scalars := parseXEScalars(htmlStr)
	var admin, portText string
	if v, ok := scalars[fields.XUIAdmin]; ok {
		admin = v
		if fields.XUIPort != "" {
			portText = scalars[fields.XUIPort]
		}
	} else {
		v, ok := "", false
		if fields.Radio != "" {
			v, ok = checkedRadio(htmlStr, fields.Radio)
		}
		if !ok {
			radioRepr := "None"
			if fields.Radio != "" {
				radioRepr = fmt.Sprintf("%q", fields.Radio)
			}
			return model.ServiceStatus{}, errUnexpectedPage(
				"%s configuration page: no admin-state control found (neither XUI v_%s nor a %s radio group)",
				service, fields.XUIAdmin, radioRepr)
		}
		admin = v
		if fields.FormPort != "" {
			if p, ok := plainFormValue(htmlStr, fields.FormPort); ok {
				portText = p
			}
		}
	}
	enabled := strings.EqualFold(strings.TrimSpace(admin), xuiEnableValue)
	if !enabled && !strings.EqualFold(strings.TrimSpace(admin), xuiDisableValue) {
		return model.ServiceStatus{}, errUnexpectedPage("%s configuration page: the service is %q, neither %s nor %s", service, admin, xuiEnableValue, xuiDisableValue)
	}
	return model.ServiceStatus{
		Name:    service,
		Enabled: enabled,
		Port:    intCellPtr(portText),
	}, nil
}

// xuiSSHKeysPresent is "Keys Present" on sshConfiguration.html, captured on a GSM7252PS
// and an M4300-24X, both with "Both". The page of the M4300 knows DSA, RSA, Both and None.
const xuiSSHKeysPresent = "1_7_1"

// ParseSSHHostKeyStatus parses the SSH page of a gsm7252ps or M4300. A page without
// "Keys Present", or with a word that is not known, is an error. Without a word Present is
// nil.
func ParseSSHHostKeyStatus(htmlStr string) (model.SSHHostKeyStatus, error) {
	service, err := ParseServicePage(htmlStr, "ssh")
	if err != nil {
		return model.SSHHostKeyStatus{}, err
	}
	word, ok := parseXEScalars(htmlStr)[xuiSSHKeysPresent]
	if !ok {
		return model.SSHHostKeyStatus{}, errUnexpectedPage("ssh configuration page: no field \"Keys Present\" (v_%s)", xuiSSHKeysPresent)
	}
	present, ok := model.ParseSSHKeyTypes(word)
	if !ok && word != "" { // without a word it is not known
		return model.SSHHostKeyStatus{}, errUnexpectedPage("ssh configuration page: \"Keys Present\" is %q, which this library does not know", word)
	}
	return model.SSHHostKeyStatus{SSHEnabled: service.Enabled, Present: present}, nil
}

// ---------------------------------------------------------------------------
// syslogConfiguration.html -> remote-logging configuration
// ---------------------------------------------------------------------------

// The syslogConfiguration.html coordinates, transcribed from a LIVE fetch on
// all four managed switches (2026-08-03): gsm7252ps 10.1.5.22, gsm7228ps/
// S3300 10.1.5.11, m4300-24x 10.1.5.13 and m4300-16x 10.1.5.20. Each label
// below is that page's own visible header/field caption for the same
// coordinate.
//
// The two families' pages are NOT identical -- the M4300s are Cheetah,
// adding a trailing "<!-- baselogCfg_LogSyslogAdminStatus -->" comment per
// cell plus two scalars the GSMs lack -- but the COORDINATES they share are
// the same on all four, which is why xeScalarRE/ParseXERows (both dialect-
// agnostic: neither requires or excludes a trailing comment) serve both
// rather than a per-dialect pair.
const (
	xuiSyslogAdminStatus = "1_1_1" // "Admin Status"    -> Enable/Disable
	xuiSyslogLocalPort   = "1_2_1" // "Local UDP Port"   -> 514
	// XUISyslogHostAddress is the column of the collector's address in the
	// table of a syslog page, for the rows of [ParseXERows]. The constants
	// XUISyslogHostPort, XUISyslogHostSeverity and XUISyslogHostIndex are the
	// columns of its port, severity and table index.
	XUISyslogHostAddress  = "2_1_1"
	xuiSyslogHostStatus   = "2_1_2"
	XUISyslogHostPort     = "2_1_3"
	XUISyslogHostSeverity = "2_1_4"
	// XUISyslogHostIndex is the column of the switch's own index for the row.
	XUISyslogHostIndex = "2_1_6"
	// xuiSyslogHostAddressCol is XUISyslogHostAddress in the "v_"-prefixed
	// bare-column form XuiListPage.RowFor/XuiRow.Field expect (they key off
	// the FULL row field name, "<prefix>v_2_1_1", never the bare "2_1_1"
	// ParseXERows uses).
	xuiSyslogHostAddressCol = "v_" + XUISyslogHostAddress
	// xuiSyslogHostRowStatus is "v_2_1_5" -- the cell an ADD sets to
	// "Active" and a DELETE sets to "Delete". NOT xuiSyslogHostStatus
	// ("2_1_2"), which is the read-only mirror the table displays.
	xuiSyslogHostRowStatus = "v_2_1_5"
	// xuiSyslogRowStatusActive/xuiSyslogRowStatusDelete are the row-status
	// cell's two write-only values, mirroring Python forms.
	// XUI_ROW_STATUS_ACTIVE/XUI_ROW_STATUS_DELETE.
	xuiSyslogRowStatusDelete = "Delete"
	// xuiSyslogDeleteButton is the syslog page's Delete button field name
	// ("v_4_3_1"), read off a live M4300 fetch (2026-08-05) -- mirroring
	// Python http_write._XUI_SYSLOG_DELETE.
	xuiSyslogDeleteButton = "v_4_3_1"
)

// ParseXUISyslog parses the remote logging page (syslogConfiguration.html) of
// any of the four managed models. LocalPort and the port of a collector are 0
// if the page does not show them. A severity word that [model.SyslogSeverity]
// does not know returns that function's error.
func ParseXUISyslog(htmlStr string) (model.SyslogConfig, error) {
	scalars := parseXEScalars(htmlStr)
	admin, ok := scalars[xuiSyslogAdminStatus]
	if !ok {
		return model.SyslogConfig{}, errUnexpectedPage(
			"syslogConfiguration.html: no Admin Status field (NAME=v_%s) on page", xuiSyslogAdminStatus)
	}
	localPort, _ := parseIntCell(scalars[xuiSyslogLocalPort])

	rows, err := xeTableRows("syslogConfiguration.html", htmlStr)
	if err != nil {
		return model.SyslogConfig{}, err
	}
	var servers []model.SyslogServer
	for _, row := range rows {
		host := strings.TrimSpace(row[XUISyslogHostAddress])
		if host == "" {
			continue
		}
		port, _ := parseIntCell(row[XUISyslogHostPort])
		// The web UI prints the severity WORD ("Info") where SNMP reports
		// the number (6); model.SyslogSeverity is the shared, measured map
		// and returns an error on a word no device here has printed.
		severity, err := model.SyslogSeverity(row[XUISyslogHostSeverity])
		if err != nil {
			return model.SyslogConfig{}, err
		}
		var index *int
		if v, ok := parseIntCell(row[XUISyslogHostIndex]); ok {
			index = model.Ptr(v)
		}
		servers = append(servers, model.SyslogServer{
			Index:    index,
			Host:     host,
			Port:     port,
			Severity: severity,
			Active:   strings.EqualFold(strings.TrimSpace(row[xuiSyslogHostStatus]), "active"),
		})
	}
	return model.SyslogConfig{
		Enabled:   strings.EqualFold(strings.TrimSpace(admin), "enable"),
		LocalPort: localPort,
		Servers:   servers,
	}, nil
}
