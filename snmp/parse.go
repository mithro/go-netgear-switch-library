package snmp

// This file holds pure SNMP-row -> model parsers. No I/O. Ported
// field-for-field from src/netgear_switch/protocols/snmp/parse.py (the
// normative source; that repo is read-only from here). Any discrepancy
// between this file and the Python source is a bug in this file.

import (
	"fmt"
	"maps"
	"math"
	"slices"
	"sort"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/mithro/go-netgear-switch-library/internal/adminmode"
	"github.com/mithro/go-netgear-switch-library/internal/counters"
	"github.com/mithro/go-netgear-switch-library/internal/lldp"
	"github.com/mithro/go-netgear-switch-library/model"
)

// suffix returns the portion of row.OID after "base+.", and whether row.OID
// actually has that prefix. This is a literal string-prefix match on
// base+"." -- no OID normalization (leading-dot stripping, numeric
// comparison, etc.) happens anywhere here, mirroring Python's _suffix.
func suffix(row Row, base string) (string, bool) {
	prefix := base + "."
	if !strings.HasPrefix(row.OID, prefix) {
		return "", false
	}
	return row.OID[len(prefix):], true
}

// formatValue renders a Row.Value for an error message: quoted for
// string/[]byte (so the message reads like a Python repr, e.g. "up"),
// %v otherwise.
func formatValue(v any) string {
	switch t := v.(type) {
	case string:
		return fmt.Sprintf("%q", t)
	case []byte:
		return fmt.Sprintf("%q", t)
	default:
		return fmt.Sprintf("%v", t)
	}
}

// IndexIntColumn turns the walk of an integer column into a map from row index
// to value. Rows outside baseOID, and rows whose index has more than one
// component, are ignored. With no matching rows the map is empty, not nil.
//
// An index that is not a number, or a value that is not an int64, gives an
// error wrapping [model.ErrSNMP] that names the OID.
func IndexIntColumn(rows []Row, baseOID string) (map[int]int64, error) {
	out := make(map[int]int64)
	for _, row := range rows {
		s, ok := suffix(row, baseOID)
		if !ok || strings.Contains(s, ".") {
			continue
		}
		idx, err := strconv.Atoi(s)
		if err != nil {
			return nil, errOID(row.OID, "malformed index %q", s)
		}
		v, ok := row.Value.(int64)
		if !ok {
			return nil, errOID(row.OID, "non-integer value %s", formatValue(row.Value))
		}
		out[idx] = v
	}
	return out, nil
}

// IndexStrColumn turns the walk of a text column into a map from row index to
// value. Rows outside baseOID, and rows whose index has more than one
// component, are ignored. With no matching rows the map is empty, not nil.
//
// A []byte value is decoded as UTF-8, with invalid bytes replaced by U+FFFD. An
// index that is not a number, or a value that is neither text nor bytes, gives
// an error wrapping [model.ErrSNMP] that names the OID.
func IndexStrColumn(rows []Row, baseOID string) (map[int]string, error) {
	out := make(map[int]string)
	for _, row := range rows {
		s, ok := suffix(row, baseOID)
		if !ok || strings.Contains(s, ".") {
			continue
		}
		idx, err := strconv.Atoi(s)
		if err != nil {
			return nil, errOID(row.OID, "non-integer index %q", s)
		}
		switch v := row.Value.(type) {
		case string:
			out[idx] = v
		case []byte:
			out[idx] = decodeUTF8Replace(v)
		default:
			return nil, errOID(row.OID, "non-string value %s", formatValue(row.Value))
		}
	}
	return out, nil
}

// decodeUTF8Replace decodes b as UTF-8, replacing each invalid byte with
// U+FFFD (the Unicode replacement character), mirroring Python's
// bytes.decode("utf-8", "replace") for the common cases this package
// actually sees (genuine ASCII/UTF-8 text, or an isolated invalid byte).
//
// Go's string(b) conversion does NOT validate UTF-8 -- it copies the bytes
// verbatim, so an invalid byte silently survives inside a technically
// "invalid" Go string instead of being replaced. strings.ToValidUTF8 does
// replace invalid runs, but collapses each maximal invalid run to a single
// replacement character, whereas Python's decoder replaces byte-by-byte in
// some multi-byte-invalid-sequence cases; walking the bytes with
// utf8.DecodeRune (which reports a single invalid byte, size 1, on a bad
// lead/continuation byte) and appending one U+FFFD per invalid byte matches
// Python's byte-by-byte replacement in the cases this package's tests
// exercise, but is a KNOWN, documented divergence in one corner: a valid
// multi-byte lead byte truncated by the end of the buffer (e.g. a 3-byte
// sequence's lead byte with no continuation bytes following it at all).
// Python's incremental decoder treats that trailing lead byte as ONE
// undecodable unit and emits a single U+FFFD for it; utf8.DecodeRune has no
// "more bytes might follow" signal to give it that same one-unit-per-error
// semantics, so it can emit its own single U+FFFD PLUS this function's
// per-remaining-byte loop can emit additional ones for what Python would
// have folded into that same one replacement -- i.e. Go can emit 2xU+FFFD
// where Python emits 1x for a truncated trailing sequence. Every real value
// this package decodes (ifName/ifAlias/dot1qVlanStaticName/LLDP text) is
// ASCII in practice, so this divergence is not believed to be reachable on
// real hardware; flagged here as a slice-10 (cross-language parity harness)
// watch item rather than "fixed" speculatively without a real repro.
func decodeUTF8Replace(b []byte) string {
	var sb strings.Builder
	sb.Grow(len(b))
	for len(b) > 0 {
		r, size := utf8.DecodeRune(b)
		if r == utf8.RuneError && size == 1 {
			sb.WriteRune(utf8.RuneError)
			b = b[1:]
			continue
		}
		sb.WriteRune(r)
		b = b[size:]
	}
	return sb.String()
}

// physicalPorts returns the set of physical (ethernetCsmacd) ifIndexes from
// an ifType walk, or nil when the walk yields NO rows under IfType at all
// -- the caller then keeps every interface, so a transport/mock that does
// not surface ifType is unchanged.
//
// When ifType IS present (every real switch), non-physical interfaces are
// excluded: the M4300 ifTable carries 128 ieee8023adLag(161) + a CPU(1) + a
// VLAN(135) interface alongside its 16 ethernetCsmacd(6) ports, none of
// which the web UI's port pages list -- so filtering here makes SNMP
// get_ports/get_stats agree field-for-field with the HTTP backend.
func physicalPorts(ifTypes []Row) (map[int]bool, error) {
	typeMap, err := IndexIntColumn(ifTypes, IfType)
	if err != nil {
		return nil, err
	}
	if len(typeMap) == 0 {
		return nil, nil
	}
	physical := make(map[int]bool, len(typeMap))
	for idx, t := range typeMap {
		if t == EthernetCsmacd {
			physical[idx] = true
		}
	}
	return physical, nil
}

// sortedUnion returns the sorted union of keys across all the given
// int64-valued maps.
func sortedUnion(maps ...map[int]int64) []int {
	set := make(map[int]struct{})
	for _, m := range maps {
		for k := range m {
			set[k] = struct{}{}
		}
	}
	out := make([]int, 0, len(set))
	for k := range set {
		out = append(out, k)
	}
	sort.Ints(out)
	return out
}

// filterPhysical returns the subset of ports present in physical, or ports
// unchanged when physical is nil (meaning "no ifType walk -> keep all").
func filterPhysical(ports []int, physical map[int]bool) []int {
	if physical == nil {
		return ports
	}
	out := make([]int, 0, len(ports))
	for _, p := range ports {
		if physical[p] {
			out = append(out, p)
		}
	}
	return out
}

// dot3DuplexStatus mirrors Python's protocols.snmp.parse._DUPLEX_STATUS:
// the EtherLike-MIB dot3StatsDuplexStatus enum, where only 2 (halfDuplex)
// and 3 (fullDuplex) decode to a value -- 1 (unknown) and any absent row
// both miss this map, which ParsePortStatus reads as "leave nil", never a
// fabricated false.
var dot3DuplexStatus = map[int64]bool{2: false, 3: true}

// dot3Pause reads a value of dot3PauseAdminMode or dot3PauseOperMode (RFC 3635): 1 is
// disabled, 2 to 4 are enabled in one direction or both. Any other, and 0 for a
// missing row, gives nil. Only 1 was ever measured.
func dot3Pause(mode int64) *bool {
	if mode < 1 || mode > 4 {
		return nil
	}
	return model.Ptr(mode != 1)
}

// ParsePortStatus builds the port list from walks of [IfAdminStatus],
// [IfOperStatus], [IfHighSpeed], [IfName], [IfAlias], [IfType],
// [Dot3StatsDuplexStatus] and flow control, in that order. The last can hold the
// rows of both [Dot3PauseAdminMode] and [Dot3PauseOperMode]. The result is sorted by
// port.
//
// If ifTypes has rows, only physical ports are returned; if it is empty, every
// interface is. Missing information gives nil and never an invented value:
//
//   - SpeedMbps is nil unless the link is up and the speed is above 0, because
//     a port that is down can still report its configured rate.
//   - Name and Description are nil when absent or empty.
//   - FullDuplex, FlowControl and FlowControlActive are nil where the agent does
//     not have the column, and FlowControlActive also without a link. The GS728TPP
//     has all of them; the GSM7252PS has none.
//   - SpeedConfig is always nil. [Reader.GetPorts] adds it.
//   - AdminUnknown is set for a port without an ifAdminStatus that is known. If no
//     port has one, that is an error.
//
// A malformed row gives an error wrapping [model.ErrSNMP].
func ParsePortStatus(admin, oper, speed, names, aliases, ifTypes, duplex, pause []Row) ([]model.PortStatus, error) {
	adminMap, err := IndexIntColumn(admin, IfAdminStatus)
	if err != nil {
		return nil, err
	}
	operMap, err := IndexIntColumn(oper, IfOperStatus)
	if err != nil {
		return nil, err
	}
	speedMap, err := IndexIntColumn(speed, IfHighSpeed)
	if err != nil {
		return nil, err
	}
	nameMap, err := IndexStrColumn(names, IfName)
	if err != nil {
		return nil, err
	}
	// ifAlias (operator-set description): distinct column from ifName
	// above. An absent row for a port (or an empty-string alias) both mean
	// "no description set" -> honest nil, never a fabricated "".
	aliasMap, err := IndexStrColumn(aliases, IfAlias)
	if err != nil {
		return nil, err
	}
	physical, err := physicalPorts(ifTypes)
	if err != nil {
		return nil, err
	}
	duplexMap, err := IndexIntColumn(duplex, Dot3StatsDuplexStatus)
	if err != nil {
		return nil, err
	}
	pauseSetMap, err := IndexIntColumn(pause, Dot3PauseAdminMode)
	if err != nil {
		return nil, err
	}
	pauseNowMap, err := IndexIntColumn(pause, Dot3PauseOperMode)
	if err != nil {
		return nil, err
	}

	ports := filterPhysical(sortedUnion(adminMap, operMap), physical)
	result := make([]model.PortStatus, 0, len(ports))
	for _, p := range ports {
		linkUp := operMap[p] == 1
		mbps, hasSpeed := speedMap[p]
		var speedMbps *int
		if hasSpeed && mbps > 0 && linkUp {
			speedMbps = model.Ptr(int(mbps))
		}
		var name *string
		if n, ok := nameMap[p]; ok && n != "" {
			name = model.Ptr(n)
		}
		var description *string
		if d, ok := aliasMap[p]; ok && d != "" {
			description = model.Ptr(d)
		}
		var fullDuplex *bool
		if v, ok := dot3DuplexStatus[duplexMap[p]]; ok {
			fullDuplex = model.Ptr(v)
		}
		var flowActive *bool
		if linkUp {
			flowActive = dot3Pause(pauseNowMap[p])
		}
		// The raw code, so a caller can tell a link fault (testing, dormant,
		// lowerLayerDown, ...) from a link that is just down.
		var operStatus *int
		if v, ok := operMap[p]; ok {
			operStatus = model.Ptr(int(v))
		}
		status := model.PortStatus{
			Port:        p,
			Name:        name,
			LinkUp:      linkUp,
			SpeedMbps:   speedMbps,
			Description: description,
			FullDuplex:  fullDuplex,
			FlowControl: dot3Pause(pauseSetMap[p]), FlowControlActive: flowActive,
			OperStatus: operStatus,
		}
		var mode adminmode.Mode
		if v, ok := adminMap[p]; ok {
			mode = adminmode.Number(v)
		}
		adminmode.Set(&status, mode)
		result = append(result, status)
	}
	if err := adminmode.Check(result); err != nil {
		return nil, errSNMP("ifAdminStatus: %v", err)
	}
	return result, nil
}

// PortStatsCols is the input of [ParsePortStats]: one walk for each column.
type PortStatsCols struct {
	// InOctets and the next five fields are walks of [IfHCInOctets],
	// [IfHCOutOctets], [IfHCInUcast], [IfHCOutUcast], [IfInErrors] and
	// [IfOutErrors]. IfTypes is a walk of [IfType]; leave it empty to keep
	// every interface.
	InOctets, OutOctets, InUcast, OutUcast, InErrors, OutErrors, IfTypes []Row
	// These are walks of [IfHCInMulticast], [IfHCInBroadcast], [IfHCOutMulticast],
	// [IfHCOutBroadcast], [IfInDiscards] and [IfOutDiscards].
	InMulticast, InBroadcast, OutMulticast, OutBroadcast, InDiscards, OutDiscards []Row
	// These are walks of [Dot3StatsFCSErrors], [Dot3StatsAlignmentErrors],
	// [Dot3StatsSingleCollision] and [Dot3StatsMultipleCollision].
	FCSErrors, AlignmentErrors, SingleCollisions, MultipleCollisions []Row
}

// ParsePortStats builds the traffic counters from the walks in cols, sorted by port.
// If cols.IfTypes has rows, only physical ports are returned. A counter the switch
// did not report is nil, not 0. RxPackets and TxPackets are the sums of the unicast,
// multicast and broadcast packets, and nil for a port that does not have all three
// or if a sum does not fit in 64 bits. The columns are walked one after the other,
// so a sum is not of one moment. Collisions is the sum of the two collision columns, and
// nil without both. An interface that only these two, FCSErrors or AlignmentErrors have is
// left out. A malformed row gives an error wrapping
// [model.ErrSNMP].
func ParsePortStats(cols PortStatsCols) ([]model.PortStats, error) {
	physical, err := physicalPorts(cols.IfTypes)
	if err != nil {
		return nil, err
	}
	byPort := map[int]*model.PortStats{}
	for _, col := range []struct {
		rows  []Row
		oid   string
		field func(*model.PortStats) **uint64
	}{
		{cols.InOctets, IfHCInOctets, func(s *model.PortStats) **uint64 { return &s.RxBytes }},
		{cols.OutOctets, IfHCOutOctets, func(s *model.PortStats) **uint64 { return &s.TxBytes }},
		{cols.InUcast, IfHCInUcast, func(s *model.PortStats) **uint64 { return &s.RxUnicast }},
		{cols.OutUcast, IfHCOutUcast, func(s *model.PortStats) **uint64 { return &s.TxUnicast }},
		{cols.InErrors, IfInErrors, func(s *model.PortStats) **uint64 { return &s.RxErrors }},
		{cols.OutErrors, IfOutErrors, func(s *model.PortStats) **uint64 { return &s.TxErrors }},
		{cols.InMulticast, IfHCInMulticast, func(s *model.PortStats) **uint64 { return &s.RxMulticast }},
		{cols.InBroadcast, IfHCInBroadcast, func(s *model.PortStats) **uint64 { return &s.RxBroadcast }},
		{cols.OutMulticast, IfHCOutMulticast, func(s *model.PortStats) **uint64 { return &s.TxMulticast }},
		{cols.OutBroadcast, IfHCOutBroadcast, func(s *model.PortStats) **uint64 { return &s.TxBroadcast }},
		{cols.InDiscards, IfInDiscards, func(s *model.PortStats) **uint64 { return &s.RxDiscards }},
		{cols.OutDiscards, IfOutDiscards, func(s *model.PortStats) **uint64 { return &s.TxDiscards }},
	} {
		values, err := IndexIntColumn(col.rows, col.oid)
		if err != nil {
			return nil, err
		}
		for port, value := range values {
			if byPort[port] == nil {
				byPort[port] = &model.PortStats{Port: port}
			}
			*col.field(byPort[port]) = model.Ptr(uint64(value))
		}
	}

	fcs, err := IndexIntColumn(cols.FCSErrors, Dot3StatsFCSErrors)
	if err != nil {
		return nil, err
	}
	alignment, err := IndexIntColumn(cols.AlignmentErrors, Dot3StatsAlignmentErrors)
	if err != nil {
		return nil, err
	}
	single, err := IndexIntColumn(cols.SingleCollisions, Dot3StatsSingleCollision)
	if err != nil {
		return nil, err
	}
	multiple, err := IndexIntColumn(cols.MultipleCollisions, Dot3StatsMultipleCollision)
	if err != nil {
		return nil, err
	}
	counter := func(column map[int]int64, port int) *uint64 {
		if value, ok := column[port]; ok {
			return model.Ptr(uint64(value))
		}
		return nil
	}

	ports := filterPhysical(slices.Sorted(maps.Keys(byPort)), physical)
	result := make([]model.PortStats, 0, len(ports))
	for _, p := range ports {
		stats := byPort[p]
		stats.RxPackets = counters.Sum(stats.RxUnicast, stats.RxMulticast, stats.RxBroadcast)
		stats.TxPackets = counters.Sum(stats.TxUnicast, stats.TxMulticast, stats.TxBroadcast)
		stats.RxFCSErrors, stats.RxAlignmentErrors = counter(fcs, p), counter(alignment, p)
		stats.Collisions = counters.Sum(counter(single, p), counter(multiple, p))
		result = append(result, *stats)
	}
	return result, nil
}

// DecodePortBitmap returns the ports set in a Q-BRIDGE port bitmap, in
// ascending order. The highest bit of the first byte is port 1. An empty bitmap
// gives an empty slice, not nil.
//
// A switch's bitmap also covers link aggregation groups and the CPU, so numbers
// above the last physical port can appear.
func DecodePortBitmap(bitmap []byte) []int {
	ports := make([]int, 0)
	for byteIdx, byteVal := range bitmap {
		for bit := 0; bit < 8; bit++ {
			if byteVal&(0x80>>uint(bit)) != 0 {
				ports = append(ports, byteIdx*8+bit+1)
			}
		}
	}
	return ports
}

// isAllDigits reports whether s is non-empty and consists entirely of ASCII
// digits, mirroring Python's str.isdigit() as used to validate a VLAN index
// suffix. This deliberately rejects a leading '-' (e.g. "-5"): a bare
// strconv.Atoi check would accept that as a valid negative integer, but a
// VLAN index suffix is never signed.
func isAllDigits(s string) bool {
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

// vlanBitmapMap maps a VLAN bitmap column walk (dot1qVlanStaticEgressPorts/
// dot1qVlanStaticUntaggedPorts) to {vlan_id: bitmap bytes}.
//
// A row absent from the column (OID doesn't start with baseOID+".") is
// skipped. A row present under baseOID whose VLAN index suffix is not all
// ASCII digits, or whose value is neither []byte nor string (wrong SNMP
// type on the wire), is drift -- present but malformed, not absent -- and
// returns an error wrapping model.ErrSNMP naming the offending OID rather
// than silently dropping present-but-malformed data. A string value is
// converted to []byte directly (see DecodePortBitmap's docstring).
func vlanBitmapMap(rows []Row, baseOID string) (map[int][]byte, error) {
	out := make(map[int][]byte)
	for _, row := range rows {
		s, ok := suffix(row, baseOID)
		if !ok {
			continue
		}
		if !isAllDigits(s) {
			return nil, errOID(row.OID, "malformed VLAN index %q", s)
		}
		var data []byte
		switch v := row.Value.(type) {
		case []byte:
			data = v
		case string:
			data = []byte(v)
		default:
			return nil, errOID(row.OID, "malformed VLAN port bitmap type")
		}
		idx, err := strconv.Atoi(s)
		if err != nil {
			// Unreachable: isAllDigits already guarantees s parses cleanly.
			return nil, errOID(row.OID, "malformed VLAN index %q", s)
		}
		out[idx] = data
	}
	return out, nil
}

// intSliceDiff returns the elements of a not present in b, preserving a's
// order. Since ParseVlans always calls this with a sorted-ascending a (the
// output of DecodePortBitmap), the result stays sorted ascending too. The
// result is a non-nil slice even when empty.
func intSliceDiff(a, b []int) []int {
	exclude := make(map[int]struct{}, len(b))
	for _, v := range b {
		exclude[v] = struct{}{}
	}
	out := make([]int, 0, len(a))
	for _, v := range a {
		if _, skip := exclude[v]; !skip {
			out = append(out, v)
		}
	}
	return out
}

// currentVlanBitmapMap maps a dot1qVlanCurrentTable bitmap column walk
// (Dot1qVlanCurrentEgress/Dot1qVlanCurrentUntagged) to {vlan_id: bitmap
// bytes}.
//
// Separate from vlanBitmapMap because the two tables are indexed
// differently: the STATIC table is indexed by dot1qVlanIndex alone, while
// the CURRENT table is indexed by <dot1qVlanTimeMark>.<dot1qVlanIndex>
// (RFC 2674). MEASURED live on a GS728TPP (10.2.5.10, firmware 6.0.1.30)
// every row is "...4.2.1.4.0.<vlan>" -- time mark 0. A suffix that is not
// exactly two all-digit components is drift and returns an error wrapping
// model.ErrSNMP naming the offending OID, rather than being silently
// dropped.
func currentVlanBitmapMap(rows []Row, baseOID string) (map[int][]byte, error) {
	out := make(map[int][]byte)
	for _, row := range rows {
		s, ok := suffix(row, baseOID)
		if !ok {
			continue
		}
		parts := strings.Split(s, ".")
		if len(parts) != 2 || !isAllDigits(parts[0]) || !isAllDigits(parts[1]) {
			return nil, errOID(row.OID, "malformed dot1qVlanCurrentTable index %q", s)
		}
		var data []byte
		switch v := row.Value.(type) {
		case []byte:
			data = v
		case string:
			data = []byte(v)
		default:
			return nil, errOID(row.OID, "malformed VLAN port bitmap type")
		}
		idx, err := strconv.Atoi(parts[1])
		if err != nil {
			// Unreachable: isAllDigits already guarantees parts[1] parses cleanly.
			return nil, errOID(row.OID, "malformed dot1qVlanCurrentTable index %q", s)
		}
		out[idx] = data
	}
	return out, nil
}

// ParseVlans builds the VLAN list from walks of [Dot1qVlanStaticName],
// [Dot1qVlanStaticEgress], [Dot1qVlanStaticUntagged], [IfType],
// [Dot1qVlanCurrentEgress] and [Dot1qVlanCurrentUntagged], in that order. The
// result is sorted by VLAN ID. A malformed row gives an error wrapping
// [model.ErrSNMP].
//
// If ifTypes has rows, only physical ports are listed as members. Otherwise a
// link aggregation group can appear as a port that does not exist: a GS728TPP
// (10.2.5.10, firmware 6.0.1.30) sets bit 1000 in its bitmaps for "po 1".
//
// A VLAN found only in the current table is included, with a nil Name. On the
// same switch that is VLAN 1, which has no row in the static table. Where a
// VLAN is in both, the static table is used, since it is the configuration.
//
// TaggedPorts is MemberPorts without UntaggedPorts. No port list is nil.
func ParseVlans(names, egress, untagged, ifTypes, currentEgress, currentUntagged []Row) ([]model.VLANInfo, error) {
	physical, err := physicalPorts(ifTypes)
	if err != nil {
		return nil, err
	}
	portsOf := func(bitmap []byte) []int {
		return filterPhysical(DecodePortBitmap(bitmap), physical)
	}

	nameMap, err := IndexStrColumn(names, Dot1qVlanStaticName)
	if err != nil {
		return nil, err
	}
	egressMap, err := vlanBitmapMap(egress, Dot1qVlanStaticEgress)
	if err != nil {
		return nil, err
	}
	untagMap, err := vlanBitmapMap(untagged, Dot1qVlanStaticUntagged)
	if err != nil {
		return nil, err
	}
	curEgressMap, err := currentVlanBitmapMap(currentEgress, Dot1qVlanCurrentEgress)
	if err != nil {
		return nil, err
	}
	curUntagMap, err := currentVlanBitmapMap(currentUntagged, Dot1qVlanCurrentUntagged)
	if err != nil {
		return nil, err
	}

	idSet := make(map[int]struct{}, len(nameMap)+len(curEgressMap))
	for id := range nameMap {
		idSet[id] = struct{}{}
	}
	for id := range curEgressMap {
		idSet[id] = struct{}{}
	}
	ids := make([]int, 0, len(idSet))
	for id := range idSet {
		ids = append(ids, id)
	}
	sort.Ints(ids)

	result := make([]model.VLANInfo, 0, len(ids))
	for _, vid := range ids {
		n, staticRow := nameMap[vid]
		var member, untag []int
		if staticRow {
			member = portsOf(egressMap[vid])
			untag = portsOf(untagMap[vid])
		} else {
			member = portsOf(curEgressMap[vid])
			untag = portsOf(curUntagMap[vid])
		}
		var name *string
		if n != "" {
			name = model.Ptr(n)
		}
		result = append(result, model.VLANInfo{
			VlanID:        vid,
			Name:          name,
			MemberPorts:   member,
			TaggedPorts:   intSliceDiff(member, untag),
			UntaggedPorts: untag,
		})
	}
	return result, nil
}

// ParsePvids builds the PVID list from walks of [Dot1qPvid] and [IfType],
// sorted by port. If ifTypes has rows, only physical ports are returned.
//
// The table is indexed by bridge port, which is used as the port number
// directly: on these switches the two are the same for physical ports. A
// malformed row gives an error wrapping [model.ErrSNMP].
func ParsePvids(rows, ifTypes []Row) ([]model.Pvid, error) {
	pvidMap, err := IndexIntColumn(rows, Dot1qPvid)
	if err != nil {
		return nil, err
	}
	physical, err := physicalPorts(ifTypes)
	if err != nil {
		return nil, err
	}

	ports := filterPhysical(sortedUnion(pvidMap), physical)
	result := make([]model.Pvid, 0, len(ports))
	for _, p := range ports {
		result = append(result, model.Pvid{Port: p, Vlan: int(pvidMap[p])})
	}
	return result, nil
}

// formatMacBytesRaw renders b as an uppercase colon-hex MAC string, e.g.
// []byte{0xC8, 0, 0x84, 0x89, 0x71, 0x70} -> "C8:00:84:89:71:70".
func formatMacBytesRaw(b []byte) string {
	parts := make([]string, len(b))
	for i, v := range b {
		parts[i] = fmt.Sprintf("%02X", v)
	}
	return strings.Join(parts, ":")
}

// formatMacBytesFromOIDParts renders a slice of decimal-ASCII OID index
// components (the six trailing sub-identifiers of a dot1qTpFdbPort
// instance, one decimal byte value per component) as an uppercase
// colon-hex MAC string. Mirrors Python's _format_mac_bytes.
//
// A non-numeric component returns a plain (non-model.ErrSNMP-wrapped)
// error: the Python source's _format_mac_bytes has no try/except around
// its int(b) conversion, so a malformed byte there is an uncaught bare
// ValueError there, not an SnmpError -- a deliberate, untested corner of
// the source (no test exercises a non-numeric MAC-byte OID component) that
// is preserved here rather than "fixed" into a wrapped error.
//
// An out-of-range component (e.g. "256") is a second, separate,
// also-untested divergence: Python's f"{int(b):02X}" formats it as extra
// hex digits ("100") with no truncation, whereas byte(v) below silently
// truncates it modulo 256 ("00"). Real MAC-OID index components are
// always 0-255, so neither behavior is reachable in practice.
func formatMacBytesFromOIDParts(parts []string) (string, error) {
	b := make([]byte, len(parts))
	for i, p := range parts {
		v, err := strconv.Atoi(p)
		if err != nil {
			return "", fmt.Errorf("non-numeric MAC OID byte %q: %w", p, err)
		}
		b[i] = byte(v)
	}
	return formatMacBytesRaw(b), nil
}

// formatMacOctetString formats a raw 6-byte/6-char MAC-shaped OCTET
// STRING value as "XX:XX:XX:XX:XX:XX", returning ok=false when value
// isn't MAC-shaped (neither a 6-byte []byte nor a 6-char string).
//
// A string value is treated as raw bytes directly: Go's string is already
// a byte sequence, unlike Python's str (a sequence of Unicode code
// points), so no latin-1 decode/encode step is needed here, unlike the
// Python source's _format_mac_octetstring -- the same reasoning
// DecodePortBitmap's docstring applies to VLAN bitmaps.
func formatMacOctetString(value any) (string, bool) {
	var b []byte
	switch v := value.(type) {
	case []byte:
		b = v
	case string:
		b = []byte(v)
	default:
		return "", false
	}
	if len(b) != 6 {
		return "", false
	}
	return formatMacBytesRaw(b), true
}

// macFromASCIIText recognizes a MAC already rendered as 17-character ASCII
// text "XX:XX:XX:XX:XX:XX" -- the M4300-24X quirk, where
// dot1dBaseBridgeAddress arrives as human-readable colon-hex text instead
// of 6 raw octets. Each of the 6 colon-separated parts must be exactly 2
// hex characters (case-insensitive in; strconv.ParseUint accepts upper or
// lower case); output is always uppercase. Returns ok=false (not an
// error) for anything else, so callers fall through to the
// malformed-drift path.
func macFromASCIIText(value any) (string, bool) {
	s, ok := value.(string)
	if !ok {
		return "", false
	}
	parts := strings.Split(s, ":")
	if len(parts) != 6 {
		return "", false
	}
	octets := make([]byte, 6)
	for i, p := range parts {
		if len(p) != 2 {
			return "", false
		}
		v, err := strconv.ParseUint(p, 16, 8)
		if err != nil {
			return "", false
		}
		octets[i] = byte(v)
	}
	return formatMacBytesRaw(octets), true
}

// columnText renders a non-chassis, non-port-id LLDP column
// (portDesc/sysName) as text: []byte is UTF-8-decoded (replacing invalid
// bytes), string is returned as-is, anything else falls back to fmt's
// default formatting.
func columnText(value any) string {
	switch v := value.(type) {
	case []byte:
		return decodeUTF8Replace(v)
	case string:
		return v
	default:
		return fmt.Sprintf("%v", v)
	}
}

// lldpOctets are the octets of an ID or of capabilities. The transport gives them as a
// string if all are printable.
func lldpOctets(row Row) ([]byte, error) {
	switch v := row.Value.(type) {
	case []byte:
		return v, nil
	case string:
		return []byte(v), nil
	}
	return nil, errOID(row.OID, "LLDP value %s is not a text", formatValue(row.Value))
}

// ParseBaseMac returns the switch's base MAC address from a walk of
// [Dot1dBaseBridgeAddress], as upper-case "XX:XX:XX:XX:XX:XX". It returns nil
// if there is no such row.
//
// The M4300-24X sends the address as text instead of 6 bytes; both are
// accepted. Anything else gives an error wrapping [model.ErrSNMP].
func ParseBaseMac(rows []Row) (*string, error) {
	prefix := Dot1dBaseBridgeAddress + "."
	for _, row := range rows {
		if !strings.HasPrefix(row.OID, prefix) {
			continue
		}
		if mac, ok := formatMacOctetString(row.Value); ok {
			return model.Ptr(mac), nil
		}
		if mac, ok := macFromASCIIText(row.Value); ok {
			return model.Ptr(mac), nil
		}
		return nil, errOID(row.OID, "malformed base MAC %s", formatValue(row.Value))
	}
	return nil, nil
}

// lldpKey groups lldpRemTable rows into one neighbor entry by their
// (timeMark, localPort, remIndex) instance-suffix components, compared as
// raw strings (never parsed to int) -- only localPort is parsed to int,
// and only once, at emit time.
type lldpKey struct {
	timeMark, localPort, remIndex string
}

// ParseLldp builds the neighbour list from walks of [LldpRemTable] and
// [LldpRemManAddrTable], sorted by local port. Neighbours on the same port keep the
// order of the walk.
//
// An absent or empty value is nil. The kind of a chassis or port ID says whether it is
// text; without a kind it is given as its octets. A neighbour with neither an ID nor a
// name or port description is left out. A malformed index or value gives an error
// wrapping [model.ErrSNMP].
//
// RemoteMgmtAddresses is empty for a neighbour without a row in addresses. It is nil if
// one of the neighbour's rows there cannot be read, and for all neighbours if addresses
// is empty, since the switch may not have that table. A row there that does not even
// say whose it is gives an error.
func ParseLldp(rows, addresses []Row) ([]model.LLDPNeighbor, error) {
	prefix := LldpRemTable + ".1."
	grouped := make(map[lldpKey]map[int]Row)
	order := make([]lldpKey, 0)
	for _, row := range rows {
		if !strings.HasPrefix(row.OID, prefix) {
			continue
		}
		parts := strings.Split(row.OID[len(prefix):], ".")
		if len(parts) != 4 {
			return nil, errOID(row.OID, "malformed LLDP index")
		}
		column, err := strconv.Atoi(parts[0])
		if err != nil {
			return nil, errOID(row.OID, "non-integer LLDP column %q", parts[0])
		}
		key := lldpKey{parts[1], parts[2], parts[3]}
		if grouped[key] == nil {
			grouped[key] = make(map[int]Row)
			order = append(order, key)
		}
		grouped[key][column] = row
	}
	managed, err := lldpAddresses(addresses)
	if err != nil {
		return nil, err
	}

	result := make([]model.LLDPNeighbor, 0, len(order))
	for _, key := range order {
		cols := grouped[key]
		n := model.LLDPNeighbor{RemoteMgmtAddresses: managed[key]}
		if _, ok := managed[key]; !ok && len(managed) > 0 {
			n.RemoteMgmtAddresses = []string{}
		}
		if n.RemoteChassisID, n.RemoteChassisIDKind, err = lldpID(cols, 4, 5, lldp.ChassisKind); err != nil {
			return nil, err
		}
		if n.RemotePortID, n.RemotePortIDKind, err = lldpID(cols, 6, 7, lldp.PortKind); err != nil {
			return nil, err
		}
		n.RemotePortDesc, n.RemoteSysName, n.RemoteSysDesc = lldpText(cols, 8), lldpText(cols, 9), lldpText(cols, 10)
		if n.RemoteChassisID == nil && n.RemotePortID == nil && n.RemotePortDesc == nil && n.RemoteSysName == nil {
			continue
		}
		if n.RemoteCapabilities, err = lldpCapabilities(cols, 11); err != nil {
			return nil, err
		}
		if n.RemoteCapabilitiesEnabled, err = lldpCapabilities(cols, 12); err != nil {
			return nil, err
		}
		if n.LocalPort, err = strconv.Atoi(key.localPort); err != nil {
			return nil, errOID(fmt.Sprintf("%s...%s", prefix, key.localPort), "non-integer LLDP local port %q", key.localPort)
		}
		result = append(result, n)
	}
	sort.SliceStable(result, func(i, j int) bool { return result[i].LocalPort < result[j].LocalPort })
	return result, nil
}

func lldpText(cols map[int]Row, column int) *string {
	row, ok := cols[column]
	if !ok {
		return nil
	}
	if t := columnText(row.Value); t != "" {
		return &t
	}
	return nil
}

// lldpID is the ID in column, and its kind from the column kindColumn.
func lldpID(cols map[int]Row, kindColumn, column int, name func(int64) string) (id, kind *string, err error) {
	word := "unknown"
	if row, ok := cols[kindColumn]; ok {
		subtype, ok := row.Value.(int64)
		if !ok {
			return nil, nil, errOID(row.OID, "LLDP subtype %s is not a number", formatValue(row.Value))
		}
		word = name(subtype)
		kind = &word
	}
	if row, ok := cols[column]; ok {
		octets, err := lldpOctets(row)
		if err != nil {
			return nil, nil, err
		}
		if t := lldp.ID(word, octets); t != "" {
			id = &t
		}
	}
	return id, kind, nil
}

func lldpCapabilities(cols map[int]Row, column int) ([]string, error) {
	row, ok := cols[column]
	if !ok {
		return nil, nil
	}
	octets, err := lldpOctets(row)
	if err != nil || len(octets) == 0 {
		return nil, err
	}
	return lldp.Capabilities(8*len(octets), func(bit int) bool { return octets[bit/8]&(0x80>>(bit%8)) != 0 }), nil
}

// lldpAddresses are the management addresses of each neighbour, in the order of the
// walk, or nil if one of them cannot be read. Each address has a row for every column.
func lldpAddresses(rows []Row) (map[lldpKey][]string, error) {
	prefix := LldpRemManAddrTable + ".1."
	out := make(map[lldpKey][]string)
	unread := make(map[lldpKey]bool)
	for _, row := range rows {
		if !strings.HasPrefix(row.OID, prefix) {
			continue
		}
		parts := strings.Split(row.OID[len(prefix):], ".")
		if len(parts) < 4 {
			return nil, errOID(row.OID, "malformed index in the table of LLDP management addresses (lldpRemManAddrTable)")
		}
		key := lldpKey{parts[1], parts[2], parts[3]}
		address, ok := lldpAddress(parts[4:])
		switch {
		case !ok || unread[key]:
			unread[key] = true
			out[key] = nil
		case !slices.Contains(out[key], address):
			out[key] = append(out[key], address)
		}
	}
	return out, nil
}

// lldpAddress reads an address from its index: its family, its length and its octets.
func lldpAddress(index []string) (string, bool) {
	numbers := make([]int, len(index))
	for i, part := range index {
		n, err := strconv.Atoi(part)
		if err != nil || n < 0 || i > 0 && n > 255 {
			return "", false
		}
		numbers[i] = n
	}
	if len(numbers) < 3 || numbers[1] != len(numbers)-2 {
		return "", false
	}
	octets := make([]byte, 0, numbers[1])
	for _, n := range numbers[2:] {
		octets = append(octets, byte(n))
	}
	return lldp.Address(numbers[0], octets)
}

// ParseMacs builds the MAC address table from walks of [Dot1qTpFdbPort] and
// [Dot1dBasePortIfIndex], sorted by port and then address. Addresses are
// upper-case "XX:XX:XX:XX:XX:XX".
//
// Port is the interface index, or the bridge port number when the second walk
// has no entry for it. It is not limited to physical ports. A malformed row
// gives an error, which wraps [model.ErrSNMP] except when a byte of the address
// is not a number.
func ParseMacs(fdb, bridgePorts []Row) ([]model.MacEntry, error) {
	bridgeToIf, err := IndexIntColumn(bridgePorts, Dot1dBasePortIfIndex)
	if err != nil {
		return nil, err
	}
	prefix := Dot1qTpFdbPort + "."
	result := make([]model.MacEntry, 0)
	for _, row := range fdb {
		if !strings.HasPrefix(row.OID, prefix) {
			continue
		}
		parts := strings.Split(row.OID[len(prefix):], ".")
		if len(parts) != 7 { // <vlan>.<6 MAC bytes>
			return nil, errOID(row.OID, "malformed FDB index")
		}
		vlanID, err := strconv.Atoi(parts[0])
		if err != nil {
			return nil, errOID(row.OID, "non-integer VLAN index %q", parts[0])
		}
		bridgePortVal, ok := row.Value.(int64)
		if !ok {
			return nil, errOID(row.OID, "non-integer bridge port %s", formatValue(row.Value))
		}
		mac, err := formatMacBytesFromOIDParts(parts[1:7])
		if err != nil {
			return nil, err
		}
		port, mapped := bridgeToIf[int(bridgePortVal)]
		if !mapped {
			port = bridgePortVal
		}
		result = append(result, model.MacEntry{
			Mac:    mac,
			Port:   int(port),
			VlanID: model.Ptr(vlanID),
		})
	}
	// Stable: one address on two VLANs stays in the order the switch gave.
	sort.SliceStable(result, func(i, j int) bool {
		if result[i].Port != result[j].Port {
			return result[i].Port < result[j].Port
		}
		return result[i].Mac < result[j].Mac
	})
	return result, nil
}

// errSNMP wraps model.ErrSNMP with a plain message and no OID, for cases
// where there is no single offending row to name -- e.g. an entire
// tracked column missing for a given (group, port) key, as opposed to one
// malformed row (which uses errOID instead).
func errSNMP(format string, a ...any) error {
	return fmt.Errorf("%s: %w", fmt.Sprintf(format, a...), model.ErrSNMP)
}

// DetectMap maps the values of [PethPsePortDetect] to [model.PoEDetect].
// [ParsePoe] reports a value that is not here as [model.PoEDetectUnknown].
// Treat it as read-only.
var DetectMap = map[int64]model.PoEDetect{
	1: model.PoEDetectDisabled,
	2: model.PoEDetectSearching,
	3: model.PoEDetectDelivering,
	4: model.PoEDetectFault,
	6: model.PoEDetectFault, // otherFault; 5 is test
}

// poeKey groups pethPsePortTable rows by their (group, port)
// instance-suffix components -- the last two of the three
// "<column>.<group>.<port>" suffix components.
type poeKey struct{ group, port int }

// ParsePoe builds the PoE state of each port, sorted by group and port.
//
// status holds the rows of [PethPsePortAdmin] and [PethPsePortDetect]; other
// columns of the table are ignored. A port with only one of the two is an error
// wrapping [model.ErrSNMP].
//
// powerMw is a walk of the vendor power column (PoEPowerMw of [VendorOids]),
// matched by the last component of its OID. A row there that is not a number is
// an error too, unless PoE is off on that port: no capture shows what a switch
// reports then. PowerMw is nil, not 0, for a port with no reading, which is every
// port of a model with no vendor subtree. The configuration fields are nil.
func ParsePoe(status, powerMw []Row) ([]model.PoEStatus, error) {
	prefix := PethPsePortTable + "."
	cols := make(map[poeKey]map[int]int64)
	for _, row := range status {
		if !strings.HasPrefix(row.OID, prefix) {
			continue
		}
		parts := strings.Split(row.OID[len(prefix):], ".")
		if len(parts) != 3 {
			continue // wrong arity: silently skipped, per D-SNMP §3.15.
		}
		column, err := strconv.Atoi(parts[0])
		if err != nil {
			// Mirrors a deliberate, untested corner of the Python source:
			// int(parts[0]) sits OUTSIDE the try/except that wraps the
			// group/port/value conversion below, so a non-integer column
			// component there is an uncaught ValueError, not an
			// SnmpError. Preserved here as a plain (non-model.ErrSNMP)
			// error, following the same precedent as
			// formatMacBytesFromOIDParts.
			return nil, fmt.Errorf("non-integer PoE column %q at %s: %w", parts[0], row.OID, err)
		}
		if column != 3 && column != 6 {
			continue
		}
		group, gerr := strconv.Atoi(parts[1])
		port, perr := strconv.Atoi(parts[2])
		value, ok := row.Value.(int64)
		if gerr != nil || perr != nil || !ok {
			return nil, errOID(row.OID, "non-integer PoE value %s", formatValue(row.Value))
		}
		key := poeKey{group, port}
		if cols[key] == nil {
			cols[key] = make(map[int]int64)
		}
		cols[key][column] = value
	}

	// The power may arrive as a number or as text; see parseSensorReading.
	power := make(map[int]Row)
	for _, row := range powerMw {
		port, err := strconv.Atoi(row.OID[strings.LastIndex(row.OID, ".")+1:])
		if err != nil {
			return nil, errOID(row.OID, "no port number in the PoE power column")
		}
		power[port] = row
	}

	keys := make([]poeKey, 0, len(cols))
	for k := range cols {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		if keys[i].group != keys[j].group {
			return keys[i].group < keys[j].group
		}
		return keys[i].port < keys[j].port
	})

	result := make([]model.PoEStatus, 0, len(keys))
	for _, k := range keys {
		c := cols[k]
		admin, ok := c[3]
		if !ok {
			return nil, errSNMP("PoE port %d missing admin (col 3)", k.port)
		}
		detectVal, ok := c[6]
		if !ok {
			return nil, errSNMP("PoE port %d missing detect (col 6)", k.port)
		}
		detect, ok := DetectMap[detectVal]
		if !ok {
			detect = model.PoEDetectUnknown
		}
		var powerMwPtr *int
		if row, ok := power[k.port]; ok {
			if v, ok := parseSensorReading(row.Value); ok {
				powerMwPtr = model.Ptr(int(v))
			} else if admin == 1 {
				return nil, errOID(row.OID, "non-integer PoE power %s", formatValue(row.Value))
			}
		}
		result = append(result, model.PoEStatus{
			Port:         k.port,
			AdminEnabled: admin == 1,
			Detect:       detect,
			PowerMw:      powerMwPtr,
		})
	}
	return result, nil
}

// SensorColumn is the walk of one vendor sensor column, with the labels given
// to each sensor in it.
type SensorColumn struct {
	// Kind is "fan", "power" or "temperature", and Unit is "RPM", "W" or "C".
	Kind, Unit string
	// Rows is the walk of the column.
	Rows []Row
}

// parseSensorReading extracts an integer reading from a row's Value,
// accepting either a plain int64 (the usual value-normalization
// representation for a Gauge32/Integer wire value) OR a numeric string.
// Some vendor readings have been observed on the wire as a STRING-typed
// OCTET STRING containing plain decimal digits (e.g. "3500") rather than
// an INTEGER/Gauge32 -- Python's int(value) accepts both transparently (a
// str or an int alike); this mirrors that dual acceptance explicitly,
// since Go's type switch can't coerce silently the way Python's int()
// does. Returns ok=false for anything else (including a non-numeric
// string, e.g. "warm" or the "Not Supported" placeholder handled
// separately by ParseBoxSensors's caller).
//
// Shared by ParseBoxSensors (a box-sensor RPM/W/C reading) AND ParsePoe
// (the vendor per-port mW reading) -- both vendor-subtree columns share
// the identical STRING-typed-numeric risk, verified for mW by Python's own
// test_parse_poe_uses_col3_admin_col6_detect_and_vendor_mw, which
// constructs its mW rows as SnmpRow(oid, "12800", "Gauge32").
func parseSensorReading(v any) (int64, bool) {
	switch t := v.(type) {
	case int64:
		return t, true
	case string:
		n, err := strconv.ParseInt(t, 10, 64)
		if err != nil {
			return 0, false
		}
		return n, true
	default:
		return 0, false
	}
}

// ParseBoxSensors builds the sensor list from the vendor columns, in the order
// given. A sensor is named after its kind and the last component of its OID,
// for example "fan0".
//
// A slot reading "Not Supported" is empty and is left out. Any other value that
// is not a number gives an error wrapping [model.ErrSNMP].
func ParseBoxSensors(cols []SensorColumn) ([]model.Sensor, error) {
	result := make([]model.Sensor, 0)
	for _, col := range cols {
		for _, row := range col.Rows {
			parts := strings.Split(row.OID, ".")
			instance := parts[len(parts)-1]
			if s, ok := row.Value.(string); ok && s == "Not Supported" {
				continue
			}
			value, ok := parseSensorReading(row.Value)
			if !ok {
				return nil, errOID(row.OID, "non-integer %s reading %s", col.Kind, formatValue(row.Value))
			}
			result = append(result, model.Sensor{
				Name:  col.Kind + instance,
				Kind:  col.Kind,
				Value: float64(value),
				Unit:  col.Unit,
			})
		}
	}
	return result, nil
}

// entitySensorKindOf maps the entPhysicalClass INTEGER value to the Sensor
// Kind label; any other class (chassis, module/slot, port, ...) is
// ignored by ParseEntitySensors.
var entitySensorKindOf = map[int64]string{
	int64(EntClassPowerSupply): "power",
	int64(EntClassFan):         "fan",
}

// canonSensorName canonicalizes an ENTITY-MIB component name to the
// box-sensor label the HTTP DiagnosticsUnitList backend uses, so the two
// backends' sensor NAMES are identical (only the value/unit differ -- SNMP
// has no live reading here). entPhysicalName renders a PSU as
// "Main PowerSupply"/"Redundant PowerSupply"; the web UI labels the same
// component "Main PS"/"Redundant PS". Abbreviating "PowerSupply" -> "PS"
// (with or without an internal space) unifies them; a fan name ("Fan1")
// already matches and is returned unchanged.
func canonSensorName(name string) string {
	name = strings.ReplaceAll(name, "Power Supply", "PS")
	name = strings.ReplaceAll(name, "PowerSupply", "PS")
	return name
}

// ParseEntitySensors lists the fans and power supplies from walks of
// [EntPhysicalClass], [EntPhysicalName] and [EntPhysicalDescr], in that order.
// It is used for a model with no vendor subtree, the gs728tpp.
//
// It says only that a component is present. The switch gives no reading over
// SNMP, so Value is NaN (test it with [math.IsNaN]) and Unit is "inventory".
// "PowerSupply" in a name is shortened to "PS", which is what the web interface
// calls it. A malformed row gives an error wrapping [model.ErrSNMP].
func ParseEntitySensors(classRows, nameRows, descrRows []Row) ([]model.Sensor, error) {
	names, err := IndexStrColumn(nameRows, EntPhysicalName)
	if err != nil {
		return nil, err
	}
	descrs, err := IndexStrColumn(descrRows, EntPhysicalDescr)
	if err != nil {
		return nil, err
	}
	classes, err := IndexIntColumn(classRows, EntPhysicalClass)
	if err != nil {
		return nil, err
	}

	idxs := make([]int, 0, len(classes))
	for idx := range classes {
		idxs = append(idxs, idx)
	}
	sort.Ints(idxs)

	result := make([]model.Sensor, 0, len(idxs))
	for _, idx := range idxs {
		kind, ok := entitySensorKindOf[classes[idx]]
		if !ok {
			continue
		}
		// name/descr/index fallback chain: names.get(idx) or
		// descrs.get(idx) or f"{kind}{idx}" -- a Go map's zero value for
		// a missing key is "" here, matching Python's falsy-empty-string
		// behavior for both an ABSENT and a present-but-empty entry, so
		// no separate presence check is needed.
		name := names[idx]
		if name == "" {
			name = descrs[idx]
		}
		if name == "" {
			name = fmt.Sprintf("%s%d", kind, idx)
		}
		result = append(result, model.Sensor{
			Name:  canonSensorName(name),
			Kind:  kind,
			Value: math.NaN(),
			Unit:  "inventory",
		})
	}
	return result, nil
}

// --- Management IP configuration (RFC-1213/RFC-4293/vendor DHCP mode) -----

// ipStr returns an IP-valued row's value as string.
//
// Both transports normalize IpAddress varbinds to string; a row present
// under an address/netmask/gateway column whose value is NOT a string is
// table drift / a malformed reply, not absence, and returns an error
// wrapping model.ErrSNMP naming the offending OID.
func ipStr(row Row) (string, error) {
	s, ok := row.Value.(string)
	if !ok {
		return "", errOID(row.OID, "non-IP value %s", formatValue(row.Value))
	}
	return s, nil
}

// ipv4FromRFC4293Index returns the management IPv4 from an RFC-4293
// ipAddressTable walk (the address is in the ROW INDEX:
// <base>.<type>.<len>.<b1>.<b2>.<b3>.<b4>, type 1=ipv4, len 4). Skips
// loopback and non-IPv4 (IPv6) rows. Returns nil when the walk is empty --
// older firmware that populates the RFC-1213 ipAddrTable instead. Used
// only as a FALLBACK; see ParseMgmtIP.
func ipv4FromRFC4293Index(rows []Row) *string {
	prefix := IPAddressIfIndex + "."
	for _, row := range rows {
		if !strings.HasPrefix(row.OID, prefix) {
			continue
		}
		parts := strings.Split(row.OID[len(prefix):], ".")
		// ipv4 (type 1) with a 4-byte address: type, len=4, then 4 octets.
		if len(parts) < 6 || parts[0] != "1" || parts[1] != "4" {
			continue
		}
		ip := strings.Join(parts[2:6], ".")
		if ip == "127.0.0.1" {
			continue
		}
		return model.Ptr(ip)
	}
	return nil
}

// toIntBestEffort attempts a Python int()-style coercion of an SNMP row
// value: an int64 is returned as-is (the only numeric shape Row.Value ever
// holds -- see Row's docstring); a string is parsed as a decimal integer.
// Returns ok=false for anything that doesn't coerce, mirroring Python's
// int(row.value) raising (TypeError, ValueError).
//
// Deliberately does NOT accept []byte: Python's int(value) raises TypeError
// for a bytes argument exactly as it does for any other non-str/non-numeric
// type, so a []byte-valued dhcp-mode row here must degrade to UNKNOWN (via
// ok=false) rather than being coerced -- this OID is UNVERIFIED/best-effort
// (see ParseMgmtIP's doc comment), and every real transport normalizes an
// INTEGER-typed OID to int64 (never []byte) per Row's own contract, so a
// []byte value reaching this function at all is already the unverified
// OID's own drift, not a shape this helper should paper over.
func toIntBestEffort(v any) (int64, bool) {
	switch t := v.(type) {
	case int64:
		return t, true
	case string:
		n, err := strconv.ParseInt(strings.TrimSpace(t), 10, 64)
		return n, err == nil
	default:
		return 0, false
	}
}

// firstInt returns the value of the first row in rows whose Value is int64,
// mirroring Python parse._first_int -- the value of a single-varbind scalar
// GET, when it is an integer. ok=false when no row has an int64 value (the
// scalar is absent, or every row that arrived is some other type).
func firstInt(rows []Row) (int64, bool) {
	for _, row := range rows {
		if v, ok := row.Value.(int64); ok {
			return v, true
		}
	}
	return 0, false
}

// syslogAdminEnabled is the vendor logging admin-mode enum's "enabled"
// value, mirroring Python parse._ADMIN_ENABLED (1; 2 is "disabled").
const syslogAdminEnabled = 1

// syslogHostStatusActive is the syslog host table's RowStatus "Active"
// value, mirroring Python parse._HOST_STATUS_ACTIVE. 1 is what the CLI
// prints as "Active".
const syslogHostStatusActive = 1

// ParseSyslog builds the remote-logging configuration from the two scalars and
// the four collector columns of [VendorOids]. The Base arguments are the OIDs
// the four columns were walked from.
//
// Columns are joined by row index, so gaps in the table do no harm, and the
// index is returned in [model.SyslogServer]. A row with no address is left out.
// A malformed row gives an error wrapping [model.ErrSNMP]. Missing scalars give
// Enabled false and LocalPort 0.
func ParseSyslog(adminMode, localPort, hostAddr, hostPort, hostSeverity, hostStatus []Row, addrBase, portBase, severityBase, statusBase string) (model.SyslogConfig, error) {
	addresses, err := IndexStrColumn(hostAddr, addrBase)
	if err != nil {
		return model.SyslogConfig{}, err
	}
	ports, err := IndexIntColumn(hostPort, portBase)
	if err != nil {
		return model.SyslogConfig{}, err
	}
	severities, err := IndexIntColumn(hostSeverity, severityBase)
	if err != nil {
		return model.SyslogConfig{}, err
	}
	statuses, err := IndexIntColumn(hostStatus, statusBase)
	if err != nil {
		return model.SyslogConfig{}, err
	}

	indices := make([]int, 0, len(addresses))
	for idx := range addresses {
		indices = append(indices, idx)
	}
	sort.Ints(indices)

	var servers []model.SyslogServer
	for _, idx := range indices {
		address := addresses[idx]
		if strings.TrimSpace(address) == "" {
			continue
		}
		index := idx
		servers = append(servers, model.SyslogServer{
			Host: address,
			Port: int(ports[idx]),
			// The standard syslog severity number, 0-7 -- the SNMP table
			// reports it as-is, unlike the CLI/HTTP backends, which report a
			// WORD and go through model.SyslogSeverity to decode it.
			Severity: int(severities[idx]),
			Active:   statuses[idx] == syslogHostStatusActive,
			// The OID instance IS the table's row index, and it is the
			// handle a RowStatus destroy addresses -- so it is surfaced
			// rather than dropped. Sparse, exactly as the CLI table shows
			// it.
			Index: &index,
		})
	}

	adminVal, _ := firstInt(adminMode)
	localPortVal, _ := firstInt(localPort)
	return model.SyslogConfig{
		Enabled:   adminVal == syslogAdminEnabled,
		LocalPort: int(localPortVal),
		Servers:   servers,
	}, nil
}

// ParseMgmtIP builds the management address from walks of [IPAdEntAddr],
// [IPAdEntNetmask], [IPRouteDest], [IPRouteNextHop], the DHCP mode
// (DHCPModeUnverified of [VendorOids]), [Dot1dBaseBridgeAddress] and
// [IPAddressIfIndex], in that order. Loopback is skipped and the first other
// address is used.
//
// If the first table has no address, the last one is used; it has no netmask,
// so Netmask is then nil. The M4300-16X is such a switch. Gateway is the next
// hop of the default route. Fields that were not reported are nil.
//
// Mode is [model.IPModeUnknown] unless the DHCP mode row holds 1 (DHCP) or 2
// (static). That OID has not been confirmed on a real switch.
//
// An address that is not text, or a malformed MAC address, gives an error
// wrapping [model.ErrSNMP].
func ParseMgmtIP(addr, netmask, routeDest, routeNexthop, dhcpMode, baseMac, addrRFC4293 []Row) (model.MgmtIPConfig, error) {
	var ip *string
	var ipIndex string
	haveIPIndex := false
	aprefix := IPAdEntAddr + "."
	for _, row := range addr {
		if !strings.HasPrefix(row.OID, aprefix) {
			continue
		}
		if s, ok := row.Value.(string); ok && s == "127.0.0.1" {
			continue
		}
		s, err := ipStr(row)
		if err != nil {
			return model.MgmtIPConfig{}, err
		}
		ip = model.Ptr(s)
		ipIndex = row.OID[len(aprefix):]
		haveIPIndex = true
		break
	}

	// RFC-4293 fallback: firmware that leaves ipAddrTable empty (M4300)
	// carries the address in the ipAddressTable index instead.
	if ip == nil {
		ip = ipv4FromRFC4293Index(addrRFC4293)
	}

	var mask *string
	if haveIPIndex {
		want := IPAdEntNetmask + "." + ipIndex
		for _, r := range netmask {
			if r.OID == want {
				s, err := ipStr(r)
				if err != nil {
					return model.MgmtIPConfig{}, err
				}
				mask = model.Ptr(s)
				break
			}
		}
	}

	destRows := make(map[string]any, len(routeDest))
	for _, r := range routeDest {
		if s, ok := suffix(r, IPRouteDest); ok {
			destRows[s] = r.Value
		}
	}
	var gateway *string
	nprefix := IPRouteNextHop + "."
	for _, row := range routeNexthop {
		if !strings.HasPrefix(row.OID, nprefix) {
			continue
		}
		idx := row.OID[len(nprefix):]
		if dv, ok := destRows[idx].(string); ok && dv == "0.0.0.0" {
			s, err := ipStr(row)
			if err != nil {
				return model.MgmtIPConfig{}, err
			}
			gateway = model.Ptr(s)
			break
		}
	}

	mode := model.IPModeUnknown
	if len(dhcpMode) > 0 {
		if v, ok := toIntBestEffort(dhcpMode[0].Value); ok {
			switch v {
			case 1:
				mode = model.IPModeDHCP
			case 2:
				mode = model.IPModeStatic
			}
		}
	}

	mac, err := ParseBaseMac(baseMac)
	if err != nil {
		return model.MgmtIPConfig{}, err
	}

	return model.MgmtIPConfig{
		Mode:    mode,
		Address: ip,
		Netmask: mask,
		Gateway: gateway,
		BaseMac: mac,
	}, nil
}

// --- System info extraction + authoritative model detection ----------------

// scalarText extracts one scalar exact-OID GET result's value as text, or
// nil.
//
// Unlike the walk-based column parsers above (matched by base-OID
// *prefix*), sysDescr/sysObjectID are fetched with a plain exact-OID GET,
// so rows is the combined result of one client.Get([...]) call and this
// matches by exact OID equality. An absent scalar (no row with this exact
// OID at all) is honestly nil -- not every device necessarily answers,
// and a caller must never fabricate a value. A row that IS present but
// isn't decodable to text is drift, not absence, and returns an error
// wrapping model.ErrSNMP naming the offending OID, consistent with every
// other parser in this file.
func scalarText(rows []Row, oid string) (*string, error) {
	for _, row := range rows {
		if row.OID != oid {
			continue
		}
		switch v := row.Value.(type) {
		case []byte:
			return model.Ptr(decodeUTF8Replace(v)), nil
		case string:
			return model.Ptr(v), nil
		default:
			return nil, errOID(row.OID, "non-string value %s", formatValue(row.Value))
		}
	}
	return nil, nil
}

// ParseSystemInfo returns the texts of [SysDescr] and [SysObjectID] from the
// result of one Get. Either is nil if its row is missing. A value that is not
// text gives an error wrapping [model.ErrSNMP].
func ParseSystemInfo(rows []Row) (sysDescr, sysObjectID *string, err error) {
	sysDescr, err = scalarText(rows, SysDescr)
	if err != nil {
		return nil, nil, err
	}
	sysObjectID, err = scalarText(rows, SysObjectID)
	if err != nil {
		return nil, nil, err
	}
	return sysDescr, sysObjectID, nil
}

// ParseHostname returns the host name from a Get of [SysName]. An empty name is
// valid and means none is configured. A missing row gives an error wrapping
// [model.ErrSNMP], because every agent must have sysName.
func ParseHostname(rows []Row) (string, error) {
	value, err := scalarText(rows, SysName)
	if err != nil {
		return "", err
	}
	if value == nil {
		return "", errOID(SysName, "switch did not answer sysName; it is a mandatory MIB-II scalar, so this is an agent or transport failure rather than an absent hostname")
	}
	return *value, nil
}

// modelMatchTokens returns the name tokens to search for in a sysDescr
// string.
//
// Built ONLY from the registry's own Key/DisplayName -- there is NO
// hand-invented per-model sysDescr/sysObjectID table anywhere (no MIBs,
// no captures, no prior-art map exist for one). DisplayName sometimes
// carries a parenthesized alias (e.g. "GSM7228PS (S3300)" or "M4300-24X
// (XSM4324CS)"); both the main name and the alias are valid tokens, since
// a real switch's sysDescr text could plausibly use either. Uppercasing
// happens at comparison time (DetectModelFromSysDescr), not here.
func modelMatchTokens(m *model.SwitchModel) []string {
	var tokens []string
	tokens = append(tokens, strings.ToUpper(m.Key))
	name := m.DisplayName
	if idx := strings.Index(name, "("); idx >= 0 && strings.HasSuffix(name, ")") {
		tokens = append(tokens, strings.TrimSpace(name[:idx]), strings.TrimSpace(name[idx+1:len(name)-1]))
	} else {
		tokens = append(tokens, strings.TrimSpace(name))
	}
	out := make([]string, 0, len(tokens))
	for _, t := range tokens {
		if t != "" {
			out = append(out, t)
		}
	}
	return out
}

// wordStripChars is all ASCII punctuation minus '-', built
// programmatically (ASCII 0x21-0x7E excluding letters/digits/hyphen)
// rather than hand-typed, mirroring Python's
// string.punctuation.replace("-", ""). See
// TestWordStripCharsMatchPythonPunctuationMinusHyphen for the pinned
// literal-value cross-check. Hyphens are deliberately EXCLUDED: they are
// meaningful inside a model identifier itself (e.g. "M4300-24X"), so
// stripping them would merge distinct SKUs together.
var wordStripChars = buildWordStripChars()

func buildWordStripChars() string {
	var b strings.Builder
	for c := byte('!'); c <= '~'; c++ {
		switch {
		case c == '-':
			continue
		case c >= '0' && c <= '9':
			continue
		case c >= 'A' && c <= 'Z':
			continue
		case c >= 'a' && c <= 'z':
			continue
		}
		b.WriteByte(c)
	}
	return b.String()
}

// candidateTokens returns the whitespace-delimited "words" of a sysDescr
// string, as whole-token candidates for exact (uppercased) comparison
// against a registered model's match tokens.
//
// Only edge punctuation is stripped (e.g. the trailing comma in
// "M4300-24X,") -- internal structure, in particular hyphens, is left
// intact. This is what makes the comparison a WHOLE-IDENTIFIER match: a
// registered token must equal an entire sysDescr word, not merely appear
// as a prefix/substring of it -- e.g. the single sysDescr word
// "GS305EPP" never equals the registered token "GS305EP", and the single
// word "S3300-28X" never equals the registered alias token "S3300", no
// matter what non-alphanumeric character (or none) immediately follows
// the registered token's text.
func candidateTokens(sysDescr string) map[string]bool {
	out := make(map[string]bool)
	for _, word := range strings.Fields(sysDescr) {
		out[strings.ToUpper(strings.Trim(word, wordStripChars))] = true
	}
	return out
}

// SysObjectIDModels maps a sysObjectID to a model key. Treat it as read-only.
//
// It holds only values that were captured from a real switch and are needed to
// identify it. At present that is the S3300-52X-PoE+ (captured 2026-07-30),
// whose sysDescr does not match any registered name. A model missing here can
// still be found by [DetectModelFromSysDescr].
var SysObjectIDModels = map[string]string{
	"1.3.6.1.4.1.4526.100.10.19": "gsm7228ps",
}

// DetectModelFromSysObjectID returns the key of the model with this
// sysObjectID, or nil if it is nil, not in [SysObjectIDModels], or not among
// models. It is tried before [DetectModelFromSysDescr] because the identifier
// is exact.
func DetectModelFromSysObjectID(sysObjectID *string, models []*model.SwitchModel) *string {
	if sysObjectID == nil || *sysObjectID == "" {
		return nil
	}
	key, ok := SysObjectIDModels[*sysObjectID]
	if !ok {
		return nil
	}
	for _, m := range models {
		if m.Key == key {
			return model.Ptr(key)
		}
	}
	return nil
}

// DetectModelFromSysDescr returns the key of the model named in a sysDescr
// text, or nil.
//
// A word of the text must equal a model's key, its name, or the name in
// brackets after it. Case and surrounding punctuation are ignored. Part of a
// word does not count, so "GS305EPP" is not taken for a GS305EP. It returns nil
// if no model matches or if more than one does.
func DetectModelFromSysDescr(sysDescr *string, models []*model.SwitchModel) *string {
	if sysDescr == nil || *sysDescr == "" {
		return nil
	}
	candidates := candidateTokens(*sysDescr)
	matches := make(map[string]bool)
	for _, m := range models {
		for _, token := range modelMatchTokens(m) {
			if candidates[strings.ToUpper(token)] {
				matches[m.Key] = true
				break
			}
		}
	}
	if len(matches) == 1 {
		for k := range matches {
			return model.Ptr(k)
		}
	}
	return nil
}
