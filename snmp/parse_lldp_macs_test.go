package snmp

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"

	"github.com/mithro/go-netgear-switch-library/model"
)

// --- ParseLldp ---------------------------------------------------------

// lldpBase is the lldpRemTable column-table prefix used to build test row
// OIDs: LldpRemTable + ".1" (the ".1" is the lldpRemEntry table index),
// with ".<col>.<timeMark>.<localPort>.<remIndex>" appended per row.
const lldpBase = LldpRemTable + ".1"

// TestParseLldpGroupsColumnsByLocalPort mirrors
// test_parse_lldp_groups_columns_by_local_port: sysName (col 9), portDesc
// (col 8), and portId (col 7) rows for the same (timeMark, localPort,
// remIndex) group into one LLDPNeighbor. remote_port_id is a distinct
// field from remote_port_desc, not discarded/aliased.
func TestParseLldpGroupsColumnsByLocalPort(t *testing.T) {
	rows := []Row{
		NewStrRow(lldpBase+".9.75.49.7", "sw-cisco-shed"),
		NewStrRow(lldpBase+".8.75.49.7", "eth0"),
		NewIntRow(lldpBase+".6.75.49.7", 5),
		NewStrRow(lldpBase+".7.75.49.7", "1/xg51"),
	}
	n, err := ParseLldp(rows, nil)
	if err != nil {
		t.Fatalf("ParseLldp: %v", err)
	}
	if len(n) != 1 {
		t.Fatalf("len(n) = %d, want 1", len(n))
	}
	if n[0].LocalPort != 49 {
		t.Errorf("LocalPort = %d, want 49", n[0].LocalPort)
	}
	if got := deref(n[0].RemoteSysName); got != "sw-cisco-shed" {
		t.Errorf("RemoteSysName = %q, want %q", got, "sw-cisco-shed")
	}
	if got := deref(n[0].RemotePortDesc); got != "eth0" {
		t.Errorf("RemotePortDesc = %q, want %q", got, "eth0")
	}
	if got := deref(n[0].RemotePortID); got != "1/xg51" {
		t.Errorf("RemotePortID = %q, want %q", got, "1/xg51")
	}
	if deref(n[0].RemotePortID) == deref(n[0].RemotePortDesc) {
		t.Errorf("RemotePortID must differ from RemotePortDesc")
	}
}

// TestParseLldpRemotePortIDAbsentIsNone mirrors
// test_parse_lldp_remote_port_id_absent_is_none: a neighbour row group with
// no col-7 value yields RemotePortID == nil, not a fabricated "".
func TestParseLldpRemotePortIDAbsentIsNone(t *testing.T) {
	rows := []Row{NewStrRow(lldpBase+".9.75.49.7", "sw-cisco-shed")}
	n, err := ParseLldp(rows, nil)
	if err != nil {
		t.Fatalf("ParseLldp: %v", err)
	}
	if len(n) != 1 {
		t.Fatalf("len(n) = %d, want 1", len(n))
	}
	if n[0].RemotePortID != nil {
		t.Errorf("RemotePortID = %v, want nil", n[0].RemotePortID)
	}
}

// TestParseLldpRemotePortIDBinaryMacFormatsAsHex mirrors
// test_parse_lldp_remote_port_id_binary_mac_formats_as_hex: a
// MAC-address-subtype (lldpPortIdSubtype 3) portId arrives as a raw 6-byte
// OCTET STRING and must format as "XX:XX:XX:XX:XX:XX", not get
// UTF-8-mangled into U+FFFD replacement characters.
func TestParseLldpRemotePortIDBinaryMacFormatsAsHex(t *testing.T) {
	rows := []Row{
		NewBytesRow(lldpBase+".7.75.49.7", []byte{0x0c, 0xc4, 0x7a, 0x16, 0x3b, 0x4a}),
	}
	n, err := ParseLldp(rows, nil)
	if err != nil {
		t.Fatalf("ParseLldp: %v", err)
	}
	if len(n) != 1 {
		t.Fatalf("len(n) = %d, want 1", len(n))
	}
	if got := deref(n[0].RemotePortID); got != "0C:C4:7A:16:3B:4A" {
		t.Errorf("RemotePortID = %q, want %q", got, "0C:C4:7A:16:3B:4A")
	}
}

// TestParseLldpRemotePortIDAsciiStaysText mirrors
// test_parse_lldp_remote_port_id_ascii_stays_text: an ASCII
// interface-name-subtype portId (e.g. "gi24") is plain text and must NOT
// be reinterpreted as MAC bytes.
func TestParseLldpRemotePortIDAsciiStaysText(t *testing.T) {
	rows := []Row{NewIntRow(lldpBase+".6.75.49.7", 5), NewStrRow(lldpBase+".7.75.49.7", "gi24")}
	n, err := ParseLldp(rows, nil)
	if err != nil {
		t.Fatalf("ParseLldp: %v", err)
	}
	if len(n) != 1 {
		t.Fatalf("len(n) = %d, want 1", len(n))
	}
	if got := deref(n[0].RemotePortID); got != "gi24" {
		t.Errorf("RemotePortID = %q, want %q", got, "gi24")
	}
}

// TestParseLldpRemotePortIDPrintableSixCharStaysText is the critical
// asymmetry pinned by D-SNMP §3.11: a printable 6-character string portId
// (e.g. "1/xg51", already covered above at length 6) must stay text, while
// a non-printable 6-character string (simulating a latin-1-normalized
// transport handing back raw MAC bytes as a string) must format as hex.
func TestParseLldpRemotePortIDNonPrintableSixCharIsMac(t *testing.T) {
	// Raw MAC bytes 0x00,0xC4,0x7A,0x16,0x3B,0x4A packed directly as a Go
	// string's bytes (mirrors a latin-1-normalizing transport); byte 0x00
	// is non-printable, so this must be treated as MAC-shaped, unlike the
	// printable "1/xg51" case above.
	rows := []Row{NewStrRow(lldpBase+".7.75.49.7", string([]byte{0x00, 0xc4, 0x7a, 0x16, 0x3b, 0x4a}))}
	n, err := ParseLldp(rows, nil)
	if err != nil {
		t.Fatalf("ParseLldp: %v", err)
	}
	if len(n) != 1 {
		t.Fatalf("len(n) = %d, want 1", len(n))
	}
	if got := deref(n[0].RemotePortID); got != "00:C4:7A:16:3B:4A" {
		t.Errorf("RemotePortID = %q, want %q", got, "00:C4:7A:16:3B:4A")
	}
}

// TestParseLldpSameLocalPortPreservesFirstAppearanceOrder verifies that two
// neighbours sharing a LocalPort (distinct timeMark/remIndex, so distinct
// groups) come out in first-appearance (row) order, not Go's randomized
// map-iteration order. Python's dict is insertion-ordered and sorted() is
// stable, so grouping-key order is first-appearance order and the final
// sort by local_port alone leaves same-port ties in that order; ParseLldp
// must match. Run with `-count=20` (or more) to catch the randomization
// this pins against -- a single run can pass by chance even when the
// underlying order is not actually deterministic.
func TestParseLldpSameLocalPortPreservesFirstAppearanceOrder(t *testing.T) {
	rows := []Row{
		NewStrRow(lldpBase+".9.75.49.8", "first"),
		NewStrRow(lldpBase+".9.76.49.7", "second"),
	}
	n, err := ParseLldp(rows, nil)
	if err != nil {
		t.Fatalf("ParseLldp: %v", err)
	}
	if len(n) != 2 {
		t.Fatalf("len(n) = %d, want 2", len(n))
	}
	if got0, got1 := deref(n[0].RemoteSysName), deref(n[1].RemoteSysName); got0 != "first" || got1 != "second" {
		t.Fatalf("order = [%q, %q], want [\"first\", \"second\"] (first-appearance order must be preserved on a LocalPort tie)", got0, got1)
	}
}

// TestParseLldpRaisesOnPresentButMalformedLocalPort mirrors
// test_parse_lldp_raises_on_present_but_malformed_local_port: a row IS
// present with a non-empty sysName column but a non-integer local port.
func TestParseLldpRaisesOnPresentButMalformedLocalPort(t *testing.T) {
	rows := []Row{NewStrRow(lldpBase+".9.75.xx.7", "sw-cisco-shed")}
	_, err := ParseLldp(rows, nil)
	if !errors.Is(err, model.ErrSNMP) {
		t.Fatalf("ParseLldp error = %v, want wrap of model.ErrSNMP", err)
	}
}

// TestParseLldpRaisesOnWrongIndexArity mirrors
// test_parse_lldp_raises_on_wrong_index_arity: index has 5 parts instead
// of exactly 4.
func TestParseLldpRaisesOnWrongIndexArity(t *testing.T) {
	oid := lldpBase + ".9.75.49.7.extra"
	rows := []Row{NewStrRow(oid, "sw-cisco-shed")}
	_, err := ParseLldp(rows, nil)
	if !errors.Is(err, model.ErrSNMP) {
		t.Fatalf("ParseLldp error = %v, want wrap of model.ErrSNMP", err)
	}
	if !strings.Contains(err.Error(), oid) {
		t.Errorf("error = %q, want it to contain the offending OID %q", err.Error(), oid)
	}
}

// TestParseLldpRaisesOnNonIntegerColumn mirrors
// test_parse_lldp_raises_on_non_integer_column: column component is 'xx'
// (non-integer).
func TestParseLldpRaisesOnNonIntegerColumn(t *testing.T) {
	oid := lldpBase + ".xx.75.49.7"
	rows := []Row{NewStrRow(oid, "sw-cisco-shed")}
	_, err := ParseLldp(rows, nil)
	if !errors.Is(err, model.ErrSNMP) {
		t.Fatalf("ParseLldp error = %v, want wrap of model.ErrSNMP", err)
	}
	if !strings.Contains(err.Error(), oid) {
		t.Errorf("error = %q, want it to contain the offending OID %q", err.Error(), oid)
	}
}

// --- ParseMacs -----------------------------------------------------------

// TestParseMacsMapsBridgePortToIfindex mirrors
// test_parse_macs_maps_bridge_port_to_ifindex.
func TestParseMacsMapsBridgePortToIfindex(t *testing.T) {
	fdb := []Row{NewIntRow(Dot1qTpFdbPort+".90.200.0.132.137.113.112", 10)}
	// bridge port 10 -> ifIndex 24
	bridge := []Row{NewIntRow(fmt.Sprintf("%s.10", Dot1dBasePortIfIndex), 24)}
	macs, err := ParseMacs(fdb, bridge)
	if err != nil {
		t.Fatalf("ParseMacs: %v", err)
	}
	if len(macs) != 1 {
		t.Fatalf("len(macs) = %d, want 1", len(macs))
	}
	if macs[0].Mac != "C8:00:84:89:71:70" {
		t.Errorf("Mac = %q, want %q", macs[0].Mac, "C8:00:84:89:71:70")
	}
	if macs[0].VlanID == nil || *macs[0].VlanID != 90 {
		t.Errorf("VlanID = %v, want 90", macs[0].VlanID)
	}
	if macs[0].Port != 24 {
		t.Errorf("Port = %d, want 24", macs[0].Port)
	}
}

// TestParseMacsFallsBackToBridgePortWhenUnmapped verifies the D-SNMP
// §3.14 fallback: an unmapped bridge port falls back to the bridge port
// number itself, rather than being dropped or erroring.
func TestParseMacsFallsBackToBridgePortWhenUnmapped(t *testing.T) {
	fdb := []Row{NewIntRow(Dot1qTpFdbPort+".5.1.2.3.4.5.6", 7)}
	macs, err := ParseMacs(fdb, nil)
	if err != nil {
		t.Fatalf("ParseMacs: %v", err)
	}
	if len(macs) != 1 {
		t.Fatalf("len(macs) = %d, want 1", len(macs))
	}
	if macs[0].Port != 7 {
		t.Errorf("Port = %d, want 7 (bridge port fallback)", macs[0].Port)
	}
}

// TestParseMacsSortedByPortThenMac verifies the D-SNMP §3.14 output
// ordering: sorted by (port, mac).
func TestParseMacsSortedByPortThenMac(t *testing.T) {
	fdb := []Row{
		NewIntRow(Dot1qTpFdbPort+".1.2.2.2.2.2.2", 2), // port 2, mac 02:02:02:02:02:02
		NewIntRow(Dot1qTpFdbPort+".1.1.1.1.1.1.1", 1), // port 1, mac 01:01:01:01:01:01
		NewIntRow(Dot1qTpFdbPort+".1.3.3.3.3.3.3", 1), // port 1, mac 03:03:03:03:03:03
	}
	macs, err := ParseMacs(fdb, nil)
	if err != nil {
		t.Fatalf("ParseMacs: %v", err)
	}
	if len(macs) != 3 {
		t.Fatalf("len(macs) = %d, want 3", len(macs))
	}
	if macs[0].Port != 1 || macs[0].Mac != "01:01:01:01:01:01" {
		t.Errorf("macs[0] = %+v, want port 1 mac 01:01:01:01:01:01", macs[0])
	}
	if macs[1].Port != 1 || macs[1].Mac != "03:03:03:03:03:03" {
		t.Errorf("macs[1] = %+v, want port 1 mac 03:03:03:03:03:03", macs[1])
	}
	if macs[2].Port != 2 {
		t.Errorf("macs[2].Port = %d, want 2", macs[2].Port)
	}
}

// Enough rows that an unstable sort would reorder the equal ones.
func TestParseMacsKeepsWalkOrderForOneAddressOnTwoVLANs(t *testing.T) {
	var fdb []Row
	for vlan := 40; vlan > 0; vlan-- {
		fdb = append(fdb, NewIntRow(fmt.Sprintf("%s.%d.1.1.1.1.1.1", Dot1qTpFdbPort, vlan), 1))
	}
	macs, err := ParseMacs(fdb, nil)
	if err != nil {
		t.Fatal(err)
	}
	for i, m := range macs {
		if *m.VlanID != 40-i {
			t.Fatalf("macs[%d] is on VLAN %d, want %d", i, *m.VlanID, 40-i)
		}
	}
}

// TestParseMacsRaisesOnNonIntegerPort mirrors
// test_parse_macs_raises_on_non_integer_port.
func TestParseMacsRaisesOnNonIntegerPort(t *testing.T) {
	bad := []Row{NewStrRow(Dot1qTpFdbPort+".1.1.2.3.4.5.6", "learned")}
	_, err := ParseMacs(bad, nil)
	if !errors.Is(err, model.ErrSNMP) {
		t.Fatalf("ParseMacs error = %v, want wrap of model.ErrSNMP", err)
	}
}

// TestParseMacsRaisesOnWrongIndexArity mirrors
// test_parse_macs_raises_on_wrong_index_arity: index has 6 parts instead
// of exactly 7 (vlan + 6 MAC bytes).
func TestParseMacsRaisesOnWrongIndexArity(t *testing.T) {
	oid := Dot1qTpFdbPort + ".90.200.0.132.137.113"
	rows := []Row{NewIntRow(oid, 10)}
	_, err := ParseMacs(rows, nil)
	if !errors.Is(err, model.ErrSNMP) {
		t.Fatalf("ParseMacs error = %v, want wrap of model.ErrSNMP", err)
	}
	if !strings.Contains(err.Error(), oid) {
		t.Errorf("error = %q, want it to contain the offending OID %q", err.Error(), oid)
	}
}

// TestParseMacsRaisesOnNonIntegerVlan mirrors
// test_parse_macs_raises_on_non_integer_vlan.
func TestParseMacsRaisesOnNonIntegerVlan(t *testing.T) {
	oid := Dot1qTpFdbPort + ".xx.200.0.132.137.113.112"
	rows := []Row{NewIntRow(oid, 10)}
	_, err := ParseMacs(rows, nil)
	if !errors.Is(err, model.ErrSNMP) {
		t.Fatalf("ParseMacs error = %v, want wrap of model.ErrSNMP", err)
	}
	if !strings.Contains(err.Error(), oid) {
		t.Errorf("error = %q, want it to contain the offending OID %q", err.Error(), oid)
	}
}

// --- ParseBaseMac --------------------------------------------------------

// TestParseBaseMacAbsentIsNone mirrors test_parse_base_mac_absent_is_none.
func TestParseBaseMacAbsentIsNone(t *testing.T) {
	mac, err := ParseBaseMac(nil)
	if err != nil {
		t.Fatalf("ParseBaseMac: %v", err)
	}
	if mac != nil {
		t.Errorf("ParseBaseMac(nil) = %v, want nil", mac)
	}
}

// TestParseBaseMacDecodesBytesOctetstring mirrors
// test_parse_base_mac_decodes_bytes_octetstring.
func TestParseBaseMacDecodesBytesOctetstring(t *testing.T) {
	rows := []Row{
		NewBytesRow(Dot1dBaseBridgeAddress+".0", []byte{0xc8, 0x00, 0x84, 0x89, 0x71, 0x70}),
	}
	mac, err := ParseBaseMac(rows)
	if err != nil {
		t.Fatalf("ParseBaseMac: %v", err)
	}
	if deref(mac) != "C8:00:84:89:71:70" {
		t.Errorf("ParseBaseMac = %q, want %q", deref(mac), "C8:00:84:89:71:70")
	}
}

// TestParseBaseMacDecodesLatin1StrOctetstring mirrors
// test_parse_base_mac_decodes_latin1_str_octetstring: a transport that
// normalizes an OCTET STRING to latin-1 text (raw bytes packed directly
// into a Go string).
func TestParseBaseMacDecodesLatin1StrOctetstring(t *testing.T) {
	raw := []byte{0xc8, 0x00, 0x84, 0x89, 0x71, 0x70}
	rows := []Row{NewStrRow(Dot1dBaseBridgeAddress+".0", string(raw))}
	mac, err := ParseBaseMac(rows)
	if err != nil {
		t.Fatalf("ParseBaseMac: %v", err)
	}
	if deref(mac) != "C8:00:84:89:71:70" {
		t.Errorf("ParseBaseMac = %q, want %q", deref(mac), "C8:00:84:89:71:70")
	}
}

// TestParseBaseMacM4300AsciiColonHexQuirk mirrors
// test_parse_mgmt_ip_base_mac_from_ascii_colon_hex_string: the M4300-24X's
// verified-live quirk of returning dot1dBaseBridgeAddress as a 17-char
// ASCII colon-hex string. Case-insensitive in, uppercase out.
func TestParseBaseMacM4300AsciiColonHexQuirk(t *testing.T) {
	rows := []Row{NewStrRow(Dot1dBaseBridgeAddress+".0", "8c:3b:ad:6b:bb:e0")}
	mac, err := ParseBaseMac(rows)
	if err != nil {
		t.Fatalf("ParseBaseMac: %v", err)
	}
	if deref(mac) != "8C:3B:AD:6B:BB:E0" {
		t.Errorf("ParseBaseMac = %q, want %q", deref(mac), "8C:3B:AD:6B:BB:E0")
	}
}

// TestParseBaseMacMalformedRaises mirrors
// test_parse_mgmt_ip_malformed_base_mac_raises_snmp_error: a value that is
// neither a 6-byte/6-char octet string nor the M4300 ASCII quirk is drift,
// not absence, and errors naming the offending OID.
func TestParseBaseMacMalformedRaises(t *testing.T) {
	oid := Dot1dBaseBridgeAddress + ".0"
	rows := []Row{NewStrRow(oid, "not-six-bytes")}
	_, err := ParseBaseMac(rows)
	if !errors.Is(err, model.ErrSNMP) {
		t.Fatalf("ParseBaseMac error = %v, want wrap of model.ErrSNMP", err)
	}
	if !strings.Contains(err.Error(), oid) {
		t.Errorf("error = %q, want it to contain the offending OID %q", err.Error(), oid)
	}
}

// deref returns *s or "" when s is nil, for terser assertions above.
func deref(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}

// lldpRow is a row of neighbour 7 on port 49.
func lldpRow(column int, value any) Row {
	return Row{OID: fmt.Sprintf("%s.%d.75.49.7", lldpBase, column), Value: value}
}

func addressRow(index string) Row {
	return NewIntRow(LldpRemManAddrTable+".1.3.75.49."+index, 2)
}

func TestParseLldpEverything(t *testing.T) {
	n, err := ParseLldp([]Row{
		lldpRow(4, int64(4)), lldpRow(5, "abcdef"), // a MAC address of six letters
		lldpRow(6, int64(7)), lldpRow(7, "port-a"),
		lldpRow(10, "Linux"), lldpRow(11, []byte{0x39, 0x00}), lldpRow(12, "("),
		{OID: lldpBase + ".5.75.50.8", Value: "1/0/2"},
	}, []Row{
		addressRow("7.1.4.10.1.5.22"), {OID: LldpRemManAddrTable + ".1.4.75.49.7.1.4.10.1.5.22", Value: int64(1)},
		addressRow("7.2.16.254.128.0.0.0.0.0.0.0.0.0.0.0.0.0.1"), addressRow("7.6.2.171.205"),
	})
	if err != nil {
		t.Fatal(err)
	}
	want := []model.LLDPNeighbor{{
		LocalPort:           49,
		RemoteChassisID:     model.Ptr("61:62:63:64:65:66"),
		RemoteChassisIDKind: model.Ptr("mac-address"),
		RemotePortID:        model.Ptr("port-a"),
		RemotePortIDKind:    model.Ptr("local"),
		RemoteSysDesc:       model.Ptr("Linux"),
		RemoteCapabilities:  []string{"bridge", "wlan-access-point", "router", "station-only"},
		// 0x28
		RemoteCapabilitiesEnabled: []string{"bridge", "router"},
		RemoteMgmtAddresses:       []string{"10.1.5.22", "fe80::1", "family 6: AB:CD"},
	}, {
		LocalPort:       50,
		RemoteChassisID: model.Ptr("31:2F:30:2F:32"), // its kind is missing

		RemoteMgmtAddresses: []string{}, // it has none
	}}
	if diff := cmp.Diff(want, n); diff != "" {
		t.Errorf("-want +got:\n%s", diff)
	}
}

func TestParseLldpRefuses(t *testing.T) {
	for name, rows := range map[string][2][]Row{
		"kind of chassis":  {{lldpRow(4, "4"), lldpRow(5, "a")}},
		"kind of port ID":  {{lldpRow(6, "4"), lldpRow(7, "a")}},
		"number as ID":     {{lldpRow(5, int64(5))}},
		"capabilities":     {{lldpRow(9, "a"), lldpRow(11, int64(5))}},
		"enabled":          {{lldpRow(9, "a"), lldpRow(12, int64(5))}},
		"nobody's address": {nil, {NewIntRow(LldpRemManAddrTable+".1.3.75.49", 2)}},
	} {
		if _, err := ParseLldp(rows[0], rows[1]); !errors.Is(err, model.ErrSNMP) || strings.Contains(name, "nobody") && !strings.Contains(err.Error(), "lldpRemManAddrTable") {
			t.Errorf("%s: %v, want an SNMP error", name, err)
		}
	}
}

// A row that cannot be read costs its own neighbour the addresses, and no other.
func TestParseLldpUnreadableAddress(t *testing.T) {
	other := Row{OID: lldpBase + ".9.75.50.8", Value: "other"}
	none := Row{OID: lldpBase + ".9.75.51.9", Value: "none"}
	for _, index := range []string{
		"7", "7.1", "7.1.0", "7.6.0", "7.1.4", "7.1.4.10.1.5.x", "7.1.4.10.1.5.256", "7.1.4.10.1.5.22.1", "7.1.5.10.1.5.22.1", "7.2.4.10.1.5.22",
	} {
		for _, rows := range [][]Row{
			{addressRow(index), addressRow("7.1.4.10.1.5.22")},
			{addressRow("7.1.4.10.1.5.22"), addressRow(index)},
		} {
			rows = append(rows, NewIntRow(LldpRemManAddrTable+".1.3.75.50.8.1.4.10.1.5.23", 2))
			n, err := ParseLldp([]Row{lldpRow(9, "a"), other, none}, rows)
			if err != nil || len(n) != 3 {
				t.Fatalf("%s: %v, %v", index, n, err)
			}
			if n[0].RemoteMgmtAddresses != nil || !slices.Equal(n[1].RemoteMgmtAddresses, []string{"10.1.5.23"}) || n[2].RemoteMgmtAddresses == nil {
				t.Errorf("%s: %#v, %#v, %#v; want nil, 10.1.5.23 and an empty list", index,
					n[0].RemoteMgmtAddresses, n[1].RemoteMgmtAddresses, n[2].RemoteMgmtAddresses)
			}
		}
	}
	n, err := ParseLldp([]Row{lldpRow(9, "a")}, nil)
	if err != nil || n[0].RemoteMgmtAddresses != nil {
		t.Errorf("without the table: %#v, %v, want nil", n, err)
	}
}

// Two neighbours can have the same port and index at different times (the time mark).
func TestParseLldpTimeMark(t *testing.T) {
	n, err := ParseLldp([]Row{
		NewStrRow(lldpBase+".9.75.49.7", "old"), NewStrRow(lldpBase+".9.76.49.7", "new"),
	}, []Row{
		NewIntRow(LldpRemManAddrTable+".1.3.75.49.7.1.4.10.1.5.22", 2), NewIntRow(LldpRemManAddrTable+".1.3.76.49.7.1.4.10.1.5.23", 2),
	})
	if err != nil || len(n) != 2 {
		t.Fatalf("%v, %v, want two neighbours", n, err)
	}
	for i, want := range []struct{ name, address string }{{"old", "10.1.5.22"}, {"new", "10.1.5.23"}} {
		if *n[i].RemoteSysName != want.name || !slices.Equal(n[i].RemoteMgmtAddresses, []string{want.address}) {
			t.Errorf("neighbour %d is %q at %q, want %v", i, *n[i].RemoteSysName, n[i].RemoteMgmtAddresses, want)
		}
	}
}
