package model

import "fmt"

// Declarative registry of known Netgear switch models, ported field-for-
// field and entry-for-entry from src/netgear_switch/registry.py (the
// normative source; that repo is read-only from here). Any discrepancy
// between this file and the Python source is a bug in this file.
//
// Field mapping notes (Python -> Go):
//   - SwitchModel.snmp_vendor_base is `str | None` in Python; the Go struct
//     field SNMPVendorBase is a plain string per this package's interface,
//     so Python's None is represented as "" here. HasBackend(BackendSNMP)
//     is the correct way to check "does this model do SNMP at all" --
//     SNMPVendorBase == "" does not mean "no SNMP" (e.g. gs728tpp is SNMP
//     with no vendor OID family, standard MIBs only).
//   - The vendor-base string form is copied verbatim from Python's _FM /
//     _SMP constants, which hold the FULL OID ("1.3.6.1.4.1.4526.10" /
//     ".11"), not a bare suffix -- so the Go constants below do the same.
//   - Python's SwitchModel dataclass (as of pin b26eb1f) has the 8 fields
//     reproduced on SwitchModel below (key, display_name, switch_class,
//     port_count, poe_port_count, backends, snmp_vendor_base, verified),
//     the computed has_mac_table property (ported as the HasMACTable
//     method), and three capability/mechanism fields: snmp_can_create_vlan
//     (ported as SNMPCanCreateVLAN -- see its own doc comment, read by the
//     capabilities oracle), plus snmp_vlan_write and
//     snmp_vlan_split_membership_writes (ported as SnmpVlanWrite and
//     SnmpVlanSplitMembershipWrites -- see their own doc comments), which
//     govern the SNMP VLAN-membership write ENCODING that
//     snmp.Writer.SetVlanMembership and the virtual fake's switchport
//     control plane dispatch on. The capabilities oracle does not read
//     either of these two: registry.py's _model(...) default
//     ("qbridge"/False) never changes a support verdict, only which wire
//     encoding a supported write uses.
//   - Python's backends field is a frozenset[Backend] (membership only, no
//     order). The Go Backends field is a slice for a concrete, orderable
//     Go type; the per-model order chosen below is arbitrary (matches the
//     order Backend variants are listed in each Python _model(...) call)
//     and carries no meaning -- use HasBackend, never index into Backends,
//     to test membership.
//   - Python additionally defines MODEL_ALIASES (currently just
//     "s3300" -> "gsm7228ps") and get_model() resolves it before the
//     canonical lookup: `MODEL_ALIASES.get(key, key)` is an exact
//     (case-sensitive) dict lookup with no key normalisation anywhere in
//     the resolution path, and aliases are deliberately NOT added to
//     MODELS/_MODELS -- they resolve only inside get_model(), never appear
//     as their own entry when iterating the registry. modelAliases below
//     ports that table verbatim, and GetModel resolves it the same way
//     (case-sensitively, before the canonical-key lookup) without adding
//     alias keys to the models slice/Models() output.

// Backend names a protocol for talking to a switch.
type Backend string

// The backends. [SwitchModel.Backends] lists the ones a model speaks.
const (
	// BackendSNMP is SNMPv2c. The managed and Smart Managed Pro models speak
	// it.
	BackendSNMP Backend = "snmp"
	// BackendNSDP is NETGEAR's Switch Discovery Protocol over UDP. The Plus
	// models speak it.
	BackendNSDP Backend = "nsdp"
	// BackendHTTP is the switch's web UI, over HTTP or HTTPS.
	BackendHTTP Backend = "http"
	// BackendSSH is the FASTPATH command line over SSH.
	BackendSSH Backend = "ssh"
	// BackendTelnet is the FASTPATH command line over telnet.
	BackendTelnet Backend = "telnet"
	// BackendConsole is the FASTPATH command line on the switch's serial port. No
	// registered model lists it, since it needs a device that only the user knows. Every
	// model with a command line takes it, see [SwitchModel.HasCommandLine].
	BackendConsole Backend = "console"
)

// SwitchClass is the NETGEAR product line a model belongs to.
type SwitchClass string

// The product lines in the registry.
const (
	// ClassFullyManaged is the Fully Managed line: M4300, GSM7252PS, M7300.
	ClassFullyManaged SwitchClass = "fully_managed"
	// ClassSmartManagedPro is the Smart Managed Pro line: S3300, GS728TPP,
	// XS748T.
	ClassSmartManagedPro SwitchClass = "smart_managed_pro"
	// ClassPlus is the Plus line: GS110EMX, GS305EP, GS105PE. These have no
	// SNMP and no command line.
	ClassPlus SwitchClass = "plus"
)

// Vendor SNMP OID subtrees, mirroring Python registry._FM / _SMP. These
// are the FULL OID prefix (not a bare numeric suffix) -- see the package
// comment above.
const (
	vendorBaseFullyManaged    = "1.3.6.1.4.1.4526.10" // Fully Managed (M4300, GSM7252PS)
	vendorBaseSmartManagedPro = "1.3.6.1.4.1.4526.11" // Smart Managed Pro (S3300/GSM7228PS)
)

// Values of [SwitchModel.SnmpVlanWrite].
const (
	// SNMPVlanWriteQBridge means VLAN membership is written to the standard
	// Q-BRIDGE port lists.
	SNMPVlanWriteQBridge = "qbridge"
	// SNMPVlanWriteFastpathSwitchport means VLAN membership is written to
	// NETGEAR's vendor switchport table, as both M4300 models need. Their
	// Q-BRIDGE port lists are not usable for writing.
	SNMPVlanWriteFastpathSwitchport = "fastpath_switchport"
)

// SNMPPoEBudget says how one model fills in pethMainPseTable, where that differs
// from RFC 3621.
type SNMPPoEBudget struct {
	// UnitMw is how many milliwatts one unit of its powers is. The standard says
	// watts, but switches differ.
	UnitMw int
	// UnitInferred is true when the unit was not checked against the sum of the
	// ports' power. Every budget read with it then says so.
	UnitInferred bool
	// ZeroNominalIsUnknown means that a nominal power of 0 is the switch not
	// saying. Elsewhere 0 is 0.
	ZeroNominalIsUnknown bool
	// ThresholdOnlyGroups means that the table has a threshold for groups that
	// have nothing else, which are left out. Elsewhere such a group is a walk
	// that lost rows.
	ThresholdOnlyGroups bool
}

// SwitchModel describes one switch model: what it is called, how many ports it
// has and which backends it speaks. Get one from [GetModel] or [Models] and
// treat it as read-only.
type SwitchModel struct {
	// Key is the registry key, such as "gsm7252ps". It is what an inventory
	// file and the --model flag take.
	Key string
	// DisplayName is the name for people, such as "GSM7228PS (S3300)".
	DisplayName string
	// Class is the product line.
	Class SwitchClass
	// PortCount is the nominal number of ports. A switch may report fewer: the
	// M4300-24X is registered with 28.
	PortCount int
	// PoEPortCount is the number of ports that can supply power; 0 means the
	// model has no PoE.
	PoEPortCount int
	// Backends lists the protocols the model speaks. The order has no meaning;
	// use [SwitchModel.HasBackend] to test for one.
	Backends []Backend
	// SNMPVendorBase is the full OID prefix of the model's NETGEAR vendor MIB.
	// It is empty for a model without one. That does not mean the model has no
	// SNMP: the GS728TPP serves only standard MIBs.
	SNMPVendorBase string
	// Verified reports whether the entry rests on more than a data sheet. It is
	// false for the M7300-24XF and XS748T, which no one has captured: their
	// port counts and vendor OIDs are a best guess. True does not mean every
	// operation was run on hardware.
	Verified bool
	// SNMPCanCreateVLAN reports whether the model's SNMP agent can create a
	// VLAN. It is false only for the GS728TPP, whose agent answered
	// inconsistentValue to every documented way of creating the row (measured
	// 2026-08-03, firmware 6.0.1.30). Membership, PVID and deletion do work
	// over SNMP there, and creation works over the web UI. The field has no
	// meaning for a model without SNMP.
	SNMPCanCreateVLAN bool
	// SNMPEventLog reports whether a capture of this model proves the vendor
	// event-log table. It is true for the GSM7252PS and the S3300, both
	// captured on 12 December 2026. The M4300s share the GSM7252PS's OID
	// family, but firmware differs within a family, so they stay false until
	// one is captured.
	SNMPEventLog bool
	// SNMPPoEBudget says how the model fills in the table of the PoE power
	// budget. Nil means that no reading has shown its unit, and a read of the
	// budget over SNMP is refused.
	SNMPPoEBudget *SNMPPoEBudget
	// SNMPReportsMgmtIP reports whether a capture of this model's SNMP agent
	// shows the management address, netmask and gateway, all of which must be
	// read back after setting them. Only the M4300-24X does. Compared with each
	// switch's own command line, the M4300-16X reports no netmask or gateway,
	// and the GSM7252PS and S3300 no gateway.
	SNMPReportsMgmtIP bool
	// SnmpVlanWrite says how the SNMP agent accepts a VLAN membership write. It
	// is one of the SNMPVlanWrite constants.
	//
	// With [SNMPVlanWriteQBridge], the writer changes the standard Q-BRIDGE
	// port lists. The Python project confirmed this on the GSM7252PS and the
	// S3300-52X, which publish no vendor switchport table (0 rows on both,
	// 2026-07-30).
	//
	// With [SNMPVlanWriteFastpathSwitchport], the writer sets the per-port
	// switchport mode in the vendor table. The Python project confirmed this on
	// both M4300 models, FASTPATH 12.x. There the egress port list is writable
	// only while no interface on the whole switch is in access mode, and a
	// write to the untagged port list returns noError and is then discarded.
	SnmpVlanWrite string
	// SnmpVlanSplitMembershipWrites reports whether the egress and untagged
	// port lists must be sent in separate SNMP requests, egress first. It is
	// true for the S3300. The Python project measured on the S3300-52X-PoE+ that
	// setting a port's egress bit also makes the port an untagged member, and
	// that in a single request that side effect wins, so a request for tagged
	// membership ends up untagged. The GSM7252PS applies one combined request
	// correctly.
	SnmpVlanSplitMembershipWrites bool
}

// HasCommandLine reports whether m has a command line, over SSH or telnet. Then it has the
// same one on its serial console, see [BackendConsole].
func (m *SwitchModel) HasCommandLine() bool {
	return m.HasBackend(BackendSSH) || m.HasBackend(BackendTelnet) || m.HasBackend(BackendConsole)
}

// HasBackend reports whether the model speaks b.
func (m *SwitchModel) HasBackend(b Backend) bool {
	for _, have := range m.Backends {
		if have == b {
			return true
		}
	}
	return false
}

// HasMACTable reports whether the model exposes its MAC address table. The
// models with SNMP do; the Plus models do not, over any backend.
func (m *SwitchModel) HasMACTable() bool {
	return m.HasBackend(BackendSNMP)
}

// models is the canonical, package-private, ordered registry, ported
// entry-for-entry and in the same order as Python's _MODELS table
// (registry.py lines 89-297: m4300-24x, m4300-16x, gsm7252ps, gsm7228ps,
// gs110emx, gs305ep, m7300, xs748t, gs728tpp, gs105pe). Never mutate this
// slice or its elements after init(); Models() and GetModel() both depend
// on it staying fixed.
var models = []SwitchModel{
	{
		// VERIFIED live @10.1.5.13 (FASTPATH 12.0.13.8): the Q-BRIDGE static
		// PortLists are read-only mirrors here; membership writes must go
		// through the vendor switchport table. See SwitchModel.SnmpVlanWrite.
		Key:               "m4300-24x",
		DisplayName:       "M4300-24X (XSM4324CS)",
		Class:             ClassFullyManaged,
		PortCount:         28, // nominal: the switch reports 24 ports, but Python has 28 too
		PoEPortCount:      0,
		Backends:          []Backend{BackendSNMP, BackendHTTP, BackendSSH, BackendTelnet},
		SNMPVendorBase:    vendorBaseFullyManaged,
		Verified:          true,
		SNMPCanCreateVLAN: true,
		SNMPReportsMgmtIP: true,
		SnmpVlanWrite:     SNMPVlanWriteFastpathSwitchport,
	},
	{
		// VERIFIED live @10.1.5.20 (FASTPATH 12.0.19.15) on 2026-07-30 --
		// previously only INFERRED from the -24X. A deterministic A/B/A on
		// port 1/0/1 (byte-identical writes to a throwaway VLAN, flipping
		// only that port's mode) settled it: general->noError,
		// access->commitFailed, general->noError, trunk->noError,
		// access->commitFailed, general->noError -- i.e.
		// dot1qVlanStaticEgressPorts is writable only while NO interface on
		// the switch is in access mode (switch-wide, not per-VLAN). Since an
		// UNTAGGED membership write is expressed AS access mode, the qbridge
		// dialect would disable itself on first use, so this SKU belongs on
		// the switchport dialect too. The same rule explains why the -24X
		// (21 of 24 ports access-mode) rejects the write in every port mode.
		Key:               "m4300-16x",
		DisplayName:       "M4300-16X (XSM4316)",
		Class:             ClassFullyManaged,
		PortCount:         16,
		PoEPortCount:      16,
		Backends:          []Backend{BackendSNMP, BackendHTTP, BackendSSH, BackendTelnet},
		SNMPVendorBase:    vendorBaseFullyManaged,
		Verified:          true,
		SNMPCanCreateVLAN: true,
		// Watts: 14 against 14200 mW on the ports (10.1.5.20, firmware
		// 12.0.19.15, 2026-12-30), and 199 available. Groups 2 to 8 have only a
		// threshold and a firmware text.
		SNMPPoEBudget: &SNMPPoEBudget{UnitMw: 1000, ThresholdOnlyGroups: true},
		SnmpVlanWrite: SNMPVlanWriteFastpathSwitchport,
	},
	{
		Key:               "gsm7252ps",
		DisplayName:       "GSM7252PS",
		Class:             ClassFullyManaged,
		PortCount:         52,
		PoEPortCount:      48,
		Backends:          []Backend{BackendSNMP, BackendHTTP, BackendSSH, BackendTelnet},
		SNMPVendorBase:    vendorBaseFullyManaged,
		Verified:          true,
		SNMPCanCreateVLAN: true,
		SNMPEventLog:      true, // capture of 12 Dec 2026: the full 256-entry table
		// Milliwatts, on two switches with firmware 10.0.0.53 (2026-12-30):
		// 152300 against 150900 on the ports (10.1.5.22), and 37300 against
		// 38000 (10.1.5.23).
		SNMPPoEBudget: &SNMPPoEBudget{UnitMw: 1},
		SnmpVlanWrite: SNMPVlanWriteQBridge,
	},
	{
		// VERIFIED 2026-07-30 against real hardware: the S3300-52X-PoE+
		// (sw-netgear-s3300-1, sysObjectID 4526.100.10.19). The live
		// capture confirmed the smart-managed-pro (4526.11) vendor family
		// is correct here -- unlike gs728tpp (which had zero 4526 OIDs),
		// this switch's fan/temp/PoE vendor data really does live under
		// 4526.11.43, and all 9 read ops cross-verified SNMP<->mock. Its
		// sysDescr "S3300-52X-PoE+" is deliberately unmatchable text (same
		// shape as the unregistered S3300-28X), so it is auto-detected via
		// the sysObjectID map instead. Registered key is gsm7228ps;
		// "s3300" is an alias (see modelAliases). Note 4526.100.10.19 is
		// the product-ID OID, distinct from the 4526.11 vendor DATA
		// subtree.
		//
		// TELNET, NOT SSH: the S3300-52X's FASTPATH CLI is reachable over
		// telnet on the NON-STANDARD port 60000 (not 23) -- live-verified
		// 2026-07-30 on 10.1.5.11 (login admin+password, prompt
		// "(manage-sw-netgear-s3300-1) >"). SSH is genuinely ABSENT: the
		// switch runs no ssh listener on any port (its own SNMP
		// tcpConnTable shows only 80/443/60000). Mirrors Python
		// registry.py's gsm7228ps _model(...) call exactly -- do not
		// re-add BackendSSH here without a NEW live capture proving it.
		//
		// VERIFIED live 2026-07-30: this Smart firmware auto-untags a port
		// when its egress bit is set, and that side effect beats an
		// untagged varbind carried in the SAME PDU -- so the two columns
		// must be written in separate PDUs, egress first, or every TAGGED
		// request silently lands as UNTAGGED. See
		// SwitchModel.SnmpVlanSplitMembershipWrites.
		Key:               "gsm7228ps",
		DisplayName:       "GSM7228PS (S3300)",
		Class:             ClassSmartManagedPro,
		PortCount:         52,
		PoEPortCount:      48,
		Backends:          []Backend{BackendSNMP, BackendHTTP, BackendTelnet},
		SNMPVendorBase:    vendorBaseSmartManagedPro,
		Verified:          true,
		SNMPCanCreateVLAN: true,
		SNMPEventLog:      true, // capture of 12 Dec 2026: the full 256-entry table
		// Milliwatts: 130600 against 128400 on the ports (10.1.5.11, firmware
		// 6.6.4.26, 2026-12-30). It reports 0 available, while its command line
		// and web page say 390 W.
		SNMPPoEBudget:                 &SNMPPoEBudget{UnitMw: 1, ZeroNominalIsUnknown: true},
		SnmpVlanWrite:                 SNMPVlanWriteQBridge,
		SnmpVlanSplitMembershipWrites: true,
	},
	{
		Key:               "gs110emx",
		DisplayName:       "GS110EMX",
		Class:             ClassPlus,
		PortCount:         10,
		PoEPortCount:      0,
		Backends:          []Backend{BackendNSDP, BackendHTTP},
		SNMPVendorBase:    "",
		Verified:          true,
		SNMPCanCreateVLAN: true,                 // irrelevant: this model has no SNMP backend
		SnmpVlanWrite:     SNMPVlanWriteQBridge, // irrelevant: this model has no SNMP backend
	},
	{
		Key:               "gs305ep",
		DisplayName:       "GS305EP",
		Class:             ClassPlus,
		PortCount:         5,
		PoEPortCount:      4,
		Backends:          []Backend{BackendNSDP, BackendHTTP},
		SNMPVendorBase:    "",
		Verified:          true,
		SNMPCanCreateVLAN: true,                 // irrelevant: this model has no SNMP backend
		SnmpVlanWrite:     SNMPVlanWriteQBridge, // irrelevant: this model has no SNMP backend
	},
	{
		// UNVERIFIED-pending-capture: no device capture exists (registered
		// from spec sheets/product briefs only). M7300-24XF (24x SFP+, 0
		// PoE) is the assumed/documented variant; which exact SKU is
		// actually deployed is unverified. Same FASTPATH fully-managed
		// lineage as M4300, so the fully-managed vendor subtree is the
		// best spec-guess, itself unverified. SnmpVlanWrite stays the
		// "qbridge" default (Python's registry.py never overrides it for
		// this model either) since there is no capture to justify claiming
		// the switchport dialect here.
		Key:               "m7300",
		DisplayName:       "M7300-24XF",
		Class:             ClassFullyManaged,
		PortCount:         24,
		PoEPortCount:      0,
		Backends:          []Backend{BackendSNMP},
		SNMPVendorBase:    vendorBaseFullyManaged,
		Verified:          false,
		SNMPCanCreateVLAN: true,
		SnmpVlanWrite:     SNMPVlanWriteQBridge,
	},
	{
		// UNVERIFIED-pending-capture: 48x 10G copper (+ SFP+ combo),
		// non-PoE per the documented base spec. HTTP is plausible for a
		// Smart Managed Pro switch but is deliberately OMITTED (not just
		// unverified) to avoid implying a web-UI integration that does
		// not exist in this codebase.
		Key:               "xs748t",
		DisplayName:       "XS748T",
		Class:             ClassSmartManagedPro,
		PortCount:         48,
		PoEPortCount:      0,
		Backends:          []Backend{BackendSNMP},
		SNMPVendorBase:    vendorBaseSmartManagedPro,
		Verified:          false,
		SNMPCanCreateVLAN: true,
		SnmpVlanWrite:     SNMPVlanWriteQBridge,
	},
	{
		// GS728TPP: 24x Gigabit PoE+ + 4x SFP combo = 28 total ports, 24
		// PoE+. SNMP vendor OID family resolved by a real live capture:
		// this model implements zero Netgear vendor OIDs -- it serves
		// everything (per-port PoE, mgmt-IP, sensor inventory) via
		// standard MIBs, hence SNMPVendorBase "". HTTP backend
		// live-verified against a real unit. verified=true: SNMP<->HTTP
		// parity cross-verified for ports/vlans/pvids/macs/lldp/poe/
		// mgmt-IP.
		Key:            "gs728tpp",
		DisplayName:    "GS728TPP",
		Class:          ClassSmartManagedPro,
		PortCount:      28,
		PoEPortCount:   24,
		Backends:       []Backend{BackendSNMP, BackendHTTP},
		SNMPVendorBase: "",
		Verified:       true,
		// Its SNMP agent cannot CREATE a VLAN -- measured, with the device's
		// own inconsistentValue for every documented RowStatus mechanism;
		// see SNMPCanCreateVLAN's doc comment. Everything else in the VLAN
		// surface (membership, PVID, destroy) works over SNMP, and creation
		// works over HTTP.
		SNMPCanCreateVLAN: false,
		// Watts, INFERRED: it has no power per port over SNMP to compare with.
		// It read 384 available and 10 in use while ports 1, 2 and 21 delivered
		// (10.2.5.10, firmware 6.0.1.30, 2026-12-30). In milliwatts that would be
		// 0.01 W for three devices. To confirm it, compare with the sum of the
		// ports' power on its web page.
		SNMPPoEBudget: &SNMPPoEBudget{UnitMw: 1000, UnitInferred: true},
		SnmpVlanWrite: SNMPVlanWriteQBridge,
	},
	{
		// GS105PE: a real, distinct SKU from gs305ep -- a 5-port Gigabit
		// "Smart Plus" switch. No SNMP (Plus switches never expose SNMP).
		// Live-verified against real units: NSDP reports MODEL="GS105PE",
		// port_count=5. PoE port count 0 is confirmed (not merely
		// unverified): the web UI's PoE-status page 404s on the real
		// unit -- the product's PoE-passthrough capability is not a PSE
		// claim.
		Key:               "gs105pe",
		DisplayName:       "GS105PE",
		Class:             ClassPlus,
		PortCount:         5,
		PoEPortCount:      0,
		Backends:          []Backend{BackendNSDP, BackendHTTP},
		SNMPVendorBase:    "",
		Verified:          true,
		SNMPCanCreateVLAN: true,                 // irrelevant: this model has no SNMP backend
		SnmpVlanWrite:     SNMPVlanWriteQBridge, // irrelevant: this model has no SNMP backend
	},
}

// modelAliases maps an alternate model-name key to the canonical registry
// key it resolves to, ported verbatim from Python's MODEL_ALIASES.
// "s3300" <-> "gsm7228ps": the model registered under the canonical key
// "gsm7228ps" is really the S3300-52X-PoE+ (its real firmware sysDescr and
// marketing name are "S3300-52X"; GSM7228PS is the ProSAFE part-number
// family), so both names must resolve to it. Aliases are deliberately not
// entries in models/modelIndex's canonical listing (what Models() and
// range-over-registry callers iterate) -- they are resolved only by
// GetModel, exactly mirroring Python's get_model().
var modelAliases = map[string]string{
	"s3300": "gsm7228ps",
}

// modelIndex maps canonical registry key -> pointer into models, built
// once in init(). Since models is never resized or reallocated after
// init(), these pointers stay valid and stable for the process lifetime.
var modelIndex map[string]*SwitchModel

func init() {
	modelIndex = make(map[string]*SwitchModel, len(models))
	for i := range models {
		modelIndex[models[i].Key] = &models[i]
	}
}

// Models returns every registered model, always in the same order. The result
// is a copy that the caller may change. Aliases are not listed.
func Models() []*SwitchModel {
	out := make([]*SwitchModel, len(models))
	for i, m := range models {
		cp := m
		cp.Backends = append([]Backend(nil), m.Backends...)
		if m.SNMPPoEBudget != nil {
			cp.SNMPPoEBudget = Ptr(*m.SNMPPoEBudget)
		}
		out[i] = &cp
	}
	return out
}

// GetModel returns the model with the given registry key, or the alias "s3300"
// for "gsm7228ps". The match is exact, including case. An unknown key returns
// an error wrapping [ErrUnknownModel].
//
// The result points at the shared registry entry. Do not modify it; use
// [Models] for a copy.
func GetModel(key string) (*SwitchModel, error) {
	canonical := key
	if alias, ok := modelAliases[key]; ok {
		canonical = alias
	}
	m, ok := modelIndex[canonical]
	if !ok {
		return nil, fmt.Errorf("%s: %w", key, ErrUnknownModel)
	}
	return m, nil
}
