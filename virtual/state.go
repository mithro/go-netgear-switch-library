// state.go holds the in-memory virtual-switch device state (State) used by
// this package's mock SNMP/NSDP/HTTP/CLI faces, ported field-for-field from
// src/netgear_switch/virtual/state.py (the normative source; that repo is
// read-only from here). Any discrepancy between this file and the Python
// source is a bug here. See package virtual's doc comment (doc.go) for the
// package overview.
//
// State holds everything a simulated switch "knows" about itself -- port
// link/admin/speed, counters, VLANs, PoE, sensors, the MAC/FDB table, LLDP
// neighbours and the management IP -- as small mutable *Sim structs.
// OIDMap (state_oidmap.go) projects that state onto the flat numeric
// OID -> (type, value) view SnmpFace serves.

package virtual

import (
	"crypto"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"maps"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/mithro/go-netgear-switch-library/internal/lldp"
	"github.com/mithro/go-netgear-switch-library/model"
	"github.com/mithro/go-netgear-switch-library/nsdp"
	"github.com/mithro/go-netgear-switch-library/snmp"
)

// PortSim is one interface: a port, or a non-physical one such as a link
// aggregation group. A nil counter is one the switch does not report: the row
// is absent over SNMP, and the count is 0 over NSDP and on web pages.
type PortSim struct {
	// Name is the interface name (ifName).
	Name string
	// Admin reports whether the port is enabled.
	Admin bool
	// Link reports whether the port has link.
	Link bool
	// Speed is the port speed in Mbps. Changing Link does not change it, and a
	// port without link can have one, as the unused ports of the gs728tpp seed
	// do.
	Speed int
	// IfType is the IF-MIB interface type: 6 for a physical port, 161 for a
	// link aggregation group, 1 for the CPU interface, 135 for a VLAN
	// interface. Library reads over SNMP skip every type but 6.
	IfType int
	// RxOctets is the number of bytes received.
	RxOctets *uint64
	// TxOctets is the number of bytes sent.
	TxOctets *uint64
	// RxUcast is the number of unicast packets received.
	RxUcast *uint64
	// TxUcast is the number of unicast packets sent.
	TxUcast *uint64
	// RxErrors is the number of packets received with any error. The Plus switches do
	// not show it.
	RxErrors *uint64
	// TxErrors is the number of transmit errors.
	TxErrors *uint64
	// RxMcast, RxBcast, TxMcast and TxBcast are the multicast and broadcast packets.
	// With the unicast ones they make up all packets that the web page counts.
	RxMcast, RxBcast, TxMcast, TxBcast *uint64
	// RxDiscards and TxDiscards are the packets that the switch dropped.
	RxDiscards, TxDiscards *uint64
	// RxFCSErrors is the number of packets received with a wrong checksum.
	RxFCSErrors *uint64
	// RxAlignmentErrors, RxTooShort, RxFragments and RxJabbers are the other kinds of
	// receive errors on the command line.
	RxAlignmentErrors, RxTooShort, RxFragments, RxJabbers *uint64
	// SingleCollisions and MultipleCollisions are the packets sent after one and after
	// several collisions. The web pages show their sum, which is assumed.
	SingleCollisions, MultipleCollisions *uint64
	// LinkDownEvents is how often the link went down. The fake does not count.
	LinkDownEvents *uint64
	// Description is the port description (ifAlias). nil means the switch has
	// no such row.
	Description *string
	// FlowControl reports whether 802.3x flow control is on, as shown by the
	// command line, the GoAhead web UI and NSDP. It was off on all 28 ports of
	// a GS728TPP (2026-08-03) and in the captured `show port all` output of the
	// managed models, and is on by default on the GS110EMX (10.1.5.25 and
	// 10.1.5.26).
	FlowControl bool
	// ServesEtherlike reports whether the agent has the EtherLike-MIB duplex
	// and pause columns for this port. When false, a read over SNMP returns nil
	// for duplex and flow control. Measured 2026-08-03: a GS728TPP has them for
	// all 28 ports and a GSM7252PS does not.
	ServesEtherlike bool
	// InLAG says that the port is a member of a link aggregation group: "PC Mbr" on the
	// command line, "Trunk Member" on the web pages. The Plus switches and the GS728TPP
	// do not show it here.
	InLAG bool
	// PhysicalMode is the configured speed and duplex, in the words of the
	// command line's "Physical Mode" column. "" shows as "Auto". Speed is the
	// negotiated speed.
	PhysicalMode string
	// KeptType is the last number of the dot3MauType that a negotiating port shows over
	// SNMP as the one for when auto-negotiation is off. 0 is 30, 1000BASE-T, and
	// [NoPortType] none.
	KeptType int
	// AutonegAdmin is the configured autonegotiation in the GoAhead web UI: "1"
	// for negotiating, "2" for forced. "" shows as "1", which is what a
	// GS728TPP (10.2.5.10, firmware 6.0.1.30) returned for every port on
	// 2026-08-03.
	AutonegAdmin string
	// SpeedAdmin is the configured speed in Mbps in the GoAhead web UI. It
	// matters only when AutonegAdmin is "2". "" shows as "1000".
	SpeedAdmin string
	// DuplexAdminMode is the configured duplex in the GoAhead web UI: "2" for
	// half, "3" for full. "" shows as "3".
	DuplexAdminMode string
}

// physicalMode returns sim.PhysicalMode, defaulting to "Auto" when unset
// (the Go zero value), mirroring PortSim.physical_mode's Python dataclass
// default.
func (sim *PortSim) physicalMode() string {
	if sim.PhysicalMode == "" {
		return "Auto"
	}
	return sim.PhysicalMode
}

// setPhysicalMode sets PhysicalMode, but leaves "" for Auto alone.
func (sim *PortSim) setPhysicalMode(mode string) {
	if mode != sim.physicalMode() {
		sim.PhysicalMode = mode
	}
}

// speedSetting splits physicalMode, such as "100 Full" or "10G Full", into the speed
// with its unit and the duplex: "100M" and "Full". Both are "Auto" for a port that
// negotiates.
func (sim *PortSim) speedSetting() (speed, duplex string) {
	speed, duplex, forced := strings.Cut(sim.physicalMode(), " ")
	if !forced {
		return speed, speed
	}
	if !strings.HasSuffix(speed, "G") {
		speed += "M"
	}
	return speed, duplex
}

// autonegAdmin/speedAdmin/duplexAdminMode return the GoAhead raw wire
// fields, defaulting to the live GS728TPP's own per-port defaults
// ("1"/"1000"/"3") when unset -- mirroring PortSim's Python dataclass
// defaults (autoneg_admin/speed_admin/duplex_admin_mode).
func (sim *PortSim) autonegAdmin() string {
	if sim.AutonegAdmin == "" {
		return "1"
	}
	return sim.AutonegAdmin
}

func (sim *PortSim) speedAdmin() string {
	if sim.SpeedAdmin == "" {
		return "1000"
	}
	return sim.SpeedAdmin
}

func (sim *PortSim) duplexAdminMode() string {
	if sim.DuplexAdminMode == "" {
		return "3"
	}
	return sim.DuplexAdminMode
}

// setAdmin switches the port on or off, whichever protocol asked. A port that
// is off cannot stay linked.
func (sim *PortSim) setAdmin(on bool) {
	sim.Admin = on
	if !on {
		sim.Link = false
	}
}

// NewPortSim returns a physical port, with IfType 6 and no counters. speed is
// in Mbps. For any other kind of interface set IfType afterwards.
func NewPortSim(name string, admin, link bool, speed int) *PortSim {
	return &PortSim{Name: name, Admin: admin, Link: link, Speed: speed, IfType: 6}
}

// VlanSim is one VLAN. The port sets map a port number to true; a missing or
// false entry means the port is not in the set. Member and Untagged must not be
// nil in a State that will be written to, because a write to a nil map panics.
type VlanSim struct {
	// Name is the VLAN name.
	Name string
	// Member is the set of ports that carry the VLAN, tagged or not.
	Member map[int]bool
	// Untagged is the set of ports that send the VLAN untagged.
	Untagged map[int]bool
	// ConfiguredOnly is the set of ports configured into the VLAN but not
	// carrying it now, which `show vlan` prints as "Current: Exclude /
	// Configured: Include". Normally empty. On a GSM7252PS (10.1.5.22) these are
	// 1/0/50 and 1/0/51, which are in a LAG. SNMP's static table and the web
	// page's configured grid include them; the command line's current list and
	// the VLAN status page do not.
	ConfiguredOnly map[int]bool
	// NoStaticRow reports that the VLAN is missing from SNMP's static VLAN
	// table and appears only in the current one. Measured for VLAN 1 of a
	// GS728TPP (10.2.5.10, firmware 6.0.1.30, 2026-08-02). The GSM7252PS, both
	// M4300s and the S3300-52X have a static row for VLAN 1.
	NoStaticRow bool
}

// Configured returns a new set of every port configured into the VLAN: Member
// plus ConfiguredOnly.
func (v *VlanSim) Configured() map[int]bool {
	out := make(map[int]bool, len(v.Member)+len(v.ConfiguredOnly))
	for _, set := range []map[int]bool{v.Member, v.ConfiguredOnly} {
		for p, in := range set {
			if in {
				out[p] = true
			}
		}
	}
	return out
}

// PoeSim is the PoE state of one port.
type PoeSim struct {
	// Admin reports whether PoE is enabled on the port.
	Admin bool
	// Detect is the RFC 3621 detection status: 1 disabled, 2 searching, 3
	// delivering power, 4 fault, 6 other fault.
	Detect int
	// PowerMw is the power that the device draws while the port delivers it, in
	// milliwatts. Otherwise the switch reports 0.
	PowerMw int
	// CliStatusLagReads is how many more times `show poe port info all` will
	// report the port as "Disabled" after PoE was turned on. ApplyPoeAdmin sets
	// it to 1 when it turns PoE on, and each such command takes one off. SNMP
	// and the web UI ignore it.
	//
	// It copies an M4300-16X (10.1.5.20, firmware 12.0.19.15, 2026-07-30),
	// where the table still said "Disabled" just after PoE was enabled and
	// "Searching" moments later.
	CliStatusLagReads int
}

// SensorSim is one sensor reading.
type SensorSim struct {
	// Kind is "fan", "power" or "temperature". Any other value panics when the
	// State is served over SNMP by a model with vendor OIDs.
	Kind string
	// Instance is the OID suffix of the row over SNMP, or the sensor's name on
	// the web page.
	Instance string
	// Raw is the text of the value: a decimal number, "Not Supported" for an
	// empty slot, or in State.HTTPSensors what the web page shows.
	Raw string
}

// EntitySim is one row of the ENTITY-MIB physical table. It is an inventory
// entry with no reading. Among the seeds only gs728tpp has them, for its fans
// and power supplies.
type EntitySim struct {
	// Index is entPhysicalIndex.
	Index int
	// PhysClass is entPhysicalClass: 6 for a power supply, 7 for a fan.
	PhysClass int
	// Name is entPhysicalName.
	Name string
	// Descr is entPhysicalDescr.
	Descr string
}

// MacSim is one learned address in the MAC table.
type MacSim struct {
	// Vlan is the VLAN the address was learned in.
	Vlan int
	// MacBytes is the address.
	MacBytes [6]byte
	// BridgePort is the bridge port number the address was learned on.
	// State.BridgePorts maps it to an interface.
	BridgePort int
}

// LldpSim is one LLDP neighbour.
type LldpSim struct {
	// TimeMark is lldpRemTimeMark, the first part of the SNMP row index.
	TimeMark int
	// LocalPort is the port the neighbour is on.
	LocalPort int
	// RemIdx is lldpRemIndex, the last part of the SNMP row index.
	RemIdx int
	// Chassis is the neighbour's chassis ID. It may hold raw bytes.
	Chassis string
	// PortID is the neighbour's port ID. It may hold raw bytes.
	PortID string
	// PortDesc is the neighbour's port description. The FASTPATH web UI does
	// not show it.
	PortDesc string
	// SysName is the neighbour's system name.
	SysName string
	// ChassisSubtype is the LLDP number of the kind of Chassis. 0 stands for 4, a MAC
	// address, if it holds 6 bytes that are not text, and else for 7, local.
	ChassisSubtype int
	// PortIDSubtype is the same for PortID, where 0 stands for 3, a MAC address, or 5,
	// an interface name. No capture tells the subtype of any but a MAC address.
	PortIDSubtype int
	// SysDesc is the neighbour's description of itself. "" is not announced.
	SysDesc string
	// Capabilities and CapabilitiesEnabled have one digit for each capability, as on
	// the web page of the GS728TPP, such as "0011100100000000". "" is not announced.
	Capabilities, CapabilitiesEnabled string
	// MgmtAddress is the neighbour's IPv4 management address, or "".
	MgmtAddress string
	// OUIs are the codes of the vendors' additions that the neighbour announced, each
	// with a subtype. Only an M4300-16X shows them.
	OUIs [][2]int
}

func (n *LldpSim) chassisKind() (int, string) {
	subtype := n.ChassisSubtype
	switch {
	case subtype != 0:
	case isMACShapedLLDPID(n.Chassis):
		subtype = 4
	default:
		subtype = 7
	}
	return subtype, lldp.ChassisKind(int64(subtype))
}

func (n *LldpSim) portIDKind() (int, string) {
	subtype := n.PortIDSubtype
	switch {
	case subtype != 0:
	case isMACShapedLLDPID(n.PortID):
		subtype = 3
	default:
		subtype = 5
	}
	return subtype, lldp.PortKind(int64(subtype))
}

// chassisText and portIDText are the IDs as the FASTPATH models show them. That a text
// goes out as it is, also with a line break, is assumed.
func (n *LldpSim) chassisText() string {
	_, kind := n.chassisKind()
	return lldpIDText(kind, n.Chassis)
}

func (n *LldpSim) portIDText() string {
	_, kind := n.portIDKind()
	return lldpIDText(kind, n.PortID)
}

func lldpIDText(kind, id string) string {
	if lldp.IsText(kind) {
		return id
	}
	return lldp.ID(kind, []byte(id))
}

// lldpBits packs digits such as "00111001" into octets.
func lldpBits(digits string) string {
	octets := make([]byte, (len(digits)+7)/8)
	for i := range digits {
		if digits[i] == '1' {
			octets[i/8] |= 0x80 >> (i % 8)
		}
	}
	return string(octets)
}

// MgmtSim is the switch's management address. The base MAC is State.NsdpMac.
type MgmtSim struct {
	// Address is the IPv4 address in dotted form.
	Address string
	// Netmask is the netmask in dotted form.
	Netmask string
	// Gateway is the default gateway in dotted form.
	Gateway string
	// Mode is "static" or "dhcp".
	Mode string
}

// MgmtIPv6Sim is the IPv6 side of the management interface. The command line of the
// gsm7252ps and the web UI of the gs728tpp change it.
type MgmtIPv6Sim struct {
	// Enabled is whether IPv6 is on.
	Enabled bool
	// Interface is the management interface as the switch writes it. An M4300 without
	// one says only that. The other models with a command line do not show it.
	Interface string
	// Addresses are the addresses, as the switch writes them.
	Addresses []IPv6AddressSim
	// Gateway is the default router that was configured, or "".
	Gateway string
	// Gateways are the default routers that the switch learnt, as it writes them.
	Gateways []string
	// DHCP is whether DHCPv6 is on. The GS728TPP does not show it.
	DHCP bool
	// Autoconfig is whether autoconfiguration is on. The M4300s do not show it.
	Autoconfig bool
}

// IPv6AddressSim is one IPv6 address.
type IPv6AddressSim struct {
	// Address is the address without the prefix length.
	Address string
	// PrefixLen is the prefix length.
	PrefixLen int
	// Origin is the word in brackets on an M4300, such as "DHCP", and the number on the
	// GS728TPP. The other models do not show it.
	Origin string
	// Configured is true for an address that was configured on the fake. Only that can be
	// removed. No switch shows it.
	Configured bool
}

// UserSim is one login account. It is shown by the user pages and by `show
// users`; it does not decide who may log in to the fake.
//
// The two access modes are separate because the switches word the same account
// differently: admin is "Super User" on the web page, and "Read/Write"
// (10.1.5.22) or "Privilege-15" (10.1.5.13) on the command line.
type UserSim struct {
	// Name is the login name.
	Name string
	// HTTPAccessMode is the access level in the words of the web page.
	HTTPAccessMode string
	// CLIAccessMode is the access level in the words of `show users`.
	CLIAccessMode string
	// SNMPv3Access is the SNMPv3 access column of `show users`. "" shows as a
	// blank cell and means it was not measured.
	SNMPv3Access string
	// SNMPv3Auth is the SNMPv3 authentication column; "" as for SNMPv3Access.
	SNMPv3Auth string
	// SNMPv3Encryption is the SNMPv3 encryption column; "" as for SNMPv3Access.
	SNMPv3Encryption string
}

// SyslogCollectorSim is one remote syslog collector.
type SyslogCollectorSim struct {
	// Host is the collector's address.
	Host string
	// Port is the collector's port.
	Port int
	// Severity is the lowest severity sent, as a syslog number; 6 is "info".
	Severity int
	// Status is the row status; 1 is active.
	Status int
	// Index is the row's index in the switch's table. Indexes can have gaps: an
	// M4300-24X (10.1.5.13) held 1 and 3 with nothing at 2 on 2026-08-05.
	Index int
}

// SyslogSim is the remote logging state.
type SyslogSim struct {
	// AdminMode is 1 when remote logging is enabled and 2 when it is disabled.
	AdminMode int
	// LocalPort is the port the switch sends from.
	LocalPort int
	// Collectors is the list of collectors.
	Collectors []SyslogCollectorSim
}

// ServiceSim is one management service, such as the web UI or Telnet, as the
// switch reports it. It does not open or close the fake's own listeners, but turning
// telnet off ends the telnet sessions, and with https off the HTTPS port hangs up on
// whoever connects.
type ServiceSim struct {
	// Enabled reports whether the service is on.
	Enabled bool
	// Port is the port shown on the web page, or nil when the page shows none.
	// The M4300 SSH page shows it and the GSM7252PS SSH page does not (measured
	// 2026-08-03).
	Port *int
	// CLIPort is the port shown on the command line, or nil when it shows none.
	CLIPort *int
	// NewSessions is what the command line shows for telnet after "Allow New Telnet
	// Sessions". "" leaves the line out: it is in NETGEAR's manuals, but not in the
	// lines kept of the two captures.
	NewSessions string
	// MaxSessions is the number of sessions allowed, as the command line shows it, or
	// nil to leave the line out. For SSH the line was captured on a GSM7252PS and an
	// M4300-24X; for the others it is from the manual of the M4300.
	MaxSessions *int
	// Present is what the command line shows for HTTPS after "Certificate Present", or
	// for SSH after "Keys Present". "" leaves the line out: both are from the manual
	// of the M4300. Saved web pages show "Both" for the keys. For HTTPS nobody has recorded
	// a word: the fake itself sets "Yes" or "No", and with "No" the HTTPS server has no
	// certificate, so that no connection to it works.
	Present string
	// Generating is the type of SSH host key being made, "RSA" or "DSA", shown after "Key
	// Generation In Progress" as long as GeneratingShows is above 0. Then it goes into
	// Present. "" is shown as "None", and only if Present is not "". For HTTPS it is "Yes"
	// while a certificate is being made, shown after "Certificate Generation in Progress",
	// and "" is shown as "No".
	Generating string
	// GeneratingShows is how many more times "show ip ssh", or "show ip http", shows Generating.
	GeneratingShows int
}

// ScpCopy is one SCP copy command.
type ScpCopy struct {
	// Source is the scp:// URL.
	Source string
	// Dest is the destination named in the command.
	Dest string
}

// ScpCertDeploySim records the commands of a certificate upload over SCP, for a
// test to check.
type ScpCertDeploySim struct {
	// Commands is the commands received, in order.
	Commands []string
	// Copies is the copy commands received, in order.
	Copies []ScpCopy
	// HTTPSDisabled reports that HTTPS was turned off.
	HTTPSDisabled bool
	// HTTPSEnabled reports that HTTPS was turned on.
	HTTPSEnabled bool
	// Saved reports that a `write memory` was received. State.Unsaved says
	// whether something has changed since.
	Saved bool
}

// VlanMembershipPageSim is the layout of a managed model's VLAN membership
// page, which differs between firmware generations. The values in the seeds are
// measured.
type VlanMembershipPageSim struct {
	// Slots is the number of entries in the page's port lists: the physical
	// ports and then the link aggregation groups.
	Slots int
	// LagSlot is the 1-based entry of the first link aggregation group.
	LagSlot int
	// Grid is how the page draws its port grid: "gif" with 0-based entries
	// (gsm7252ps), or "png" with 1-based entries (gsm7228ps and the M4300s).
	Grid string
	// TrailingComma reports whether the port lists end with a comma.
	TrailingComma bool
	// CSRF reports whether the page carries a token that a form must send back.
	CSRF bool
	// Escape reports whether the page HTML-escapes the slashes in port names.
	Escape bool
}

// State is everything one fake switch knows about itself. Every face reads and
// writes it. Get one from BuildState or NewState, not from a literal: a State
// without its lock panics when served.
//
// The methods, LockState apart, take no lock. While a switch is running, hold
// LockState around any use of the fields or the other methods.
type State struct {
	received received

	// ModelKey is the registered model key. SNMP serving panics if it is
	// unknown.
	ModelKey string
	// Ports holds the interfaces by number (ifIndex), physical ports from 1.
	Ports map[int]*PortSim
	// Vlans holds the VLANs by ID.
	Vlans map[int]*VlanSim
	// Pvids maps a port to its PVID.
	Pvids map[int]int
	// Poe holds the PoE ports by port number. Empty on a model without PoE.
	Poe map[int]*PoeSim
	// PoeConfig holds how each PoE port is configured, by port number.
	PoeConfig map[int]PoeConfigSim
	// PoeBudget is the PoE power available and in use, or nil where no capture
	// has it or the model has no PoE.
	PoeBudget *PoeBudgetSim
	// Sensors is the sensors reported over SNMP.
	Sensors []SensorSim
	// HTTPSensors is the sensors on the web page, for a model where they differ
	// from Sensors. nil means they are the same.
	HTTPSensors []SensorSim
	// EntityComponents is the ENTITY-MIB inventory.
	EntityComponents []EntitySim
	// Macs is the MAC table.
	Macs []MacSim
	// BridgePorts maps a bridge port number to an interface number over SNMP. A
	// number not in the map stands for itself.
	BridgePorts map[int]int
	// Lldp is the LLDP neighbours.
	Lldp []LldpSim
	// Mgmt is the management address.
	Mgmt MgmtSim
	// MgmtIPv6 is its IPv6 side.
	MgmtIPv6 MgmtIPv6Sim

	// Users is the login accounts. The seeds of the four models with a command line
	// have them.
	Users []UserSim
	// Services holds the management services under the keys "http", "https",
	// "ssh" and "telnet". The seeds of the four models with a command line have them; the
	// web page of a service that is not here answers 404.
	Services map[string]ServiceSim

	// Syslog is the remote logging state. It is served over SNMP only by models
	// with vendor OIDs, which leaves out gs728tpp.
	Syslog SyslogSim

	// SNMPCommunities are the communities that the switch answers to, on every model
	// with SNMP, and whether the table is served or not. If nil, SnmpFace makes one of
	// the community that it was given, read-write and for every address.
	SNMPCommunities []SNMPCommunitySim
	// HideCommunityNames makes the table show "********" for every name. No capture has
	// it; other switches hide secrets so.
	HideCommunityNames bool
	// ShownCommunities are the positions whose names HideCommunityNames leaves as they are.
	ShownCommunities []int
	// LAGs are the members of each LAG by its ifIndex. Only NETGEAR's LAG tables over SNMP
	// show them, beside the ports with IfType 161 as LAGs without members; the command
	// line and the web pages of the fake do not.
	LAGs map[int][]int
	// HideLAGMembers makes the agent show its LAGs but no member of any.
	HideLAGMembers bool
	// PortTableDelay is how long after its answer the agent carries out a change to
	// NETGEAR's port table.
	PortTableDelay time.Duration
	// NoPortTable makes the agent have neither NETGEAR's port table nor its LAG tables.
	NoPortTable bool
	// NoPoETable makes the agent show no more of NETGEAR's PoE table than the power that
	// each port delivers.
	NoPoETable bool
	// OldPoETable makes the agent show NETGEAR's PoE table as a MIB of 2007 has it, where
	// the columns of the lowest and highest limit are the power-up and the classification mode.
	OldPoETable bool
	// SNMPv3Users are the rows of the standard user table. The fake has the table but
	// does not speak SNMPv3.
	SNMPv3Users []SNMPv3UserSim

	// EventLog is the switch's event log and uptime. nil means neither is
	// served over SNMP. Only the gsm7252ps and gsm7228ps seeds have one.
	EventLog *EventLogSim
	// SaveConfig is what the switch does when asked to save its
	// configuration. See also Unsaved. Only the models with a command line
	// use it.
	SaveConfig SaveConfigSim

	// ModelName is the model name reported over NSDP. "" reports the model's
	// display name.
	ModelName string
	// Serial is the serial number.
	Serial string
	// Firmware is the firmware version.
	Firmware string
	// Hostname is the switch's name.
	Hostname string
	// NsdpPassword is the password NSDP writes need. The default is "password".
	NsdpPassword string
	// NsdpMac is the switch's MAC address, on every protocol and not only NSDP.
	NsdpMac [6]byte
	// NsdpAuthV2 selects the salted password scheme for NSDP writes, as
	// measured on a GS110EMX with firmware 1.0.2.8. When false, writes use the
	// older XOR scheme. See NsdpFace for what repeated failures do.
	NsdpAuthV2 bool

	// Dot1qVLANsOff is the "Advanced 802.1Q VLAN" setting of the GS110EMX's web
	// page. Only that page reads or sets it, and changing it erases every VLAN.
	Dot1qVLANsOff bool

	// HTTPMaxSessions is how many web sessions a GS110EMX holds before it
	// refuses a login. The default is 5, and 0 refuses every login. Only a
	// logout frees a session.
	//
	// One client was seen to log in five times and be refused the sixth (14 Oct
	// 2026, firmware 1.0.2.8). Other clients share the table and could not be
	// ruled out, so five is the most ever seen held, not a proven ceiling.
	HTTPMaxSessions int

	// SysDescr is sysDescr. "" serves "Netgear " and the model's display name.
	SysDescr string
	// SysObjectID is sysObjectID. "" serves a value made from the model's
	// vendor OID base.
	SysObjectID string
	// Dot1dBaseMacASCII makes SNMP return the base MAC as text with colons in
	// place of six bytes, as an M4300-24X does.
	Dot1dBaseMacASCII bool

	// VLANPortListWidth is the length in bytes of the VLAN port lists over
	// SNMP, or nil to work it out from the number of ports. Real switches use a
	// fixed width that also covers non-physical interfaces: 79 on a GSM7252PS,
	// 45 on a GSM7228PS, 131 on the M4300s and 126 on a GS728TPP.
	VLANPortListWidth *int

	// NsdpQosEngine is the QoS mode value reported over NSDP. In this field and
	// the other Nsdp settings below, nil means the switch does not answer that
	// tag, and an NSDP write does not change it.
	NsdpQosEngine *int
	// NsdpPortMirroringDest is the port mirrored traffic is sent to, 0 when
	// mirroring is off.
	NsdpPortMirroringDest *int
	// NsdpPortMirroringSources is the set of mirrored ports.
	NsdpPortMirroringSources map[int]bool
	// NsdpIgmpSnoopingEnabled reports whether IGMP snooping is on.
	NsdpIgmpSnoopingEnabled *bool
	// NsdpIgmpSnoopingVlan is the VLAN IGMP snooping works in.
	NsdpIgmpSnoopingVlan *int
	// NsdpBroadcastFiltering reports whether broadcast filtering is on.
	NsdpBroadcastFiltering *bool
	// NsdpLoopDetection reports whether loop detection is on.
	NsdpLoopDetection *bool

	// UploadedCert is the certificate last uploaded through the web UI, or nil.
	// On gsm7228ps it is the whole uploaded file and on gs728tpp the
	// certificate without its key.
	UploadedCert *string
	// ScpCertDeploy records a certificate upload over SCP, or is nil when no
	// such command has been received.
	ScpCertDeploy *ScpCertDeploySim
	// ScpFiles are the files on the SCP servers, by the URL in the copy command, such
	// as "scp://user@host/dir/name-server.pem". The HTTPS server presents a copied
	// one. If it is not here, the fake makes up a new certificate, since the copy
	// succeeds all the same. An SSH host key that is not here cannot be copied.
	ScpFiles map[string]string
	// webCertificate is what the HTTPS server presents after an upload, or nil.
	webCertificate *tls.Certificate

	// sshHostKey is what the SSH server presents after a key was copied to the switch, or nil.
	sshHostKey crypto.Signer

	// VlanMembershipPage is the layout of the FASTPATH VLAN membership page.
	// nil on a model without that page.
	VlanMembershipPage *VlanMembershipPageSim

	// SwitchportMode maps a port to its switchport mode: 1 access, 2 trunk, 3
	// general. SNMP reports it. In access mode the command line accepts `vlan
	// participation`, `vlan tagging` and `vlan pvid` but ignores them, and the
	// M4300's VLAN membership page refuses to change the port. Both were
	// measured in access mode on an M4300-24X (10.1.5.13, 2026-07-30) and are
	// assumed for trunk mode. On gsm7228ps, access and trunk mode are assumed
	// to change nothing but those commands. The mode takes effect on VlanSim
	// when a protocol writes it, not when a test sets it here.
	//
	// The other Switchport fields are used only by the M4300s. On them a
	// port missing from one of the maps gets the default of an unconfigured
	// port, which is filled in when the State is first served: VLAN 1 for
	// access and native, all VLANs allowed, and access mode. On other models a
	// missing port is in general mode.
	SwitchportMode map[int]int
	// SwitchportAccessVlan maps a port to its VLAN in access mode.
	SwitchportAccessVlan map[int]int
	// SwitchportNativeVlan maps a port to its untagged VLAN in trunk mode.
	SwitchportNativeVlan map[int]int
	// SwitchportAllowedVlans maps a port to the bitmap of VLANs it carries in
	// trunk mode.
	SwitchportAllowedVlans map[int][]byte
	// SwitchportGeneralUntagged maps a port to the set of VLANs it sends
	// untagged in general mode. It is stored configuration and applies only in
	// that mode: port 1/0/15 of an M4300-24X was in access mode on VLAN 10
	// while this list still said VLAN 1. SNMP writes to it are refused as
	// notWritable.
	SwitchportGeneralUntagged map[int]map[int]bool
	// SwitchportGeneralTagged maps a port to the set of VLANs it sends tagged
	// in general mode. SNMP writes to it are refused, as for
	// SwitchportGeneralUntagged.
	SwitchportGeneralTagged map[int]map[int]bool
	// PDUEgressWrites is working data for one SNMP SET and not device state:
	// the VLANs whose egress list that SET has written. It reproduces the
	// S3300, where an egress write also makes the port untagged and overrides
	// an untagged list in the same SET. Snapshot clears it. Tests have no need
	// to set it.
	PDUEgressWrites map[int]bool

	// Reboots counts the reboots that were asked for and confirmed, over the
	// command line or the web page.
	Reboots int
	// Restart is what such a reboot does. The zero value only counts it.
	Restart RestartSim

	// Fault, if not nil, is asked about every request over a socket or the console before
	// the switch acts on it, and says what goes wrong with it. See "Provoking refusals and
	// failures" in the package documentation.
	//
	// It is called with the lock held, so one call at a time: it may count and look at the
	// State, but must not lock it, or everything hangs, Stop too. Two States with a Fault are
	// never equal to reflect.DeepEqual. Hold the lock too to set it, or to read what it counts,
	// while the switch is running. It is not asked while the switch restarts, nor about an
	// SNMP request whose community the switch does not know.
	Fault func(Request) Fault
	// Reload is how the command line answers "reload". The zero value is a
	// switch that asks and reboots.
	Reload ReloadSim
	// Shell is what else a test can change about the command line.
	Shell ShellSim

	// mu has no Python equivalent: the pin's VirtualSwitchState is only ever
	// touched from one goroutine-equivalent (a single asyncio event loop), so
	// it needs no lock. This Go port instead runs each bound face (SnmpFace,
	// NsdpFace, HTTPFace, CliFace via SSHFace/TelnetFace) on its own real
	// goroutine, all sharing one *State -- and a face's serving goroutine
	// mutating a field while any other goroutine (another face, or a test
	// reading State directly after a synchronous protocol round trip) reads
	// it is a real data race under the Go memory model: a UDP/TCP round trip
	// enforces real wall-clock ordering but establishes NO happens-before
	// edge the race detector (or the memory model) recognises. mu guards
	// every mutable field above; a face's write path must hold it across its
	// whole atomic operation (see SnmpFace.handle's Lock/Unlock), and any
	// code reading State fields directly from outside a face's own
	// single-threaded request handling -- never through the safe
	// MibView.Get/GetNext path -- must hold it too (see Lock/Unlock below).
	//
	// A *sync.Mutex, not an embedded sync.Mutex, AND -- just as load-bearing
	// -- never written to by Restore's per-field copy (state.go, below):
	// go vet's copylocks check would flag Lock/Unlock-bearing *State being
	// assigned by value, and a real -race run caught the deeper hazard an
	// embedded/copied mu would create even without that check tripping --
	// Restore used to do a single `*s = *snap`, which writes to EVERY
	// field's memory including mu, and that WRITE (even carrying the
	// identical pointer value forward, see Snapshot) raced against a
	// DIFFERENT goroutine's concurrent LockState() call reading s.mu for
	// the first time (e.g. CliFace.InterfaceName from a live CLI session,
	// concurrently with SnmpFace.handleSet's rollback path calling
	// Restore) -- a real, -race-confirmed bug, not a theoretical one. See
	// Restore's own doc comment for the fix.
	mu *sync.Mutex

	// servedOff has the services that were off when their server started, and have not
	// been on since. They answer all the same, see serveUntilOn.
	servedOff map[string]bool

	// boot is the time since the last restart. Like mu it is the same in a
	// Snapshot, and Restore leaves it alone.
	boot *boot

	// generation goes up each time the lock is taken by anyone who might change
	// a field, which is everyone but SnmpFace's reads. Counting locks rather
	// than changes means that no write path, old or new, can forget to say that
	// it changed something; the cost is a needless MibView rebuild after a read
	// over another protocol. Guarded by mu, and never goes back: Restore counts
	// as one more change.
	generation uint64
}

// NewState returns a blank State for modelKey: no ports, all maps ready for
// use, NSDP password "password", MAC 28:c6:8e:00:00:01, address 0.0.0.0 with
// DHCP, remote logging disabled with local port 514, and HTTPMaxSessions 5. It
// does not check that the key is registered.
func NewState(modelKey string) *State {
	return &State{
		ModelKey:         modelKey,
		Ports:            map[int]*PortSim{},
		Vlans:            map[int]*VlanSim{},
		Pvids:            map[int]int{},
		Poe:              map[int]*PoeSim{},
		Sensors:          []SensorSim{},
		EntityComponents: []EntitySim{},
		Macs:             []MacSim{},
		BridgePorts:      map[int]int{},
		Lldp:             []LldpSim{},
		Mgmt: MgmtSim{
			Address: "0.0.0.0",
			Netmask: "0.0.0.0",
			Gateway: "0.0.0.0",
			Mode:    "dhcp",
		},
		Users:                     []UserSim{},
		Services:                  map[string]ServiceSim{},
		Syslog:                    SyslogSim{AdminMode: 2, LocalPort: 514},
		NsdpPassword:              "password",
		HTTPMaxSessions:           5,
		SaveConfig:                newSaveConfigSim(modelKey),
		NsdpMac:                   [6]byte{0x28, 0xc6, 0x8e, 0x00, 0x00, 0x01},
		NsdpPortMirroringSources:  map[int]bool{},
		SwitchportMode:            map[int]int{},
		SwitchportAccessVlan:      map[int]int{},
		SwitchportNativeVlan:      map[int]int{},
		SwitchportAllowedVlans:    map[int][]byte{},
		SwitchportGeneralUntagged: map[int]map[int]bool{},
		SwitchportGeneralTagged:   map[int]map[int]bool{},
		PDUEgressWrites:           map[int]bool{},
		mu:                        &sync.Mutex{},
		boot:                      newBoot(0, time.Time{}),
	}
}

// LockState locks the State. Every face holds this lock while it answers a
// request, so hold it around any direct access while a switch is running,
// including a read after a client call has returned. What is changed under it is
// in the next answer over every protocol. A MibView of your own shows it from
// the next LockState.
//
// It is not reentrant. Do not call a client of the same switch, or a CliFace,
// while holding it.
func (s *State) LockState() {
	s.mu.Lock()
	s.generation++
}

// lockForSNMPRead is LockState for a caller that changes nothing a MibView
// shows, so the view need not be rebuilt.
func (s *State) lockForSNMPRead() { s.mu.Lock() }

// UnlockState releases the lock taken by LockState.
func (s *State) UnlockState() {
	// Here, so that no way of turning a service on is missed.
	for service := range s.servedOff {
		if s.Services[service].Enabled {
			delete(s.servedOff, service)
		}
	}
	s.mu.Unlock()
}

// SysinfoSensors returns the sensors for the web page: HTTPSensors, or Sensors
// when that is nil. The slice is not a copy.
func (s *State) SysinfoSensors() []SensorSim {
	if s.HTTPSensors == nil {
		return s.Sensors
	}
	return s.HTTPSensors
}

// Snapshot returns a deep copy to give to Restore. It shares the lock of s, so
// use it for undoing changes and not as a second switch. It also clears
// PDUEgressWrites in s.
func (s *State) Snapshot() *State {
	s.PDUEgressWrites = map[int]bool{}
	cp := &State{
		ModelKey:                  s.ModelKey,
		HTTPMaxSessions:           s.HTTPMaxSessions,
		Ports:                     clonePortsMap(s.Ports),
		Vlans:                     cloneVlansMap(s.Vlans),
		Pvids:                     cloneIntIntMap(s.Pvids),
		Poe:                       clonePoeMap(s.Poe),
		PoeConfig:                 maps.Clone(s.PoeConfig),
		PoeBudget:                 clonePoeBudget(s.PoeBudget),
		Sensors:                   cloneSensorSlice(s.Sensors),
		HTTPSensors:               cloneSensorSliceNilable(s.HTTPSensors),
		EntityComponents:          cloneEntitySlice(s.EntityComponents),
		Macs:                      cloneMacSlice(s.Macs),
		BridgePorts:               cloneIntIntMap(s.BridgePorts),
		Lldp:                      cloneLldpSlice(s.Lldp),
		Mgmt:                      s.Mgmt,
		MgmtIPv6:                  cloneMgmtIPv6(s.MgmtIPv6),
		Users:                     cloneUsersSlice(s.Users),
		Services:                  cloneServicesMap(s.Services),
		Syslog:                    cloneSyslogSim(s.Syslog),
		SNMPCommunities:           slices.Clone(s.SNMPCommunities),
		HideCommunityNames:        s.HideCommunityNames,
		ShownCommunities:          slices.Clone(s.ShownCommunities),
		LAGs:                      cloneLAGs(s.LAGs),
		NoPortTable:               s.NoPortTable,
		NoPoETable:                s.NoPoETable,
		OldPoETable:               s.OldPoETable,
		HideLAGMembers:            s.HideLAGMembers,
		PortTableDelay:            s.PortTableDelay,
		SNMPv3Users:               slices.Clone(s.SNMPv3Users),
		EventLog:                  s.EventLog.clone(),
		SaveConfig:                s.SaveConfig,
		ModelName:                 s.ModelName,
		Serial:                    s.Serial,
		Firmware:                  s.Firmware,
		Hostname:                  s.Hostname,
		NsdpPassword:              s.NsdpPassword,
		NsdpMac:                   s.NsdpMac,
		NsdpAuthV2:                s.NsdpAuthV2,
		SysDescr:                  s.SysDescr,
		SysObjectID:               s.SysObjectID,
		Dot1dBaseMacASCII:         s.Dot1dBaseMacASCII,
		VLANPortListWidth:         cloneIntPtr(s.VLANPortListWidth),
		NsdpQosEngine:             cloneIntPtr(s.NsdpQosEngine),
		NsdpPortMirroringDest:     cloneIntPtr(s.NsdpPortMirroringDest),
		NsdpPortMirroringSources:  cloneIntBoolMap(s.NsdpPortMirroringSources),
		NsdpIgmpSnoopingEnabled:   cloneBoolPtr(s.NsdpIgmpSnoopingEnabled),
		NsdpIgmpSnoopingVlan:      cloneIntPtr(s.NsdpIgmpSnoopingVlan),
		NsdpBroadcastFiltering:    cloneBoolPtr(s.NsdpBroadcastFiltering),
		NsdpLoopDetection:         cloneBoolPtr(s.NsdpLoopDetection),
		UploadedCert:              cloneStringPtr(s.UploadedCert),
		ScpCertDeploy:             cloneScpCertDeploy(s.ScpCertDeploy),
		ScpFiles:                  maps.Clone(s.ScpFiles),
		webCertificate:            s.webCertificate,
		sshHostKey:                s.sshHostKey,
		VlanMembershipPage:        cloneVlanMembershipPage(s.VlanMembershipPage),
		SwitchportMode:            cloneIntIntMap(s.SwitchportMode),
		SwitchportAccessVlan:      cloneIntIntMap(s.SwitchportAccessVlan),
		SwitchportNativeVlan:      cloneIntIntMap(s.SwitchportNativeVlan),
		SwitchportAllowedVlans:    cloneIntBytesMap(s.SwitchportAllowedVlans),
		SwitchportGeneralUntagged: cloneIntIntBoolMap(s.SwitchportGeneralUntagged),
		SwitchportGeneralTagged:   cloneIntIntBoolMap(s.SwitchportGeneralTagged),
		PDUEgressWrites:           cloneIntBoolMap(s.PDUEgressWrites),
		Reboots:                   s.Reboots,
		Restart:                   s.Restart,
		Fault:                     s.Fault,
		Reload:                    s.Reload,
		Shell:                     s.Shell,
		Dot1qVLANsOff:             s.Dot1qVLANsOff,
		mu:                        s.mu, // same lock object, not a fresh one -- see Restore's own note.
		boot:                      s.boot,
	}
	return cp
}

// Restore puts s back as it was when snap was taken. Pointers to s stay valid,
// but those to things inside it, such as a PortSim, do not. s takes over the
// maps in snap, so restore from each snapshot only once.
func (s *State) Restore(snap *State) {
	s.generation++
	s.ModelKey = snap.ModelKey
	s.Ports = snap.Ports
	s.Vlans = snap.Vlans
	s.Pvids = snap.Pvids
	s.Poe = snap.Poe
	s.PoeConfig = snap.PoeConfig
	s.PoeBudget = snap.PoeBudget
	s.Sensors = snap.Sensors
	s.HTTPSensors = snap.HTTPSensors
	s.EntityComponents = snap.EntityComponents
	s.Macs = snap.Macs
	s.BridgePorts = snap.BridgePorts
	s.Lldp = snap.Lldp
	s.Mgmt = snap.Mgmt
	s.MgmtIPv6 = snap.MgmtIPv6
	s.Users = snap.Users
	s.Services = snap.Services
	s.Syslog = snap.Syslog
	s.SNMPCommunities = snap.SNMPCommunities
	s.HideCommunityNames = snap.HideCommunityNames
	s.ShownCommunities = snap.ShownCommunities
	s.LAGs, s.NoPortTable = snap.LAGs, snap.NoPortTable
	s.NoPoETable, s.OldPoETable = snap.NoPoETable, snap.OldPoETable
	s.HideLAGMembers, s.PortTableDelay = snap.HideLAGMembers, snap.PortTableDelay
	s.SNMPv3Users = snap.SNMPv3Users
	s.EventLog = snap.EventLog
	s.SaveConfig = snap.SaveConfig
	s.ModelName = snap.ModelName
	s.Serial = snap.Serial
	s.Firmware = snap.Firmware
	s.Hostname = snap.Hostname
	s.NsdpPassword = snap.NsdpPassword
	s.NsdpMac = snap.NsdpMac
	s.NsdpAuthV2 = snap.NsdpAuthV2
	s.SysDescr = snap.SysDescr
	s.SysObjectID = snap.SysObjectID
	s.Dot1dBaseMacASCII = snap.Dot1dBaseMacASCII
	s.VLANPortListWidth = snap.VLANPortListWidth
	s.NsdpQosEngine = snap.NsdpQosEngine
	s.NsdpPortMirroringDest = snap.NsdpPortMirroringDest
	s.NsdpPortMirroringSources = snap.NsdpPortMirroringSources
	s.NsdpIgmpSnoopingEnabled = snap.NsdpIgmpSnoopingEnabled
	s.NsdpIgmpSnoopingVlan = snap.NsdpIgmpSnoopingVlan
	s.NsdpBroadcastFiltering = snap.NsdpBroadcastFiltering
	s.NsdpLoopDetection = snap.NsdpLoopDetection
	s.UploadedCert = snap.UploadedCert
	s.ScpCertDeploy = snap.ScpCertDeploy
	s.ScpFiles = snap.ScpFiles
	s.webCertificate = snap.webCertificate
	s.sshHostKey = snap.sshHostKey
	s.VlanMembershipPage = snap.VlanMembershipPage
	s.SwitchportMode = snap.SwitchportMode
	s.SwitchportAccessVlan = snap.SwitchportAccessVlan
	s.SwitchportNativeVlan = snap.SwitchportNativeVlan
	s.SwitchportAllowedVlans = snap.SwitchportAllowedVlans
	s.SwitchportGeneralUntagged = snap.SwitchportGeneralUntagged
	s.SwitchportGeneralTagged = snap.SwitchportGeneralTagged
	s.PDUEgressWrites = snap.PDUEgressWrites
	s.Reboots, s.Restart, s.Fault = snap.Reboots, snap.Restart, snap.Fault
	s.Reload, s.Shell = snap.Reload, snap.Shell
	s.Dot1qVLANsOff = snap.Dot1qVLANsOff
	// mu: deliberately not assigned -- see the doc comment above.
}

// counters are all counters of sim.
func (sim *PortSim) counters() []**uint64 {
	return []**uint64{
		&sim.RxOctets, &sim.TxOctets, &sim.RxUcast, &sim.TxUcast, &sim.RxErrors, &sim.TxErrors,
		&sim.RxMcast, &sim.RxBcast, &sim.TxMcast, &sim.TxBcast, &sim.RxDiscards, &sim.TxDiscards,
		&sim.RxFCSErrors, &sim.RxAlignmentErrors, &sim.RxTooShort, &sim.RxFragments, &sim.RxJabbers,
		&sim.SingleCollisions, &sim.MultipleCollisions, &sim.LinkDownEvents,
	}
}

// total is the sum of counters; one that is nil counts as 0, as the web pages and the
// command line show it.
func total(counters ...*uint64) uint64 {
	var sum uint64
	for _, c := range counters {
		sum += u64OrZero(c)
	}
	return sum
}

func (sim *PortSim) rxPackets() uint64 { return total(sim.RxUcast, sim.RxMcast, sim.RxBcast) }
func (sim *PortSim) txPackets() uint64 { return total(sim.TxUcast, sim.TxMcast, sim.TxBcast) }

func clonePortsMap(in map[int]*PortSim) map[int]*PortSim {
	if in == nil {
		return nil
	}
	out := make(map[int]*PortSim, len(in))
	for k, v := range in {
		cp := *v
		for _, counter := range cp.counters() {
			*counter = cloneUint64Ptr(*counter)
		}
		cp.Description = cloneStringPtr(v.Description)
		out[k] = &cp
	}
	return out
}

func cloneVlansMap(in map[int]*VlanSim) map[int]*VlanSim {
	if in == nil {
		return nil
	}
	out := make(map[int]*VlanSim, len(in))
	for k, v := range in {
		out[k] = &VlanSim{
			Name:           v.Name,
			Member:         cloneIntBoolMap(v.Member),
			Untagged:       cloneIntBoolMap(v.Untagged),
			ConfiguredOnly: cloneIntBoolMap(v.ConfiguredOnly),
			NoStaticRow:    v.NoStaticRow,
		}
	}
	return out
}

func clonePoeBudget(b *PoeBudgetSim) *PoeBudgetSim {
	if b == nil {
		return nil
	}
	cp := *b
	return &cp
}

func clonePoeMap(in map[int]*PoeSim) map[int]*PoeSim {
	if in == nil {
		return nil
	}
	out := make(map[int]*PoeSim, len(in))
	for k, v := range in {
		cp := *v
		out[k] = &cp
	}
	return out
}

func cloneSensorSlice(in []SensorSim) []SensorSim {
	if in == nil {
		return nil
	}
	out := make([]SensorSim, len(in))
	copy(out, in)
	return out
}

// cloneSensorSliceNilable is identical to cloneSensorSlice; named
// separately for HTTPSensors to make the None-vs-empty-list significance
// (see State.HTTPSensors doc) explicit at each call site.
func cloneSensorSliceNilable(in []SensorSim) []SensorSim {
	return cloneSensorSlice(in)
}

func cloneEntitySlice(in []EntitySim) []EntitySim {
	if in == nil {
		return nil
	}
	out := make([]EntitySim, len(in))
	copy(out, in)
	return out
}

func cloneMacSlice(in []MacSim) []MacSim {
	if in == nil {
		return nil
	}
	out := make([]MacSim, len(in))
	copy(out, in)
	return out
}

func cloneLldpSlice(in []LldpSim) []LldpSim {
	if in == nil {
		return nil
	}
	out := make([]LldpSim, len(in))
	copy(out, in)
	return out
}

// cloneUsersSlice copies in element-by-element: UserSim carries only plain
// strings, so a shallow slice copy is already a deep copy.
func cloneUsersSlice(in []UserSim) []UserSim {
	if in == nil {
		return nil
	}
	out := make([]UserSim, len(in))
	copy(out, in)
	return out
}

// cloneServicesMap deep-copies in, including each ServiceSim's Port/CLIPort
// pointers -- a shallow map copy would leave the clone's *int fields
// aliasing the original's, which Restore's whole-struct assignment (see its
// own doc comment) requires NOT to happen.
func cloneServicesMap(in map[string]ServiceSim) map[string]ServiceSim {
	if in == nil {
		return nil
	}
	out := make(map[string]ServiceSim, len(in))
	for k, v := range in {
		v.Port = cloneIntPtr(v.Port)
		v.CLIPort = cloneIntPtr(v.CLIPort)
		v.MaxSessions = cloneIntPtr(v.MaxSessions)
		out[k] = v
	}
	return out
}

// cloneSyslogSim deep-copies in, including its Collectors slice -- a
// shallow struct copy would leave the clone's Collectors aliasing the
// original's backing array, which Restore's whole-struct assignment (see
// its own doc comment) requires NOT to happen.
func cloneSyslogSim(in SyslogSim) SyslogSim {
	out := in
	out.Collectors = cloneSyslogCollectorSlice(in.Collectors)
	return out
}

// cloneSyslogCollectorSlice copies in element-by-element: SyslogCollectorSim
// carries only plain fields, so a shallow slice copy is already a deep copy
// (mirroring cloneUsersSlice's same reasoning).
func cloneSyslogCollectorSlice(in []SyslogCollectorSim) []SyslogCollectorSim {
	if in == nil {
		return nil
	}
	out := make([]SyslogCollectorSim, len(in))
	copy(out, in)
	return out
}

func cloneIntIntMap(in map[int]int) map[int]int {
	if in == nil {
		return nil
	}
	out := make(map[int]int, len(in))
	for k, v := range in {
		out[k] = v
	}
	return out
}

func cloneIntBoolMap(in map[int]bool) map[int]bool {
	if in == nil {
		return nil
	}
	out := make(map[int]bool, len(in))
	for k, v := range in {
		out[k] = v
	}
	return out
}

// cloneIntBytesMap deep-copies in, including each value's own byte slice --
// a shallow map copy would leave the clone's []byte values aliasing the
// original's backing arrays, which Restore's whole-struct assignment
// requires NOT to happen (used for State.SwitchportAllowedVlans).
func cloneIntBytesMap(in map[int][]byte) map[int][]byte {
	if in == nil {
		return nil
	}
	out := make(map[int][]byte, len(in))
	for k, v := range in {
		out[k] = append([]byte(nil), v...)
	}
	return out
}

// cloneIntIntBoolMap deep-copies in, including each value's own inner set --
// a shallow map copy would leave the clone's inner map[int]bool values
// aliasing the original's, which Restore's whole-struct assignment requires
// NOT to happen (used for State.SwitchportGeneralUntagged/
// SwitchportGeneralTagged).
func cloneIntIntBoolMap(in map[int]map[int]bool) map[int]map[int]bool {
	if in == nil {
		return nil
	}
	out := make(map[int]map[int]bool, len(in))
	for k, v := range in {
		out[k] = cloneIntBoolMap(v)
	}
	return out
}

func cloneIntPtr(p *int) *int {
	if p == nil {
		return nil
	}
	v := *p
	return &v
}

func cloneUint64Ptr(p *uint64) *uint64 {
	if p == nil {
		return nil
	}
	v := *p
	return &v
}

func cloneBoolPtr(p *bool) *bool {
	if p == nil {
		return nil
	}
	v := *p
	return &v
}

func cloneStringPtr(p *string) *string {
	if p == nil {
		return nil
	}
	v := *p
	return &v
}

func cloneVlanMembershipPage(in *VlanMembershipPageSim) *VlanMembershipPageSim {
	if in == nil {
		return nil
	}
	cp := *in
	return &cp
}

// installCertificate makes the HTTPS server present an uploaded certificate. One that
// does not fit its key is accepted and not used, which is assumed: nobody has tried
// it on a switch. The caller holds the State lock.
func (s *State) installCertificate(certPEM, keyPEM string) {
	if pair, err := tls.X509KeyPair([]byte(certPEM), []byte(keyPEM)); err == nil {
		s.presentCertificate(&pair)
	}
}

// The words of the fake for a certificate, or for generating one. ASSUMED: the manuals give
// none.
const hasCertificate, noCertificate = "Yes", "No"

// presentCertificate makes the HTTPS server present c, and the command line say that there
// is a certificate, if it has the line. The caller holds the State lock.
func (s *State) presentCertificate(c *tls.Certificate) {
	s.webCertificate = c
	if https := s.Services["https"]; https.Present != "" {
		https.Present, https.Generating = hasCertificate, ""
		s.Services["https"] = https
	}
}

func cloneScpCertDeploy(in *ScpCertDeploySim) *ScpCertDeploySim {
	if in == nil {
		return nil
	}
	return &ScpCertDeploySim{
		Commands:      append([]string(nil), in.Commands...),
		Copies:        append([]ScpCopy(nil), in.Copies...),
		HTTPSDisabled: in.HTTPSDisabled,
		HTTPSEnabled:  in.HTTPSEnabled,
		Saved:         in.Saved,
	}
}

// --- ApplyWrite / IsWritableOID: device-coherence write rules ----------
//
// D-VIRT §1.7/§1.8. ApplyWrite dispatches on the OID's column prefix (first
// match wins, each branch returns); an unhandled writable OID is a
// deliberate silent no-op -- the write "succeeds" but reads back unchanged,
// which is exactly what a verify-after-write must catch. IsWritableOID
// mirrors the same dispatch prefixes on purpose (single set of column
// constants from package snmp) but is a separate, stricter gate: a
// (later-slice) SNMP face uses it to reject a SET on a genuinely unknown/
// read-only OID with a proper SNMP notWritable error, before the
// always-succeeding ApplyWrite would silently allow it.

// columnTail returns the int suffix of oid if oid starts with base+"." and
// the remainder is all ASCII digits, mirroring the Python reference's
// `_tail` closure.
func columnTail(base, oid string) (int, bool) {
	prefix := base + "."
	if !strings.HasPrefix(oid, prefix) {
		return 0, false
	}
	rest := oid[len(prefix):]
	if !isAllDigits(rest) {
		return 0, false
	}
	n, err := strconv.Atoi(rest)
	if err != nil {
		return 0, false
	}
	return n, true
}

// isAllDigits reports whether s is non-empty and consists entirely of ASCII
// digits, mirroring Python's str.isdigit() as used to validate a column
// index suffix. Deliberately rejects a leading '-' (a column index is
// never signed).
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

// isPoeAdminColumn reports whether oid is a
// pethPsePortAdminEnable = PethPsePortTable.3.1.<port> instance, returning
// the port number when it is.
func isPoeAdminColumn(oid string) (int, bool) {
	prefix := snmp.PethPsePortTable + ".3.1."
	if !strings.HasPrefix(oid, prefix) {
		return 0, false
	}
	rest := oid[len(prefix):]
	if !isAllDigits(rest) {
		return 0, false
	}
	n, err := strconv.Atoi(rest)
	if err != nil {
		return 0, false
	}
	return n, true
}

// mustInt converts an ApplyWrite value to int, mirroring Python's
// permissive int(value) on the int/str union this method accepts for every
// integer-valued column.
//
// Deliberately does NOT accept []byte, even a single-byte slice that looks
// superficially int-convertible: Python's int(value) raises TypeError for a
// bytes argument (int() coerces a numeric str, never a bytes object), so an
// OctetString-typed SET value against an INTEGER-typed column (e.g.
// ifAdminStatus) must fail there too. Panics on this and on any other value
// type no real call site ever passes (a caller bug, not a device
// condition); for the (later-slice) SNMP face this is exactly right, since
// applyUncommitted's recover (snmpface.go) converts the panic into a clean
// wrongValue error status with a full-PDU rollback -- mirroring the Python
// face's behaviour on the same wrong-type SET exactly.
func mustInt(oid string, value any) int {
	switch v := value.(type) {
	case int:
		return v
	case int32:
		return int(v)
	case int64:
		return int(v)
	case uint:
		return int(v)
	case uint32:
		return int(v)
	case uint64:
		return int(v)
	case byte: // == uint8
		return int(v)
	case string:
		n, err := strconv.Atoi(v)
		if err == nil {
			return n
		}
	}
	panic(fmt.Sprintf("virtual: ApplyWrite(%q): value %v (%T) is not int-convertible", oid, value, value))
}

// asBytes converts an ApplyWrite value to bytes: []byte passes through; a
// Go string is already a raw byte sequence (no latin-1 encode step needed,
// unlike the Python reference); an int becomes a single byte. Mirrors the
// Python reference's `_as_bytes` helper.
func asBytes(oid string, value any) []byte {
	switch v := value.(type) {
	case []byte:
		return v
	case string:
		return []byte(v)
	case int:
		return []byte{byte(v)}
	default:
		panic(fmt.Sprintf("virtual: ApplyWrite(%q): value %v (%T) is not bytes-convertible", oid, value, value))
	}
}

// asString converts an ApplyWrite value to string for the mgmt-IP/VLAN-name
// write branches: []byte decodes byte-for-byte (Go string IS a byte
// sequence, so this is exact, unlike Python's latin-1 decode step); any
// other value is its default string form (mirrors Python's plain str(value)
// for a non-bytes value).
func asString(value any) string {
	switch v := value.(type) {
	case string:
		return v
	case []byte:
		return string(v)
	default:
		return fmt.Sprint(v)
	}
}

// portSetFromSlice converts a snmp.DecodePortBitmap-style sorted port slice
// into the map[int]bool set representation VlanSim.Member/Untagged use.
func portSetFromSlice(ports []int) map[int]bool {
	out := make(map[int]bool, len(ports))
	for _, p := range ports {
		out[p] = true
	}
	return out
}

// sliceFromPortSet is portSetFromSlice's inverse: it converts the
// map[int]bool set representation VlanSim.Member/Untagged use into a
// snmp.EncodePortBitmap-style sorted []int, keeping only ports whose map
// value is true (a false-valued or absent key is never a member).
func sliceFromPortSet(ports map[int]bool) []int {
	out := make([]int, 0, len(ports))
	for p, present := range ports {
		if present {
			out = append(out, p)
		}
	}
	sort.Ints(out)
	return out
}

// ApplyPoeAdmin turns PoE on a port on or off, as a write over any protocol
// does. Off sets Detect to 1 and drops the port's link. On sets Detect to 3 and,
// if PoE was off, CliStatusLagReads to 1. A port without PoE is ignored.
func (s *State) ApplyPoeAdmin(port int, on bool) {
	psim, exists := s.Poe[port]
	if !exists {
		return
	}
	wasOn := psim.Admin
	psim.Admin = on
	if on {
		psim.Detect = 3 // delivering
	} else {
		psim.Detect = 1 // unused/disabled
	}
	if on && !wasOn {
		psim.CliStatusLagReads = 1
	}
	if !on {
		if p, exists2 := s.Ports[port]; exists2 {
			p.Link = false
		}
	}
}

// ApplyWrite applies one SNMP SET variable, with the side effects the switch
// shows, such as those of ApplyPoeAdmin. A write to an OID it does not know
// does nothing, so check IsWritableOID first. It panics when the switch would
// refuse the write or value has the wrong type; SnmpFace turns those panics
// into SNMP errors.
func (s *State) ApplyWrite(oid string, value any) {
	s.generation++ // for a caller with a State of its own, which takes no lock
	v := resolveVendorOids(s.mustModel())

	// The save trigger is not a configuration change. It is matched on the exact
	// OID, so no destructive neighbour in its group can reach it.
	if save := s.saveOids(); save != nil && oid == save.Save {
		s.applySaveRequest(mustInt(oid, value))
		return
	}

	if s.applyCommunityWrite(oid, value) || s.applyPortTableWrite(oid, value) || s.applyPoETableWrite(oid, value) {
		return
	}

	// 1. ifAdminStatus.<port>
	if port, ok := columnTail(snmp.IfAdminStatus, oid); ok {
		if p, exists := s.Ports[port]; exists {
			iv := mustInt(oid, value)
			p.setAdmin(iv == 1)
		}
		return
	}

	// 2. ifAlias.<port> -- the per-port description. An EMPTY value clears
	// it, and OIDMap omits the row entirely when Description is nil --
	// which is what makes the reader report nil rather than "". That round
	// trip is the one the live transport could not do until an empty
	// OCTET STRING learned to travel as an empty hex string (see
	// snmp.gosnmp's toOctetBytes, which this mock's own SET path already
	// exercises since it goes through the real gosnmp wire encoding).
	if port, ok := columnTail(snmp.IfAlias, oid); ok {
		if p, exists := s.Ports[port]; exists {
			text := asString(value)
			if text != "" {
				p.Description = &text
			} else {
				p.Description = nil
			}
		}
		return
	}

	// 3. pethPsePortAdminEnable = PethPsePortTable.3.1.<port> -- routed
	// through the SAME ApplyPoeAdmin helper CliFace.applyPoeAdmin uses (see
	// its own doc comment), so this backend cannot disagree with the CLI
	// path on CliStatusLagReads or any other PoE-admin side effect.
	if port, ok := isPoeAdminColumn(oid); ok {
		s.ApplyPoeAdmin(port, mustInt(oid, value) == 1)
		return
	}

	if port, ok := columnTail(snmp.PethPsePortPriority+".1", oid); ok {
		if !s.setPoEPriorityCode(port, mustInt(oid, value)) {
			panic(fmt.Errorf("virtual: PoE port %d has no priority %v: %w", port, value, errInconsistentValue))
		}
		return
	}

	// 4. dot1qPvid.<port>: no existence check -- creates the entry
	// unconditionally.
	if port, ok := columnTail(snmp.Dot1qPvid, oid); ok {
		s.Pvids[port] = mustInt(oid, value)
		return
	}

	// 5. dot1qVlanStaticEgressPorts.<vid> -- decode the incoming PortList and
	// REPLACE the member set, exactly as a real Q-BRIDGE agent does, UNLESS
	// this model's dialect refuses/redirects the write (see below).
	if vid, ok := columnTail(snmp.Dot1qVlanStaticEgress, oid); ok {
		if vl, exists := s.Vlans[vid]; exists {
			// rejectIfReadonlyQbridge panics (errCommitFailed) exactly as a
			// real FASTPATH 12.x agent does while any port is access-mode
			// -- a no-op on every other model. Mirrors Python
			// VirtualSwitchState.apply_write's egress branch (state.py:
			// 1266-1287).
			s.rejectIfReadonlyQbridge("dot1qVlanStaticEgressPorts", vid)
			incoming := portSetFromSlice(snmp.DecodePortBitmap(asBytes(oid, value)))
			m := s.mustModel()
			if isSwitchportModel(m) {
				// Accepted (no access-mode port), so this firmware treats
				// the column as an alternative front end for the
				// switchport config.
				s.reconcileQbridgeMembership(vid, incoming)
				return
			}
			if m.SnmpVlanSplitMembershipWrites {
				// S3300 Smart-firmware side effect (VERIFIED live): a port
				// added to the egress list becomes an UNTAGGED member.
				// Recorded for this PDU so a same-PDU untagged varbind
				// loses to it, exactly as the real switch behaves -- which
				// is why the writer must split the two columns into
				// separate PDUs, egress first.
				for p := range incoming {
					if !vl.Member[p] {
						vl.Untagged[p] = true
					}
				}
				s.PDUEgressWrites[vid] = true
			}
			// This column is the configured set. A port that is configured but
			// takes no part (see ConfiguredOnly) stays so; one that the write
			// leaves out is gone from both.
			for p := range vl.ConfiguredOnly {
				if incoming[p] {
					delete(incoming, p)
				} else {
					delete(vl.ConfiguredOnly, p)
				}
			}
			vl.Member = incoming
		}
		return
	}

	// 6. dot1qVlanStaticUntaggedPorts.<vid>  (same truncation semantics)
	if vid, ok := columnTail(snmp.Dot1qVlanStaticUntagged, oid); ok {
		if vl, exists := s.Vlans[vid]; exists {
			m := s.mustModel()
			if isSwitchportModel(m) {
				// ACCEPTED AND SILENTLY IGNORED -- the nastiest of the
				// three behaviours, and PROVEN live on m4300-24x
				// @10.1.5.13: a SET of dot1qVlanStaticUntaggedPorts.4007
				// := {port 8} returned noError while the column still read
				// back [] afterwards (and the same SET was accepted in
				// access, trunk and general mode alike, in the very same
				// session where the EGRESS column commitFailed). A mock
				// that raised here would let the library "succeed" on a
				// device that never applied anything, so it must no-op
				// instead and let write verification be the thing that
				// catches it.
				return
			}
			if s.PDUEgressWrites[vid] {
				// Same PDU already wrote this VLAN's egress list, whose
				// auto-untag side effect wins on this firmware: the write
				// is ACKed but has no effect (verified live -- one PDU
				// left the port untagged, two PDUs tagged it correctly).
				return
			}
			vl.Untagged = portSetFromSlice(snmp.DecodePortBitmap(asBytes(oid, value)))
		}
		return
	}

	// --- FASTPATH vendor switchport table (the writable VLAN-membership
	// control plane on a model whose Q-BRIDGE PortLists are read-only) ---
	// Mirrors Python VirtualSwitchState.apply_write's switchport block
	// (state.py:1314-1364).
	if isSwitchportModel(s.mustModel()) {
		if port, ok := columnTail(snmp.FastpathSwitchportMode, oid); ok {
			s.setSwitchportMode(port, mustInt(oid, value))
			return
		}
		if port, ok := columnTail(snmp.FastpathSwitchportAccessVlan, oid); ok {
			s.SwitchportAccessVlan[port] = mustInt(oid, value)
			s.applySwitchport(port)
			return
		}
		if port, ok := columnTail(snmp.FastpathSwitchportNativeVlan, oid); ok {
			// WRITABLE, live-verified on m4300-24x 1/0/8 (SET ...37.1.4.8
			// := 4007 read back 4007), but only to an EXISTING VLAN in
			// 1..4093: := 0, := 4094 and := a deleted VLAN id all answered
			// commitFailed. That last one is why the writer can never
			// express "untagged nowhere".
			native := mustInt(oid, value)
			if _, exists := s.Vlans[native]; !exists {
				why := "does not exist"
				if native < 1 || native > 4093 {
					why = "is out of range"
				}
				panic(fmt.Errorf(
					"switchport native VLAN for port %d must be an existing VLAN in 1..4093; %d %s (a real FASTPATH agent answers commitFailed): %w",
					port, native, why, errCommitFailed,
				))
			}
			s.SwitchportNativeVlan[port] = native
			s.applySwitchport(port)
			return
		}
		if port, ok := columnTail(snmp.FastpathSwitchportAllowedVlans, oid); ok {
			s.SwitchportAllowedVlans[port] = asBytes(oid, value)
			s.applySwitchportMembership(port)
			return
		}
		// The per-port tagged/untagged VLAN bitmaps are the READ-ONLY
		// mirrors of the switchport config on real hardware: a SET answers
		// notWritable.
		if port, ok := columnTail(snmp.FastpathSwitchportTaggedVlans, oid); ok {
			panic(fmt.Errorf(
				"switchport per-port tagged VLAN bitmap for port %d is read-only (a real FASTPATH agent answers notWritable); set the switchport mode / access VLAN instead: %w",
				port, errNotWritable,
			))
		}
		if port, ok := columnTail(snmp.FastpathSwitchportUntaggedVlans, oid); ok {
			panic(fmt.Errorf(
				"switchport per-port untagged VLAN bitmap for port %d is read-only (a real FASTPATH agent answers notWritable); set the switchport mode / access VLAN instead: %w",
				port, errNotWritable,
			))
		}
	}

	// 7. dot1qVlanStaticRowStatus.<vid> (createAndGo=4 / destroy=6).
	if vid, ok := columnTail(snmp.Dot1qVlanStaticRowStatus, oid); ok {
		iv := mustInt(oid, value)
		if iv == snmp.RowStatusDestroy {
			s.deleteVlan(vid)
		} else if _, exists := s.Vlans[vid]; !exists {
			// refuseVlanCreationIfUnsupported panics (errInconsistentValue)
			// on a model whose SNMP agent cannot create a VLAN row (e.g.
			// gs728tpp) -- measured, see its own doc comment. Runs BEFORE
			// checking whether iv is specifically createAndGo, mirroring
			// Python's ordering (state.py:1366-1375) exactly: any
			// non-destroy RowStatus write at an absent row is a creation
			// attempt on this table.
			s.refuseVlanCreationIfUnsupported(oid)
			if iv == snmp.RowStatusCreateAndGo {
				s.createVlan(vid, "")
			}
		}
		return
	}

	// 8. dot1qVlanStaticName.<vid>: a name write alone can create a row
	// too, independent of RowStatus.
	if vid, ok := columnTail(snmp.Dot1qVlanStaticName, oid); ok {
		name := asString(value)
		if vl, exists := s.Vlans[vid]; exists {
			vl.Name = name
		} else {
			// Setting the name of a row that does not exist IS a creation
			// attempt -- one of the five the GS728TPP refuses.
			s.refuseVlanCreationIfUnsupported(oid)
			s.createVlan(vid, name)
		}
		return
	}

	// 9. sysName: the switch's host name, GROUNDED writable on every SNMP
	// model (see snmp.SysName's own doc comment) -- no existence check, no
	// vendor-subtree gate, unlike the mgmt-IP writes just below.
	if oid == snmp.SysName {
		s.Hostname = asString(value)
		return
	}

	// 10. Vendor mgmt-IP/dhcp-mode writes -- only for a model with a vendor
	// subtree; a no-vendor model (gs728tpp) never advertises or accepts
	// these.
	if v != nil {
		switch oid {
		case v.MgmtWriteAddrUnverified:
			s.Mgmt.Address = asString(value)
			return
		case v.MgmtWriteNetmaskUnverified:
			s.Mgmt.Netmask = asString(value)
			return
		case v.MgmtWriteGatewayUnverified:
			s.Mgmt.Gateway = asString(value)
			return
		}
		if oid == v.DHCPModeUnverified+".0" {
			// 2=static, anything else=dhcp, matching OIDMap's encoding.
			if mustInt(oid, value) == 2 {
				s.Mgmt.Mode = "static"
			} else {
				s.Mgmt.Mode = "dhcp"
			}
			return
		}
		// Remote-logging admin mode (1=enabled, 2=not), the column
		// SetSyslogEnabled writes.
		if oid == v.SyslogAdminMode {
			s.Syslog.AdminMode = mustInt(oid, value)
			return
		}
		// Syslog host RowStatus. MEASURED on m4300-24x 10.1.5.13
		// (2026-08-05): this agent honours destroy(6) on an existing row but
		// refuses to CREATE one through every mechanism -- createAndGo(4)
		// and createAndWait(5) answer inconsistentValue, and writing the
		// value columns at a free index answers commitFailed. The mock
		// reproduces the "no existing row -> refused" half by panicking with
		// errSyslogRowCreateRefused, which snmpface.go's applyUncommitted
		// recognizes and maps to gosnmp.InconsistentValue rather than the
		// generic WrongValue every other apply-time panic maps to -- so the
		// writer's asymmetric support (remove yes, add no) is checked
		// against a fake that behaves the same way.
		if index, ok := columnTail(v.SyslogHostStatus, oid); ok {
			pos := -1
			for i := range s.Syslog.Collectors {
				if s.Syslog.Collectors[i].Index == index {
					pos = i
					break
				}
			}
			if pos < 0 {
				panic(errSyslogRowCreateRefused)
			}
			if mustInt(oid, value) == snmp.RowStatusDestroy {
				// Survivors KEEP their index -- that is what makes the
				// table sparse, and what a position-based remover gets
				// wrong.
				s.Syslog.Collectors = append(s.Syslog.Collectors[:pos], s.Syslog.Collectors[pos+1:]...)
			} else {
				s.Syslog.Collectors[pos].Status = mustInt(oid, value)
			}
			return
		}
	}

	// 11. Unhandled writable OID: deliberate no-op (verify-after-write
	// catches it).
}

// errCommitFailed/errNotWritable/errInconsistentValue are the sentinel
// wrap-targets for ApplyWrite's three SMI-error panic classes, mirroring
// Python state.py's CommitFailedError/NotWritableError/
// InconsistentValueError exception classes (state.py:25-51, pin b26eb1f)
// exactly:
//
//   - CommitFailedError: "The agent accepted the varbind's type but refused
//     to apply it" -- a real SNMP commitFailed. Raised by
//     rejectIfReadonlyQbridge (this file) and the switchport native-VLAN
//     column's range check (ApplyWrite, below).
//   - NotWritableError: "The object exists but is read-only" -- a real
//     agent's notWritable. Raised for the switchport tagged/untagged
//     participation-list columns (ApplyWrite, below).
//   - InconsistentValueError: "The agent refuses this value in the device's
//     current state" -- a real SNMP inconsistentValue. Raised by
//     refuseVlanCreationIfUnsupported (this file) and
//     errSyslogRowCreateRefused (below).
//
// A caller never constructs one of these directly: every ApplyWrite panic
// site wraps ONE of these three sentinels with `%w` into a message carrying
// the specific dynamic detail (port/VLAN/OID), and snmpface.go's
// applyUncommitted classifies the recovered panic via errors.Is against
// these three sentinels (falling back to the generic wrongValue only for an
// UNCLASSIFIED panic) -- so a single Go error VALUE per class, not a
// distinct Go error TYPE per class, is what lets one dynamic message carry
// one of three fixed classifications, mirroring Python's
// `except CommitFailedError as exc: raise self._commit_failed_error(...)`
// three-way dispatch (faces/snmp.py:307-317) with Go's error-wrapping idiom
// instead of exception subclassing.
var (
	errCommitFailed      = errors.New("virtual: commitFailed")
	errNotWritable       = errors.New("virtual: notWritable")
	errInconsistentValue = errors.New("virtual: inconsistentValue")
)

// errSyslogRowCreateRefused is the panic value ApplyWrite raises for a SET
// attempt on the syslog-host RowStatus column at an index with no existing
// collector row -- see the RowStatus-column block above for the measured
// finding this mirrors (Python's InconsistentValueError).
var errSyslogRowCreateRefused = fmt.Errorf("virtual: syslog host row does not exist; this mock refuses to create one (measured inconsistentValue): %w", errInconsistentValue)

// IsWritableOID reports whether the fake takes writes to oid.
func (s *State) IsWritableOID(oid string) bool {
	v := resolveVendorOids(s.mustModel())

	// Exactly the save trigger. Its destructive neighbours are not writable.
	if save := s.saveOids(); save != nil && oid == save.Save {
		return true
	}
	if s.isWritableCommunityOID(oid) {
		return true
	}
	if port, _ := s.poeTableCell(oid); port != 0 {
		return true
	}
	if _, sim := s.portTableCell(oid); sim != nil {
		return true
	}
	if _, ok := columnTail(snmp.IfAdminStatus, oid); ok {
		return true
	}
	// ifAlias, the standard per-port description column. WRITABLE on real
	// hardware: confirmed on a GS728TPP (10.2.5.10, firmware 6.0.1.30,
	// 2026-08-03) -- a SET was accepted and read straight back through
	// GetPorts, and an empty value cleared it again.
	if _, ok := columnTail(snmp.IfAlias, oid); ok {
		return true
	}
	if _, ok := isPoeAdminColumn(oid); ok {
		return true
	}
	// read-write in the MIB of both families; never tried on a switch
	if _, ok := columnTail(snmp.PethPsePortPriority+".1", oid); ok {
		return true
	}
	if _, ok := columnTail(snmp.Dot1qPvid, oid); ok {
		return true
	}
	if _, ok := columnTail(snmp.Dot1qVlanStaticEgress, oid); ok {
		return true
	}
	if _, ok := columnTail(snmp.Dot1qVlanStaticUntagged, oid); ok {
		return true
	}
	if _, ok := columnTail(snmp.Dot1qVlanStaticRowStatus, oid); ok {
		// Even for a not-yet-existing VLAN row: RowStatus createAndGo must
		// be allowed through.
		return true
	}
	if _, ok := columnTail(snmp.Dot1qVlanStaticName, oid); ok {
		return true
	}
	// FASTPATH vendor switchport columns, for a model whose VLAN membership
	// is owned by switchport mode. All SIX columns (mode/access/native/
	// allowed AND the two per-port participation bitmaps) are recognized as
	// writable OIDs here -- reaching ApplyWrite rather than being rejected
	// at this earlier gate -- mirroring Python
	// VirtualSwitchState.is_writable_oid's actual CODE (state.py:1697-1705):
	// its own docstring comment claims the tagged/untagged bitmaps are
	// "deliberately NOT listed", but the very next lines DO list both
	// FASTPATH_SWITCHPORT_TAGGED_VLANS and FASTPATH_SWITCHPORT_UNTAGGED_VLANS
	// in the `or` chain -- a stale comment contradicted by its own code,
	// confirmed correct by that file's own
	// test_per_port_vlan_bitmaps_are_read_only (client.set on those columns
	// raises SnmpError either way, so the test cannot distinguish "rejected
	// before apply_write" from "rejected inside apply_write" -- but the
	// CODE, not the comment, is what this port follows). ApplyWrite (above)
	// is what actually turns a SET on the tagged/untagged pair into a
	// notWritable error, via the errNotWritable panic.
	if isSwitchportModel(s.mustModel()) {
		if _, ok := columnTail(snmp.FastpathSwitchportMode, oid); ok {
			return true
		}
		if _, ok := columnTail(snmp.FastpathSwitchportAccessVlan, oid); ok {
			return true
		}
		if _, ok := columnTail(snmp.FastpathSwitchportNativeVlan, oid); ok {
			return true
		}
		if _, ok := columnTail(snmp.FastpathSwitchportAllowedVlans, oid); ok {
			return true
		}
		if _, ok := columnTail(snmp.FastpathSwitchportTaggedVlans, oid); ok {
			return true
		}
		if _, ok := columnTail(snmp.FastpathSwitchportUntaggedVlans, oid); ok {
			return true
		}
	}
	// sysName: GROUNDED writable on every SNMP model, no vendor-subtree gate.
	if oid == snmp.SysName {
		return true
	}
	// The vendor-subtree mgmt-IP/dhcp-mode write OIDs exist only for a
	// model with a vendor subtree; a no-vendor model has none of them.
	if v == nil {
		return false
	}
	if oid == v.MgmtWriteAddrUnverified || oid == v.MgmtWriteNetmaskUnverified || oid == v.MgmtWriteGatewayUnverified {
		return true
	}
	// Remote-logging admin mode. WRITABLE on real hardware (m4300-24x
	// 10.1.5.13, gsm7252ps 10.1.5.22, gsm7228ps 10.1.5.11, 2026-08-02, with
	// the Read/Write community): it is what SetSyslogEnabled writes.
	if oid == v.SyslogAdminMode {
		return true
	}
	// The syslog host RowStatus column. WRITABLE on real hardware
	// (m4300-24x 10.1.5.13, 2026-08-05): it accepts destroy(6) on an
	// existing row -- while refusing to CREATE one, which ApplyWrite models
	// by panicking with errSyslogRowCreateRefused for an index that is not
	// there (see that block's own doc comment).
	if _, ok := columnTail(v.SyslogHostStatus, oid); ok {
		return true
	}
	return oid == v.DHCPModeUnverified+".0"
}

// --- NsdpTlvs / ApplyNsdpWrite: the NSDP-face projection/write pair -------
//
// Ported field-for-field from src/netgear_switch/virtual/state.py's
// nsdp_tlvs/apply_nsdp_write (lines 573-735 at pin b26eb1f), reproduced
// verbatim in D-NSDP §7.1 (2026-07-30-slice-05-dossier-nsdp.md). Any
// discrepancy between this section and that pin is a bug here.

// sortedIntKeys returns m's keys in ascending order, for every NsdpTlvs
// emission loop below that must iterate a map deterministically (mirroring
// Python's `sorted(self.ports.items())`/`sorted(self.vlans.items())`/
// `sorted(self.pvids.items())`, since a plain dict-iteration order is not
// itself meaningful there either -- `sorted` is what makes it deterministic
// in both languages).
func sortedIntKeys[V any](m map[int]V) []int {
	keys := make([]int, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Ints(keys)
	return keys
}

// setDifference returns the set of keys present (true) in a but absent (or
// false) in b, mirroring Python's `frozenset.__sub__` as used by
// nsdp_tlvs's `tagged = vsim.member - vsim.untagged`.
func setDifference(a, b map[int]bool) map[int]bool {
	out := make(map[int]bool, len(a))
	for k, in := range a {
		if in && !b[k] {
			out[k] = true
		}
	}
	return out
}

// mbpsToSpeedByte maps a negotiated Mbps rate to its NSDP LinkSpeed wire
// byte, mirroring Python's `_mbps_to_speed_byte` helper exactly: only
// 10/100/1000/10000 Mbps have a mapping; anything else (including 0, the
// value PortSim.Speed holds while down) is byte 0x00 (down/unrecognized).
//
// 10G emits model.LinkSpeedTenGigabit (0x06), MEASURED off real hardware --
// see that constant's own doc comment (model/nsdp.go) for the GS110EMX
// capture. This Go fake had DRIFTED BEHIND the pinned Python reference: this
// function used to return the stale, unverified 0xFF (model.
// LinkSpeedTenGigabitPriorArt) while go-port-pin-b26eb1f's own
// src/netgear_switch/virtual/state.py:112 `_mbps_to_speed_byte` already
// returned 0x06 for `10000` -- that pin file's docstring at lines 104-110
// says so explicitly: "10G is 0x06, MEASURED off real hardware ... This
// mock previously emitted 0xFF here, the same unverified prior-art guess
// the DECODER carried, so mock and code agreed with each other while both
// disagreed with every real GS110EMX ... 0xFF is still decoded (see
// LinkSpeed.TEN_GIGABIT_PRIOR_ART) but is never emitted." This was an
// undetected GO-BEHIND-PIN parity gap, not a speculative change: this
// package simply had not been re-synced with the pin's own prior
// correction. test/crosslang's CC3 differential (Python's library reading
// this fake's raw NsdpDevice) caught it by comparing this fake's
// nsdp_device reading against Python's own already-corrected fake for the
// same seeded gs110emx ports.
//
// Any other speed, such as 2500, gives a code that nobody has seen: what a switch
// sends for it is not known, but it is not that of a port without link.
func mbpsToSpeedByte(mbps int) byte {
	switch mbps {
	case 10:
		return 0x02
	case 100:
		return 0x04
	case 1000:
		return 0x05
	case 10000:
		return byte(model.LinkSpeedTenGigabit)
	default:
		return 0x7f
	}
}

// u64OrZero dereferences p, or returns 0 for a nil counter -- the NSDP
// PORT_STATISTICS projection reports a zeroed row for an idle port rather
// than omitting the row (unlike OIDMap's SNMP counters, which omit an
// absent instance entirely; see PORT_STATISTICS's own doc note below for
// why the two protocols disagree here).
func u64OrZero(p *uint64) uint64 {
	if p == nil {
		return 0
	}
	return *p
}

// appendIPv4TLV appends an IPv4-shaped TLV (IP_ADDRESS/NETMASK/GATEWAY) for
// dotted onto out, silently omitting it if dotted isn't a valid dotted-quad
// address. Every Mgmt.Address/Netmask/Gateway value this package itself
// ever sets (NewState's "0.0.0.0" default, every seed, and
// ApplyNsdpWrite's own IP_ADDRESS/NETMASK/GATEWAY branches, which parse via
// nsdp.ParseIPv4 first) is already valid, so this omission path is a
// pure defensive backstop, never expected to trigger in practice -- see the
// package-level divergence note on ApplyNsdpWrite for why this package
// prefers "skip" over "panic"/crash for state that should be unreachable
// but is cheap to guard against.
func appendIPv4TLV(out []nsdp.TLVEntry, tag nsdp.Tag, dotted string) []nsdp.TLVEntry {
	tlv, err := nsdp.IPv4TLV(tag, dotted)
	if err != nil {
		return out
	}
	return append(out, tlv)
}

// NsdpTlvs returns the NSDP values for the tags that are true in tags. A tag
// that was not asked for is never included, and one the switch does not have is
// left out.
func (s *State) NsdpTlvs(tags map[nsdp.Tag]bool) []nsdp.TLVEntry {
	sm := s.mustModel()
	width := (sm.PortCount + 7) / 8

	modelName := s.ModelName
	if modelName == "" {
		modelName = sm.DisplayName
	}

	out := make([]nsdp.TLVEntry, 0)

	if tags[nsdp.TagModel] {
		out = append(out, nsdp.TLVEntry{Tag: nsdp.TagModel, Value: []byte(modelName)})
	}
	if tags[nsdp.TagMAC] {
		mac := s.NsdpMac // array value copy: safe to slice, never aliases s.NsdpMac's storage
		out = append(out, nsdp.TLVEntry{Tag: nsdp.TagMAC, Value: mac[:]})
	}
	if tags[nsdp.TagPortCount] {
		out = append(out, nsdp.TLVEntry{Tag: nsdp.TagPortCount, Value: []byte{byte(sm.PortCount)}}) //nolint:gosec // PortCount is a registry constant, always well under 256
	}
	if tags[nsdp.TagSerialNumber] && s.Serial != "" {
		out = append(out, nsdp.TLVEntry{Tag: nsdp.TagSerialNumber, Value: append([]byte{0x01}, s.Serial...)})
	}
	if tags[nsdp.TagHostname] && s.Hostname != "" {
		out = append(out, nsdp.TLVEntry{Tag: nsdp.TagHostname, Value: []byte(s.Hostname)})
	}
	if tags[nsdp.TagFirmwareVer1] && s.Firmware != "" {
		out = append(out, nsdp.TLVEntry{Tag: nsdp.TagFirmwareVer1, Value: []byte(s.Firmware)})
	}
	if tags[nsdp.TagPortStatus] {
		for _, port := range sortedIntKeys(s.Ports) {
			sim := s.Ports[port]
			speedByte := byte(0x00)
			if sim.Link {
				speedByte = mbpsToSpeedByte(sim.Speed)
			}
			// Byte 2 is flow control, driven from the SAME PortSim.FlowControl
			// field the FASTPATH CLI/GoAhead/SNMP paths read -- NOT a constant
			// 0x01. Mirrors pin virtual/state.py:1489-1499 exactly: "Byte 2 is
			// flow control, not a constant 0x01 -- measured on real GS110EMX
			// units, see PortSim.flow_control." See PortSim.FlowControl's own
			// doc comment for the GS110EMX measurement this reproduces.
			flowByte := byte(0x00)
			if sim.FlowControl {
				flowByte = 0x01
			}
			out = append(out, nsdp.TLVEntry{Tag: nsdp.TagPortStatus, Value: []byte{byte(port), speedByte, flowByte}}) //nolint:gosec // port is a 1-based port number, always well under 256
		}
	}
	if tags[nsdp.TagPortName] {
		// One PORT_NAME TLV per port ALWAYS -- a real GS110EMX answers every
		// port, emitting a bare 1-byte TLV (the port byte only) for an
		// undescribed port; skipping those would make the mock's row count
		// disagree with hardware. Description is the SAME per-port field the
		// SNMP ifAlias / HTTP backends project (single source of truth, exactly
		// as Python's sim.description feeds both IF_ALIAS and PORT_NAME).
		for _, port := range sortedIntKeys(s.Ports) {
			sim := s.Ports[port]
			value := []byte{byte(port)} //nolint:gosec // port is a 1-based port number, always well under 256
			if sim.Description != nil {
				value = append(value, []byte(*sim.Description)...)
			}
			out = append(out, nsdp.TLVEntry{Tag: nsdp.TagPortName, Value: value})
		}
	}
	if tags[nsdp.TagPortStatistics] {
		// Real hardware returns a PORT_STATISTICS TLV for EVERY port, with
		// zeroed counters on an idle port (verified on a real GS105PE, whose
		// capture has all 5 rows) -- unlike OIDMap's SNMP counters, which
		// omit an absent instance rather than fabricate a zero. Both are
		// faithful to their own protocol's real behavior; they are not the
		// same rule and must not be unified.
		for _, port := range sortedIntKeys(s.Ports) {
			sim := s.Ports[port]
			value := make([]byte, 0, 49)
			value = append(value, byte(port)) //nolint:gosec // port is a 1-based port number, always well under 256
			value = binary.BigEndian.AppendUint64(value, u64OrZero(sim.RxOctets))
			value = binary.BigEndian.AppendUint64(value, u64OrZero(sim.TxOctets))
			value = binary.BigEndian.AppendUint64(value, u64OrZero(sim.RxFCSErrors))
			value = append(value, make([]byte, 24)...)
			out = append(out, nsdp.TLVEntry{Tag: nsdp.TagPortStatistics, Value: value})
		}
	}
	if tags[nsdp.TagVLANMembers] {
		for _, vid := range sortedIntKeys(s.Vlans) {
			vsim := s.Vlans[vid]
			tagged := setDifference(vsim.Member, vsim.Untagged)
			tlv, err := nsdp.VlanMembersTLV(vid, sliceFromPortSet(vsim.Member), sliceFromPortSet(tagged), sm.PortCount)
			if err == nil { // vid always fits a uint16 in practice; see VlanMembersTLV's own doc comment
				out = append(out, tlv)
			}
		}
	}
	if tags[nsdp.TagPortPVID] {
		for _, port := range sortedIntKeys(s.Pvids) {
			value := make([]byte, 3)
			value[0] = byte(port)                                         //nolint:gosec // port is a 1-based port number, always well under 256
			binary.BigEndian.PutUint16(value[1:3], uint16(s.Pvids[port])) //nolint:gosec // VLAN IDs are always well under 65536
			out = append(out, nsdp.TLVEntry{Tag: nsdp.TagPortPVID, Value: value})
		}
	}
	if tags[nsdp.TagIPAddress] {
		out = appendIPv4TLV(out, nsdp.TagIPAddress, s.Mgmt.Address)
	}
	if tags[nsdp.TagNetmask] {
		out = appendIPv4TLV(out, nsdp.TagNetmask, s.Mgmt.Netmask)
	}
	if tags[nsdp.TagGateway] {
		out = appendIPv4TLV(out, nsdp.TagGateway, s.Mgmt.Gateway)
	}
	if tags[nsdp.TagDHCPMode] {
		dhcpByte := byte(0x00)
		if s.Mgmt.Mode != "static" {
			dhcpByte = 0x01
		}
		out = append(out, nsdp.TLVEntry{Tag: nsdp.TagDHCPMode, Value: []byte{dhcpByte}})
	}
	if tags[nsdp.TagQOSEngine] && s.NsdpQosEngine != nil {
		out = append(out, nsdp.TLVEntry{Tag: nsdp.TagQOSEngine, Value: []byte{byte(*s.NsdpQosEngine)}}) //nolint:gosec // seeded QoS-engine mode enum, always well under 256
	}
	if tags[nsdp.TagPortMirroring] && s.NsdpPortMirroringDest != nil {
		// The source-port bitmap width is MODEL-dependent on real hardware
		// (a 5-port GS105PE returns a 2-byte bitmap, a 10-port GS110EMX 3
		// bytes) -- derived from port_count via `width` above, never
		// hardcoded; see ParsePortMirroring's own doc comment for the read
		// side of this same lesson.
		value := append([]byte{byte(*s.NsdpPortMirroringDest)}, //nolint:gosec // dest is a 1-based port number, always well under 256
			snmp.EncodePortBitmap(sliceFromPortSet(s.NsdpPortMirroringSources), width)...)
		out = append(out, nsdp.TLVEntry{Tag: nsdp.TagPortMirroring, Value: value})
	}
	if tags[nsdp.TagIGMPSnooping] && s.NsdpIgmpSnoopingEnabled != nil {
		enabledByte := byte(0)
		if *s.NsdpIgmpSnoopingEnabled {
			enabledByte = 1
		}
		vlanByte := byte(0)
		if s.NsdpIgmpSnoopingVlan != nil {
			vlanByte = byte(*s.NsdpIgmpSnoopingVlan) //nolint:gosec // seeded VLAN ID test fixture, always well under 256
		}
		out = append(out, nsdp.TLVEntry{Tag: nsdp.TagIGMPSnooping, Value: []byte{0x00, enabledByte, 0x00, vlanByte}})
	}
	if tags[nsdp.TagBroadcastFiltering] && s.NsdpBroadcastFiltering != nil {
		b := byte(0)
		if *s.NsdpBroadcastFiltering {
			b = 1
		}
		out = append(out, nsdp.TLVEntry{Tag: nsdp.TagBroadcastFiltering, Value: []byte{b}})
	}
	if tags[nsdp.TagLoopDetection] && s.NsdpLoopDetection != nil {
		b := byte(0)
		if *s.NsdpLoopDetection {
			b = 1
		}
		out = append(out, nsdp.TLVEntry{Tag: nsdp.TagLoopDetection, Value: []byte{b}})
	}
	return out
}

// ApplyNsdpWrite applies one NSDP write; the password has been checked before
// this. It handles the PVID, VLAN members, VLAN deletion, address, netmask,
// gateway, DHCP mode, host name and port name. Deleting a VLAN puts ports with
// that PVID back to VLAN 1. Any other tag, reboot and factory reset included,
// does nothing, and so does a value too short for its tag.
func (s *State) ApplyNsdpWrite(tag nsdp.Tag, value []byte) {
	switch tag {
	case nsdp.TagPortPVID:
		if len(value) < 3 {
			return
		}
		s.Pvids[int(value[0])] = int(binary.BigEndian.Uint16(value[1:3]))
	case nsdp.TagVLANMembers:
		sm := s.mustModel()
		m, err := nsdp.ParseVlanMembers(value, sm.PortCount)
		if err != nil {
			return
		}
		vlan, exists := s.Vlans[m.VlanID]
		if !exists {
			vlan = s.createVlan(m.VlanID, "")
		}
		// Untagged is the COMPUTED `member - tagged` set (m.UntaggedPorts()),
		// NOT the wire's raw second bitmap (m.TaggedPorts) -- mirroring
		// Python's `untagged=set(m.untagged_ports)` exactly; using
		// TaggedPorts here directly would invert every subsequent read of
		// this VLAN's tagged/untagged split.
		vlan.Member = portSetFromSlice(m.MemberPorts)
		vlan.Untagged = portSetFromSlice(m.UntaggedPorts())
		vlan.ConfiguredOnly = nil // the message lists every member
	case nsdp.TagIPAddress:
		if addr, err := nsdp.ParseIPv4(value); err == nil {
			s.Mgmt.Address = addr
		}
	case nsdp.TagNetmask:
		if addr, err := nsdp.ParseIPv4(value); err == nil {
			s.Mgmt.Netmask = addr
		}
	case nsdp.TagGateway:
		if addr, err := nsdp.ParseIPv4(value); err == nil {
			s.Mgmt.Gateway = addr
		}
	case nsdp.TagHostname:
		// Bare ASCII name, no length prefix and no port byte -- the SAME
		// shape the read side decodes (NsdpTlvs above), mirroring
		// nsdp.HostnameTLV's write encoding (write_tlv.go). An empty value
		// is accepted as a genuine "" hostname rather than a no-op: nsdp.
		// Writer.SetHostname itself refuses to send one, but a raw TLV from
		// any other caller should still round-trip honestly.
		//
		// DELIBERATE DIVERGENCE FROM THE PIN, documented rather than
		// silent: pin state.py's apply_nsdp_write (state.py:1604-1649) has
		// NO branch for Tag.HOSTNAME at all -- an NSDP hostname write is a
		// silent no-op in the pinned Python fake. Go APPLIES it instead.
		// This is a Go-ahead, not a bug: the C4 (hostname get/set) slice
		// LIVE-VERIFIED that a real GS110EMX ACCEPTS an NSDP 0x0003
		// hostname write (reversible -- write the old name back), disproving
		// sync_api's stale docstring claim that "Plus switches can't be
		// renamed" (see go-netgear-progress ledger, C4 slice notes:
		// "NSDP 0x0003 + HTTP GS110EMX both work live"). Since the pin fake
		// is the one that is factually incomplete here (it just never grew
		// a HOSTNAME branch), aligning Go DOWN to no-op this write would
		// make the mock LESS faithful to real hardware, not more -- so this
		// stays applied. Mirrors the same reasoning already applied to the
		// CLI `show users` gap (Go's fake serves it; the pin's never did).
		s.Hostname = string(value)
	case nsdp.TagDHCPMode:
		if len(value) == 0 {
			return
		}
		if value[0] == 0x01 {
			s.Mgmt.Mode = "dhcp"
		} else {
			s.Mgmt.Mode = "static"
		}
	case nsdp.TagVLANDestroy:
		// Write-only action carrying the 2-byte VLAN id (ngadmin
		// ATTR_VLAN_DESTROY 0x2C00).
		if len(value) < 2 {
			return
		}
		vid := int(binary.BigEndian.Uint16(value[0:2]))
		s.deleteVlan(vid)
	case nsdp.TagPortName:
		// Per-port operator description (0xB000). value is the port byte + the
		// UTF-8 name; a bare 1-byte value clears the description (nil, not "").
		// nsdp.Writer.SetPortDescription emits this (0xB000); the fake applies
		// it, mirroring Python's apply_nsdp_write, so the write's
		// verify-after-write read-back round-trips.
		if len(value) == 0 {
			return
		}
		if sim := s.Ports[int(value[0])]; sim != nil {
			if text := strings.TrimRight(string(value[1:]), "\x00"); text != "" {
				sim.Description = &text
			} else {
				sim.Description = nil
			}
		}
	}
	// REBOOT / FACTORY_RESET / unrecognized tag: deliberate no-op.
}
