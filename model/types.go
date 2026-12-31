package model

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"
)

// PoEDetect is the state of Power over Ethernet detection on a port (IEEE
// 802.3af/at).
type PoEDetect string

// The PoE detection states.
const (
	// PoEDetectDisabled means PoE is turned off on the port.
	PoEDetectDisabled PoEDetect = "disabled"
	// PoEDetectSearching means PoE is on and no powered device is attached.
	PoEDetectSearching PoEDetect = "searching"
	// PoEDetectDelivering means the port is supplying power.
	PoEDetectDelivering PoEDetect = "delivering"
	// PoEDetectFault means the port reports a PoE fault.
	PoEDetectFault PoEDetect = "fault"
	// PoEDetectUnknown means the switch reported a state this library does not
	// map to one of the others.
	PoEDetectUnknown PoEDetect = "unknown"
)

// VlanMode is how a port takes part in one VLAN.
type VlanMode string

// The VLAN membership modes.
const (
	// VlanUntagged means the port is a member and sends the VLAN's frames
	// without a tag.
	VlanUntagged VlanMode = "untagged"
	// VlanTagged means the port is a member and sends the VLAN's frames with an
	// 802.1Q tag.
	VlanTagged VlanMode = "tagged"
	// VlanExcluded means the port is not a member.
	VlanExcluded VlanMode = "excluded"
)

// Check returns an error wrapping [ErrConfig] unless m is one of the three modes.
func (m VlanMode) Check() error {
	switch m {
	case VlanUntagged, VlanTagged, VlanExcluded:
		return nil
	}
	return fmt.Errorf("unknown VLAN mode %q: it must be %s, %s or %s; nothing was sent: %w", string(m), VlanUntagged, VlanTagged, VlanExcluded, ErrConfig)
}

// IPMode is how the switch gets its management address.
type IPMode string

// The management address modes.
const (
	// IPModeDHCP means the address comes from DHCP.
	IPModeDHCP IPMode = "dhcp"
	// IPModeStatic means the address is configured on the switch.
	IPModeStatic IPMode = "static"
	// IPModeUnknown means the backend does not say which.
	IPModeUnknown IPMode = "unknown"
)

// Ptr returns a pointer to v, for setting an optional field from a literal:
// model.Ptr("uplink").
func Ptr[T any](v T) *T { return &v }

// PortSpeed is the speed and duplex a port is configured to use. The rate the
// link actually came up at is [PortStatus.SpeedMbps]: a port set to auto may
// run at 100 Mbit/s, and a port forced to 100 Mbit/s has no running rate while
// its link is down.
//
// Build one with [AutoPortSpeed] or [ForcedPortSpeed]. An auto value has nil
// SpeedMbps and FullDuplex; a forced value has both.
//
// Auto-negotiation limited to a list of rates cannot be expressed. The switches
// accept it, but report it as plain "Auto" (measured on a GSM7252PS,
// 2026-08-03), so a write could not be verified.
type PortSpeed struct {
	// Autonegotiate is true when the port negotiates its speed and duplex.
	Autonegotiate bool `json:"autonegotiate"`
	// SpeedMbps is the forced rate in Mbit/s, or nil for auto.
	SpeedMbps *int `json:"speed_mbps"`
	// FullDuplex is the forced duplex, true for full, or nil for auto.
	FullDuplex *bool `json:"full_duplex"`
}

// AutoPortSpeed returns the setting that negotiates speed and duplex.
func AutoPortSpeed() PortSpeed {
	return PortSpeed{Autonegotiate: true}
}

// ForcedPortSpeed returns the setting that fixes the rate, in Mbit/s, and the
// duplex. It does not check that a switch supports the rate.
func ForcedPortSpeed(speedMbps int, fullDuplex bool) PortSpeed {
	return PortSpeed{
		Autonegotiate: false,
		SpeedMbps:     Ptr(speedMbps),
		FullDuplex:    Ptr(fullDuplex),
	}
}

// Check returns an error wrapping [ErrConfig] unless p is auto, or has a rate of 1 or more
// and a duplex. Whether a switch supports the rate is not checked.
func (p PortSpeed) Check() error {
	switch {
	case p.Autonegotiate:
		return nil
	case p.SpeedMbps == nil || p.FullDuplex == nil:
		return fmt.Errorf("a fixed speed needs a rate and a duplex: %w", ErrConfig)
	case *p.SpeedMbps < 1:
		return fmt.Errorf("a fixed speed must be positive, not %d Mbit/s: %w", *p.SpeedMbps, ErrConfig)
	}
	return nil
}

// String returns "auto", or for example "100M full-duplex".
func (p PortSpeed) String() string {
	if p.Autonegotiate {
		return "auto"
	}
	speed := 0
	if p.SpeedMbps != nil {
		speed = *p.SpeedMbps
	}
	duplex := "half"
	if p.FullDuplex != nil && *p.FullDuplex {
		duplex = "full"
	}
	return fmt.Sprintf("%dM %s-duplex", speed, duplex)
}

// Equal reports whether p and o describe the same setting. Use it in place of
// ==, which would compare the pointers.
func (p PortSpeed) Equal(o PortSpeed) bool {
	if p.Autonegotiate != o.Autonegotiate {
		return false
	}
	if (p.SpeedMbps == nil) != (o.SpeedMbps == nil) {
		return false
	}
	if p.SpeedMbps != nil && *p.SpeedMbps != *o.SpeedMbps {
		return false
	}
	if (p.FullDuplex == nil) != (o.FullDuplex == nil) {
		return false
	}
	if p.FullDuplex != nil && *p.FullDuplex != *o.FullDuplex {
		return false
	}
	return true
}

// PortStatus is the state of one port. A nil field means the backend did not
// report it.
type PortStatus struct {
	// Port is the port number, from 1.
	Port int `json:"port"`
	// Name is the switch's own name for the port, such as "1/0/12" or "1/g14".
	Name *string `json:"name"`
	// AdminEnabled is whether the port is turned on. A port that the switch turned
	// off itself is not. If AdminUnknown is set, AdminEnabled is true but says
	// nothing.
	AdminEnabled bool `json:"admin_enabled"`
	// AdminUnknown is whether the switch did not say if the port is turned on.
	// That is so for every port over NSDP, which does not tell a disabled port
	// from one without link. Another backend sets it only for a port whose value
	// is missing or not known.
	AdminUnknown bool `json:"admin_unknown"`
	// AdminText is the switch's own word, if it says more than AdminEnabled: a word
	// or number that is not known, such as "NA", or "D-Disable" for a port that the
	// switch turned off itself, or "testing" for ifAdminStatus 3. Otherwise it is "".
	AdminText string `json:"admin_text,omitempty"`
	// LinkUp is whether the port has link.
	LinkUp bool `json:"link_up"`
	// SpeedMbps is the rate the link is running at, in Mbit/s. The configured
	// rate is SpeedConfig.
	SpeedMbps *int `json:"speed_mbps"`
	// Description is the text an operator gave the port.
	Description *string `json:"description"`
	// FullDuplex is whether the link negotiated full duplex. It is nil on a
	// port without link and where the backend cannot tell.
	//
	// SNMP reports it only where the agent serves dot3StatsDuplexStatus: the
	// GS728TPP does, the M4300 does not (measured 2026-08-02). The web pages of the
	// managed switches name it for some speeds only, NSDP for 10 and 100 Mbit/s
	// only, and the GS105PE's page never.
	FullDuplex *bool `json:"full_duplex"`
	// FlowControl is whether the port is set to use IEEE 802.3x flow control. It
	// is nil on the GSM7252PS's web page, and over SNMP where the switch does not
	// have the columns for it. A GS728TPP has the standard ones and a GSM7252PS does not.
	// On the GSM7252PS, S3300 and M4300 the library also asks for Netgear's own, which
	// nobody has seen yet.
	FlowControl *bool `json:"flow_control"`
	// FlowControlActive is whether the link uses flow control now, which it does if
	// both ends agreed. Only the GS728TPP tells. It is nil on a port without link.
	FlowControlActive *bool `json:"flow_control_active"`
	// SpeedConfig is the configured speed and duplex, as opposed to what the link
	// negotiated. The command line and the web pages report it. Over SNMP it is from
	// Netgear's port table, which only the GSM7252PS, S3300 and M4300 may have, and nil
	// if the switch does not show that. It is nil over NSDP, and for a disabled port on
	// the web pages of the Plus switches, where that is one of the choices for the speed.
	SpeedConfig *PortSpeed `json:"speed_config"`
	// OperStatus is the IF-MIB ifOperStatus value (RFC 2863): 1 up, 2 down, 3
	// testing, 4 unknown, 5 dormant, 6 notPresent, 7 lowerLayerDown. Only SNMP
	// reports it. LinkUp is true only for 1.
	OperStatus *int `json:"oper_status"`
}

// PoEStatus is the Power over Ethernet state and configuration of one port.
type PoEStatus struct {
	// Port is the port number, from 1.
	Port int `json:"port"`
	// AdminEnabled is whether PoE is enabled in the configuration.
	AdminEnabled bool `json:"admin_enabled"`
	// Detect is what the port is doing now.
	Detect PoEDetect `json:"detect"`
	// PowerMw is the power being drawn, in milliwatts. It is nil when the
	// backend does not report power, as over SNMP on the GS728TPP.
	PowerMw *int `json:"power_mw"`

	// The fields below are the configuration, and nil where the backend does not
	// carry them. A word that is not one of the constants is the switch's own.

	// PowerMode is the configured power-up mode.
	PowerMode *PoEPowerMode `json:"power_mode"`
	// Priority says how long the port keeps its power in a shortage.
	Priority *PoEPriority `json:"priority"`
	// LimitType says where the port's power limit comes from.
	LimitType *PoELimitType `json:"limit_type"`
	// PowerLimitMw is the configured limit, in milliwatts.
	PowerLimitMw *int `json:"power_limit_mw"`
	// MaxPowerMw is the most the port can deliver, in milliwatts.
	MaxPowerMw *int `json:"max_power_mw"`
	// DetectionType is how the port looks for a powered device.
	DetectionType *PoEDetectionType `json:"detection_type"`
	// PdClass is the class of the attached device. Read it only while the port
	// is delivering: an idle port of a GS728TPP reports class 0, where the other
	// models report unknown.
	PdClass *PoEClass `json:"pd_class"`
}

// Delivering reports whether the port is supplying power.
func (p PoEStatus) Delivering() bool { return p.Detect == PoEDetectDelivering }

// PoeCycleComplete reports whether a port has come back after its PoE was
// turned off and on. before is the state read before the cycle and now is the
// latest reading; either may be nil.
//
// A port that was supplying power must supply it again. Any other port only has
// to be searching or delivering, since a port with nothing attached never
// delivers. On a GS728TPP (firmware 6.0.1.30, 2026-08-03) a cycled empty port
// correctly ended up searching. A nil now is never complete.
func PoeCycleComplete(before, now *PoEStatus) bool {
	if now == nil {
		return false
	}
	if before != nil && before.Delivering() {
		return now.Delivering()
	}
	return now.Detect == PoEDetectDelivering || now.Detect == PoEDetectSearching
}

// VLANInfo is one VLAN and its member ports. The port lists are sorted and
// never nil when they come from a read.
type VLANInfo struct {
	// VlanID is the 802.1Q VLAN ID.
	VlanID int `json:"vlan_id"`
	// Name is the VLAN's name, or nil when the backend does not report one.
	Name *string `json:"name"`
	// MemberPorts lists every member port, tagged or untagged.
	MemberPorts []int `json:"member_ports"`
	// TaggedPorts lists the members that send tagged frames.
	TaggedPorts []int `json:"tagged_ports"`
	// UntaggedPorts lists the members that send untagged frames.
	UntaggedPorts []int `json:"untagged_ports"`
}

// LLDPNeighbor is a device that announced itself over LLDP on one port. A nil
// field was not announced or not reported.
//
// The neighbour chooses all of this, so do not trust it. Over the command line, one
// that puts a line break in a text can also make up further neighbours, on any port.
// They cannot be told from true ones. On the web page of the GSM7252PS, a quote can cut
// that text short, and one that adds or replaces a neighbour makes the read fail.
// SNMP has neither fault.
type LLDPNeighbor struct {
	// LocalPort is the port of this switch the neighbour is on.
	LocalPort int `json:"local_port"`
	// RemoteSysName is the neighbour's system name.
	RemoteSysName *string `json:"remote_sys_name"`
	// RemotePortDesc is the neighbour's description of its port.
	RemotePortDesc *string `json:"remote_port_desc"`
	// RemoteChassisID is the neighbour's chassis ID, usually a MAC address.
	RemoteChassisID *string `json:"remote_chassis_id"`
	// RemotePortID is the neighbour's port ID.
	RemotePortID *string `json:"remote_port_id"`

	// RemoteChassisIDKind is what the chassis ID is, by its LLDP subtype:
	// "chassis-component", "interface-alias", "port-component", "mac-address",
	// "network-address", "interface-name" or "local". The command line does not tell.
	// Over SNMP, an ID whose kind is not known, such as "unknown (9)", is given as its
	// octets, "XX:XX:XX", and so is one that is not what its kind promises.
	RemoteChassisIDKind *string `json:"remote_chassis_id_kind"`
	// RemotePortIDKind is the same for the port ID, which has "agent-circuit-id" too
	// but no "chassis-component". Only SNMP and the GS728TPP's web page tell.
	RemotePortIDKind *string `json:"remote_port_id_kind"`
	// RemoteSysNameCut is whether the switch cut the end off the name, as the command
	// line does, and put "..." there. RemoteSysName keeps the dots. A name that itself
	// ends in "..." cannot be told apart on the command line.
	RemoteSysNameCut bool `json:"remote_sys_name_cut"`
	// RemoteChassisIDCut is the same for the chassis ID.
	RemoteChassisIDCut bool `json:"remote_chassis_id_cut"`
	// RemotePortIDCut is the same for the port ID.
	RemotePortIDCut bool `json:"remote_port_id_cut"`
	// RemoteSysDesc is the neighbour's description of itself, often its operating
	// system. Only SNMP and the GS728TPP's web page have it.
	RemoteSysDesc *string `json:"remote_sys_desc"`
	// RemoteCapabilities is what the neighbour can be: "other", "repeater", "bridge",
	// "wlan-access-point", "router", "telephone", "docsis-cable-device",
	// "station-only", "c-vlan", "s-vlan" or "two-port-mac-relay". It is empty for a
	// neighbour that has none, and nil where it is not reported. Only SNMP and the
	// GS728TPP's web page have it.
	RemoteCapabilities []string `json:"remote_capabilities" nil:"null"`
	// RemoteCapabilitiesEnabled is which of them are turned on.
	RemoteCapabilitiesEnabled []string `json:"remote_capabilities_enabled" nil:"null"`
	// RemoteMgmtAddresses are the addresses to manage the neighbour at. It is empty for
	// a neighbour that announced none, and nil if that is not known: the backend does
	// not tell, or the switch gave an address that cannot be read. SNMP gives all of
	// them, and nil for all neighbours if the switch lists no address at all. The web
	// pages of the FASTPATH models give one. An address that is neither IPv4 nor IPv6
	// comes with its IANA family number, as "family 6: XX:XX:XX".
	RemoteMgmtAddresses []string `json:"remote_mgmt_addresses" nil:"null"`
}

// MacEntry is one row of the MAC address table: an address the switch learned
// and where.
type MacEntry struct {
	// Mac is the address, as "XX:XX:XX:XX:XX:XX".
	Mac string `json:"mac"`
	// Port is the port the address was learned on.
	Port int `json:"port"`
	// VlanID is the VLAN it was learned in, or nil when the backend does not
	// report it.
	VlanID *int `json:"vlan_id"`
}

// Sensor is one environmental reading. Check Unit before using Value: some
// backends report only whether a part is healthy.
type Sensor struct {
	// Name is the switch's name for the sensor.
	Name string `json:"name"`
	// Kind is "temperature", "fan" or "power".
	Kind string `json:"kind"`
	// Value is the reading, in Unit.
	Value float64 `json:"value"`
	// Unit says what Value means:
	//
	//   - "C": degrees Celsius
	//   - "RPM": fan speed
	//   - "W": watts
	//   - "state": 1 for healthy, 0 for not
	//   - "inventory": the part exists but has no reading, and Value is NaN
	//     (GS728TPP over SNMP)
	Unit string `json:"unit"`
}

// PortStats holds one port's counters. Each field has one meaning on every backend,
// and is nil, never zero, where the backend has no such counter.
//
// Each counter is read by itself while traffic goes on, so they are not all of the
// same moment. A counter goes back to 0 when somebody clears it, when the switch
// restarts, and when it is full: over SNMP the counters of bytes and packets have 64
// bits, and those of errors and discards 32. One reading does not tell these apart.
type PortStats struct {
	// Port is the port number, from 1.
	Port int `json:"port"`
	// RxBytes counts bytes received.
	RxBytes *uint64 `json:"rx_bytes"`
	// TxBytes counts bytes sent.
	TxBytes *uint64 `json:"tx_bytes"`
	// RxPackets counts all packets received without errors: unicast, multicast and
	// broadcast. Over SNMP it is the sum of the three, which are read one after the
	// other, and nil if the switch does not have all three for the port or the sum does
	// not fit in 64 bits. By the standard (RFC 2863) SNMP counts only packets that were
	// passed on, so those of RxDiscards are not in it; that the switches count these too
	// is assumed. It is nil over NSDP and on the Plus switches' web pages.
	RxPackets *uint64 `json:"rx_packets"`
	// TxPackets counts all packets sent: without errors on the command line, whose
	// words are "Transmitted Successfully". Over SNMP it is a sum as for RxPackets, and
	// by the standard it is of the packets that were to be sent, with those that were
	// discarded or not sent. That the switches leave these out is assumed.
	TxPackets *uint64 `json:"tx_packets"`
	// RxErrors counts packets received with any error. The Plus switches (NSDP and
	// their web pages) count only one kind, so it is nil there: see RxFCSErrors.
	RxErrors *uint64 `json:"rx_errors"`
	// TxErrors counts packets that could not be sent because of errors.
	TxErrors *uint64 `json:"tx_errors"`

	// RxUnicast counts the unicast packets of RxPackets.
	RxUnicast *uint64 `json:"rx_unicast"`
	// RxMulticast counts the multicast packets of RxPackets.
	RxMulticast *uint64 `json:"rx_multicast"`
	// RxBroadcast counts the broadcast packets of RxPackets. It is the only one of the
	// three that the web pages of the managed switches show.
	RxBroadcast *uint64 `json:"rx_broadcast"`
	// TxUnicast counts the unicast packets of TxPackets. Over SNMP it can have packets
	// that were not sent, as TxPackets says.
	TxUnicast *uint64 `json:"tx_unicast"`
	// TxMulticast counts the multicast packets of TxPackets, as TxUnicast.
	TxMulticast *uint64 `json:"tx_multicast"`
	// TxBroadcast counts the broadcast packets of TxPackets, as TxUnicast.
	TxBroadcast *uint64 `json:"tx_broadcast"`
	// RxDiscards counts packets received without errors that the switch dropped, for
	// want of memory for example. That SNMP and the command line count the same ones
	// is assumed: every captured number is 0.
	RxDiscards *uint64 `json:"rx_discards"`
	// TxDiscards counts packets that the switch dropped instead of sending them, with
	// the same assumption.
	TxDiscards *uint64 `json:"tx_discards"`
	// RxFCSErrors counts packets received with a wrong checksum (FCS, or CRC) and a
	// normal length. The command line counts fragments, jabbers and alignment errors
	// apart from it; whether the "CRC Error Packets" of the Plus switches include those
	// is not known. They are part of RxErrors where the switch has that. It is the only
	// error counter of the Plus switches. Over SNMP it is nil if the switch does not have
	// the table (EtherLike-MIB); that it counts the same as the command line there is
	// assumed, since the definitions agree. There it has only 32 bits, as
	// RxAlignmentErrors and the parts of Collisions, and starts again at 0 after
	// 4294967295. It is nil on the web pages of the managed switches.
	RxFCSErrors *uint64 `json:"rx_fcs_errors"`
	// RxAlignmentErrors counts packets received with a broken last byte. It is a part of
	// RxErrors that the command line and, as RxFCSErrors, SNMP show. By the standard (RFC
	// 3635) it stays 0 over SNMP on links of 1 Gbit/s and more. The next three are parts of
	// RxErrors that only the command line shows.
	RxAlignmentErrors *uint64 `json:"rx_alignment_errors"`
	// RxTooShort counts packets under 64 bytes with a right checksum.
	RxTooShort *uint64 `json:"rx_too_short"`
	// RxFragments counts packets under 64 bytes with a wrong checksum.
	RxFragments *uint64 `json:"rx_fragments"`
	// RxJabbers counts packets that are too long and have a wrong checksum.
	RxJabbers *uint64 `json:"rx_jabbers"`
	// Collisions counts packets that were sent after one or more collisions, which
	// only a half-duplex link has. Packets given up after too many collisions
	// ("Excessive Collision Frames") are left out, because they were not sent. On the
	// command line and over SNMP it is the sum of "Single" and "Multiple Collision
	// Frames", over SNMP as RxFCSErrors. That the web pages of the managed switches count
	// the same is assumed: every captured number is 0.
	Collisions *uint64 `json:"collisions"`
	// LinkDownEvents counts how often the link went down. Only the web pages of the
	// S3300 and the M4300 show it.
	LinkDownEvents *uint64 `json:"link_down_events"`
}

// MgmtIPConfig is the switch's own management address. A nil field was not
// reported by the backend.
type MgmtIPConfig struct {
	// Mode is how the address was obtained.
	Mode IPMode `json:"mode"`
	// Address is the IPv4 address in dotted form.
	Address *string `json:"address"`
	// Netmask is the subnet mask in dotted form.
	Netmask *string `json:"netmask"`
	// Gateway is the default gateway in dotted form.
	Gateway *string `json:"gateway"`
	// BaseMac is the switch's own MAC address, in upper case as
	// "XX:XX:XX:XX:XX:XX".
	BaseMac *string `json:"base_mac"`
}

// ServiceStatus says whether one of the switch's management services is on.
type ServiceStatus struct {
	// Name is "http", "https", "telnet" or "ssh".
	Name string `json:"name"`
	// Enabled is whether the service is on.
	Enabled bool `json:"enabled"`
	// Port is the TCP port the service listens on, or nil when the firmware
	// does not say. The GSM7252PS omits the SSH port that an M4300-24X prints.
	Port *int `json:"port"`
}

// PrivilegedAccessModes is the set of access-mode words, in lower case, that
// mean full privilege. The words depend on the firmware and on the backend. For
// the same accounts, read on 2026-08-02 and 2026-08-03:
//
//	backend            m4300-24x admin   gsm7252ps admin   guest
//	command line       Privilege-15      Read/Write        Privilege-1 / Read Only
//	web UI             Super User        Super User        Read Only
//
// Treat it as read-only and use [PrivilegedAccess] to look a word up.
var PrivilegedAccessModes = map[string]struct{}{
	"privilege-15": {},
	"read/write":   {},
	"super user":   {},
}

// UnprivilegedAccessModes is the set of access-mode words, in lower case, that
// mean read-only or no access. Treat it as read-only.
var UnprivilegedAccessModes = map[string]struct{}{
	"privilege-1": {},
	"read only":   {},
	"no access":   {},
}

// PrivilegedAccess reports whether accessMode is a full-privilege level,
// ignoring case. It returns nil for a word that has not been seen on a switch.
func PrivilegedAccess(accessMode string) *bool {
	text := strings.ToLower(strings.TrimSpace(accessMode))
	if _, ok := PrivilegedAccessModes[text]; ok {
		return Ptr(true)
	}
	if _, ok := UnprivilegedAccessModes[text]; ok {
		return Ptr(false)
	}
	return nil
}

// SwitchUser is one local login account on the switch. Passwords are never
// reported.
type SwitchUser struct {
	// Name is the login name.
	Name string `json:"name"`
	// AccessMode is the access level in the switch's own words, which differ
	// between firmwares and backends. Use Privileged to compare accounts.
	AccessMode string `json:"access_mode"`
	// Privileged is whether AccessMode means full privilege, or nil when the
	// word is not one this library knows.
	Privileged *bool `json:"privileged"`
	// SNMPv3Access is the account's SNMPv3 access mode, or nil when the switch
	// prints none.
	SNMPv3Access *string `json:"snmpv3_access"`
	// SNMPv3Auth is the account's SNMPv3 authentication protocol, or nil when
	// the switch prints none.
	SNMPv3Auth *string `json:"snmpv3_auth"`
	// SNMPv3Encryption is the account's SNMPv3 encryption protocol, or nil when
	// the switch prints none.
	SNMPv3Encryption *string `json:"snmpv3_encryption"`
}

// SyslogServer is one remote collector the switch sends its log to.
type SyslogServer struct {
	// Host is the collector's address or name.
	Host string `json:"host"`
	// Port is the collector's UDP port.
	Port int `json:"port"`
	// Severity is the least important level that is sent, from 0 (emergency) to
	// 7 (debug). The switch sends messages at this level and every more
	// important one.
	Severity int `json:"severity"`
	// Active is whether the switch marks the entry active.
	Active bool `json:"active"`
	// Index is the entry's row number in the switch's table, or nil when the
	// backend does not report it. Numbers can have gaps after a removal, so
	// never derive one from a position in a list: an M4300-24X held rows 1 and
	// 3 with no row 2 (2026-08-05).
	Index *int `json:"index"`
}

// Usual arguments for adding a syslog collector.
const (
	// DefaultSyslogPort is the standard syslog UDP port.
	DefaultSyslogPort = 514
	// DefaultSyslogSeverity is level 6, informational.
	DefaultSyslogSeverity = 6
)

// SyslogSeverityNames maps lower-case severity names to their standard numbers.
// Both "info" and "informational" are 6. Treat it as read-only and use
// [SyslogSeverity] to look a name up.
var SyslogSeverityNames = map[string]int{
	"emergency":     0,
	"alert":         1,
	"critical":      2,
	"error":         3,
	"warning":       4,
	"notice":        5,
	"info":          6,
	"informational": 6,
	"debug":         7,
}

// SyslogSeverityWords maps severity numbers to the words used in switch
// commands, such as 6 to "info". Treat it as read-only.
var SyslogSeverityWords = map[int]string{
	0: "emergency",
	1: "alert",
	2: "critical",
	3: "error",
	4: "warning",
	5: "notice",
	6: "info",
	7: "debug",
}

// SyslogSeverityLabels maps severity numbers to the words the web UI uses, such
// as 6 to "Info". Treat it as read-only.
var SyslogSeverityLabels = map[int]string{
	0: "Emergency",
	1: "Alert",
	2: "Critical",
	3: "Error",
	4: "Warning",
	5: "Notice",
	6: "Info",
	7: "Debug",
}

// SyslogSeverityLabel returns the web UI's word for a severity number, or an
// error outside 0 to 7.
func SyslogSeverityLabel(level int) (string, error) {
	word, ok := SyslogSeverityLabels[level]
	if !ok {
		return "", ArgumentError(fmt.Errorf("syslog severity %d is outside the standard range 0-7", level))
	}
	return word, nil
}

// SyslogSeverityWord returns the word a switch command uses for a severity
// number, or an error outside 0 to 7.
func SyslogSeverityWord(level int) (string, error) {
	word, ok := SyslogSeverityWords[level]
	if !ok {
		return "", ArgumentError(fmt.Errorf("syslog severity %d is outside the standard range 0-7", level))
	}
	return word, nil
}

// SyslogSeverity returns the standard number for a severity name, ignoring
// case. An unknown name is an error, not 0, because 0 means emergencies only.
func SyslogSeverity(name string) (int, error) {
	text := strings.ToLower(strings.TrimSpace(name))
	if level, ok := SyslogSeverityNames[text]; ok {
		return level, nil
	}
	names := make([]string, 0, len(SyslogSeverityNames))
	for k := range SyslogSeverityNames {
		names = append(names, k)
	}
	sort.Strings(names)
	return 0, fmt.Errorf("unknown syslog severity %q; measured names are %v", name, names)
}

// SyslogConfig is the remote logging configuration: whether it is on, and where
// the log goes. It does not cover console or buffered logging.
type SyslogConfig struct {
	// Enabled is whether remote logging is on.
	Enabled bool `json:"enabled"`
	// LocalPort is the UDP port the switch sends from. The collectors' ports
	// are in Servers.
	LocalPort int `json:"local_port"`
	// Servers lists the configured collectors.
	Servers []SyslogServer `json:"servers"`
}

// DetectedModel is the result of identifying a switch over SNMP. The
// sysObjectID is tried first, against a table of known product IDs, then the
// sysDescr text.
type DetectedModel struct {
	// Key is the registry key, for [GetModel], or nil when the switch was not
	// recognised.
	Key *string `json:"key"`
	// SysDescr is the switch's description text, or nil if it sent none.
	SysDescr *string `json:"sys_descr"`
	// SysObjectID is the switch's product OID, or nil if it sent none.
	SysObjectID *string `json:"sys_object_id"`
}

// Matched reports whether the switch was recognised, that is, whether Key is
// set.
func (d DetectedModel) Matched() bool { return d.Key != nil }

// Pvid is a port's default VLAN: the VLAN that untagged frames arriving on the
// port join. It encodes in JSON as the array [port, vlan].
type Pvid struct {
	// Port is the port number, from 1.
	Port int
	// Vlan is the VLAN ID.
	Vlan int
}

// MarshalJSON encodes p as [port, vlan].
func (p Pvid) MarshalJSON() ([]byte, error) {
	return json.Marshal([2]int{p.Port, p.Vlan})
}

// UnmarshalJSON decodes p from [port, vlan].
func (p *Pvid) UnmarshalJSON(b []byte) error {
	var pair [2]int
	if err := json.Unmarshal(b, &pair); err != nil {
		return err
	}
	p.Port, p.Vlan = pair[0], pair[1]
	return nil
}

// SwitchData is a snapshot of a switch, as returned by Switch.Snapshot. A
// collection is empty or nil when the backend cannot read it, which looks the
// same as a switch with no entries; ask package capabilities to tell them
// apart. Call Canonical before encoding to JSON to get [] in place of null.
type SwitchData struct {
	// Model is the registry key.
	Model string `json:"model"`
	// Host is the address the snapshot was read from.
	Host string `json:"host"`
	// Ports holds the state of each port.
	Ports []PortStatus `json:"ports"`
	// PoE holds the PoE state of each port that has it.
	PoE []PoEStatus `json:"poe"`
	// Vlans holds the VLANs and their members.
	Vlans []VLANInfo `json:"vlans"`
	// Pvids holds each port's default VLAN.
	Pvids []Pvid `json:"pvids"`
	// Lldp holds the LLDP neighbours.
	Lldp []LLDPNeighbor `json:"lldp"`
	// Macs holds the MAC address table.
	Macs []MacEntry `json:"macs"`
	// Sensors holds the environmental readings.
	Sensors []Sensor `json:"sensors"`
	// Stats holds the port counters.
	Stats []PortStats `json:"stats"`
	// MgmtIP is the management address, or nil when the backend cannot read it.
	MgmtIP *MgmtIPConfig `json:"mgmt_ip"`
}

// Canonical returns a copy in which every nil collection is an empty one, so
// that it encodes as [] in JSON. sd is not changed.
func (sd SwitchData) Canonical() SwitchData {
	out := sd
	if out.Ports == nil {
		out.Ports = []PortStatus{}
	}
	if out.PoE == nil {
		out.PoE = []PoEStatus{}
	}
	if out.Vlans == nil {
		out.Vlans = []VLANInfo{}
	}
	if out.Pvids == nil {
		out.Pvids = []Pvid{}
	}
	if out.Lldp == nil {
		out.Lldp = []LLDPNeighbor{}
	}
	if out.Macs == nil {
		out.Macs = []MacEntry{}
	}
	if out.Sensors == nil {
		out.Sensors = []Sensor{}
	}
	if out.Stats == nil {
		out.Stats = []PortStats{}
	}
	return out
}
