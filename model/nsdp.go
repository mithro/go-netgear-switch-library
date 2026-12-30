package model

import "sort"

// LinkSpeed is the link speed code a switch sends over NSDP. It encodes in JSON
// as the number itself. Use [LinkSpeed.SpeedMbps] for the rate.
type LinkSpeed int

// The NSDP link speed codes.
const (
	// LinkSpeedDown means no link.
	LinkSpeedDown LinkSpeed = 0x00
	// LinkSpeedHalf10M is 10 Mbit/s half duplex.
	LinkSpeedHalf10M LinkSpeed = 0x01
	// LinkSpeedFull10M is 10 Mbit/s full duplex.
	LinkSpeedFull10M LinkSpeed = 0x02
	// LinkSpeedHalf100M is 100 Mbit/s half duplex.
	LinkSpeedHalf100M LinkSpeed = 0x03
	// LinkSpeedFull100M is 100 Mbit/s full duplex.
	LinkSpeedFull100M LinkSpeed = 0x04
	// LinkSpeedGigabit is 1 Gbit/s.
	LinkSpeedGigabit LinkSpeed = 0x05
	// LinkSpeedTenGigabit is 10 Gbit/s, as sent by a GS110EMX for its uplinks
	// (firmware 1.0.2.8, 2026-07-30).
	LinkSpeedTenGigabit LinkSpeed = 0x06
	// LinkSpeedTenGigabitPriorArt is another code read as 10 Gbit/s. It comes
	// from published descriptions of the protocol and has not been seen from a
	// switch.
	LinkSpeedTenGigabitPriorArt LinkSpeed = 0xFF
)

// linkSpeedMbps mirrors Python's module-level _MBPS lookup table.
var linkSpeedMbps = map[LinkSpeed]int{
	LinkSpeedDown:               0,
	LinkSpeedHalf10M:            10,
	LinkSpeedFull10M:            10,
	LinkSpeedHalf100M:           100,
	LinkSpeedFull100M:           100,
	LinkSpeedGigabit:            1000,
	LinkSpeedTenGigabit:         10000,
	LinkSpeedTenGigabitPriorArt: 10000,
}

// LinkSpeedFromByte converts the byte a switch sent. A byte with no known
// meaning is kept: a link of unknown speed, not [LinkSpeedDown]. The codes for 2.5
// and 5 Gbit/s are not known.
func LinkSpeedFromByte(b byte) LinkSpeed { return LinkSpeed(b) }

// SpeedMbps returns the rate in Mbit/s, or 0 for no link or an unknown code.
func (s LinkSpeed) SpeedMbps() int {
	return linkSpeedMbps[s]
}

// FullDuplex is whether the link is full duplex. Only the codes for 10 and 100 Mbit/s
// say so; for any other it is nil.
func (s LinkSpeed) FullDuplex() *bool {
	switch s {
	case LinkSpeedFull10M, LinkSpeedFull100M:
		return Ptr(true)
	case LinkSpeedHalf10M, LinkSpeedHalf100M:
		return Ptr(false)
	}
	return nil
}

// VLANEngine is the VLAN mode a Plus switch is in.
type VLANEngine int

// The VLAN modes.
const (
	// VLANEngineDisabled means VLANs are off.
	VLANEngineDisabled VLANEngine = 0
	// VLANEngineBasicPort is basic port-based VLANs.
	VLANEngineBasicPort VLANEngine = 1
	// VLANEngineAdvancedPort is advanced port-based VLANs.
	VLANEngineAdvancedPort VLANEngine = 2
	// VLANEngineBasic8021Q is basic 802.1Q VLANs.
	VLANEngineBasic8021Q VLANEngine = 3
	// VLANEngineAdvanced8021Q is advanced 802.1Q VLANs.
	VLANEngineAdvanced8021Q VLANEngine = 4
)

// NsdpPortStatus is one port's link state as reported over NSDP.
type NsdpPortStatus struct {
	// PortID is the port number, from 1.
	PortID int `json:"port_id"`
	// Speed is the link speed code; [LinkSpeedDown] means no link.
	// Any code that is not among the constants is a link of unknown speed.
	Speed LinkSpeed `json:"speed"`
	// FlowControl is whether flow control is on. It matched the web UI on all
	// 30 ports of three GS110EMX switches (2026-07-30), with and without a link, so
	// it is the setting. That the GS105PE and GS305EP mean the same is assumed.
	FlowControl *bool `json:"flow_control"`
}

// NsdpPortStatistics holds one port's counters. NSDP has no packet counters.
type NsdpPortStatistics struct {
	// PortID is the port number, from 1.
	PortID int `json:"port_id"`
	// BytesReceived counts bytes received.
	BytesReceived uint64 `json:"bytes_received"`
	// BytesSent counts bytes sent.
	BytesSent uint64 `json:"bytes_sent"`
	// CrcErrors counts frames received with a bad checksum.
	CrcErrors uint64 `json:"crc_errors"`
}

// NsdpVlanMembership is one VLAN's ports as reported over NSDP. The port lists
// are sorted, without duplicates.
type NsdpVlanMembership struct {
	// VlanID is the VLAN ID.
	VlanID int `json:"vlan_id"`
	// MemberPorts lists every member port, tagged or untagged.
	MemberPorts []int `json:"member_ports"`
	// TaggedPorts lists the members that send tagged frames.
	TaggedPorts []int `json:"tagged_ports"`
}

// UntaggedPorts returns the member ports that are not tagged, sorted and never
// nil. It is computed, so it does not appear in JSON.
func (m NsdpVlanMembership) UntaggedPorts() []int {
	tagged := make(map[int]bool, len(m.TaggedPorts))
	for _, p := range m.TaggedPorts {
		tagged[p] = true
	}
	out := make([]int, 0, len(m.MemberPorts))
	for _, p := range m.MemberPorts {
		if !tagged[p] {
			out = append(out, p)
		}
	}
	sort.Ints(out)
	return out
}

// NsdpPortPvid is one port's default VLAN as reported over NSDP.
type NsdpPortPvid struct {
	// PortID is the port number, from 1.
	PortID int `json:"port_id"`
	// VlanID is the default VLAN ID.
	VlanID int `json:"vlan_id"`
}

// NsdpPortMirroring is the port mirroring configuration.
type NsdpPortMirroring struct {
	// DestinationPort is the port that receives the copied traffic; 0 means
	// mirroring is off.
	DestinationPort int `json:"destination_port"`
	// SourcePorts lists the ports whose traffic is copied.
	SourcePorts []int `json:"source_ports"`
}

// NsdpIgmpSnooping is the IGMP snooping configuration.
type NsdpIgmpSnooping struct {
	// Enabled is whether IGMP snooping is on.
	Enabled bool `json:"enabled"`
	// VlanID is the VLAN snooping applies to, or nil when none is set.
	VlanID *int `json:"vlan_id"`
}

// NsdpPortName is one port's description as reported over NSDP.
type NsdpPortName struct {
	// PortID is the port number, from 1.
	PortID int `json:"port_id"`
	// Name is the description, or nil when none is set, which is how a GS110EMX
	// reports it.
	Name *string `json:"name"`
}

// NsdpDevice is everything a Plus switch reports over NSDP in one read. Model
// and Mac are always set. Any other field is nil or empty when the reply did
// not include it. See Switch.NSDPDevice.
type NsdpDevice struct {
	// Model is the model name the switch sends, such as "GS110EMX". It is not a
	// registry key.
	Model string `json:"model"`
	// Mac is the switch's MAC address.
	Mac string `json:"mac"`

	// Hostname is the switch's name.
	Hostname *string `json:"hostname"`
	// IP is the management address in dotted form.
	IP *string `json:"ip"`
	// Netmask is the subnet mask in dotted form.
	Netmask *string `json:"netmask"`
	// Gateway is the default gateway in dotted form.
	Gateway *string `json:"gateway"`
	// FirmwareVersion is the firmware version text.
	FirmwareVersion *string `json:"firmware_version"`
	// DhcpEnabled is whether the address comes from DHCP.
	DhcpEnabled *bool `json:"dhcp_enabled"`
	// PortCount is the number of ports the switch reports.
	PortCount *int `json:"port_count"`
	// SerialNumber is the serial number text.
	SerialNumber *string `json:"serial_number"`

	// VlanEngine is the VLAN mode.
	VlanEngine *VLANEngine `json:"vlan_engine"`

	// PortStatus holds each port's link state.
	PortStatus []NsdpPortStatus `json:"port_status"`
	// PortNames holds each port's description.
	PortNames []NsdpPortName `json:"port_names"`
	// PortStatistics holds each port's counters.
	PortStatistics []NsdpPortStatistics `json:"port_statistics"`
	// VlanMembers holds the VLANs and their ports.
	VlanMembers []NsdpVlanMembership `json:"vlan_members"`
	// PortPvids holds each port's default VLAN.
	PortPvids []NsdpPortPvid `json:"port_pvids"`

	// QosEngine is the QoS mode: 0 disabled, 1 port-based, 2 802.1p.
	QosEngine *int `json:"qos_engine"`

	// PortMirroring is the port mirroring configuration.
	PortMirroring *NsdpPortMirroring `json:"port_mirroring"`

	// IgmpSnooping is the IGMP snooping configuration.
	IgmpSnooping *NsdpIgmpSnooping `json:"igmp_snooping"`

	// BroadcastFiltering is whether broadcast storm filtering is on.
	BroadcastFiltering *bool `json:"broadcast_filtering"`

	// LoopDetection is whether loop detection is on.
	LoopDetection *bool `json:"loop_detection"`
}

// Canonical returns a copy in which nil collections are empty ones, so that
// they encode as [] in JSON. d is not changed.
func (d NsdpDevice) Canonical() NsdpDevice {
	out := d

	if out.PortStatus == nil {
		out.PortStatus = []NsdpPortStatus{}
	}
	if out.PortNames == nil {
		out.PortNames = []NsdpPortName{}
	}
	if out.PortStatistics == nil {
		out.PortStatistics = []NsdpPortStatistics{}
	}
	if out.PortPvids == nil {
		out.PortPvids = []NsdpPortPvid{}
	}

	if out.VlanMembers == nil {
		out.VlanMembers = []NsdpVlanMembership{}
	} else {
		members := make([]NsdpVlanMembership, len(out.VlanMembers))
		for i, m := range out.VlanMembers {
			members[i] = m.canonical()
		}
		out.VlanMembers = members
	}

	if out.PortMirroring != nil {
		pm := out.PortMirroring.canonical()
		out.PortMirroring = &pm
	}

	return out
}

// canonical returns a copy of m with nil MemberPorts/TaggedPorts replaced by
// non-nil empty slices; see NsdpDevice.Canonical.
func (m NsdpVlanMembership) canonical() NsdpVlanMembership {
	out := m
	if out.MemberPorts == nil {
		out.MemberPorts = []int{}
	}
	if out.TaggedPorts == nil {
		out.TaggedPorts = []int{}
	}
	return out
}

// canonical returns a copy of p with a nil SourcePorts replaced by a
// non-nil empty slice; see NsdpDevice.Canonical.
func (p NsdpPortMirroring) canonical() NsdpPortMirroring {
	out := p
	if out.SourcePorts == nil {
		out.SourcePorts = []int{}
	}
	return out
}
