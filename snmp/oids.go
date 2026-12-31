// oids.go holds the standard-MIB and Netgear vendor OID tables used to
// read a switch over SNMP, ported field-for-field from
// src/netgear_switch/protocols/snmp/oids.py (the normative source; that
// repo is read-only from here). Any discrepancy between this file and the
// Python source is a bug in this file. See package snmp's doc comment
// (doc.go) for the package overview.

package snmp

import (
	"fmt"
	"strings"

	"github.com/mithro/go-netgear-switch-library/model"
)

// OIDs and enum values from the standard MIBs, and the FASTPATH switchport
// table.
//
// An OID ending in ".0" is a scalar, to be fetched with Get. The others are
// table columns, to be walked; the index follows the column.
const (
	// SysDescr is sysDescr, a text that usually includes the model name. See
	// [DetectModelFromSysDescr].
	SysDescr = "1.3.6.1.2.1.1.1.0"
	// SysObjectID is sysObjectID, the manufacturer's product identifier. See
	// [DetectModelFromSysObjectID].
	SysObjectID = "1.3.6.1.2.1.1.2.0"

	// SysName is sysName, the switch's host name.
	//
	// It is a standard scalar, so it also works on the gs728tpp, which has no
	// vendor subtree. The Python project found it writable on 2026-08-02 on
	// gsm7228ps, m4300-24x, m4300-16x, gsm7252ps and gs728tpp, by writing back
	// the value each already had.
	//
	// It is not always the "hostname" of the FASTPATH running configuration: on
	// an m4300-16x the two differed, and a gsm7252ps had no hostname line at
	// all. It matches what the CLI prints for "show hosts".
	SysName = "1.3.6.1.2.1.1.5.0"

	// SysUpTime is sysUpTime, the time since the agent started in hundredths of
	// a second. It wraps after about 497 days.
	SysUpTime = "1.3.6.1.2.1.1.3.0"

	// IfType is ifType. Physical ports have the value [EthernetCsmacd]; link
	// aggregation groups, the CPU and VLAN interfaces have others.
	IfType = "1.3.6.1.2.1.2.2.1.3"
	// IfAdminStatus is ifAdminStatus (1=up, 2=down).
	IfAdminStatus = "1.3.6.1.2.1.2.2.1.7"
	// IfOperStatus is ifOperStatus (1=up, 2=down).
	IfOperStatus = "1.3.6.1.2.1.2.2.1.8"
	// IfInErrors is ifInErrors, received packets with errors.
	IfInErrors = "1.3.6.1.2.1.2.2.1.14"
	// IfInDiscards is ifInDiscards, packets received without errors but dropped.
	IfInDiscards = "1.3.6.1.2.1.2.2.1.13"
	// IfOutDiscards is ifOutDiscards, packets dropped instead of being sent.
	IfOutDiscards = "1.3.6.1.2.1.2.2.1.19"
	// IfOutErrors is ifOutErrors, packets not sent because of errors.
	IfOutErrors = "1.3.6.1.2.1.2.2.1.20"
	// IfName is ifName, the switch's name for the interface, such as "1/0/1".
	IfName = "1.3.6.1.2.1.31.1.1.1.1"
	// IfHCInOctets is ifHCInOctets, bytes received (64-bit).
	IfHCInOctets = "1.3.6.1.2.1.31.1.1.1.6"
	// IfHCInUcast is ifHCInUcastPkts, unicast packets received (64-bit).
	IfHCInUcast = "1.3.6.1.2.1.31.1.1.1.7"
	// IfHCInMulticast is ifHCInMulticastPkts, multicast packets received (64-bit).
	IfHCInMulticast = "1.3.6.1.2.1.31.1.1.1.8"
	// IfHCInBroadcast is ifHCInBroadcastPkts, broadcast packets received (64-bit).
	IfHCInBroadcast = "1.3.6.1.2.1.31.1.1.1.9"
	// IfHCOutMulticast is ifHCOutMulticastPkts, multicast packets sent (64-bit).
	IfHCOutMulticast = "1.3.6.1.2.1.31.1.1.1.12"
	// IfHCOutBroadcast is ifHCOutBroadcastPkts, broadcast packets sent (64-bit).
	IfHCOutBroadcast = "1.3.6.1.2.1.31.1.1.1.13"
	// IfHCOutOctets is ifHCOutOctets, bytes sent (64-bit).
	IfHCOutOctets = "1.3.6.1.2.1.31.1.1.1.10"
	// IfHCOutUcast is ifHCOutUcastPkts, unicast packets sent (64-bit).
	IfHCOutUcast = "1.3.6.1.2.1.31.1.1.1.11"
	// IfHighSpeed is ifHighSpeed, in Mbit/s. A port that is down can still
	// report its configured rate here.
	IfHighSpeed = "1.3.6.1.2.1.31.1.1.1.15"
	// IfAlias is ifAlias, the description an operator gave the port. It is
	// writable.
	IfAlias = "1.3.6.1.2.1.31.1.1.1.18"

	// EtherLike-MIB (RFC 3635) counters of errors and collisions, in dot3StatsTable, whose
	// index is the ifIndex. That a GSM7252PS (2026-08-03) and an M4300 (2026-08-02) have such
	// counters in it was measured; the values were not saved.

	// Dot3StatsAlignmentErrors is dot3StatsAlignmentErrors.
	Dot3StatsAlignmentErrors = "1.3.6.1.2.1.10.7.2.1.2"
	// Dot3StatsFCSErrors is dot3StatsFCSErrors, without frames that are too long or too
	// short.
	Dot3StatsFCSErrors = "1.3.6.1.2.1.10.7.2.1.3"
	// Dot3StatsSingleCollision is dot3StatsSingleCollisionFrames: frames sent after one
	// collision.
	Dot3StatsSingleCollision = "1.3.6.1.2.1.10.7.2.1.4"
	// Dot3StatsMultipleCollision is dot3StatsMultipleCollisionFrames: frames sent after
	// more than one.
	Dot3StatsMultipleCollision = "1.3.6.1.2.1.10.7.2.1.5"

	// EtherLike-MIB duplex and flow control. Not every agent has
	// these columns. Measured 2026-08-03: a GS728TPP has them for all its
	// interfaces; a GSM7252PS has neither, only counters.

	// Dot3StatsDuplexStatus is dot3StatsDuplexStatus: 1 unknown, 2 half duplex,
	// 3 full duplex.
	Dot3StatsDuplexStatus = "1.3.6.1.2.1.10.7.2.1.19"
	// Dot3PauseAdminMode is dot3PauseAdminMode, the configured flow control.
	// This package neither reads nor writes it.
	Dot3PauseAdminMode = "1.3.6.1.2.1.10.7.10.1.1"
	// Dot3PauseOperMode is dot3PauseOperMode, the flow control in use: 1
	// disabled, 2 sending, 3 receiving, 4 both.
	Dot3PauseOperMode = "1.3.6.1.2.1.10.7.10.1.2"

	// Dot1dBaseBridgeAddress is dot1dBaseBridgeAddress, the switch's base MAC
	// address. It is a scalar, given here without its ".0" so that it can be
	// walked.
	Dot1dBaseBridgeAddress = "1.3.6.1.2.1.17.1.1"
	// Dot1dBasePortIfIndex is dot1dBasePortIfIndex, which maps a bridge port
	// number to an interface index.
	Dot1dBasePortIfIndex = "1.3.6.1.2.1.17.1.4.1.2"
	// Dot1qTpFdbPort is dot1qTpFdbPort, the bridge port on which a MAC address
	// was learned. The index is the VLAN followed by the six bytes of the
	// address.
	Dot1qTpFdbPort = "1.3.6.1.2.1.17.7.1.2.2.1.2"
	// Dot1qVlanStaticName is dot1qVlanStaticName, the name of a configured
	// VLAN. The index is the VLAN ID.
	Dot1qVlanStaticName = "1.3.6.1.2.1.17.7.1.4.3.1.1"
	// Dot1qVlanStaticEgress is dot1qVlanStaticEgressPorts, the bitmap of a
	// configured VLAN's member ports, tagged and untagged. See
	// [DecodePortBitmap].
	Dot1qVlanStaticEgress = "1.3.6.1.2.1.17.7.1.4.3.1.2"
	// Dot1qVlanStaticUntagged is dot1qVlanStaticUntaggedPorts, the bitmap of a
	// configured VLAN's untagged ports.
	Dot1qVlanStaticUntagged = "1.3.6.1.2.1.17.7.1.4.3.1.4"
	// Dot1qVlanCurrentEgress is dot1qVlanCurrentEgressPorts, the member ports
	// of a VLAN in operation. The index is a time mark followed by the VLAN ID.
	//
	// A VLAN can be here and not in the static table: on a GS728TPP (10.2.5.10,
	// firmware 6.0.1.30) VLAN 1 is. See [ParseVlans].
	Dot1qVlanCurrentEgress = "1.3.6.1.2.1.17.7.1.4.2.1.4"
	// Dot1qVlanCurrentUntagged is dot1qVlanCurrentUntaggedPorts, the untagged
	// ports of a VLAN in operation, indexed as [Dot1qVlanCurrentEgress].
	Dot1qVlanCurrentUntagged = "1.3.6.1.2.1.17.7.1.4.2.1.5"
	// Dot1qVlanStatus is dot1qVlanStatus: 1 other, 2 permanent, 3 dynamic by
	// GVRP. This package does not read it.
	Dot1qVlanStatus = "1.3.6.1.2.1.17.7.1.4.2.1.6"
	// Dot1qPvid is dot1qPvid, the VLAN given to untagged frames arriving on a
	// port. It is written as Gauge32.
	Dot1qPvid = "1.3.6.1.2.1.17.7.1.4.5.1.1"
	// Dot1qVlanStaticRowStatus is dot1qVlanStaticRowStatus, written to create
	// and destroy a VLAN.
	Dot1qVlanStaticRowStatus = "1.3.6.1.2.1.17.7.1.4.3.1.5"
	// RowStatusCreateAndGo is the RowStatus value (RFC 2579) that creates a row
	// and makes it active.
	RowStatusCreateAndGo = 4
	// RowStatusDestroy is the RowStatus value (RFC 2579) that deletes a row.
	RowStatusDestroy = 6

	// ENTITY-MIB entPhysicalTable columns (RFC 4133). On the GS728TPP, which
	// has no vendor OIDs, this inventory is all SNMP says about the fans and
	// power supplies: it lists them but gives no reading.

	// EntPhysicalDescr is entPhysicalDescr, the description of a physical
	// component.
	EntPhysicalDescr = "1.3.6.1.2.1.47.1.1.1.1.2"
	// EntPhysicalClass is entPhysicalClass, the kind of a physical component.
	// See [EntClassPowerSupply] and [EntClassFan].
	EntPhysicalClass = "1.3.6.1.2.1.47.1.1.1.1.5"
	// EntPhysicalName is entPhysicalName, the name of a physical component.
	EntPhysicalName = "1.3.6.1.2.1.47.1.1.1.1.7"
	// EntClassPowerSupply is the entPhysicalClass value for a power supply.
	EntClassPowerSupply = 6
	// EntClassFan is the entPhysicalClass value for a fan.
	EntClassFan = 7

	// LldpRemTable is the LLDP remote systems table. Below it come the entry
	// number 1, the column, a time mark, the local port and a neighbour index.
	// [ParseLldp] uses columns 4 and 5 (kind of chassis ID, chassis ID), 6 and 7 (the
	// same of the port ID), 8 (port description), 9 (system name), 10 (system
	// description), 11 and 12 (capabilities, and those turned on).
	LldpRemTable = "1.0.8802.1.1.2.1.4.1"
	// LldpRemManAddrTable has the management addresses of the neighbours, each in the
	// index of its row: the column, the three numbers of the neighbour in
	// LldpRemTable, the address family, and the address with its length in front.
	LldpRemManAddrTable = "1.0.8802.1.1.2.1.4.2"

	// PethPsePortTable is pethPsePortTable of RFC 3621 with its entry number.
	// Below it come the column, the group and the port.
	PethPsePortTable = "1.3.6.1.2.1.105.1.1.1"
	// PethPsePortAdmin is pethPsePortAdminEnable: 1 on, 2 off. It is writable.
	//
	// This column and [PethPsePortDetect] are walked alone because the whole
	// table is slow on some switches. On a GS728TPP (10.2.5.10, firmware
	// 6.0.1.30) each column of 24 rows took about 11.5 s and the whole table of
	// 288 rows took 102 s. Asking for more rows per request does not help
	// there: with max-repetitions 25 the agent returned 50 rows and no error.
	PethPsePortAdmin = PethPsePortTable + ".3"
	// PethPsePortDetect is pethPsePortDetectionStatus. See [DetectMap] for its
	// values.
	PethPsePortDetect = PethPsePortTable + ".6"
	// PethPsePortPriority is pethPsePortPowerPriority. Switches number the
	// priorities differently.
	PethPsePortPriority = PethPsePortTable + ".7"
	// PethPsePortClass is pethPsePortPowerClassifications: 1 is class 0, and 5 is
	// class 4.
	PethPsePortClass = PethPsePortTable + ".10"

	// PethMainPseTable is pethMainPseTable of RFC 3621 with its entry number.
	// Below it come the column and the PSE group.
	PethMainPseTable = "1.3.6.1.2.1.105.1.3.1.1"
	// PethMainPsePower is pethMainPsePower, the power available. The unit differs
	// between models; see [model.SNMPPoEBudget].
	PethMainPsePower = PethMainPseTable + ".2"
	// PethMainPseOperStatus is pethMainPseOperStatus: 1 on, 2 off, 3 faulty.
	PethMainPseOperStatus = PethMainPseTable + ".3"
	// PethMainPseConsumption is pethMainPseConsumptionPower, in the same unit as
	// [PethMainPsePower].
	PethMainPseConsumption = PethMainPseTable + ".4"
	// PethMainPseThreshold is pethMainPseUsageThreshold, in percent.
	PethMainPseThreshold = PethMainPseTable + ".5"
	// PethMainPseFirmware is a column that RFC 3621 does not have. The S3300 and
	// M4300-16X give the firmware version of the PoE controller in it.
	PethMainPseFirmware = PethMainPseTable + ".6"

	// IPAdEntAddr is ipAdEntAddr, the switch's IP addresses (RFC 1213).
	IPAdEntAddr = "1.3.6.1.2.1.4.20.1.1"
	// IPAdEntIfIndex is ipAdEntIfIndex, the interface of an IP address.
	IPAdEntIfIndex = "1.3.6.1.2.1.4.20.1.2"
	// IPAdEntNetmask is ipAdEntNetMask, the netmask of an IP address.
	IPAdEntNetmask = "1.3.6.1.2.1.4.20.1.3"
	// IPAddressIfIndex is ipAddressIfIndex of the newer address table (RFC
	// 4293). The M4300-16X leaves the RFC 1213 table empty and reports its
	// address here. The address is in the index, after its type (1 for IPv4)
	// and length.
	IPAddressIfIndex = "1.3.6.1.2.1.4.34.1.3"
	// IPRouteDest is ipRouteDest, the destination of a route; 0.0.0.0 is the
	// default route.
	IPRouteDest = "1.3.6.1.2.1.4.21.1.1"
	// IPRouteNextHop is ipRouteNextHop, the gateway of a route.
	IPRouteNextHop = "1.3.6.1.2.1.4.21.1.7"

	// EthernetCsmacd is the [IfType] value of a physical port.
	EthernetCsmacd = 6

	// The FASTPATH vendor switchport table, indexed by interface. On the
	// M4300s it is what controls VLAN membership; see
	// PlanSwitchportMembership. No MIB file was available: the columns were
	// identified on an M4300-24X (10.1.5.13, firmware 12.0.13.8) by changing
	// a port with the CLI and comparing walks from before and after.

	// FastpathSwitchportMode is the port's switchport mode, one of the
	// SwitchportMode values. It is writable.
	FastpathSwitchportMode = "1.3.6.1.4.1.4526.10.1.2.8.37.1.2"
	// FastpathSwitchportAccessVlan is the VLAN of a port in access mode. It is
	// writable.
	FastpathSwitchportAccessVlan = "1.3.6.1.4.1.4526.10.1.2.8.37.1.3"
	// FastpathSwitchportNativeVlan is the untagged VLAN of a port in trunk
	// mode. It is writable, but only to a VLAN that exists.
	FastpathSwitchportNativeVlan = "1.3.6.1.4.1.4526.10.1.2.8.37.1.4"
	// FastpathSwitchportAllowedVlans is the bitmap of VLANs a port carries in
	// trunk mode. It is writable. See [DecodeVlanBitmap].
	FastpathSwitchportAllowedVlans = "1.3.6.1.4.1.4526.10.1.2.8.37.1.6"
	// FastpathSwitchportUntaggedVlans is the bitmap of a port's untagged VLANs
	// in general mode. The agent refuses writes to it with notWritable, and
	// this package does not read it.
	FastpathSwitchportUntaggedVlans = "1.3.6.1.4.1.4526.10.1.2.8.37.1.7"
	// FastpathSwitchportTaggedVlans is the bitmap of a port's tagged VLANs in
	// general mode. The agent refuses writes to it with notWritable, and this
	// package does not read it.
	FastpathSwitchportTaggedVlans = "1.3.6.1.4.1.4526.10.1.2.8.37.1.8"

	// SwitchportModeAccess, SwitchportModeTrunk and SwitchportModeGeneral are
	// the values of [FastpathSwitchportMode]. See [PlanSwitchportMembership]
	// for what each means for VLAN membership.
	SwitchportModeAccess  = 1
	SwitchportModeTrunk   = 2
	SwitchportModeGeneral = 3
	// SwitchportVlanBitmapBytes is the size of a switchport VLAN bitmap: one
	// bit for each of 4096 VLANs.
	SwitchportVlanBitmapBytes = 512

	// DHCPModeOIDSuffix is the assumed place, below the vendor base, of the
	// setting that says whether the management address comes from DHCP. It has
	// not been confirmed on a real switch. Where it has no value, the mode
	// reads as [model.IPModeUnknown].
	DHCPModeOIDSuffix = "99.1"
)

// BoxSensorColumns lists the vendor sensor columns: the kind of sensor, its
// unit, and the OID suffix below 43.1 of the vendor base. It is for reference;
// [Reader.GetSensors] does not use it.
var BoxSensorColumns = [3]struct{ Kind, Unit, Suffix string }{
	{"fan", "RPM", "6.1.4"},
	{"power", "W", "8.1.5"},
	{"temperature", "C", "15.1.3"},
}

// VendorOids holds the OIDs below one model's NETGEAR vendor subtree. Get it
// from [GetVendorOids].
//
// Fields whose names end in Unverified hold assumed OIDs that have not been
// confirmed on a real switch.
type VendorOids struct {
	// Base is the root of the subtree, such as "1.3.6.1.4.1.4526.10".
	Base string
	// PoEPowerMw is the column of power delivered per port, in milliwatts.
	PoEPowerMw string
	// The next six are other columns of the same table (agentPethPsePortTable), from the
	// text of NETGEAR-POWER-ETHERNET-MIB. Nobody has read them on a switch.

	// PoELimit is the column of set power limits, in milliwatts.
	PoELimit string
	// PoELimitType is the column that says where the limit comes from.
	PoELimitType string
	// PoEHighPower is the column that says whether the port may deliver high power.
	PoEHighPower string
	// PoEDetection is the column of detection types.
	PoEDetection string
	// PoELimitMin and PoELimitMax are the columns of the lowest and highest limit that a
	// port takes, in milliwatts.
	PoELimitMin, PoELimitMax string
	// BoxFan is the column of fan speeds, in RPM.
	BoxFan string
	// BoxPSUPower is the column of power supply readings, in watts.
	BoxPSUPower string
	// BoxTemp is the column of temperatures, in degrees Celsius.
	BoxTemp string
	// DHCPModeUnverified is where the DHCP or static mode is assumed to be: 1
	// DHCP, 2 static. See [DHCPModeOIDSuffix].
	DHCPModeUnverified string
	// SyslogAdminMode is the scalar that turns remote logging on (1) and off
	// (2). It is writable.
	SyslogAdminMode string
	// SyslogLocalPort is the scalar holding the switch's local UDP port for
	// logging.
	SyslogLocalPort string
	// SyslogHostAddr is the column of collector addresses. The index of this
	// and the other SyslogHost columns can have gaps.
	SyslogHostAddr string
	// SyslogHostPort is the column of collector UDP ports.
	SyslogHostPort string
	// SyslogHostSeverity is the column of severity limits, on the standard
	// syslog scale of 0 to 7 (6 is info).
	SyslogHostSeverity string
	// SyslogHostStatus is the column of row states: 1 is active. Writing
	// [RowStatusDestroy] deletes the collector.
	//
	// The logging columns were identified on 2026-08-02 by comparing a walk
	// with what the switch's CLI prints for "show logging hosts".
	SyslogHostStatus string
	// EventLogTotal is the scalar counting the events logged since the switch
	// started. This and the next two were read from captures of a GSM7252PS and
	// an S3300 taken on 12 December 2026; see the SNMPEventLog field of
	// [model.SwitchModel].
	EventLogTotal string
	// EventLogTime is the column of event times, as text.
	EventLogTime string
	// EventLogMessage is the column of event messages.
	EventLogMessage string
	// CommunityCreate is the scalar that adds an SNMP community when its name is
	// written to it (agentSnmpCommunityCreate). This and the next are from NETGEAR's MIB
	// and have not been read on a real switch.
	CommunityCreate string
	// CommunityTable is the table of the SNMP communities
	// (agentSnmpCommunityConfigTable). It holds their names, which are secrets.
	CommunityTable string
	// PortIfIndex is the column of the interface that a row of the port table is for
	// (agentPortIfIndex). The table's index is the bridge port. This and the next five are
	// from NETGEAR's MIB and have not been read on a real switch.
	PortIfIndex string
	// PortDefaultType is the column of the type that a port has without
	// auto-negotiation (agentPortDefaultType), an OID of dot3MauType.
	PortDefaultType string
	// PortAutoNeg is the column that turns auto-negotiation on (1) and off (2).
	PortAutoNeg string
	// PortFlowControl is the column of the set flow control: 1 symmetric, 2 asymmetric,
	// 3 off, or on the S3300 1 on, 2 off.
	PortFlowControl string
	// LagIndex is the column that has a row for each LAG (agentLagSummaryLagIndex).
	LagIndex string
	// LagMember is the column of the ports in LAGs (agentLagDetailedIfIndex). Its index
	// is the LAG and the port.
	LagMember string
	// MgmtWriteAddrUnverified is where [Writer.SetMgmtIP] writes the address.
	// It is a placeholder, not confirmed on a real switch.
	MgmtWriteAddrUnverified string
	// MgmtWriteNetmaskUnverified is where SetMgmtIP writes the netmask, also a
	// placeholder.
	MgmtWriteNetmaskUnverified string
	// MgmtWriteGatewayUnverified is where SetMgmtIP writes the gateway, also a
	// placeholder.
	MgmtWriteGatewayUnverified string
}

// vendorOidsFor builds the VendorOids table for a non-empty vendor base,
// applying the §1.4 formulas verbatim. Callers must have already verified
// base != "".
func vendorOidsFor(base string) VendorOids {
	return VendorOids{
		Base:                       base,
		PoEPowerMw:                 base + ".15.1.1.1.2",
		PoELimit:                   base + ".15.1.1.1.1",
		PoELimitType:               base + ".15.1.1.1.6",
		PoEHighPower:               base + ".15.1.1.1.7",
		PoEDetection:               base + ".15.1.1.1.8",
		PoELimitMin:                base + ".15.1.1.1.11",
		PoELimitMax:                base + ".15.1.1.1.12",
		BoxFan:                     base + ".43.1.6.1.4",
		BoxPSUPower:                base + ".43.1.8.1.5",
		BoxTemp:                    base + ".43.1.15.1.3",
		DHCPModeUnverified:         base + "." + DHCPModeOIDSuffix,
		SyslogAdminMode:            base + ".14.1.4.1.0",
		SyslogLocalPort:            base + ".14.1.4.3.0",
		SyslogHostAddr:             base + ".14.1.4.5.1.3",
		SyslogHostPort:             base + ".14.1.4.5.1.4",
		SyslogHostSeverity:         base + ".14.1.4.5.1.5",
		SyslogHostStatus:           base + ".14.1.4.5.1.7",
		EventLogTotal:              base + ".1.1.2.1.0",
		EventLogTime:               base + ".1.1.2.4.1.2",
		EventLogMessage:            base + ".1.1.2.4.1.3",
		CommunityCreate:            base + ".1.2.6.1.0",
		CommunityTable:             base + ".1.2.6.2",
		PortIfIndex:                base + ".1.2.13.1.2",
		PortDefaultType:            base + ".1.2.13.1.11",
		PortAutoNeg:                base + ".1.2.13.1.13",
		PortFlowControl:            base + ".1.2.13.1.14",
		LagIndex:                   base + ".1.2.2.2.1.1",
		LagMember:                  base + ".1.2.2.3.1.2",
		MgmtWriteAddrUnverified:    base + ".98.1",
		MgmtWriteNetmaskUnverified: base + ".98.2",
		MgmtWriteGatewayUnverified: base + ".98.3",
	}
}

// HasVendorOids reports whether model m has a NETGEAR vendor subtree, and so
// whether [GetVendorOids] will succeed. Among the SNMP models only gs728tpp has
// none: a walk of 1.3.6.1.4.1.4526 on it answers noSuchObject.
func HasVendorOids(m *model.SwitchModel) bool {
	return m.SNMPVendorBase != ""
}

// GetVendorOids returns the vendor OIDs of model m, or an error wrapping
// [model.ErrUnsupportedCapability] if it has no vendor subtree. It does not
// contact a switch.
func GetVendorOids(m *model.SwitchModel) (VendorOids, error) {
	if !HasVendorOids(m) {
		return VendorOids{}, fmt.Errorf("model %q has no SNMP vendor OID subtree: %w", m.Key, model.ErrUnsupportedCapability)
	}
	return vendorOidsFor(m.SNMPVendorBase), nil
}

// UnimplementedRoots returns the OID subtrees that model m's agent does not
// have at all. The result is never nil.
//
// These are the PoE tables on a model without PoE ports. A walk of the PoE
// table on an M4300-24X answers a single noSuchObject. The virtual switch uses
// this to answer in the same way.
func UnimplementedRoots(m *model.SwitchModel) []string {
	if m.PoEPortCount > 0 {
		return []string{}
	}
	roots := []string{PethPsePortTable, PethMainPseTable}
	if HasVendorOids(m) {
		roots = append(roots, vendorOidsFor(m.SNMPVendorBase).PoEPowerMw)
	}
	return roots
}

// IsOIDImplemented reports whether oid lies outside every subtree in
// [UnimplementedRoots] for model m. True does not mean that the switch has a
// value there now.
func IsOIDImplemented(m *model.SwitchModel, oid string) bool {
	dotted := trimLeadingDots(oid)
	for _, root := range UnimplementedRoots(m) {
		if dotted == root || strings.HasPrefix(dotted, root+".") {
			return false
		}
	}
	return true
}

// trimLeadingDots strips every leading '.' from oid, mirroring Python's
// str.lstrip(".").
func trimLeadingDots(oid string) string {
	return strings.TrimLeft(oid, ".")
}
