package netgearswitch

import (
	"github.com/mithro/go-netgear-switch-library/capabilities"
	"github.com/mithro/go-netgear-switch-library/fastpath"
	"github.com/mithro/go-netgear-switch-library/model"
	"github.com/mithro/go-netgear-switch-library/snmp"
)

// The data types, re-exported so that most callers need only this package. Each
// links to its full documentation.
type (
	// PoEDetect is the state of PoE detection on a port. See [model.PoEDetect].
	PoEDetect = model.PoEDetect
	// VlanMode is how a port takes part in one VLAN. See [model.VlanMode].
	VlanMode = model.VlanMode
	// IPMode is how the switch gets its management address. See [model.IPMode].
	IPMode = model.IPMode
	// PortSpeed is the speed and duplex a port is configured to use. Build one
	// with [AutoPortSpeed] or [ForcedPortSpeed]. See [model.PortSpeed].
	PortSpeed = model.PortSpeed
	// PortStatus is the state of one port, from [Switch.GetPorts]. See
	// [model.PortStatus].
	PortStatus = model.PortStatus
	// PoEStatus is the PoE state of one port, from [Switch.GetPoE]. See
	// [model.PoEStatus].
	PoEStatus = model.PoEStatus
	// PoEPowerMode is the configured power-up mode of a port. See
	// [model.PoEPowerMode].
	PoEPowerMode = model.PoEPowerMode
	// PoEPriority says which ports keep their power in a shortage. See
	// [model.PoEPriority].
	PoEPriority = model.PoEPriority
	// PoELimitType says where a port's power limit comes from. See
	// [model.PoELimitType].
	PoELimitType = model.PoELimitType
	// PoEDetectionType is how a port looks for a powered device. See
	// [model.PoEDetectionType].
	PoEDetectionType = model.PoEDetectionType
	// PoEConfig is a change to the PoE configuration of a port, for
	// [Switch.SetPoEConfig]. See [model.PoEConfig].
	PoEConfig = model.PoEConfig
	// PoEClass is the class of a powered device. See [model.PoEClass].
	PoEClass = model.PoEClass
	// PoEBudget is the PoE power available and in use, from
	// [Switch.GetPoEBudget]. See [model.PoEBudget].
	PoEBudget = model.PoEBudget
	// PoESupplyStatus is the state of a PoE power supply. See
	// [model.PoESupplyStatus].
	PoESupplyStatus = model.PoESupplyStatus
	// VLANInfo is one VLAN and its member ports, from [Switch.GetVLANs]. See
	// [model.VLANInfo].
	VLANInfo = model.VLANInfo
	// LLDPNeighbor is a neighbour seen on one port, from [Switch.GetLLDP]. See
	// [model.LLDPNeighbor].
	LLDPNeighbor = model.LLDPNeighbor
	// MacEntry is one learned MAC address, from [Switch.GetMACs]. See
	// [model.MacEntry].
	MacEntry = model.MacEntry
	// Sensor is one environmental reading, from [Switch.GetSensors]. See
	// [model.Sensor].
	Sensor = model.Sensor
	// PortStats holds the counters of one port, from [Switch.GetStats]. See
	// [model.PortStats].
	PortStats = model.PortStats
	// MgmtIPConfig is the switch's own address, from [Switch.GetMgmtIP]. See
	// [model.MgmtIPConfig].
	MgmtIPConfig = model.MgmtIPConfig
	// ServiceStatus is one management service, from [Switch.GetServices]. See
	// [model.ServiceStatus].
	ServiceStatus = model.ServiceStatus
	// SwitchUser is one login account, from [Switch.GetUsers]. See
	// [model.SwitchUser].
	SwitchUser = model.SwitchUser
	// SyslogServer is one remote log collector. See [model.SyslogServer].
	SyslogServer = model.SyslogServer
	// SyslogConfig is the remote logging configuration, from
	// [Switch.GetSyslog]. See [model.SyslogConfig].
	SyslogConfig = model.SyslogConfig
	// Event is one entry of the switch's own log. See [model.Event].
	Event = model.Event
	// EventLog is the switch's own log, from [Switch.GetEventLog]. See
	// [model.EventLog].
	EventLog = model.EventLog
	// SaveConfigStatus is what the switch says about saving its configuration.
	// See [model.SaveConfigStatus].
	SaveConfigStatus = model.SaveConfigStatus
	// SaveConfigResult is what [Switch.SaveConfig] observed. See
	// [model.SaveConfigResult].
	SaveConfigResult = model.SaveConfigResult
	// SetServiceResult is what [Switch.SetService] did. See
	// [model.SetServiceResult].
	SetServiceResult = model.SetServiceResult
	// IPv6Config is the IPv6 side of the management interface, from
	// [Switch.GetIPv6Config]. See [model.IPv6Config].
	IPv6Config = model.IPv6Config
	// IPv6Address is one address in an [IPv6Config]. See [model.IPv6Address].
	IPv6Address = model.IPv6Address
	// IPv6ChangeResult is what a change such as [Switch.SetIPv6Address] did. See
	// [model.IPv6ChangeResult].
	IPv6ChangeResult = model.IPv6ChangeResult
	// SNMPAccess says who may use SNMP, from [Switch.GetSNMPAccess]. See
	// [model.SNMPAccess].
	SNMPAccess = model.SNMPAccess
	// SNMPCommunity is one SNMP community, without its name. See
	// [model.SNMPCommunity].
	SNMPCommunity = model.SNMPCommunity
	// SNMPCommunityName is the hidden name of a community. See
	// [model.SNMPCommunityName].
	SNMPCommunityName = model.SNMPCommunityName
	// SNMPAccessMode is what a community may do. See [model.SNMPAccessMode].
	SNMPAccessMode = model.SNMPAccessMode
	// SNMPCommunitySettings is what a new or changed community gets. See
	// [model.SNMPCommunitySettings].
	SNMPCommunitySettings = model.SNMPCommunitySettings
	// SNMPCommunityRef names the community to change or remove. See
	// [model.SNMPCommunityRef].
	SNMPCommunityRef = model.SNMPCommunityRef
	// SNMPCommunityExpectation is what a community must be to be changed or removed. See
	// [model.SNMPCommunityExpectation].
	SNMPCommunityExpectation = model.SNMPCommunityExpectation
	// SNMPCommunityResult is what a change of a community did. See
	// [model.SNMPCommunityResult].
	SNMPCommunityResult = model.SNMPCommunityResult
	// SNMPv3User is one SNMPv3 user. See [model.SNMPv3User].
	SNMPv3User = model.SNMPv3User
	// PresentedCertificate is what [Switch.GetHTTPSCertificate] saw. See
	// [model.PresentedCertificate].
	PresentedCertificate = model.PresentedCertificate
	// PresentedHostKey is what [Switch.GetSSHHostKey] saw. See
	// [model.PresentedHostKey].
	PresentedHostKey = model.PresentedHostKey
	// SSHKeyType names a type of SSH host key. See [model.SSHKeyType].
	SSHKeyType = model.SSHKeyType
	// SSHHostKeyStatus is what [Switch.GetSSHHostKeyStatus] returns. See
	// [model.SSHHostKeyStatus].
	SSHHostKeyStatus = model.SSHHostKeyStatus
	// SSHHostKeyResult is what [Switch.GenerateSSHHostKey] or
	// [Switch.DeleteSSHHostKey] or [Switch.UploadSSHHostKeySCP] did. See [model.SSHHostKeyResult].
	SSHHostKeyResult = model.SSHHostKeyResult
	// SCPHostKey says what [Switch.UploadSSHHostKeySCP] copies, and from where. See
	// [model.SCPHostKey].
	SCPHostKey = model.SCPHostKey
	// HTTPSCertificateStatus is what [Switch.GetHTTPSCertificateStatus] returns. See
	// [model.HTTPSCertificateStatus].
	HTTPSCertificateStatus = model.HTTPSCertificateStatus
	// HTTPSCertificateResult is what [Switch.GenerateHTTPSCertificate] or
	// [Switch.DeleteHTTPSCertificate] did. See [model.HTTPSCertificateResult].
	HTTPSCertificateResult = model.HTTPSCertificateResult
	// Service names a management service, for [Switch.SetService]. See
	// [model.Service].
	Service = model.Service
	// DetectedModel is the result of [DetectModel] and [Switch.Identify]. See
	// [model.DetectedModel].
	DetectedModel = model.DetectedModel
	// Pvid is one port's default VLAN, from [Switch.GetPVIDs]. See
	// [model.Pvid].
	Pvid = model.Pvid
	// SwitchData is a snapshot of a switch, from [Switch.Snapshot]. See
	// [model.SwitchData].
	SwitchData = model.SwitchData
	// Backend names a protocol for talking to a switch. See [model.Backend].
	Backend = model.Backend
	// SwitchClass is a NETGEAR product line. See [model.SwitchClass].
	SwitchClass = model.SwitchClass
	// SwitchModel describes one switch model, from [GetModel]. See
	// [model.SwitchModel].
	SwitchModel = model.SwitchModel
	// LinkSpeed is an NSDP link speed code. See [model.LinkSpeed].
	LinkSpeed = model.LinkSpeed
	// VLANEngine is the VLAN mode of a Plus switch. See [model.VLANEngine].
	VLANEngine = model.VLANEngine
	// NsdpPortStatus is one port's link state in an [NsdpDevice]. See
	// [model.NsdpPortStatus].
	NsdpPortStatus = model.NsdpPortStatus
	// NsdpPortStatistics holds one port's counters in an [NsdpDevice]. See
	// [model.NsdpPortStatistics].
	NsdpPortStatistics = model.NsdpPortStatistics
	// NsdpVlanMembership is one VLAN's ports in an [NsdpDevice]. See
	// [model.NsdpVlanMembership].
	NsdpVlanMembership = model.NsdpVlanMembership
	// NsdpPortPvid is one port's default VLAN in an [NsdpDevice]. See
	// [model.NsdpPortPvid].
	NsdpPortPvid = model.NsdpPortPvid
	// NsdpPortMirroring is the port mirroring configuration in an [NsdpDevice].
	// See [model.NsdpPortMirroring].
	NsdpPortMirroring = model.NsdpPortMirroring
	// NsdpIgmpSnooping is the IGMP snooping configuration in an [NsdpDevice].
	// See [model.NsdpIgmpSnooping].
	NsdpIgmpSnooping = model.NsdpIgmpSnooping
	// NsdpDevice is everything a Plus switch reports over NSDP, from
	// [Switch.NSDPDevice]. See [model.NsdpDevice].
	NsdpDevice = model.NsdpDevice
	// Capability is the answer to whether one model supports one operation over
	// one backend. See [capabilities.Capability].
	Capability = capabilities.Capability
	// Operation is one read or write operation in the capability table. See
	// [capabilities.Operation].
	Operation = capabilities.Operation
	// OperationKind says whether an [Operation] reads or writes. See
	// [capabilities.OperationKind].
	OperationKind = capabilities.OperationKind
	// Support is the verdict in a [Capability]. See [capabilities.Support].
	Support = capabilities.Support
)

// WriteVerificationError means a write was sent but did not read back as
// requested. Retrieve it with errors.As. See [model.WriteVerificationError].
type WriteVerificationError = model.WriteVerificationError

// PoeCycleTimeouts sets how long [Switch.CyclePoE] and [Switch.ClearPoEFault]
// wait; pass it with [WithCycleTimeouts]. See [snmp.PoeCycleTimeouts].
type PoeCycleTimeouts = snmp.PoeCycleTimeouts

// DefaultPoeCycleTimeouts returns the default waits: 30 s for the power to go
// off, 60 s for the port to come back, and 2 s between checks.
func DefaultPoeCycleTimeouts() PoeCycleTimeouts {
	return snmp.DefaultPoeCycleTimeouts()
}

// SaveConfigTimeouts sets how long [Switch.SaveConfig] waits; pass it with
// [WithSaveConfigTimeouts]. See [snmp.SaveConfigTimeouts].
type SaveConfigTimeouts = snmp.SaveConfigTimeouts

// DefaultSaveConfigTimeouts returns the default waits: up to 60 s for the save
// to complete, and at most four status reads a second. See
// [snmp.DefaultSaveConfigTimeouts].
func DefaultSaveConfigTimeouts() SaveConfigTimeouts {
	return snmp.DefaultSaveConfigTimeouts()
}

// What a switch says about a save; see [model.SaveNotInitiated] and the
// constants beside it.
const (
	SaveNotInitiated = model.SaveNotInitiated
	SaveInProcess    = model.SaveInProcess
	SaveComplete     = model.SaveComplete
	SaveFailed       = model.SaveFailed
)

// States of a [PoEStatus]; see [model.PoEDetectDisabled] and the constants
// beside it.
const (
	PoEDetectDisabled   = model.PoEDetectDisabled
	PoEDetectSearching  = model.PoEDetectSearching
	PoEDetectDelivering = model.PoEDetectDelivering
	PoEDetectFault      = model.PoEDetectFault
	PoEDetectUnknown    = model.PoEDetectUnknown
)

// Power-up modes in a [PoEStatus]; see [model.PoEPowerModeDot3AF] and the
// constants beside it.
const (
	PoEPowerModeDot3AF    = model.PoEPowerModeDot3AF
	PoEPowerModeLegacy    = model.PoEPowerModeLegacy
	PoEPowerModePreDot3AT = model.PoEPowerModePreDot3AT
	PoEPowerModeDot3AT    = model.PoEPowerModeDot3AT
	PoEPowerModeUPoE      = model.PoEPowerModeUPoE
)

// Priorities in a [PoEStatus]; see [model.PoEPriorityLow] and the
// constants beside it.
const (
	PoEPriorityLow      = model.PoEPriorityLow
	PoEPriorityMedium   = model.PoEPriorityMedium
	PoEPriorityHigh     = model.PoEPriorityHigh
	PoEPriorityCritical = model.PoEPriorityCritical
)

// Kinds of power limit in a [PoEStatus]; see [model.PoELimitTypeNone] and the
// constants beside it.
const (
	PoELimitTypeNone  = model.PoELimitTypeNone
	PoELimitTypeClass = model.PoELimitTypeClass
	PoELimitTypeUser  = model.PoELimitTypeUser
)

// Detection types in a [PoEStatus]; see [model.PoEDetectionTypeNone] and the
// constants beside it.
const (
	PoEDetectionTypeNone               = model.PoEDetectionTypeNone
	PoEDetectionTypeLegacyOnly         = model.PoEDetectionTypeLegacyOnly
	PoEDetectionTypeDot3AF4Point       = model.PoEDetectionTypeDot3AF4Point
	PoEDetectionTypeDot3AF4PointLegacy = model.PoEDetectionTypeDot3AF4PointLegacy
	PoEDetectionTypeDot3AF2Point       = model.PoEDetectionTypeDot3AF2Point
	PoEDetectionTypeDot3AF2PointLegacy = model.PoEDetectionTypeDot3AF2PointLegacy
)

// Classes of a powered device in a [PoEStatus]; see [model.PoEClass0] and the
// constants beside it.
const (
	PoEClass0       = model.PoEClass0
	PoEClass1       = model.PoEClass1
	PoEClass2       = model.PoEClass2
	PoEClass3       = model.PoEClass3
	PoEClass4       = model.PoEClass4
	PoEClassUnknown = model.PoEClassUnknown
)

// States of the supply in a [PoEBudget]; see [model.PoESupplyOn] and the
// constants beside it.
const (
	PoESupplyOn     = model.PoESupplyOn
	PoESupplyOff    = model.PoESupplyOff
	PoESupplyFaulty = model.PoESupplyFaulty
)

// Membership modes for [Switch.SetVlanMembership]; see [model.VlanUntagged] and
// the constants beside it.
const (
	VlanUntagged = model.VlanUntagged
	VlanTagged   = model.VlanTagged
	VlanExcluded = model.VlanExcluded
)

// How a management address was obtained; see [model.IPModeDHCP] and the
// constants beside it.
const (
	IPModeDHCP    = model.IPModeDHCP
	IPModeStatic  = model.IPModeStatic
	IPModeUnknown = model.IPModeUnknown
)

// The backends, for [WithBackend], [WithReadBackend] and [Write]; see
// [model.BackendSNMP] and the constants beside it.
const (
	BackendSNMP    = model.BackendSNMP
	BackendNSDP    = model.BackendNSDP
	BackendHTTP    = model.BackendHTTP
	BackendSSH     = model.BackendSSH
	BackendTelnet  = model.BackendTelnet
	BackendConsole = model.BackendConsole
)

// The product lines; see [model.ClassFullyManaged] and the constants beside it.
const (
	ClassFullyManaged    = model.ClassFullyManaged
	ClassSmartManagedPro = model.ClassSmartManagedPro
	ClassPlus            = model.ClassPlus
)

// The verdicts in a [Capability]; see [capabilities.SupportSupported] and the
// constants beside it.
const (
	SupportSupported   = capabilities.SupportSupported
	SupportNoBackend   = capabilities.SupportNoBackend
	SupportUnsupported = capabilities.SupportUnsupported
	SupportUnverified  = capabilities.SupportUnverified
)

// The kinds of [Operation].
const (
	OperationKindRead  = capabilities.OperationKindRead
	OperationKindWrite = capabilities.OperationKindWrite
)

// The NSDP link speed codes; see [model.LinkSpeedDown] and the constants beside
// it.
const (
	LinkSpeedDown               = model.LinkSpeedDown
	LinkSpeedHalf10M            = model.LinkSpeedHalf10M
	LinkSpeedFull10M            = model.LinkSpeedFull10M
	LinkSpeedHalf100M           = model.LinkSpeedHalf100M
	LinkSpeedFull100M           = model.LinkSpeedFull100M
	LinkSpeedGigabit            = model.LinkSpeedGigabit
	LinkSpeedTenGigabit         = model.LinkSpeedTenGigabit
	LinkSpeedTenGigabitPriorArt = model.LinkSpeedTenGigabitPriorArt
)

// LinkSpeedFromByte converts the speed byte a switch sent over NSDP. An unknown
// byte is kept, as a link of unknown speed.
func LinkSpeedFromByte(b byte) LinkSpeed {
	return model.LinkSpeedFromByte(b)
}

// AutoPortSpeed returns the setting that negotiates speed and duplex, for
// [Switch.SetPortSpeed].
func AutoPortSpeed() PortSpeed {
	return model.AutoPortSpeed()
}

// ForcedPortSpeed returns the setting that fixes the rate, in Mbit/s, and the
// duplex, for [Switch.SetPortSpeed].
func ForcedPortSpeed(speedMbps int, fullDuplex bool) PortSpeed {
	return model.ForcedPortSpeed(speedMbps, fullDuplex)
}

// PrivilegedAccess reports whether accessMode, as printed by a switch, means
// full privilege. It returns nil for a word this library does not know.
func PrivilegedAccess(accessMode string) *bool {
	return model.PrivilegedAccess(accessMode)
}

// SyslogSeverity returns the standard number, 0 to 7, for a severity name such
// as "info", ignoring case. An unknown name is an error.
func SyslogSeverity(name string) (int, error) {
	return model.SyslogSeverity(name)
}

// SyslogSeverityWord returns the word a switch command uses for a severity
// number, such as "info" for 6. A number outside 0 to 7 is an error.
func SyslogSeverityWord(level int) (string, error) {
	return model.SyslogSeverityWord(level)
}

// SyslogSeverityLabel returns the web UI's word for a severity number, such as
// "Info" for 6. A number outside 0 to 7 is an error.
func SyslogSeverityLabel(level int) (string, error) {
	return model.SyslogSeverityLabel(level)
}

// NewSNMPCommunityName hides the name of an SNMP community, for
// [Switch.AddSNMPCommunity] and [SNMPCommunityRef].
func NewSNMPCommunityName(name string) SNMPCommunityName { return model.NewSNMPCommunityName(name) }

// What an SNMP community may do, and how [SNMPCommunitySettings] says that every
// address may use it.
const (
	SNMPReadOnly       = model.SNMPReadOnly
	SNMPReadWrite      = model.SNMPReadWrite
	SNMPAccessNotKnown = model.SNMPAccessNotKnown
	AnySNMPAddress     = model.AnySNMPAddress
)

// The types of SSH host key; see [model.SSHKeyRSA] and the constant beside it.
const (
	SSHKeyRSA = model.SSHKeyRSA
	SSHKeyDSA = model.SSHKeyDSA
)

// The management services, for [Switch.SetService]; see [model.ServiceSNMP] and the
// constants beside it.
const (
	ServiceHTTP   = model.ServiceHTTP
	ServiceHTTPS  = model.ServiceHTTPS
	ServiceTelnet = model.ServiceTelnet
	ServiceSSH    = model.ServiceSSH
	ServiceSNMP   = model.ServiceSNMP
	ServiceNSDP   = model.ServiceNSDP
)

// The VLAN modes of a Plus switch; see [model.VLANEngineDisabled] and the
// constants beside it.
const (
	VLANEngineDisabled      = model.VLANEngineDisabled
	VLANEngineBasicPort     = model.VLANEngineBasicPort
	VLANEngineAdvancedPort  = model.VLANEngineAdvancedPort
	VLANEngineBasic8021Q    = model.VLANEngineBasic8021Q
	VLANEngineAdvanced8021Q = model.VLANEngineAdvanced8021Q
)

// The errors that failures wrap. Test for them with errors.Is. See
// [model.ErrUnsupportedCapability] and the variables beside it for what each
// one means.
var (
	ErrUnsupportedCapability = model.ErrUnsupportedCapability
	ErrProtectedPort         = model.ErrProtectedPort
	ErrLockOut               = model.ErrLockOut
	ErrMoreAccess            = model.ErrMoreAccess
	ErrNothingChanged        = model.ErrNothingChanged
	ErrNotReadBack           = model.ErrNotReadBack
	ErrKnownUnimplemented    = model.ErrKnownUnimplemented
	ErrCredential            = model.ErrCredential
	ErrConfig                = model.ErrConfig
	ErrUnknownModel          = model.ErrUnknownModel
	ErrSNMP                  = model.ErrSNMP
	ErrNSDP                  = model.ErrNSDP
	ErrHTTP                  = model.ErrHTTP
	ErrCouldNotRead          = model.ErrCouldNotRead
	ErrCertificateNotInUse   = model.ErrCertificateNotInUse
	ErrIdentityMismatch      = model.ErrIdentityMismatch
	ErrHTTPAuth              = model.ErrHTTPAuth
	ErrHTTPUnexpectedPage    = model.ErrHTTPUnexpectedPage
	// ErrCliCommandRejected means the switch's command line answered a
	// configuration command with an error message. See
	// [fastpath.ErrCliCommandRejected].
	ErrCliCommandRejected = fastpath.ErrCliCommandRejected
	// ErrConsoleInUse means that another program has the serial console, or that somebody
	// is logged in there. See [fastpath.ErrConsoleInUse].
	ErrConsoleInUse = fastpath.ErrConsoleInUse
	// ErrCliWrongAnswer means a command got what looks like the answer to another
	// one. A list that was cut short between two rows is not noticed. It is an
	// [ErrCliCommandRejected] too. The session is not used again, unless it was given
	// with [WithCLIClient].
	ErrCliWrongAnswer = fastpath.ErrCliWrongAnswer
)

// GetModel returns the model with the given registry key, such as "gsm7252ps",
// or the alias "s3300". The match is exact, including case. An unknown key
// returns an error wrapping [ErrUnknownModel]. The result is shared: do not
// modify it.
func GetModel(key string) (*SwitchModel, error) {
	return model.GetModel(key)
}

// Models returns a copy of every registered model, always in the same order.
func Models() []*SwitchModel {
	return model.Models()
}

// Operations is the table of every operation the capability table covers: the
// reads, then the writes. Package capabilities also has the two halves
// separately and a lookup by name.
var Operations = capabilities.Operations

// For reports whether a model supports an operation over a backend, and if not,
// why. It does no I/O. See [capabilities.For].
func For(m *model.SwitchModel, backend model.Backend, op capabilities.Operation) capabilities.Capability {
	return capabilities.For(m, backend, op)
}

// ForKey is [For] with the model and the operation given by name, such as
// "gsm7252ps" and "get_ports". An unknown model returns an error wrapping
// [ErrUnknownModel]; an unknown operation returns one wrapping
// [capabilities.ErrUnknownOperation].
func ForKey(modelKey string, backend model.Backend, opName string) (capabilities.Capability, error) {
	return capabilities.ForKey(modelKey, backend, opName)
}

// BackendsFor returns the backends a model speaks, in the order a [Switch]
// prefers them. The first is the default.
func BackendsFor(m *model.SwitchModel) []model.Backend {
	return capabilities.BackendsFor(m)
}

// Matrix returns the verdict for each combination of the given models, their
// backends and the given operations. Nil means all models or all operations.
// An unknown model gives an error wrapping [ErrUnknownModel].
// See [capabilities.Matrix].
func Matrix(modelKeys []string, operations []capabilities.Operation) ([]capabilities.Capability, error) {
	return capabilities.Matrix(modelKeys, operations)
}
