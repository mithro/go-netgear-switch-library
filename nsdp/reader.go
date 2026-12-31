package nsdp

// reader.go: model-driven NSDP read facade, ported field-for-field from
// src/netgear_switch/nsdp_read.py at pin b26eb1f in
// python-netgear-switch-library (frozen snapshot worktree
// go-port-pin-b26eb1f). Any discrepancy
// between this file and that pin is a bug in this file, not a deliberate
// deviation, unless called out in a comment.
//
// Parallel to snmp/reader.go: maps NSDP TLVs (via ParseDevice) onto the SAME
// shared model types (model.PortStatus/PortStats/VLANInfo/Pvid/MgmtIPConfig)
// so the facade sees one uniform shape regardless of backend. NSDP genuinely
// exposes only port link/speed, byte/CRC statistics, VLAN membership, PVID
// and management IP on these Plus switches; MAC/FDB, LLDP, sensors and PoE
// are not in the protocol, so those ops raise an error wrapping
// model.ErrUnsupportedCapability rather than fabricating an empty result.

import (
	"context"
	"fmt"
	"strings"

	"github.com/mithro/go-netgear-switch-library/internal/poe"
	"github.com/mithro/go-netgear-switch-library/model"
)

// nsdpSweepEvidence is the live-device proof every NSDP unsupported-capability
// message cites, mirroring Python nsdp_read.py's _SWEEP module constant. These
// are MEASURED device limits, not assumed ones (design principle: a capability
// a backend lacks must be backed by captured device output, never presumed):
// an exhaustive NSDP tag sweep of a real GS110EMX covering the entire 16-bit
// tag space found no tag for MAC/FDB, LLDP, sensors or PoE.
const nsdpSweepEvidence = "a sweep of every tag of a real GS110EMX, firmware 1.0.2.8, found none"

// NoMACsMsg is the reason [Reader.GetMACs] gives for refusing.
const NoMACsMsg = "NSDP has no MAC/FDB table tag: " + nsdpSweepEvidence

// NoLLDPMsg is the reason [Reader.GetLLDP] gives for refusing.
const NoLLDPMsg = "NSDP has no LLDP neighbour tag: " + nsdpSweepEvidence

// NoSensorsMsg is the reason [Reader.GetSensors] gives for refusing.
const NoSensorsMsg = "NSDP has no environmental-sensor tag: " + nsdpSweepEvidence

// NoPoEReadMsg is the reason [Reader.GetPoE] gives for refusing, on a model with
// PoE. See [PoERefusal].
const NoPoEReadMsg = "NSDP has no PoE status tag: " + nsdpSweepEvidence + "; use the HTTP backend for PoE"

// PoERefusal returns why NSDP does not read or change the PoE of m: that the model
// has none, or else msg, which is [NoPoEReadMsg] or [NoPoEWriteMsg].
func PoERefusal(m *model.SwitchModel, msg string) string {
	if m.PoEPortCount == 0 {
		return poe.NoPoE(m)
	}
	return msg
}

// fullDeviceTags is every tag ParseDevice knows how to decode, requested
// together so GetDevice returns the COMPLETE NsdpDevice in one round trip --
// identity, mgmt IP, per-port status/names/stats, VLANs/PVIDs, and the QoS/
// mirroring/IGMP/broadcast-filtering/loop-detection tags. Mirrors Python's
// _FULL_DEVICE_TAGS exactly, including order (PORT_NAME sits at position 4,
// between HOSTNAME and IP_ADDRESS).
var fullDeviceTags = []Tag{
	TagModel,
	TagMAC,
	TagHostname,
	TagPortName,
	TagIPAddress,
	TagNetmask,
	TagGateway,
	TagFirmwareVer1,
	TagDHCPMode,
	TagPortCount,
	TagSerialNumber,
	TagVLANEngine,
	TagPortStatus,
	TagPortStatistics,
	TagVLANMembers,
	TagPortPVID,
	TagQOSEngine,
	TagPortMirroring,
	TagIGMPSnooping,
	TagBroadcastFiltering,
	TagLoopDetection,
}

// requireNSDP mirrors Python's _require_nsdp: an error wrapping
// model.ErrUnsupportedCapability if m has no NSDP backend, message
// byte-identical to Python's `f"model {model.key!r} has no NSDP backend"`
// (Go's %q renders the same single-quoted form as Python's !r for a plain
// ASCII string).
func requireNSDP(m *model.SwitchModel) error {
	if !m.HasBackend(model.BackendNSDP) {
		return fmt.Errorf("model %q has no NSDP backend: %w", m.Key, model.ErrUnsupportedCapability)
	}
	return nil
}

// withModel prepends TagModel to tags unless already present, mirroring
// Python's _with_model: real Plus hardware answers a read with ONLY the
// tags requested, and ParseDevice requires a MODEL TLV in every response.
func withModel(tags []Tag) []Tag {
	for _, t := range tags {
		if t == TagModel {
			return tags
		}
	}
	out := make([]Tag, 0, len(tags)+1)
	out = append(out, TagModel)
	out = append(out, tags...)
	return out
}

// unsupportedRead wraps model.ErrUnsupportedCapability with msg verbatim,
// mirroring Python's raise UnsupportedCapabilityError(msg).
func unsupportedRead(msg string) error {
	return fmt.Errorf("%s: %w", msg, model.ErrUnsupportedCapability)
}

// Reader reads one switch over NSDP and returns the types of package model.
// Make it with [NewReader].
//
// Every supported method sends one request and nothing is cached. With
// [UDPClient], errors are those of [UDPClient.Read]. A reply that cannot be
// decoded gives an error wrapping [model.ErrNSDP]. Operations NSDP does not
// have return an error wrapping [model.ErrUnsupportedCapability] and send
// nothing.
type Reader struct {
	client Client
	model  *model.SwitchModel
}

// NewReader returns a Reader for a switch of model m. It returns an error
// wrapping [model.ErrUnsupportedCapability] if that model has no NSDP. It does
// not contact the switch, nor check that it really is that model; the Model
// field of [Reader.GetDevice] tells.
func NewReader(c Client, m *model.SwitchModel) (*Reader, error) {
	if err := requireNSDP(m); err != nil {
		return nil, err
	}
	return &Reader{client: c, model: m}, nil
}

// device reads tags (with TagModel prepended via withModel) and parses the
// response into an NsdpDevice, mirroring Python's NsdpReader._device.
func (r *Reader) device(ctx context.Context, tags []Tag) (model.NsdpDevice, error) {
	pkt, err := r.client.Read(ctx, withModel(tags))
	if err != nil {
		return model.NsdpDevice{}, err
	}
	return ParseDevice(*pkt)
}

// mapPorts maps dev.PortStatus onto []model.PortStatus, mirroring Python's
// module-level _ports: AdminUnknown is always set (NSDP PORT_STATUS
// reports link speed only -- it cannot distinguish an admin-disabled port
// from a link-down one, so the honest "not administratively removed"
// default is reported), Name is always nil (NSDP PORT_STATUS carries no
// port name), LinkUp is s.Speed != LinkSpeedDown, and SpeedMbps is
// s.Speed.SpeedMbps() or nil when that's 0 (Python's `speed_mbps or None`).
//
// Description, NOT Name, is where PORT_NAME (0xB000) lands: its own
// write_tlv.go doc comment records it as cross-checked byte-for-byte
// against each switch's port_settings.html "Port Description" column on
// three real GS110EMX units, so it belongs in Description -- the field
// SNMP fills from ifAlias and the CLI from `description '<text>'` -- and
// NOT in Name, which every other backend uses for the interface IDENTIFIER
// (ifName "1/0/1", the web UI's "g1"). Mirrors Python's _ports exactly
// (nsdp_read.py, updated by the same commit that fixed this exact reversal
// there: "It used to land in `name`, which made the same label appear in
// different fields depending on the protocol, and left `description` blank
// on a backend that demonstrably has one"). NSDP has no identifier to
// report -- PORT_STATUS carries only a port number -- so Name is honestly
// nil.
func mapPorts(dev model.NsdpDevice) []model.PortStatus {
	// labels[port] is nil for a port with no PORT_NAME TLV (map zero value)
	// OR one that answered a bare port-only TLV (undescribed) -- both
	// mirror Python's labels.get(port) returning None.
	labels := make(map[int]*string, len(dev.PortNames))
	for _, n := range dev.PortNames {
		labels[n.PortID] = n.Name
	}
	out := make([]model.PortStatus, 0, len(dev.PortStatus))
	for _, s := range dev.PortStatus {
		var speedMbps *int
		if v := s.Speed.SpeedMbps(); v != 0 {
			speedMbps = model.Ptr(v)
		}
		out = append(out, model.PortStatus{
			Port:         s.PortID,
			Name:         nil,
			AdminEnabled: true,
			AdminUnknown: true,
			LinkUp:       s.Speed != model.LinkSpeedDown,
			SpeedMbps:    speedMbps,
			Description:  labels[s.PortID],
			FullDuplex:   s.Speed.FullDuplex(),
			FlowControl:  s.FlowControl,
		})
	}
	return out
}

// mapStats maps dev.PortStatistics. NSDP counts bytes and CRC errors only.
func mapStats(dev model.NsdpDevice) []model.PortStats {
	out := make([]model.PortStats, 0, len(dev.PortStatistics))
	for _, s := range dev.PortStatistics {
		out = append(out, model.PortStats{
			Port:        s.PortID,
			RxBytes:     model.Ptr(s.BytesReceived),
			TxBytes:     model.Ptr(s.BytesSent),
			RxFCSErrors: model.Ptr(s.CrcErrors),
		})
	}
	return out
}

// mapVLANs maps dev.VlanMembers onto []model.VLANInfo, mirroring Python's
// module-level _vlans: Name is always nil (NSDP VLAN_MEMBERS carries no
// VLAN name); MemberPorts/TaggedPorts/UntaggedPorts pass through the
// already-canonical (sorted, non-nil) NsdpVlanMembership fields/method.
func mapVLANs(dev model.NsdpDevice) []model.VLANInfo {
	out := make([]model.VLANInfo, 0, len(dev.VlanMembers))
	for _, m := range dev.VlanMembers {
		out = append(out, model.VLANInfo{
			VlanID:        m.VlanID,
			Name:          nil,
			MemberPorts:   m.MemberPorts,
			TaggedPorts:   m.TaggedPorts,
			UntaggedPorts: m.UntaggedPorts(),
		})
	}
	return out
}

// mapMgmtIP maps dev's IP/Netmask/Gateway/DhcpEnabled/Mac fields onto a
// model.MgmtIPConfig, mirroring Python's module-level _mgmt: Mode is
// IPModeUnknown when DhcpEnabled is nil, else IPModeDHCP/IPModeStatic;
// BaseMac is dev.Mac upper-cased to match the SNMP backend's formatting, so
// the public field has one consistent case across backends -- NSDP always
// has a MAC (ParseDevice falls back to the packet header field), so this is
// honestly always populated, never a guess.
func mapMgmtIP(dev model.NsdpDevice) model.MgmtIPConfig {
	mode := model.IPModeUnknown
	if dev.DhcpEnabled != nil {
		if *dev.DhcpEnabled {
			mode = model.IPModeDHCP
		} else {
			mode = model.IPModeStatic
		}
	}
	return model.MgmtIPConfig{
		Mode:    mode,
		Address: dev.IP,
		Netmask: dev.Netmask,
		Gateway: dev.Gateway,
		BaseMac: model.Ptr(strings.ToUpper(dev.Mac)),
	}
}

// GetPorts reads the link state, speed and description of every port.
//
// AdminUnknown is always set, because NSDP does not distinguish a port that is
// turned off from one with no link. SpeedMbps is nil when the link is down or the
// speed code is not known. FullDuplex is known for links of 10 and 100 Mbit/s only.
// Name, FlowControlActive, SpeedConfig and OperStatus are always nil.
func (r *Reader) GetPorts(ctx context.Context) ([]model.PortStatus, error) {
	dev, err := r.device(ctx, []Tag{TagPortCount, TagPortStatus, TagPortName})
	if err != nil {
		return nil, err
	}
	return mapPorts(dev), nil
}

// GetStats reads the traffic counters of every port: bytes received and sent,
// and CRC errors as RxFCSErrors. All other counters are nil.
func (r *Reader) GetStats(ctx context.Context) ([]model.PortStats, error) {
	dev, err := r.device(ctx, []Tag{TagPortStatistics})
	if err != nil {
		return nil, err
	}
	return mapStats(dev), nil
}

// GetVLANs reads the 802.1Q VLANs with their member, tagged and untagged ports.
// Name is always nil, because NSDP has no VLAN names.
func (r *Reader) GetVLANs(ctx context.Context) ([]model.VLANInfo, error) {
	dev, err := r.device(ctx, []Tag{TagPortCount, TagVLANMembers})
	if err != nil {
		return nil, err
	}
	return mapVLANs(dev), nil
}

// GetPVIDs reads the VLAN given to untagged frames on each port.
func (r *Reader) GetPVIDs(ctx context.Context) ([]model.Pvid, error) {
	dev, err := r.device(ctx, []Tag{TagPortPVID})
	if err != nil {
		return nil, err
	}
	out := make([]model.Pvid, 0, len(dev.PortPvids))
	for _, p := range dev.PortPvids {
		out = append(out, model.Pvid{Port: p.PortID, Vlan: p.VlanID})
	}
	return out, nil
}

// GetMgmtIP reads the switch's own address, netmask, gateway, DHCP mode and MAC
// address. A part of the address the switch did not report is nil. Mode is
// [model.IPModeUnknown] if it did not report whether DHCP is on.
func (r *Reader) GetMgmtIP(ctx context.Context) (model.MgmtIPConfig, error) {
	dev, err := r.device(ctx, []Tag{TagIPAddress, TagNetmask, TagGateway, TagDHCPMode})
	if err != nil {
		return model.MgmtIPConfig{}, err
	}
	return mapMgmtIP(dev), nil
}

// GetHostname reads the switch's host name. It is "" if the switch has none or
// does not report one.
func (r *Reader) GetHostname(ctx context.Context) (string, error) {
	dev, err := r.device(ctx, []Tag{TagHostname})
	if err != nil {
		return "", err
	}
	if dev.Hostname == nil {
		return "", nil
	}
	return *dev.Hostname, nil
}

// GetDevice reads everything this package can decode, in one request. The
// result keeps the form NSDP uses: speeds are [model.LinkSpeed] codes and the
// MAC address is in lower case. A field the switch did not report is nil. See
// [ParseDevice].
func (r *Reader) GetDevice(ctx context.Context) (model.NsdpDevice, error) {
	return r.device(ctx, fullDeviceTags)
}

// GetLLDP always returns an error wrapping [model.ErrUnsupportedCapability]:
// NSDP has no LLDP information.
func (r *Reader) GetLLDP(_ context.Context) ([]model.LLDPNeighbor, error) {
	return nil, unsupportedRead(NoLLDPMsg)
}

// GetMACs always returns an error wrapping [model.ErrUnsupportedCapability]:
// NSDP has no MAC address table.
func (r *Reader) GetMACs(_ context.Context) ([]model.MacEntry, error) {
	return nil, unsupportedRead(NoMACsMsg)
}

// GetPoE always returns an error wrapping [model.ErrUnsupportedCapability]:
// NSDP has no PoE information. Read it over HTTP.
func (r *Reader) GetPoE(_ context.Context) ([]model.PoEStatus, error) {
	return nil, unsupportedRead(PoERefusal(r.model, NoPoEReadMsg))
}

// PoEBudgetRefusal returns why NSDP does not give the PoE power budget of model
// m. unverified is true for a model with PoE. No known tag carries the budget,
// but every tag was tried only on a switch without PoE.
func PoEBudgetRefusal(m *model.SwitchModel) (reason string, unverified bool) {
	if m.PoEPortCount == 0 {
		return poe.NoPoE(m), false
	}
	return poe.MissingCapture(m, "an NSDP tag sweep of this model (no known tag carries it, "+
		"and the one sweep made was of a GS110EMX, which has no PoE)"), true
}

// GetPoEBudget always returns an error wrapping [model.ErrUnsupportedCapability]
// with the reason from [PoEBudgetRefusal].
func (r *Reader) GetPoEBudget(_ context.Context) ([]model.PoEBudget, error) {
	reason, _ := PoEBudgetRefusal(r.model)
	return nil, fmt.Errorf("%s: %w", reason, model.ErrUnsupportedCapability)
}

// GetSensors always returns an error wrapping [model.ErrUnsupportedCapability]:
// NSDP has no sensor readings.
func (r *Reader) GetSensors(_ context.Context) ([]model.Sensor, error) {
	return nil, unsupportedRead(NoSensorsMsg)
}

// NoUsersMsg is the reason [Reader.GetUsers] gives for refusing.
const NoUsersMsg = "this backend does not expose local user accounts (no such tag/page/table on this backend)"

// NoServicesMsg is the reason [Reader.GetServices] gives for refusing.
const NoServicesMsg = "this backend does not expose management-service state (http/https/telnet/ssh)"

// NoSSHMsg is the reason [Reader.GetSSHHostKeyStatus] gives for refusing.
const NoSSHMsg = "no SSH server is known on this model"

// NoCertificateMsg is the reason [Reader.GetHTTPSCertificateStatus] gives for refusing.
const NoCertificateMsg = "no HTTPS server is known on this model"

// NoSyslogMsg is the reason [Reader.GetSyslog] gives for refusing.
const NoSyslogMsg = "this backend does not expose remote-logging configuration"

// GetUsers always returns an error wrapping [model.ErrUnsupportedCapability]:
// NSDP does not list user accounts.
func (r *Reader) GetUsers(_ context.Context) ([]model.SwitchUser, error) {
	return nil, fmt.Errorf("model %q: %s: %w", r.model.Key, NoUsersMsg, model.ErrUnsupportedCapability)
}

// GetServices always returns an error wrapping
// [model.ErrUnsupportedCapability]: NSDP does not report the management
// services.
func (r *Reader) GetServices(_ context.Context) ([]model.ServiceStatus, error) {
	return nil, fmt.Errorf("model %q: %s: %w", r.model.Key, NoServicesMsg+"; "+SettingRefusal(r.model), model.ErrUnsupportedCapability)
}

// GetSSHHostKeyStatus always returns an error wrapping
// [model.ErrUnsupportedCapability]: no SSH server is known on a Plus model.
func (r *Reader) GetSSHHostKeyStatus(_ context.Context) (model.SSHHostKeyStatus, error) {
	return model.SSHHostKeyStatus{}, fmt.Errorf("model %q: %s: %w", r.model.Key, NoSSHMsg, model.ErrUnsupportedCapability)
}

// GetHTTPSCertificateStatus always returns an error wrapping [model.ErrUnsupportedCapability].
func (r *Reader) GetHTTPSCertificateStatus(_ context.Context) (model.HTTPSCertificateStatus, error) {
	return model.HTTPSCertificateStatus{}, fmt.Errorf("model %q: %s: %w", r.model.Key, NoCertificateMsg, model.ErrUnsupportedCapability)
}

// GetSyslog always returns an error wrapping [model.ErrUnsupportedCapability]:
// NSDP has no remote-logging settings.
func (r *Reader) GetSyslog(_ context.Context) (model.SyslogConfig, error) {
	return model.SyslogConfig{}, fmt.Errorf("model %q: %s: %w", r.model.Key, NoSyslogMsg, model.ErrUnsupportedCapability)
}

// GetEventLog always returns an error wrapping
// [model.ErrUnsupportedCapability]. No tag for the switch's event log is known;
// whether there is one has not been established.
func (r *Reader) GetEventLog(_ context.Context) (model.EventLog, error) {
	return model.EventLog{}, fmt.Errorf("model %q: this backend does not expose the switch's own event log: %w",
		r.model.Key, model.ErrUnsupportedCapability)
}
