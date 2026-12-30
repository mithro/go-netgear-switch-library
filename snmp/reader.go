// reader.go: model-driven Reader + system-info detection, ported
// field-for-field from src/netgear_switch/snmp_read.py (the normative
// source; that repo is read-only from here). Any discrepancy between this
// file and the Python source is a bug in this file.

package snmp

import (
	"context"
	"fmt"

	"github.com/mithro/go-netgear-switch-library/model"
)

// ReadSystemInfo asks a switch which model it is, before the model is known. It
// sends one request.
//
// It tries the sysObjectID and then the text of sysDescr. An unrecognised
// switch is not an error: Key is nil, and SysDescr and SysObjectID hold what it
// said. If the agent does not answer, the error wraps [model.ErrSNMP].
func ReadSystemInfo(ctx context.Context, c Client) (model.DetectedModel, error) {
	rows, err := c.Get(ctx, []string{SysDescr, SysObjectID})
	if err != nil {
		return model.DetectedModel{}, err
	}
	sysDescr, sysObjectID, err := ParseSystemInfo(rows)
	if err != nil {
		return model.DetectedModel{}, err
	}
	models := model.Models()
	key := DetectModelFromSysObjectID(sysObjectID, models)
	if key == nil {
		key = DetectModelFromSysDescr(sysDescr, models)
	}
	return model.DetectedModel{Key: key, SysDescr: sysDescr, SysObjectID: sysObjectID}, nil
}

// Reader reads one switch over SNMP and returns the types of package model.
// Make it with [NewReader].
//
// Every method contacts the switch and nothing is cached. An operation the
// model or SNMP does not have returns an error wrapping
// [model.ErrUnsupportedCapability]; other failures wrap [model.ErrSNMP].
// Missing details are nil in the result. A Reader may be used from several
// goroutines if its [Client] may.
type Reader struct {
	client Client
	model  *model.SwitchModel
}

// NewReader returns a Reader for a switch of model m. It returns an error
// wrapping [model.ErrUnsupportedCapability] if that model has no SNMP. It does
// not contact the switch, nor check that it really is that model; use
// [Reader.GetSystemInfo] for that.
func NewReader(c Client, m *model.SwitchModel) (*Reader, error) {
	if !m.HasBackend(model.BackendSNMP) {
		return nil, fmt.Errorf("model %q has no SNMP backend: %w", m.Key, model.ErrUnsupportedCapability)
	}
	return &Reader{client: c, model: m}, nil
}

// walkAll walks each oid in oids in order over c, stopping at the first
// error. The walked-OID sequence (and its order) is the contract a fake
// Client's test asserts against, so oids must be passed in the exact order
// documented by each exported method below.
func walkAll(ctx context.Context, c Client, oids ...string) ([][]Row, error) {
	out := make([][]Row, len(oids))
	for i, oid := range oids {
		rows, err := c.Walk(ctx, oid)
		if err != nil {
			return nil, err
		}
		out[i] = rows
	}
	return out, nil
}

// GetPorts reads the state of the physical ports: administrative and link
// state, speed, name, description, duplex and flow control. See
// [ParsePortStatus] for when a field is nil.
func (r *Reader) GetPorts(ctx context.Context) ([]model.PortStatus, error) {
	cols, err := walkAll(ctx, r.client,
		IfAdminStatus, IfOperStatus, IfHighSpeed, IfName, IfAlias, IfType,
		Dot3StatsDuplexStatus, Dot3PauseOperMode,
	)
	if err != nil {
		return nil, err
	}
	return ParsePortStatus(cols[0], cols[1], cols[2], cols[3], cols[4], cols[5], cols[6], cols[7])
}

// GetStats reads the traffic counters of the physical ports. Packet counts are
// of unicast packets only.
func (r *Reader) GetStats(ctx context.Context) ([]model.PortStats, error) {
	cols, err := walkAll(ctx, r.client,
		IfHCInOctets, IfHCOutOctets, IfHCInUcast, IfHCOutUcast,
		IfInErrors, IfOutErrors, IfType,
	)
	if err != nil {
		return nil, err
	}
	return ParsePortStats(PortStatsCols{
		InOctets:  cols[0],
		OutOctets: cols[1],
		InUcast:   cols[2],
		OutUcast:  cols[3],
		InErrors:  cols[4],
		OutErrors: cols[5],
		IfTypes:   cols[6],
	})
}

// GetVLANs reads the VLANs with their member, tagged and untagged ports. Only
// physical ports are listed. See [ParseVlans].
func (r *Reader) GetVLANs(ctx context.Context) ([]model.VLANInfo, error) {
	cols, err := walkAll(ctx, r.client,
		Dot1qVlanStaticName, Dot1qVlanStaticEgress, Dot1qVlanStaticUntagged,
		IfType, Dot1qVlanCurrentEgress, Dot1qVlanCurrentUntagged,
	)
	if err != nil {
		return nil, err
	}
	return ParseVlans(cols[0], cols[1], cols[2], cols[3], cols[4], cols[5])
}

// GetPVIDs reads the VLAN given to untagged frames on each physical port.
func (r *Reader) GetPVIDs(ctx context.Context) ([]model.Pvid, error) {
	cols, err := walkAll(ctx, r.client, Dot1qPvid, IfType)
	if err != nil {
		return nil, err
	}
	return ParsePvids(cols[0], cols[1])
}

// GetLLDP reads the LLDP neighbours, sorted by local port. See [ParseLldp].
func (r *Reader) GetLLDP(ctx context.Context) ([]model.LLDPNeighbor, error) {
	rows, err := r.client.Walk(ctx, LldpRemTable)
	if err != nil {
		return nil, err
	}
	return ParseLldp(rows)
}

// GetMACs reads the MAC address table, sorted by port. See [ParseMacs].
func (r *Reader) GetMACs(ctx context.Context) ([]model.MacEntry, error) {
	cols, err := walkAll(ctx, r.client, Dot1qTpFdbPort, Dot1dBasePortIfIndex)
	if err != nil {
		return nil, err
	}
	return ParseMacs(cols[0], cols[1])
}

// GetPoE reads the PoE state of each PoE port.
//
// A model with no PoE ports, such as m4300-24x, gives an error wrapping
// [model.ErrUnsupportedCapability] without contacting the switch. PowerMw comes
// from a vendor column and is nil on gs728tpp, which has none. That switch is
// also slow here: about 23 s for its 24 ports.
func (r *Reader) GetPoE(ctx context.Context) ([]model.PoEStatus, error) {
	if r.model.PoEPortCount == 0 {
		return nil, fmt.Errorf("model %q has no PoE (no PSE ports): %w", r.model.Key, model.ErrUnsupportedCapability)
	}
	admin, err := r.client.Walk(ctx, PethPsePortAdmin)
	if err != nil {
		return nil, err
	}
	detect, err := r.client.Walk(ctx, PethPsePortDetect)
	if err != nil {
		return nil, err
	}
	// A fresh slice, not append(admin, detect...): that form can reuse
	// admin's backing array when it has spare capacity, aliasing a slice
	// this function received from the client -- harmless single-threaded
	// today (admin is never read again below), but a latent trap for a
	// future caller that keeps its own reference to admin.
	status := make([]Row, 0, len(admin)+len(detect))
	status = append(status, admin...)
	status = append(status, detect...)
	var power []Row
	if HasVendorOids(r.model) {
		vendor, verr := GetVendorOids(r.model)
		if verr != nil {
			return nil, verr
		}
		power, err = r.client.Walk(ctx, vendor.PoEPowerMw)
		if err != nil {
			return nil, err
		}
	}
	return ParsePoe(status, power)
}

// GetSensors reads the fans, power supplies and temperatures.
//
// On gs728tpp, which has no vendor subtree, it lists the fans and power
// supplies without readings; see [ParseEntitySensors]. On other models it reads
// the vendor columns, and returns an error wrapping
// [model.ErrUnsupportedCapability] if all of them are empty.
func (r *Reader) GetSensors(ctx context.Context) ([]model.Sensor, error) {
	if !HasVendorOids(r.model) {
		cols, err := walkAll(ctx, r.client, EntPhysicalClass, EntPhysicalName, EntPhysicalDescr)
		if err != nil {
			return nil, err
		}
		return ParseEntitySensors(cols[0], cols[1], cols[2])
	}
	vendor, err := GetVendorOids(r.model)
	if err != nil {
		return nil, err
	}
	cols, err := walkAll(ctx, r.client, vendor.BoxFan, vendor.BoxPSUPower, vendor.BoxTemp)
	if err != nil {
		return nil, err
	}
	columns := []SensorColumn{
		{Kind: "fan", Unit: "RPM", Rows: cols[0]},
		{Kind: "power", Unit: "W", Rows: cols[1]},
		{Kind: "temperature", Unit: "C", Rows: cols[2]},
	}
	anyRows := false
	for _, c := range columns {
		if len(c.Rows) > 0 {
			anyRows = true
			break
		}
	}
	if !anyRows {
		return nil, fmt.Errorf(
			"model %q declares vendor sensor OIDs (%s) but the vendor fan/PSU/temperature walk returned nothing: %w",
			r.model.Key, r.model.SNMPVendorBase, model.ErrUnsupportedCapability,
		)
	}
	return ParseBoxSensors(columns)
}

// GetMgmtIP reads the switch's own address, netmask, gateway and base MAC
// address.
//
// Not every switch reports all of it, and what is missing is nil: the netmask
// on the M4300-16X, and the gateway on the M4300-16X, GSM7252PS and S3300. Mode
// is [model.IPModeUnknown] unless the switch answers an OID that has not been
// confirmed on real hardware. See [ParseMgmtIP].
func (r *Reader) GetMgmtIP(ctx context.Context) (model.MgmtIPConfig, error) {
	addr, err := r.client.Walk(ctx, IPAdEntAddr)
	if err != nil {
		return model.MgmtIPConfig{}, err
	}
	netmask, err := r.client.Walk(ctx, IPAdEntNetmask)
	if err != nil {
		return model.MgmtIPConfig{}, err
	}
	routeDest, err := r.client.Walk(ctx, IPRouteDest)
	if err != nil {
		return model.MgmtIPConfig{}, err
	}
	routeNexthop, err := r.client.Walk(ctx, IPRouteNextHop)
	if err != nil {
		return model.MgmtIPConfig{}, err
	}
	var dhcp []Row
	if HasVendorOids(r.model) {
		vendor, verr := GetVendorOids(r.model)
		if verr != nil {
			return model.MgmtIPConfig{}, verr
		}
		dhcp, err = r.client.Walk(ctx, vendor.DHCPModeUnverified)
		if err != nil {
			return model.MgmtIPConfig{}, err
		}
	}
	baseMac, err := r.client.Walk(ctx, Dot1dBaseBridgeAddress)
	if err != nil {
		return model.MgmtIPConfig{}, err
	}
	addrRFC4293, err := r.client.Walk(ctx, IPAddressIfIndex)
	if err != nil {
		return model.MgmtIPConfig{}, err
	}
	return ParseMgmtIP(addr, netmask, routeDest, routeNexthop, dhcp, baseMac, addrRFC4293)
}

// GetHostname reads the switch's host name (sysName). It may be empty. It works
// on every SNMP model.
func (r *Reader) GetHostname(ctx context.Context) (string, error) {
	rows, err := r.client.Get(ctx, []string{SysName})
	if err != nil {
		return "", err
	}
	return ParseHostname(rows)
}

// GetSyslog reads whether remote logging is on and which collectors are
// configured. For the events themselves, use [Reader.GetEventLog].
//
// It reads vendor columns, so gs728tpp gives an error wrapping
// [model.ErrUnsupportedCapability].
func (r *Reader) GetSyslog(ctx context.Context) (model.SyslogConfig, error) {
	if !HasVendorOids(r.model) {
		return model.SyslogConfig{}, fmt.Errorf(
			"model %q registers no Netgear vendor OID subtree, and the logging columns are vendor-only; an empty result here would be indistinguishable from a switch with no syslog collectors configured: %w",
			r.model.Key, model.ErrUnsupportedCapability,
		)
	}
	vendor, err := GetVendorOids(r.model)
	if err != nil {
		return model.SyslogConfig{}, err
	}
	adminMode, err := r.client.Get(ctx, []string{vendor.SyslogAdminMode})
	if err != nil {
		return model.SyslogConfig{}, err
	}
	localPort, err := r.client.Get(ctx, []string{vendor.SyslogLocalPort})
	if err != nil {
		return model.SyslogConfig{}, err
	}
	cols, err := walkAll(ctx, r.client, vendor.SyslogHostAddr, vendor.SyslogHostPort, vendor.SyslogHostSeverity, vendor.SyslogHostStatus)
	if err != nil {
		return model.SyslogConfig{}, err
	}
	return ParseSyslog(adminMode, localPort, cols[0], cols[1], cols[2], cols[3],
		vendor.SyslogHostAddr, vendor.SyslogHostPort, vendor.SyslogHostSeverity, vendor.SyslogHostStatus)
}

// GetUsers always returns an error wrapping [model.ErrUnsupportedCapability]. A
// vendor user table exists, but on the S3300 it lists different accounts from
// the CLI, so it is not used. Read the users over HTTP or the CLI.
func (r *Reader) GetUsers(_ context.Context) ([]model.SwitchUser, error) {
	return nil, fmt.Errorf(
		"model %q: this backend does not expose local user accounts (no such tag/page/table on this backend): %w",
		r.model.Key, model.ErrUnsupportedCapability)
}

// GetServices always returns an error wrapping
// [model.ErrUnsupportedCapability]. Read the management services over HTTP or
// the CLI.
func (r *Reader) GetServices(_ context.Context) ([]model.ServiceStatus, error) {
	return nil, fmt.Errorf(
		"model %q: this backend does not expose management-service state (http/https/telnet/ssh): %w",
		r.model.Key, model.ErrUnsupportedCapability)
}

// GetSystemInfo asks the switch which model it is, as [ReadSystemInfo] does.
// The answer does not depend on the model this Reader was made for, so it can
// be used to check that model.
func (r *Reader) GetSystemInfo(ctx context.Context) (model.DetectedModel, error) {
	return ReadSystemInfo(ctx, r.client)
}
