// snapshot.go: Switch.Snapshot, ported from src/netgear_switch/sync_api.py's
// SyncSwitch.snapshot (the normative source; that repo is read-only from
// here). Any discrepancy between this file and the pinned Python source is a
// bug in this file. See D-FAC (docs/superpowers/plans/
// 2026-07-30-slice-03-dossier-facade.md) §2.12 for the exact per-field
// degrade semantics this file implements.

package netgearswitch

import (
	"context"
	"errors"

	"github.com/mithro/go-netgear-switch-library/model"
)

// snapshotDegrade calls fn (a closure over one of Switch's read methods,
// already bound to ctx and this call's opts) and returns its result as-is on
// success. On error, it returns the zero value of T with a nil error IF the
// error wraps model.ErrUnsupportedCapability -- a capability gap degrades
// that field to empty/zero, mirroring Python's snapshot() `_opt` closure.
// Any OTHER error (notably one wrapping model.ErrCredential) is returned
// as-is, aborting Snapshot entirely: snapshot() degrades ONLY for capability
// gaps, never for credential/transport failures.
func snapshotDegrade[T any](fn func() (T, error)) (T, error) {
	v, err := fn()
	if err != nil {
		var zero T
		if errors.Is(err, model.ErrUnsupportedCapability) {
			return zero, nil
		}
		return zero, err
	}
	return v, nil
}

// Snapshot reads ports, counters, VLANs, PVIDs, LLDP neighbours, MAC addresses,
// PoE, sensors and the management address, all over one backend. It does not
// read the host name, users, services, syslog configuration or event log.
//
// What the backend cannot read is left empty, or nil for MgmtIP; it is not
// fetched over another backend. For example, a GS305EP is read over NSDP by
// default, which has no PoE, so ask for [BackendHTTP] to get it. Any other
// error, such as a missing credential or a timeout, ends the snapshot and is
// returned.
//
// Snapshots over NSDP wait for each other, also those of different switches, and
// each switch that does not answer adds 2 s. A program that takes many at once
// needs a deadline that allows for all of them.
//
// Allow a GS728TPP over SNMP several minutes: its PoE part alone takes about
// 45 s, of which 22 s are for the priority and class.
func (s *Switch) Snapshot(ctx context.Context, opts ...ReadOption) (model.SwitchData, error) {
	if err := ctx.Err(); err != nil {
		return model.SwitchData{}, err
	}

	data := model.SwitchData{Model: s.model.Key, Host: s.host}
	var err error

	if data.Ports, err = snapshotDegrade(func() ([]model.PortStatus, error) { return s.GetPorts(ctx, opts...) }); err != nil {
		return model.SwitchData{}, err
	}
	if data.Stats, err = snapshotDegrade(func() ([]model.PortStats, error) { return s.GetStats(ctx, opts...) }); err != nil {
		return model.SwitchData{}, err
	}
	if data.Vlans, err = snapshotDegrade(func() ([]model.VLANInfo, error) { return s.GetVLANs(ctx, opts...) }); err != nil {
		return model.SwitchData{}, err
	}
	if data.Pvids, err = snapshotDegrade(func() ([]model.Pvid, error) { return s.GetPVIDs(ctx, opts...) }); err != nil {
		return model.SwitchData{}, err
	}
	if data.Lldp, err = snapshotDegrade(func() ([]model.LLDPNeighbor, error) { return s.GetLLDP(ctx, opts...) }); err != nil {
		return model.SwitchData{}, err
	}
	if data.Macs, err = snapshotDegrade(func() ([]model.MacEntry, error) { return s.getMACsNoGate(ctx, opts...) }); err != nil {
		return model.SwitchData{}, err
	}
	if data.PoE, err = snapshotDegrade(func() ([]model.PoEStatus, error) { return s.GetPoE(ctx, opts...) }); err != nil {
		return model.SwitchData{}, err
	}
	if data.Sensors, err = snapshotDegrade(func() ([]model.Sensor, error) { return s.GetSensors(ctx, opts...) }); err != nil {
		return model.SwitchData{}, err
	}

	mgmt, err := snapshotDegradePtr(func() (model.MgmtIPConfig, error) { return s.GetMgmtIP(ctx, opts...) })
	if err != nil {
		return model.SwitchData{}, err
	}
	data.MgmtIP = mgmt

	return data, nil
}

// snapshotDegradePtr is snapshotDegrade's mgmt_ip-shaped sibling: on a
// capability gap it returns (nil, nil) instead of a zero T, since mgmt_ip's
// field type is *model.MgmtIPConfig (Python's `MgmtIpConfig | None`), not a
// slice snapshotDegrade's zero value already handles correctly.
func snapshotDegradePtr(fn func() (model.MgmtIPConfig, error)) (*model.MgmtIPConfig, error) {
	v, err := fn()
	if err != nil {
		if errors.Is(err, model.ErrUnsupportedCapability) {
			return nil, nil
		}
		return nil, err
	}
	return &v, nil
}
