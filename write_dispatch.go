// write_dispatch.go: the write-side backend-registry seam + write dispatch,
// mirroring dispatch.go exactly (see that file's doc comment for the
// read-side rationale this file duplicates on the write side). Ported from
// src/netgear_switch/_dispatch.py and sync_api.py's SyncSwitch._write (the
// normative source; that repo is read-only from here). Any discrepancy
// between this file and the pinned Python source is a bug in this file. See
// docs/superpowers/plans/2026-07-31-slice-05b-dossier-reconciliation.md
// (D-REC) Topic A for the full semantics this file implements.

package netgearswitch

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync"

	"github.com/mithro/go-netgear-switch-library/capabilities"
	"github.com/mithro/go-netgear-switch-library/internal/poe"
	"github.com/mithro/go-netgear-switch-library/model"
	"github.com/mithro/go-netgear-switch-library/snmp"
)

// BackendWriter is what a backend implements to serve the write methods of a
// [Switch]. A method the backend cannot serve returns an error wrapping
// [ErrUnsupportedCapability]. Each method applies the protected-port rule
// itself, given force. Only code that adds a backend with
// [RegisterWriteBackend] needs it.
type BackendWriter interface {
	// SetPoE serves [Switch.SetPoE].
	SetPoE(ctx context.Context, port int, on bool, force bool) error
	// SetPoEConfig serves [Switch.SetPoEConfig].
	SetPoEConfig(ctx context.Context, port int, c model.PoEConfig, force bool) error
	// SetPortEnabled serves [Switch.SetPortEnabled].
	SetPortEnabled(ctx context.Context, port int, enabled bool, force bool) error
	// SetPortDescription serves [Switch.SetPortDescription].
	SetPortDescription(ctx context.Context, port int, description string, force bool) error
	// SetPortSpeed serves [Switch.SetPortSpeed].
	SetPortSpeed(ctx context.Context, port int, speed model.PortSpeed, force bool) error
	// SetFlowControl serves [Switch.SetFlowControl].
	SetFlowControl(ctx context.Context, port int, enabled bool, force bool) error
	// SetPVID serves [Switch.SetPVID].
	SetPVID(ctx context.Context, port, vlan int, force bool) error
	// SetVlanMembership serves [Switch.SetVlanMembership].
	SetVlanMembership(ctx context.Context, vlanID, port int, mode model.VlanMode, force bool) error
	// CreateVlan serves [Switch.CreateVlan]. It has no force argument, since a
	// new VLAN has no ports to disturb.
	CreateVlan(ctx context.Context, vlanID int, name string) error
	// DeleteVlan serves [Switch.DeleteVlan].
	DeleteVlan(ctx context.Context, vlanID int, force bool) error
	// SetMgmtIP serves [Switch.SetMgmtIP]. It must refuse without force.
	SetMgmtIP(ctx context.Context, address, netmask, gateway string, force bool) error
	// CyclePoE serves [Switch.CyclePoE].
	CyclePoE(ctx context.Context, port int, timeouts snmp.PoeCycleTimeouts, force bool) error
	// ClearPoEFault serves [Switch.ClearPoEFault].
	ClearPoEFault(ctx context.Context, port int, timeouts snmp.PoeCycleTimeouts, force bool) error
	// SetHostname serves [Switch.SetHostname]. The built-in backends ignore
	// force.
	SetHostname(ctx context.Context, name string, force bool) error
	// SetService serves [Switch.SetService]. It must refuse without force to turn
	// off the service it uses itself, and the last one that lets anybody in.
	SetService(ctx context.Context, service model.Service, on bool, force bool) (model.SetServiceResult, error)
	// GenerateSSHHostKey serves [Switch.GenerateSSHHostKey].
	GenerateSSHHostKey(ctx context.Context, t model.SSHKeyType, force bool) (model.SSHHostKeyResult, error)
	// DeleteSSHHostKey serves [Switch.DeleteSSHHostKey]. It must refuse without force.
	DeleteSSHHostKey(ctx context.Context, t model.SSHKeyType, force bool) (model.SSHHostKeyResult, error)
	// UploadSSHHostKeySCP serves [Switch.UploadSSHHostKeySCP].
	UploadSSHHostKeySCP(ctx context.Context, key model.SCPHostKey, force bool) (model.SSHHostKeyResult, error)
	// GenerateHTTPSCertificate serves [Switch.GenerateHTTPSCertificate].
	GenerateHTTPSCertificate(ctx context.Context, force bool) (model.HTTPSCertificateResult, error)
	// DeleteHTTPSCertificate serves [Switch.DeleteHTTPSCertificate]. It must refuse without
	// force.
	DeleteHTTPSCertificate(ctx context.Context, force bool) (model.HTTPSCertificateResult, error)
	// SetSyslogEnabled serves [Switch.SetSyslogEnabled]. The built-in backends
	// ignore force.
	SetSyslogEnabled(ctx context.Context, enabled bool, force bool) error
	// AddSyslogCollector serves [Switch.AddSyslogCollector]. The built-in
	// backends ignore force.
	AddSyslogCollector(ctx context.Context, host string, port, severity int, force bool) error
	// RemoveSyslogCollector serves [Switch.RemoveSyslogCollector]. The built-in
	// backends ignore force.
	RemoveSyslogCollector(ctx context.Context, host string, force bool) error
	// SaveConfig serves [Switch.SaveConfig]. The built-in backends ignore
	// force.
	SaveConfig(ctx context.Context, timeouts snmp.SaveConfigTimeouts, force bool) (model.SaveConfigResult, error)
}

// noSaveConfig is embedded by the writers of the backends that have no
// SaveConfig. It says the limit is this library's, not the switch's.
type noSaveConfig struct{ modelKey string }

// SaveConfig always returns an error wrapping model.ErrUnsupportedCapability.
func (n noSaveConfig) SaveConfig(context.Context, snmp.SaveConfigTimeouts, bool) (model.SaveConfigResult, error) {
	return model.SaveConfigResult{}, fmt.Errorf("model %q: save_config is implemented over SNMP (GSM7252PS and S3300) and the command line only; "+
		"this backend has no implementation of it. That is a limit of this library, not a finding about the switch: %w",
		n.modelKey, model.ErrUnsupportedCapability)
}

// noPoEConfig is embedded by the writers of the backends that cannot change the
// PoE configuration. reason says why, and which backend can.
type noPoEConfig struct{ reason string }

// SetPoEConfig always returns an error wrapping model.ErrUnsupportedCapability.
func (n noPoEConfig) SetPoEConfig(context.Context, int, model.PoEConfig, bool) error {
	return fmt.Errorf("%s: %w", n.reason, model.ErrUnsupportedCapability)
}

// WriteBackendBuilder makes the [BackendWriter] of one backend for sw. The
// rules of [BackendBuilder] apply.
type WriteBackendBuilder func(sw *Switch) (BackendWriter, error)

// writerRegistryMu guards writerRegistry, mirroring backendRegistryMu.
var (
	writerRegistryMu sync.RWMutex
	writerRegistry   = map[model.Backend]WriteBackendBuilder{}
)

// RegisterWriteBackend installs build as the writer for backend b, in place of
// the one registered before. See [RegisterBackend].
func RegisterWriteBackend(b model.Backend, build WriteBackendBuilder) {
	registerWriteBackend(b, func(sw *Switch) (BackendWriter, error) {
		if sw.trial != nil { // nobody knows what build does
			return nil, sw.trial.stop()
		}
		return build(sw)
	})
}

// registerWriteBackend is RegisterWriteBackend for a build that keeps to what [Switch.DryRun] promises.
func registerWriteBackend(b model.Backend, build WriteBackendBuilder) {
	writerRegistryMu.Lock()
	defer writerRegistryMu.Unlock()
	writerRegistry[b] = build
}

// lookupWriteBackendBuilder returns the builder registered for b, if any.
func lookupWriteBackendBuilder(b model.Backend) (WriteBackendBuilder, bool) {
	writerRegistryMu.RLock()
	defer writerRegistryMu.RUnlock()
	build, ok := writerRegistry[b]
	return build, ok
}

// writerFor returns the cached BackendWriter for backend, building (and
// caching) it via the registered WriteBackendBuilder on first use -- the
// write-side twin of readerFor; same caching/gate-failure-never-cached
// semantics apply verbatim. Unchanged by the D-REC Topic A rework: writeVia
// now calls this at most ONCE per op, for the single resolved backend.
func (s *Switch) writerFor(backend model.Backend) (BackendWriter, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if w, ok := s.writerCache[backend]; ok {
		return w, nil
	}

	build, ok := lookupWriteBackendBuilder(backend)
	if !ok {
		return nil, fmt.Errorf("model %q has no %s backend implementation yet: %w", s.model.Key, backend, model.ErrUnsupportedCapability)
	}
	w, err := build(s)
	if err != nil {
		return nil, err
	}
	s.writerCache[backend] = w
	return w, nil
}

// RequireNamedBackend returns the error with which the change with the given name, such as
// "set_port_speed", is refused because no backend is named, or nil. At most one backend is
// used, as in [Switch.ResolveBackend]; one from [WithBackend] counts as named. The switch is
// not contacted.
//
// A few changes that nobody has tried on a real switch are not sent over the default
// backend; the Caveat of [For] says so. The error wraps [ErrUnsupportedCapability] and lists
// the backends that can be named. For a name that is no operation it wraps
// [capabilities.ErrUnknownOperation], whatever the backend. nil does not mean that the backend can make the change:
// [For] tells. For "set_poe_config" it depends on the settings, so nil is returned, and
// [Switch.CheckPoEConfig] tells.
func (s *Switch) RequireNamedBackend(operation string, requested ...model.Backend) error {
	if _, err := capabilities.OperationByName(operation); err != nil {
		return err
	}
	if len(requested) > 0 || s.backend != nil {
		return nil
	}
	chosen, err := s.ResolveBackend()
	if err != nil {
		return err
	}
	if !capabilities.NeedsNamedBackend(s.model, chosen, operation) {
		return nil
	}
	return s.nameABackend(operation, chosen)
}

// nameABackend is the error for a change that needs a named backend and has none. operation
// can have more words after the name.
func (s *Switch) nameABackend(operation string, chosen model.Backend) error {
	var can []string
	name, _, _ := strings.Cut(operation, " ")
	for _, b := range s.model.Backends {
		if capabilities.RequireSupported(s.model, b, name) == nil {
			can = append(can, string(b))
		}
	}
	sort.Strings(can)
	return fmt.Errorf("model %q: %s is not sent over the default backend %s unless you name it, since nobody has tried that on a real switch: %w; request a backend (%s)",
		s.model.Key, operation, chosen, model.ErrUnsupportedCapability, strings.Join(can, ", "))
}

// CheckPoEConfig returns the error with which [Switch.SetPoEConfig] refuses the change c
// whatever the state of the switch, or nil: because the backend cannot change the PoE
// configuration of this model, because c cannot work on any (see [PoEConfig]), because
// SNMP does not take a setting or value of c, or because c is sent over SNMP only if that
// is named, see [Switch.RequireNamedBackend]. The backend is chosen as there. The switch
// is not contacted, and nil does not mean that the other backends offer every value of c.
func (s *Switch) CheckPoEConfig(c PoEConfig, requested ...model.Backend) error {
	named := s.backend
	if len(requested) > 0 {
		named = &requested[0]
	}
	chosen, err := s.resolve(named)
	if err != nil {
		return err
	}
	able, err := capabilities.ForKey(s.model.Key, chosen, "set_poe_config")
	if err != nil {
		return err
	}
	if !able.Supported() {
		return s.cannotServe(chosen, named, fmt.Errorf("%s: %w", able.Reason, model.ErrUnsupportedCapability))
	}
	if err := poe.CheckChange(c); err != nil {
		return err
	}
	if chosen != model.BackendSNMP {
		return nil
	}
	if err := snmp.CheckPoEConfig(s.model, c); err != nil {
		if errors.Is(err, model.ErrUnsupportedCapability) {
			return s.cannotServe(chosen, named, err)
		}
		return err
	}
	if named == nil && snmp.PoEConfigNeedsName(s.model, c) {
		return s.nameABackend("set_poe_config for more than the priority", chosen)
	}
	return nil
}

// writeNamedVia is writeVia for an operation that may need a named backend.
func (s *Switch) writeNamedVia(ctx context.Context, operation string, requested *model.Backend, fn func(BackendWriter) error) error {
	if requested == nil {
		if err := s.RequireNamedBackend(operation); err != nil {
			return err
		}
	}
	return s.writeVia(ctx, requested, fn)
}

// writeVia is the write-side single-backend dispatch, mirroring Python's
// SyncSwitch._write exactly (D-REC A.4, identical to readVia's three-step
// shape -- see dispatch.go's readVia doc comment for the full enumeration):
// the ONLY difference from readVia is that a write op returns no captured
// value (fn(writer) either succeeds or returns an error; there is no result
// to stash), so a successful op returns nil immediately rather than a
// captured value. There is NO fallback to a second backend under any
// circumstance: exactly one backend is resolved, built/reused, and run: an
// UnsupportedCapabilityError from either step raises via cannotServe naming
// that one backend.
func (s *Switch) writeVia(ctx context.Context, requested *model.Backend, fn func(BackendWriter) error) error {
	if err := ctx.Err(); err != nil {
		return err
	}

	effective := requested
	if effective == nil {
		effective = s.backend
	}

	chosen, err := s.resolve(effective)
	if err != nil {
		return err
	}

	writer, err := s.writerFor(chosen)
	if err != nil {
		if errors.Is(err, model.ErrUnsupportedCapability) {
			return s.cannotServe(chosen, effective, err)
		}
		return err
	}

	if err := s.runCLI(ctx, chosen, true, func() error { return fn(writer) }); err != nil {
		if errors.Is(err, model.ErrUnsupportedCapability) {
			return s.cannotServe(chosen, effective, err)
		}
		return err
	}
	return nil
}
