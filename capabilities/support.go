package capabilities

// support.go: the top-level dispatcher -- For/BackendsFor/ForKey/Matrix --
// ported field-for-field from src/netgear_switch/capabilities.py's
// support()/backends_for()/matrix() (pin go-port-pin-b26eb1f, lines
// 692-762). Any discrepancy between this file and that pin is a bug in this
// file. Unchanged in substance by the b26eb1f refresh -- these three
// functions are op/operation-table agnostic, so growing the Operations
// table from 21 to 32 entries required no edits here.
//
// Naming: Python's free function support(model, backend, op) cannot be
// named Support in Go (the type Support already claims that identifier) --
// this port uses For. operation(name) becomes OperationByName (types.go);
// matrix(models=None, operations=OPERATIONS) becomes Matrix with nil-slice
// defaults, since Go has no keyword-default arguments.

import (
	"fmt"
	"sort"
	"strings"

	"github.com/mithro/go-netgear-switch-library/fastpath"
	"github.com/mithro/go-netgear-switch-library/model"
	"github.com/mithro/go-netgear-switch-library/nsdp"
	"github.com/mithro/go-netgear-switch-library/webui"
)

// backendOrder is the model's backends in the facade's default-preference
// order, mirroring Python's LOCALLY-restated tuple in backends_for
// (capabilities.py:388-395) -- deliberately NOT dispatch.go's
// backendPreference (which only lists 4 backends and is used for a
// different purpose, real default-backend RESOLUTION). Python re-states its
// own copy rather than importing sync_api._BACKEND_PREFERENCE; this mirrors
// that same deliberate duplication-by-convention.
var backendOrder = []model.Backend{
	model.BackendSNMP, model.BackendNSDP, model.BackendHTTP,
	model.BackendSSH, model.BackendTelnet, model.BackendConsole,
}

// BackendsFor returns the backends m speaks, in the order a Switch prefers
// them. The first is the model's default.
func BackendsFor(m *model.SwitchModel) []model.Backend {
	out := make([]model.Backend, 0, len(backendOrder))
	for _, b := range backendOrder {
		if m.HasBackend(b) {
			out = append(out, b)
		}
	}
	return out
}

// backendRestricts reports whether op.Backends is set and does NOT include
// backend.
func backendRestricts(op Operation, backend model.Backend) bool {
	if op.Backends == nil {
		return false
	}
	for _, b := range op.Backends {
		if b == backend {
			return false
		}
	}
	return true
}

// sortedBackendNames renders backends as a sorted, comma-joined string of
// their (Go-lowercase) names, for reason text -- mirrors Python's
// ", ".join(sorted(b.name for b in ...)) shape, but in this codebase's own
// established lowercase Backend spelling (see this plan's "Deliberate
// divergences" note 1).
func sortedBackendNames(backends []model.Backend) string {
	names := make([]string, len(backends))
	for i, b := range backends {
		names[i] = string(b)
	}
	sort.Strings(names)
	return strings.Join(names, ", ")
}

// nsdpSettingNote is why NSDP is no service that can be read or switched on m, for the end
// of a reason, or "" for a model without NSDP.
func nsdpSettingNote(m *model.SwitchModel) string {
	if !m.HasBackend(model.BackendNSDP) {
		return ""
	}
	return "; " + nsdp.SettingRefusal(m)
}

// why returns the reason in err without the "unsupported capability" that it wraps:
// the verdict says that already.
func why(err error) string {
	return strings.TrimSuffix(err.Error(), ": "+model.ErrUnsupportedCapability.Error())
}

// For returns the verdict on one operation of m over backend. It cannot fail; a
// backend that m does not have gives [SupportNoBackend].
func For(m *model.SwitchModel, backend model.Backend, op Operation) Capability {
	// The console is no model's own backend: it is another way to the command line.
	onConsole := backend == model.BackendConsole
	if !m.HasBackend(backend) && (!onConsole || !m.HasCommandLine()) {
		reason := fmt.Sprintf("model %q has no %s backend (it has: %s)", m.Key, backend, sortedBackendNames(m.Backends))
		if onConsole {
			reason = fmt.Sprintf("the console is a serial transport of the command line, which model %q does not have", m.Key)
		}
		return Capability{ModelKey: m.Key, Backend: backend, Operation: op, Support: SupportNoBackend, Reason: reason}
	}

	if backendRestricts(op, backend) {
		reason := fmt.Sprintf("%s is served only over %s", op.Name, sortedBackendNames(op.Backends))
		if op.Name == "set_service" || op.Name == "get_services" {
			reason += nsdpSettingNote(m)
		}
		return Capability{ModelKey: m.Key, Backend: backend, Operation: op, Support: SupportUnsupported, Reason: reason}
	}

	if ipv6Changes[op.Name] {
		out := ipv6Change(m, backend, op)
		if out.Supported() && onConsole {
			out.Caveat = consoleCaveat + "; " + out.Caveat
		}
		return out
	}
	if op.Name == "get_poe_budget" {
		out := poeBudget(m, backend, op)
		if out.Supported() && onConsole {
			out.Caveat = strings.TrimSuffix(consoleCaveat+"; "+out.Caveat, "; ")
		}
		return out
	}
	if poeOps[op.Name] && m.PoEPortCount == 0 {
		support, reason := noPSE(m)
		return Capability{ModelKey: m.Key, Backend: backend, Operation: op, Support: support, Reason: reason}
	}

	var support Support
	var reason string
	switch backend {
	case model.BackendSNMP:
		support, reason = snmpSupport(m, op)
	case model.BackendNSDP:
		support, reason = nsdpSupport(m, op)
	case model.BackendHTTP:
		spec, err := webui.HTTPSpec(m)
		if err != nil {
			// Defensive: cannot happen for any of the 10 currently
			// registered models (every one with an HTTP backend has a
			// matching webui.HTTPSpecs entry) -- if it ever does, fold it
			// into UNSUPPORTED with the underlying error's own text rather
			// than panicking or silently claiming SUPPORTED.
			support, reason = SupportUnsupported, why(err)
		} else {
			support, reason = httpSupport(m, spec, op)
		}
	default: // SSH, telnet, console
		support, reason = cliSupport(m, op)
	}
	if op.Name == "get_services" && support != SupportSupported {
		reason += nsdpSettingNote(m)
	}
	out := Capability{ModelKey: m.Key, Backend: backend, Operation: op, Support: support, Reason: reason}
	if out.Supported() && backend == model.BackendHTTP {
		out.Caveat = webCaveat(m, op)
		if portSettingOps[op.Name] {
			out.Caveat = portSettingCaveat(m)
		}
		if op.Name == "set_port_description" && portDescriptionCaveats[m.Key] != "" {
			out.Caveat = portDescriptionCaveats[m.Key] + "; never tried on a real switch"
		}
	}
	if out.Supported() && op.Name == "set_poe_config" {
		out.Caveat = poeConfigCaveat(m, backend)
	}
	if out.Supported() && backend == model.BackendSNMP && portSettingOps[op.Name] {
		out.Caveat = snmpPortSettingCaveat(m, op)
	}
	if out.Supported() && accessOps[op.Name] {
		out.Caveat = accessCaveat(m, backend)
	}
	if out.Supported() && op.Name == "set_service" {
		if spec, err := fastpath.CLISpec(m); err == nil {
			out.Caveat = "the commands come from a manual and were never recorded on a switch: " + spec.ServiceWriteSource
		}
	}
	if out.Supported() && hostKeyOps[op.Name] && backend != model.BackendHTTP {
		out.Caveat = hostKeyCaveat(m, op)
	}
	if out.Supported() && certificateOps[op.Name] {
		out.Caveat = certificateCaveat(m, op)
	}
	if out.Supported() && op.Name == "save_config" {
		out.Caveat = saveConfigCaveat
		if backend != model.BackendSNMP {
			out.Caveat = saveByCLICaveat(m)
		}
	}
	if out.Supported() && onConsole {
		out.Caveat = strings.TrimSuffix(consoleCaveat+"; "+out.Caveat, "; ")
	}
	if out.Supported() && !m.Verified {
		out.Caveat = dataSheetCaveat
	}
	return out
}

const consoleCaveat = "no console of a switch was ever captured: that it logs in and answers as over telnet is assumed"

// ForKey is [For] with the model and operation given by name. An unknown model
// returns an error wrapping model.ErrUnknownModel, and an unknown operation one
// wrapping [ErrUnknownOperation].
func ForKey(modelKey string, backend model.Backend, opName string) (Capability, error) {
	m, err := model.GetModel(modelKey)
	if err != nil {
		return Capability{}, err
	}
	op, err := OperationByName(opName)
	if err != nil {
		return Capability{}, err
	}
	return For(m, backend, op), nil
}

// Matrix returns the verdict for each combination of model, backend and
// operation. Nil modelKeys means every model and nil operations every
// operation. Only backends that a model has are included, so not the console, which has
// the operations of the command line. An unknown model
// returns an error wrapping model.ErrUnknownModel.
func Matrix(modelKeys []string, operations []Operation) ([]Capability, error) {
	keys := modelKeys
	if keys == nil {
		for _, m := range model.Models() {
			keys = append(keys, m.Key)
		}
	}
	ops := operations
	if ops == nil {
		ops = Operations
	}
	var out []Capability
	for _, key := range keys {
		m, err := model.GetModel(key)
		if err != nil {
			return nil, err
		}
		for _, backend := range BackendsFor(m) {
			for _, op := range ops {
				out = append(out, For(m, backend, op))
			}
		}
	}
	return out, nil
}

// RequireSupported returns nil if m supports the operation over backend, and
// otherwise an error wrapping model.ErrUnsupportedCapability that says why. Use
// it to refuse early, before asking for a password.
func RequireSupported(m *model.SwitchModel, backend model.Backend, opName string) error {
	c, err := ForKey(m.Key, backend, opName)
	if err != nil {
		return err
	}
	if c.Support != SupportSupported {
		return fmt.Errorf("model %q: the %s backend cannot serve %s (%s): %s: %w",
			c.ModelKey, backend, c.Operation.Name, c.Operation.Summary, c.Reason, model.ErrUnsupportedCapability)
	}
	return nil
}
