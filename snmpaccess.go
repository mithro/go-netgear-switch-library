package netgearswitch

import (
	"context"
	"fmt"

	"github.com/mithro/go-netgear-switch-library/fastpath"
	"github.com/mithro/go-netgear-switch-library/model"
	"github.com/mithro/go-netgear-switch-library/snmp"
)

// snmpAccessReader and snmpAccessWriter are what SNMP and the command line have beyond
// [BackendReader] and [BackendWriter].
type snmpAccessReader interface {
	GetSNMPAccess(ctx context.Context) (model.SNMPAccess, error)
}

type snmpAccessWriter interface {
	AddSNMPCommunity(ctx context.Context, name model.SNMPCommunityName, settings model.SNMPCommunitySettings, force bool) (model.SNMPCommunityResult, error)
	ChangeSNMPCommunity(ctx context.Context, ref model.SNMPCommunityRef, settings model.SNMPCommunitySettings, force bool) (model.SNMPCommunityResult, error)
	RemoveSNMPCommunity(ctx context.Context, ref model.SNMPCommunityRef, force bool) (model.SNMPCommunityResult, error)
}

const noSNMPAccess = "who may use SNMP is read and changed over SNMP and on the command line only. That is a limit of this library: " +
	"the GS728TPP's manual has a web page for it, but nobody has recorded what it answers"

// requireSNMPAccess refuses a model or backend that has no list of communities, before
// anything asks for a credential.
func (s *Switch) requireSNMPAccess(requested *model.Backend) error {
	if requested == nil {
		requested = s.backend
	}
	chosen, err := resolveBackend(s.model, requested, backendPreference)
	if err != nil {
		return err
	}
	reason := ""
	switch chosen {
	case model.BackendSNMP:
		reason, _ = snmp.AccessRefusal(s.model)
	case model.BackendSSH, model.BackendTelnet, model.BackendConsole:
		reason, _ = fastpath.SNMPAccessRefusal(s.model)
	default:
		reason = noSNMPAccess
	}
	if reason != "" {
		return s.cannotServe(chosen, requested, fmt.Errorf("%s: %w", reason, model.ErrUnsupportedCapability))
	}
	return nil
}

// GetSNMPAccess lists who may use SNMP: the communities, with their access, the
// addresses that may use them and whether they are active, and the SNMPv3 users.
//
// The name of a community is its password. The result has it in the Name of each
// [SNMPCommunity], which prints as "(hidden)" and which JSON leaves out; only its Reveal
// method gives it away. Read the Warnings too.
//
// SNMP serves it on the GSM7252PS, S3300, M4300-24X and M4300-16X, and [BackendSSH],
// [BackendTelnet] and [BackendConsole] on the same without the S3300. SNMP is the default,
// so name one of the others where SNMP does not work yet. On the command line the SNMPv3
// users are not read, a Position can be another one, and telnet sends all the names
// without encryption.
//
// Nobody has read the list on a real switch: over SNMP it follows the text of NETGEAR's MIB,
// and on the command line the manuals, see [fastpath.Reader.GetSNMPAccess]. Without the
// list, or for another model or backend, the error wraps [ErrUnsupportedCapability].
func (s *Switch) GetSNMPAccess(ctx context.Context, opts ...ReadOption) (SNMPAccess, error) {
	o := resolveReadOptions(opts)
	if err := s.requireSNMPAccess(o.backend); err != nil {
		return SNMPAccess{}, err
	}
	var out SNMPAccess
	err := s.readVia(ctx, o.backend, func(r BackendReader) error {
		access, ok := r.(snmpAccessReader)
		if !ok {
			return fmt.Errorf("%s: %w", noSNMPAccess, ErrUnsupportedCapability)
		}
		var err error
		out, err = access.GetSNMPAccess(ctx)
		return err
	})
	return out, err
}

// AddSNMPCommunity adds an SNMP community and reads it back. Both settings must be
// given; AllowFrom is [AnySNMPAddress] for no restriction. It never needs Force, but
// has a warning if everybody who knows the name can then change the switch.
//
// The name crosses the network without encryption, except over SSH. SNMP version 2c, which
// uses it later, has none. No error contains it.
//
// It is served where [Switch.GetSNMPAccess] is, and nobody has tried it on a real switch.
// See [snmp.Writer.AddSNMPCommunity] and [fastpath.Writer.AddSNMPCommunity] for the steps
// and what a failed one leaves behind. On the command line fewer characters can be in a
// name, a new community may be open to everybody between the first two commands, and by
// the manuals the switch logs the command with the name. The change is not saved:
// [Switch.SaveConfig] does that, on the M4300s over the command line, and until then a
// restart should undo it. On the S3300 the next login to the web
// UI, by anybody, saves it too, and whether an SNMP write does is not known.
func (s *Switch) AddSNMPCommunity(ctx context.Context, name SNMPCommunityName, settings SNMPCommunitySettings, o Write) (SNMPCommunityResult, error) {
	return s.changeSNMPAccess(ctx, o, func(w snmpAccessWriter) (SNMPCommunityResult, error) {
		return w.AddSNMPCommunity(ctx, name, settings, o.Force)
	})
}

// ChangeSNMPCommunity changes the access of a community, or who may use it, and reads it
// back. The community cannot be used for a moment meanwhile.
//
// Over SNMP the community that this Switch writes with is refused, with Force too, as
// nothing could turn it on again: use another one for that, or the command line. So is
// every change if it is not known which one that is, as on a switch that hides the names. On
// the command line it needs Force. Without Force, an error
// wrapping [ErrLockOut] refuses the community that this Switch reads with, and taking
// write access or addresses away from the last read-write one.
//
// Positions can move, so say in ref what the community must be, with Expect or Listed.
//
// Two programs that change the list at the same time can lock each other out: the
// switch has no lock for it.
//
// It is served where [Switch.GetSNMPAccess] is, and nobody has tried it on a real
// switch. The change is not saved, as for [Switch.AddSNMPCommunity]. See
// [snmp.Writer.ChangeSNMPCommunity] and [fastpath.Writer.ChangeSNMPCommunity].
func (s *Switch) ChangeSNMPCommunity(ctx context.Context, ref SNMPCommunityRef, settings SNMPCommunitySettings, o Write) (SNMPCommunityResult, error) {
	return s.changeSNMPAccess(ctx, o, func(w snmpAccessWriter) (SNMPCommunityResult, error) {
		return w.ChangeSNMPCommunity(ctx, ref, settings, o.Force)
	})
}

// RemoveSNMPCommunity removes a community and reads the list back. On the command line
// those after it move up by one position then, so say in ref what the community must be,
// with Expect or Listed.
//
// Without Force, an error wrapping [ErrLockOut] refuses a community that this Switch
// reads or writes with, and the last read-write one. Over SNMP, after the one it writes
// with, the list cannot be read back, and the error says that the outcome is NOT KNOWN. Two
// programs at the same time can remove each other's community.
//
// It is served where [Switch.GetSNMPAccess] is, and nobody has tried it on a real
// switch. The change is not saved, as for [Switch.AddSNMPCommunity]. See
// [snmp.Writer.RemoveSNMPCommunity] and [fastpath.Writer.RemoveSNMPCommunity].
func (s *Switch) RemoveSNMPCommunity(ctx context.Context, ref SNMPCommunityRef, o Write) (SNMPCommunityResult, error) {
	return s.changeSNMPAccess(ctx, o, func(w snmpAccessWriter) (SNMPCommunityResult, error) {
		return w.RemoveSNMPCommunity(ctx, ref, o.Force)
	})
}

func (s *Switch) changeSNMPAccess(ctx context.Context, o Write, change func(snmpAccessWriter) (SNMPCommunityResult, error)) (SNMPCommunityResult, error) {
	if err := s.requireSNMPAccess(o.Backend); err != nil {
		return SNMPCommunityResult{}, err
	}
	var out SNMPCommunityResult
	err := s.writeVia(ctx, o.Backend, func(w BackendWriter) error {
		access, ok := w.(snmpAccessWriter)
		if !ok {
			return fmt.Errorf("%s: %w", noSNMPAccess, ErrUnsupportedCapability)
		}
		var err error
		out, err = change(access)
		return err
	})
	return out, err
}

// readsWithCommunity reports whether sw reads with that community, or nil if it is
// not known, also because it was given no community to read with.
func (s *Switch) readsWithCommunity(name model.SNMPCommunityName) *bool {
	if s.snmpClient == nil {
		if s.snmpCommunity == nil {
			return nil
		}
		return model.Ptr(*s.snmpCommunity == name.Reveal())
	}
	if user, ok := s.snmpClient.(snmp.CommunityUser); ok {
		return model.Ptr(user.UsesCommunity(name))
	}
	return nil
}

// usesCommunity reports whether sw itself reads or writes over SNMP with that community,
// for a change on the command line, or nil if it is not known. A Switch without any
// community uses none.
func (s *Switch) usesCommunity(name model.SNMPCommunityName) *bool {
	if s.snmpClient != nil || s.snmpCommunity != nil {
		if reads := s.readsWithCommunity(name); reads == nil || *reads {
			return reads
		}
	}
	if s.snmpWriteClient != nil {
		if user, ok := s.snmpWriteClient.(snmp.CommunityUser); ok {
			return model.Ptr(user.UsesCommunity(name))
		}
		return nil
	}
	writes, err := s.snmpWriteCommunity.resolve()
	if err != nil {
		return nil
	}
	return model.Ptr(writes != nil && *writes == name.Reveal())
}
