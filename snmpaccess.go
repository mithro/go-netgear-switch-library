package netgearswitch

import (
	"context"
	"fmt"

	"github.com/mithro/go-netgear-switch-library/model"
	"github.com/mithro/go-netgear-switch-library/snmp"
)

// snmpAccessReader and snmpAccessWriter are what the SNMP backend has beyond
// [BackendReader] and [BackendWriter].
type snmpAccessReader interface {
	GetSNMPAccess(ctx context.Context) (model.SNMPAccess, error)
}

type snmpAccessWriter interface {
	AddSNMPCommunity(ctx context.Context, name model.SNMPCommunityName, settings model.SNMPCommunitySettings, force bool) (model.SNMPCommunityResult, error)
	ChangeSNMPCommunity(ctx context.Context, ref model.SNMPCommunityRef, settings model.SNMPCommunitySettings, force bool) (model.SNMPCommunityResult, error)
	RemoveSNMPCommunity(ctx context.Context, ref model.SNMPCommunityRef, force bool) (model.SNMPCommunityResult, error)
}

const snmpAccessOnlySNMP = "who may use SNMP is read and changed over SNMP only. That is a limit of this library: " +
	"the M4300's manual has commands for it and the GS728TPP's a web page, but nobody has recorded what they answer"

// GetSNMPAccess lists who may use SNMP: the communities, with their access, the
// addresses that may use them and whether they are active, and the SNMPv3 users.
//
// The name of a community is its password. The result has it in the Name of each
// [SNMPCommunity], which prints as "(hidden)" and which JSON leaves out; only its Reveal
// method gives it away. Read the Warnings too.
//
// Only SNMP serves it, on the GSM7252PS, S3300, M4300-24X and M4300-16X. The list of
// communities follows the text of NETGEAR's MIB, and nobody has read it on a real
// switch. Without it, or for another model or backend, the error wraps
// [ErrUnsupportedCapability].
func (s *Switch) GetSNMPAccess(ctx context.Context, opts ...ReadOption) (SNMPAccess, error) {
	o := resolveReadOptions(opts)
	if err := s.requireSNMP(o.backend, snmpAccessOnlySNMP); err != nil {
		return SNMPAccess{}, err
	}
	var out SNMPAccess
	err := s.readVia(ctx, o.backend, func(r BackendReader) error {
		access, ok := r.(snmpAccessReader)
		if !ok {
			return fmt.Errorf("%s: %w", snmpAccessOnlySNMP, ErrUnsupportedCapability)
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
// The name crosses the network without encryption, as SNMP version 2c has none. No
// error contains it.
//
// It is served where [Switch.GetSNMPAccess] is, and nobody has tried it on a real switch.
// See [snmp.Writer.AddSNMPCommunity] for the steps and what a failed one leaves behind.
// The change is not saved: [Switch.SaveConfig] does that, on the M4300s over the command
// line, and until then a restart should undo it. On the S3300 the next login to the web
// UI, by anybody, saves it too, and whether an SNMP write does is not known.
func (s *Switch) AddSNMPCommunity(ctx context.Context, name SNMPCommunityName, settings SNMPCommunitySettings, o Write) (SNMPCommunityResult, error) {
	return s.changeSNMPAccess(ctx, o, func(w snmpAccessWriter) (SNMPCommunityResult, error) {
		return w.AddSNMPCommunity(ctx, name, settings, o.Force)
	})
}

// ChangeSNMPCommunity changes the access of a community, or who may use it, and reads it
// back. The community cannot be used for a moment meanwhile.
//
// The community that this Switch writes with is refused, with Force too, as nothing
// could turn it on again: use another one for that. So is every change if it is not known
// which one that is, as on a switch that hides the names. Without Force, an error
// wrapping [ErrLockOut] refuses the community that this Switch reads with, and taking
// write access or addresses away from the last read-write one.
//
// Two programs that change the list at the same time can lock each other out: the
// switch has no lock for it.
//
// It is served where [Switch.GetSNMPAccess] is, and nobody has tried it on a real
// switch. The change is not saved, as for [Switch.AddSNMPCommunity]. See
// [snmp.Writer.ChangeSNMPCommunity].
func (s *Switch) ChangeSNMPCommunity(ctx context.Context, ref SNMPCommunityRef, settings SNMPCommunitySettings, o Write) (SNMPCommunityResult, error) {
	return s.changeSNMPAccess(ctx, o, func(w snmpAccessWriter) (SNMPCommunityResult, error) {
		return w.ChangeSNMPCommunity(ctx, ref, settings, o.Force)
	})
}

// RemoveSNMPCommunity removes a community and reads the list back.
//
// Without Force, an error wrapping [ErrLockOut] refuses a community that this Switch
// reads or writes with, and the last read-write one. After the one it writes with, the
// list cannot be read back, and the error says that the outcome is NOT KNOWN. Two
// programs at the same time can remove each other's community.
//
// It is served where [Switch.GetSNMPAccess] is, and nobody has tried it on a real
// switch. The change is not saved, as for [Switch.AddSNMPCommunity]. See
// [snmp.Writer.RemoveSNMPCommunity].
func (s *Switch) RemoveSNMPCommunity(ctx context.Context, ref SNMPCommunityRef, o Write) (SNMPCommunityResult, error) {
	return s.changeSNMPAccess(ctx, o, func(w snmpAccessWriter) (SNMPCommunityResult, error) {
		return w.RemoveSNMPCommunity(ctx, ref, o.Force)
	})
}

func (s *Switch) changeSNMPAccess(ctx context.Context, o Write, change func(snmpAccessWriter) (SNMPCommunityResult, error)) (SNMPCommunityResult, error) {
	if err := s.requireSNMP(o.Backend, snmpAccessOnlySNMP); err != nil {
		return SNMPCommunityResult{}, err
	}
	if reason, _ := snmp.AccessRefusal(s.model); reason != "" { // before asking for a community
		return SNMPCommunityResult{}, fmt.Errorf("%s: %w", reason, ErrUnsupportedCapability)
	}
	var out SNMPCommunityResult
	err := s.writeVia(ctx, o.Backend, func(w BackendWriter) error {
		access, ok := w.(snmpAccessWriter)
		if !ok {
			return fmt.Errorf("%s: %w", snmpAccessOnlySNMP, ErrUnsupportedCapability)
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
