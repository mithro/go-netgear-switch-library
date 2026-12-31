// Package access has what the backends share for the operations on SNMP communities:
// which changes give more access, which can lock everybody out, and what to say about it.
package access

import (
	"encoding/binary"
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"

	"github.com/mithro/go-netgear-switch-library/model"
)

// OpenWarnings returns what a person should know about who can change the switch.
func OpenWarnings(c model.SNMPCommunity) []string {
	switch {
	case c.Open():
		return []string{fmt.Sprintf("the community at position %d is read-write and open to every address: "+
			"anybody who can reach the switch and knows or guesses its name can change the switch", c.Position)}
	case c.Active() && c.Access == model.SNMPReadWrite && c.EmptyMask():
		return []string{fmt.Sprintf("the community at position %d is read-write and has an address with the mask 0.0.0.0. "+
			"By NETGEAR's MIB nobody can use it, but the switch may take that for every address", c.Position)}
	}
	return nil
}

// Find returns the community in list with that name, or nil.
func Find(list []model.SNMPCommunity, name model.SNMPCommunityName) *model.SNMPCommunity {
	for i := range list {
		if list[i].Name.Is(name) {
			return &list[i]
		}
	}
	return nil
}

// Same reports whether a and b agree in everything.
func Same(a, b model.SNMPCommunity) bool {
	return a.Position == b.Position && a.Name.Is(b.Name) && SameSettings(a, b) && a.State == b.State
}

// SameSettings reports whether a and b may do the same from the same addresses.
func SameSettings(a, b model.SNMPCommunity) bool {
	return a.Access == b.Access && a.Address == b.Address && a.Mask == b.Mask
}

// Tool names the operation that a person can use next, in the words of the MCP
// server. Other programs can turn them into their own, so keep this form. backend is the
// one to name for it, or "" for the default.
func Tool(op string, position int, inactive bool, s model.SNMPCommunitySettings, backend model.Backend) string {
	text := op + " with position "
	if position < 0 {
		text += "POSITION"
	} else {
		text += strconv.Itoa(position)
	}
	if inactive {
		text += ", inactive"
	}
	if s.Access != "" {
		text += fmt.Sprintf(", access %q", string(s.Access))
	}
	if s.AllowFrom != "" {
		text += fmt.Sprintf(", allow_from %q", s.AllowFrom)
	}
	if backend != "" {
		text += fmt.Sprintf(", backend %q", string(backend))
	}
	return text
}

// Apply gives c the settings that are not empty.
func Apply(c *model.SNMPCommunity, s model.SNMPCommunitySettings) error {
	if s.Access != "" {
		if err := s.Access.Check(); err != nil {
			return err
		}
		c.Access = s.Access
	}
	if s.AllowFrom != "" {
		address, mask, err := model.ParseSNMPAllowFrom(s.AllowFrom)
		if err != nil {
			return err
		}
		c.Address, c.Mask = address, mask
		c.AllowFrom, err = model.SNMPAllowFrom(address, mask)
		return err
	}
	return nil
}

// WritesForMore reports whether after lets some addresses change the switch that could not
// with before, which is nil for a new community. OpenWarnings speaks of every address.
func WritesForMore(before *model.SNMPCommunity, after model.SNMPCommunity) bool {
	if !after.Active() || after.Access != model.SNMPReadWrite || after.AllowFrom == model.NoSNMPAddress || len(OpenWarnings(after)) > 0 {
		return false
	}
	return before == nil || !before.Active() || before.Access != model.SNMPReadWrite || AllowsMore(*before, after)
}

// AllowsMore reports whether an address can use b that cannot use a.
func AllowsMore(a, b model.SNMPCommunity) bool {
	addressA, maskA := ipv4Bits(a.Address), ipv4Bits(a.Mask)
	addressB, maskB := ipv4Bits(b.Address), ipv4Bits(b.Mask)
	return maskB&maskA != maskA || addressB&maskA != addressA
}

// ipv4Bits returns the bits of an address that was checked before.
func ipv4Bits(address string) uint32 {
	a, err := netip.ParseAddr(address)
	if err != nil || !a.Is4() {
		return 0
	}
	b := a.As4()
	return binary.BigEndian.Uint32(b[:])
}

// GivesMore says how a change gives access away, if the settings ask for that. A community
// that is not active gives none, so turning it on counts.
func GivesMore(before, want model.SNMPCommunity, s model.SNMPCommunitySettings) []string {
	if !s.RefuseMore {
		return nil
	}
	var how []string
	switch {
	case want.Access != model.SNMPReadWrite:
	case !before.Active() && before.Access == model.SNMPReadWrite:
		how = append(how, "would turn it on as read-write")
	case before.Access != model.SNMPReadWrite:
		how = append(how, "would make it read-write")
	case want.AllowFrom != model.AnySNMPAddress && AllowsMore(before, want):
		how = append(how, "would let addresses change the switch that could not before")
	}
	if want.AllowFrom == model.AnySNMPAddress && (!before.Active() || before.AllowFrom != model.AnySNMPAddress) {
		how = append(how, "would open it to every address")
	}
	return how
}

// RefuseWithoutForce gives every reason in one error, since force lifts them all: more
// is from GivesMore; lockOut says how it could lock everybody out.
func RefuseWithoutForce(c model.SNMPCommunity, more, lockOut []string) error {
	const force = "Nothing was sent; pass force=true to do it all the same"
	ends := "this could end the access to the switch over SNMP: "
	switch {
	case len(more) == 0 && len(lockOut) == 0:
		return nil
	case len(more) == 0:
		return fmt.Errorf("%s%s: %s. %s: %w", ends, c, strings.Join(lockOut, ", and "), force, model.ErrLockOut)
	case len(lockOut) == 0:
		return fmt.Errorf("a change of %s %s. %s: %w", c, strings.Join(more, " and "), force, model.ErrMoreAccess)
	}
	return fmt.Errorf("a change of %s %s. Also, %s%s. %s, which lifts all of these: %w, and %w", c, strings.Join(more, " and "),
		ends, strings.Join(lockOut, ", and "), force, model.ErrMoreAccess, model.ErrLockOut)
}

// Choose finds the community in list that ref names. otherWay says what to do if the
// switch does not show the names as they are.
func Choose(list []model.SNMPCommunity, ref model.SNMPCommunityRef, otherWay string) (c model.SNMPCommunity, err error) {
	byName := ref.Name.Len() > 0
	i := slices.IndexFunc(list, func(c model.SNMPCommunity) bool {
		return byName && c.Name.Is(ref.Name) || !byName && c.Position == *ref.Position
	})
	switch {
	case i < 0 && byName:
		return c, fmt.Errorf("the switch has no SNMP community with this name; nothing was sent: %w", model.ErrConfig)
	case i < 0:
		return c, fmt.Errorf("the switch has no SNMP community at position %d; nothing was sent: %w", *ref.Position, model.ErrConfig)
	}
	c = list[i]
	const again = "Positions can move, so look again with get_snmp_access. Nothing was sent"
	if ref.Listed != nil && !slices.EqualFunc(ref.Listed, list, Same) {
		return c, fmt.Errorf("the list of SNMP communities is not the one from which this community was chosen. %s: %w", again, model.ErrConfig)
	}
	if !ref.Expect.Fits(c) {
		return c, fmt.Errorf("the switch now has %s, which is not what was expected. %s: %w", c, again, model.ErrConfig)
	}
	if slices.ContainsFunc(list, func(other model.SNMPCommunity) bool { return other.Position != c.Position && other.Name.Is(c.Name) }) {
		return c, fmt.Errorf("the name of position %d is in the list twice, so the switch does not seem to show the names as they are, "+
			"and it is not known which community is which. Force does not help. %s. Nothing was sent: %w", c.Position, otherWay, model.ErrSNMP)
	}
	if !c.Active() && c.State != model.SNMPCommunityNotKnown && !ref.Inactive {
		return c, fmt.Errorf("%s is not active, so it may not be the one that is meant; if it is, say so with inactive. Nothing was sent: %w", c, model.ErrConfig)
	}
	return c, nil
}

// CheckRef refuses a ref that does not name a community in exactly one way, or expects an
// access that there is not.
func CheckRef(ref model.SNMPCommunityRef) error {
	if (ref.Name.Len() > 0) == (ref.Position != nil) {
		return fmt.Errorf("name the SNMP community by its position or by its name, and not by both: %w", model.ErrConfig)
	}
	return ref.Expect.Check()
}

// MayBeUsed reports whether c is active, or its state is not known.
func MayBeUsed(c model.SNMPCommunity) bool {
	return c.Active() || c.State == model.SNMPCommunityNotKnown
}

// LastWriter reports whether c is the last community in list that can change the switch,
// and after takes some of that away. after is nil if c is removed. What is not known of c
// counts as if it could, and of the others as if they could not.
func LastWriter(list []model.SNMPCommunity, c model.SNMPCommunity, after *model.SNMPCommunity) bool {
	may := func(c model.SNMPCommunity) bool {
		return MayBeUsed(c) && c.Access != model.SNMPReadOnly && c.AllowFrom != model.NoSNMPAddress
	}
	writes := func(c model.SNMPCommunity) bool { return may(c) && c.Known() && !c.EmptyMask() } // for sure
	weaker := after == nil || !writes(*after) || after.AllowFrom != c.AllowFrom && after.AllowFrom != model.AnySNMPAddress
	return may(c) && weaker && !slices.ContainsFunc(list, func(other model.SNMPCommunity) bool { return other.Position != c.Position && writes(other) })
}
