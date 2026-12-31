package model

import (
	"encoding/binary"
	"fmt"
	"math/bits"
	"net/netip"
	"strings"
)

// MaxSNMPCommunityName is the longest name of a community, in characters
// (agentSnmpCommunityName in NETGEAR's MIB).
const MaxSNMPCommunityName = 16

// AnySNMPAddress is how [SNMPCommunity.AllowFrom] says that every address may use a
// community. The switch itself keeps the address 0.0.0.0 and the mask 0.0.0.0 for it.
const AnySNMPAddress = "any"

// NoSNMPAddress is how [SNMPCommunity.AllowFrom] says that no address fits.
const NoSNMPAddress = "nobody"

// SNMPCommunityName is the name of an SNMP community, which is its password.
// Printing it, or writing it as JSON or to a log, shows "(hidden)", also within
// another struct. Only [SNMPCommunityName.Reveal] gives it away.
type SNMPCommunityName struct {
	name *string // a pointer, since fmt shows the unexported fields of a struct
}

// NewSNMPCommunityName hides name. It checks nothing; see [SNMPCommunityName.Check].
func NewSNMPCommunityName(name string) SNMPCommunityName { return SNMPCommunityName{&name} }

// Reveal returns the name itself, or "" if there is none.
func (n SNMPCommunityName) Reveal() string {
	if n.name == nil {
		return ""
	}
	return *n.name
}

// Len is the length of the name in bytes.
func (n SNMPCommunityName) Len() int { return len(n.Reveal()) }

// Is reports whether both names are the same. Upper and lower case differ.
func (n SNMPCommunityName) Is(other SNMPCommunityName) bool { return n.Reveal() == other.Reveal() }

// String returns "(hidden)", or "" if there is no name.
func (n SNMPCommunityName) String() string {
	if n.Len() == 0 {
		return ""
	}
	return "(hidden)"
}

// GoString returns the same as String.
func (n SNMPCommunityName) GoString() string { return n.String() }

// MarshalText returns the same as String. JSON and slog use it.
func (n SNMPCommunityName) MarshalText() ([]byte, error) { return []byte(n.String()), nil }

// Check returns an error wrapping [ErrConfig] if a switch cannot have a community of
// that name. The error does not contain the name.
func (n SNMPCommunityName) Check() error {
	name := n.Reveal()
	for _, c := range []byte(name) {
		if c < ' ' || c > '~' {
			return fmt.Errorf("the name of an SNMP community can have only printable ASCII characters: %w", ErrConfig)
		}
	}
	if len(name) == 0 || len(name) > MaxSNMPCommunityName {
		return fmt.Errorf("the name of an SNMP community must have 1 to %d characters, and this one has %d: %w",
			MaxSNMPCommunityName, len(name), ErrConfig)
	}
	return nil
}

// SNMPAccessMode says what a community may do.
type SNMPAccessMode string

// The access modes.
const (
	SNMPReadOnly  SNMPAccessMode = "read-only"
	SNMPReadWrite SNMPAccessMode = "read-write"
	// SNMPAccessNotKnown is for a word on the command line that this library does not know.
	// It cannot be set.
	SNMPAccessNotKnown SNMPAccessMode = "not known"
)

// Check returns an error wrapping [ErrConfig] unless m is one of the two modes. The
// error does not repeat m, which can be the name of a community in the wrong place.
func (m SNMPAccessMode) Check() error {
	if m != SNMPReadOnly && m != SNMPReadWrite {
		return fmt.Errorf("unknown SNMP access: it must be %s or %s: %w", SNMPReadOnly, SNMPReadWrite, ErrConfig)
	}
	return nil
}

// SNMPCommunityState says whether a community can be used.
type SNMPCommunityState string

// The states, from agentSnmpCommunityStatus in NETGEAR's MIB. Only an active
// community can be used; the MIB says so for "not in service" and lets one assume it
// for "being configured".
const (
	SNMPCommunityActive       SNMPCommunityState = "active"
	SNMPCommunityNotInService SNMPCommunityState = "not in service"
	SNMPCommunityConfiguring  SNMPCommunityState = "being configured"
	// SNMPCommunityNotKnown is for a word on the command line that this library does not
	// know. The community may be in use.
	SNMPCommunityNotKnown SNMPCommunityState = "not known"
)

// SNMPCommunity is one entry of the switch's list of communities.
type SNMPCommunity struct {
	// Position is the number of the entry in the switch's table, or on the command line,
	// which shows no numbers, its place in the list, from 1. So it can differ between SNMP
	// and the command line, and it can belong to another community later.
	Position int `json:"position"`
	// Access is read-only or read-write, or [SNMPAccessNotKnown].
	Access SNMPAccessMode `json:"access"`
	// AllowFrom says who may use it: [AnySNMPAddress], an address, a network such as
	// "192.0.2.0/24", [NoSNMPAddress], or "ADDRESS mask MASK" for a mask with gaps and
	// for an address with the mask 0.0.0.0, see [SNMPCommunity.EmptyMask].
	AllowFrom string `json:"allow_from"`
	// Address and Mask are what AllowFrom comes from. A client may use the community if
	// its address, masked with Mask, is Address.
	Address string `json:"address"`
	// Mask says which bits of a client's address count.
	Mask string `json:"mask"`
	// State says whether the community can be used now.
	State SNMPCommunityState `json:"state"`
	// NameLength is the length of the name in bytes.
	NameLength int `json:"name_length"`
	// ThisConnection says whether the connection that read the list uses this
	// community. It is false on the command line, which uses none. nil means that it is not
	// known, also because none in the list has the
	// name of that community, as on a switch that shows "********" for every name.
	ThisConnection *bool `json:"this_connection"`
	// Name is hidden wherever it is printed, and JSON does not have it.
	Name SNMPCommunityName `json:"-"`
}

// String describes the community without its name.
func (c SNMPCommunity) String() string {
	access, state := string(c.Access), string(c.State)
	if c.Access == SNMPAccessNotKnown {
		access = "access not known"
	}
	if c.State == SNMPCommunityNotKnown {
		state = "state not known"
	}
	return fmt.Sprintf("the community at position %d (%s, from %s, %s, name of %d characters)",
		c.Position, access, c.AllowFrom, state, c.NameLength)
}

// GoString returns the same as String.
func (c SNMPCommunity) GoString() string { return c.String() }

// Active reports whether the community can be used now, as far as is known.
func (c SNMPCommunity) Active() bool { return c.State == SNMPCommunityActive }

// Known reports whether both its access and its state are known.
func (c SNMPCommunity) Known() bool {
	return c.Access != SNMPAccessNotKnown && c.State != SNMPCommunityNotKnown
}

// Open reports whether anybody who knows or guesses the name can change the switch.
func (c SNMPCommunity) Open() bool {
	return c.Active() && c.Access == SNMPReadWrite && c.AllowFrom == AnySNMPAddress
}

// EmptyMask reports whether the community has an address with the mask 0.0.0.0. By
// NETGEAR's MIB no client fits, but a switch may take it for every address.
func (c SNMPCommunity) EmptyMask() bool { return c.Mask == "0.0.0.0" && c.Address != "0.0.0.0" }

// SNMPv3User is one SNMPv3 user of the switch.
type SNMPv3User struct {
	// Name is the user's name, which is no secret.
	Name string `json:"name"`
	// Authentication is "none", a method such as "HMAC-SHA-96", or the OID of a method
	// that this library does not know.
	Authentication string `json:"authentication"`
	// Encryption is the same for encryption, such as "AES-128".
	Encryption string `json:"encryption"`
	// Level is the best that these allow, as SNMPv3 calls it: noAuthNoPriv, authNoPriv
	// or authPriv. What the switch asks of the user can be less.
	Level string `json:"level"`
}

// SNMPAccess says who may use SNMP on a switch.
type SNMPAccess struct {
	// Communities are for SNMP versions 1 and 2c.
	Communities []SNMPCommunity `json:"communities"`
	// Users are the SNMPv3 users. nil means that the switch listed none, which can also
	// mean that it does not tell, or that they are not known, see UsersRefused and
	// UsersNotRead.
	Users []SNMPv3User `json:"users"`
	// UsersRefused is true if the switch refused to show the SNMPv3 users, so that they
	// are not known.
	UsersRefused bool `json:"users_refused"`
	// UsersNotRead is true if the backend does not read the SNMPv3 users, so that they are
	// not known. That is so on the command line.
	UsersNotRead bool `json:"users_not_read"`
	// Warnings are sentences for a person.
	Warnings []string `json:"warnings"`
}

// SNMPCommunitySettings is what adding or changing a community sets.
type SNMPCommunitySettings struct {
	// Access is read-only or read-write. For a change, "" leaves it as it is.
	Access SNMPAccessMode
	// AllowFrom is [AnySNMPAddress] for no restriction, an IPv4 address, or a network such
	// as "192.0.2.0/24". For a change, "" leaves it as it is.
	AllowFrom string
	// RefuseMore is for a change that a program makes for somebody else. Without force,
	// it is then an error wrapping [ErrMoreAccess] to make a community read-write that
	// was not, to let addresses use a read-write one that could not before, or to open
	// one to every address, also by turning it on.
	RefuseMore bool
}

// Empty reports whether s sets neither of the two.
func (s SNMPCommunitySettings) Empty() bool { return s.Access == "" && s.AllowFrom == "" }

// SNMPCommunityRef names a community to change or remove, by one of Position and Name.
type SNMPCommunityRef struct {
	// Position is the one that the list gave, or nil. It can be 0.
	Position *int
	// Name is the community's name, instead of the position.
	Name SNMPCommunityName
	// Inactive must be set if the community is not active, such as one that a failed
	// change left behind. Without it, that is an error, as it can mean that the position
	// belongs to another community now. It is no error if the state is not known.
	Inactive bool
	// Expect is what the community must be, or nothing is sent. Positions can move: on the
	// command line, removing a community moves those after it up by one.
	Expect SNMPCommunityExpectation
	// Listed is the list from which the community was chosen, if a person took time for
	// that. If the switch has another list now, nothing is sent. nil means no check.
	Listed []SNMPCommunity
}

// SNMPCommunityExpectation is what somebody believes about a community. What is empty or
// nil is not checked.
type SNMPCommunityExpectation struct {
	// Access is its access.
	Access SNMPAccessMode
	// AllowFrom is as in [SNMPCommunity.AllowFrom].
	AllowFrom string
	// NameLength is the length of its name.
	NameLength *int
}

// Empty reports whether e expects nothing.
func (e SNMPCommunityExpectation) Empty() bool {
	return e.Access == "" && e.AllowFrom == "" && e.NameLength == nil
}

// Check returns an error wrapping [ErrConfig] if Access is set to something that no
// community can have. The error does not repeat it, since it can be the name of a community
// in the wrong place.
func (e SNMPCommunityExpectation) Check() error {
	switch e.Access {
	case "", SNMPReadOnly, SNMPReadWrite, SNMPAccessNotKnown:
		return nil
	}
	return fmt.Errorf("unknown SNMP access to expect: it must be %s, %s or %q; nothing was sent: %w", SNMPReadOnly, SNMPReadWrite, SNMPAccessNotKnown, ErrConfig)
}

// Fits reports whether c is as expected.
func (e SNMPCommunityExpectation) Fits(c SNMPCommunity) bool {
	if e.AllowFrom != "" && e.AllowFrom != c.AllowFrom {
		address, mask, err := ParseSNMPAllowFrom(e.AllowFrom)
		if err != nil || address != c.Address || mask != c.Mask {
			return false
		}
	}
	return (e.Access == "" || e.Access == c.Access) && (e.NameLength == nil || *e.NameLength == c.NameLength)
}

// SNMPCommunityResult is what adding, changing or removing a community did.
type SNMPCommunityResult struct {
	// Before is the community just before, or nil if it was added.
	Before *SNMPCommunity `json:"before"`
	// After is the community read back, or nil if it was removed.
	After *SNMPCommunity `json:"after"`
	// Changed is false if it was as asked already, so that nothing was sent.
	Changed bool `json:"changed"`
	// Warnings are sentences for a person.
	Warnings []string `json:"warnings"`
}

// ParseSNMPAllowFrom turns what [SNMPCommunitySettings.AllowFrom] can hold into the
// address and mask of the switch's table. Anything else is an error wrapping
// [ErrConfig], which does not repeat what is no address.
func ParseSNMPAllowFrom(from string) (address, mask string, err error) {
	if from == AnySNMPAddress {
		return "0.0.0.0", "0.0.0.0", nil
	}
	network := from
	if !strings.Contains(from, "/") {
		network += "/32"
	}
	prefix, err := netip.ParsePrefix(network)
	if err != nil || !prefix.Addr().Is4() {
		return "", "", fmt.Errorf("who may use an SNMP community must be %q, an IPv4 address or a network such as 192.0.2.0/24: %w", AnySNMPAddress, ErrConfig)
	}
	if prefix != prefix.Masked() {
		return "", "", fmt.Errorf("%q has address bits outside its mask, so no client would fit; the network is %s: %w", from, prefix.Masked(), ErrConfig)
	}
	if prefix.Addr().IsUnspecified() && prefix.Bits() > 0 {
		return "", "", fmt.Errorf("%q is no client's address; for no restriction write %q: %w", from, AnySNMPAddress, ErrConfig)
	}
	var m [4]byte
	binary.BigEndian.PutUint32(m[:], ^uint32(0)<<(32-prefix.Bits())) // a shift by 32 gives 0
	return prefix.Addr().String(), netip.AddrFrom4(m).String(), nil
}

// SNMPAllowFrom is the text for an address and mask of the switch's table. Both must
// be IPv4 addresses, or the error wraps [ErrConfig].
func SNMPAllowFrom(address, mask string) (string, error) {
	a, errA := netip.ParseAddr(address)
	m, errM := netip.ParseAddr(mask)
	if errA != nil || errM != nil || !a.Is4() || !m.Is4() {
		return "", fmt.Errorf("%q with the mask %q is not an IPv4 address with a mask: %w", address, mask, ErrConfig)
	}
	a4, m4 := a.As4(), m.As4()
	addressBits, maskBits := binary.BigEndian.Uint32(a4[:]), binary.BigEndian.Uint32(m4[:])
	ones := bits.LeadingZeros32(^maskBits)
	switch {
	case maskBits == 0 && addressBits != 0:
		return address + " mask " + mask, nil
	case addressBits&^maskBits != 0:
		return NoSNMPAddress, nil
	case maskBits == 0:
		return AnySNMPAddress, nil
	case bits.OnesCount32(maskBits) != ones:
		return address + " mask " + mask, nil
	case ones == 32:
		return address, nil
	}
	return fmt.Sprintf("%s/%d", address, ones), nil
}
