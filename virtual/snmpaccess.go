package virtual

import (
	"encoding/binary"
	"encoding/json"
	"fmt"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/mithro/go-netgear-switch-library/snmp"
)

// How the fake keeps and changes its SNMP communities follows the text of NETGEAR's
// MIB (agentSnmpCommunityConfigTable), and on the command line its manuals (202-11054-02
// for the GSM7252PS, 202-11997-09 for the M4300s). No switch was ever seen doing it, so
// everything here is assumed.

// The numbers of the access and status columns.
const (
	communityReadOnly  = 1
	communityReadWrite = 2

	communityActive       = 1
	communityNotInService = 2
	communityConfig       = 3
	communityDestroy      = 4
)

// maxCommunities is the number that the M4300's manual gives, assumed for all.
const maxCommunities = 6

// SNMPCommunitySim is one SNMP community of the fake.
type SNMPCommunitySim struct {
	// Index is the number of the row in the table.
	Index int
	// Name is the community itself.
	Name string
	// Address is what a client's address must be under Mask.
	Address string
	// Mask is 0.0.0.0, with the same address, for every client.
	Mask string
	// Access is 1 for read-only and 2 for read-write.
	Access int
	// Status is 1 for active, 2 for not in service and 3 while it is being configured.
	Status int
}

// String describes the community without its name.
func (c SNMPCommunitySim) String() string {
	return fmt.Sprintf("{%d (hidden) %s %s %d %d}", c.Index, c.Address, c.Mask, c.Access, c.Status)
}

// GoString returns the same as String.
func (c SNMPCommunitySim) GoString() string { return c.String() }

// SNMPv3UserSim is one SNMPv3 user of the fake.
type SNMPv3UserSim struct {
	// Name is the user's name.
	Name string
	// AuthProtocol is the last number of the method's OID: 1 none, 2 MD5, 3 SHA.
	AuthProtocol int
	// PrivProtocol is the same for encryption: 1 none, 2 DES, 4 AES.
	PrivProtocol int
}

// openCommunity is the one community that a new switch has.
func openCommunity(name string) []SNMPCommunitySim {
	return []SNMPCommunitySim{{Index: 1, Name: name, Address: "0.0.0.0", Mask: "0.0.0.0", Access: communityReadWrite, Status: communityActive}}
}

// communityAllows finds out what a request from a client may do. The first community
// with the name counts, as the MIB says.
func (s *State) communityAllows(name string, from netip.Addr) (read, write bool) {
	for _, c := range s.SNMPCommunities {
		if c.Name == name {
			read = c.Status == communityActive && c.fits(from.Unmap())
			return read, read && c.Access == communityReadWrite
		}
	}
	return false, false
}

func (c SNMPCommunitySim) fits(from netip.Addr) bool {
	address, err1 := netip.ParseAddr(c.Address)
	mask, err2 := netip.ParseAddr(c.Mask)
	if err1 != nil || err2 != nil || !from.Is4() {
		return false
	}
	number := func(a netip.Addr) uint32 { b := a.As4(); return binary.BigEndian.Uint32(b[:]) }
	return number(from)&number(mask) == number(address)
}

// communityOids returns the model's OIDs, or nil if its agent has no such table.
func (s *State) communityOids() *snmp.VendorOids {
	if reason, _ := snmp.AccessRefusal(s.mustModel()); reason != "" {
		return nil
	}
	return resolveVendorOids(s.mustModel())
}

func (s *State) addAccessOIDs(out map[string]OIDEntry) {
	if v := s.communityOids(); v != nil {
		for _, c := range s.SNMPCommunities {
			if s.HideCommunityNames && !slices.Contains(s.ShownCommunities, c.Index) {
				c.Name = "********"
			}
			for column, cell := range []OIDEntry{
				entry("INTEGER", strconv.Itoa(c.Index)), entry("OCTETSTR", c.Name), entry("IPADDR", c.Address),
				entry("IPADDR", c.Mask), entry("INTEGER", strconv.Itoa(c.Access)), entry("INTEGER", strconv.Itoa(c.Status)),
			} {
				out[fmt.Sprintf("%s.1.%d.%d", v.CommunityTable, column+1, c.Index)] = cell
			}
		}
	}
	for _, u := range s.SNMPv3Users {
		// The index is the engine ID (made up here) and the name, each after its length.
		index := ".5.128.0.17.139.1." + strconv.Itoa(len(u.Name))
		for _, c := range []byte(u.Name) {
			index += "." + strconv.Itoa(int(c))
		}
		out[snmp.UsmUserSecurityName+index] = entry("OCTETSTR", u.Name)
		out[snmp.UsmUserAuthProtocol+index] = entry("OID", fmt.Sprintf("1.3.6.1.6.3.10.1.1.%d", u.AuthProtocol))
		out[snmp.UsmUserPrivProtocol+index] = entry("OID", fmt.Sprintf("1.3.6.1.6.3.10.1.2.%d", u.PrivProtocol))
	}
}

// communityCell splits the OID of a cell of the table.
func communityCell(table, oid string) (column, index int, ok bool) {
	tail, ok := strings.CutPrefix(oid, table+".1.")
	c, i, both := strings.Cut(tail, ".")
	column, err1 := strconv.Atoi(c)
	index, err2 := strconv.Atoi(i)
	return column, index, ok && both && err1 == nil && err2 == nil
}

func (s *State) isWritableCommunityOID(oid string) bool {
	v := s.communityOids()
	if v == nil {
		return false
	}
	column, _, ok := communityCell(v.CommunityTable, oid)
	return oid == v.CommunityCreate || ok && column >= 2 && column <= 6
}

// applyCommunityWrite carries out a SET to the table, and reports whether oid was in it.
func (s *State) applyCommunityWrite(oid string, value any) bool {
	v := s.communityOids()
	if v == nil {
		return false
	}
	if oid == v.CommunityCreate {
		s.createCommunity(asString(value))
		return true
	}
	column, index, ok := communityCell(v.CommunityTable, oid)
	if !ok {
		return false
	}
	at := slices.IndexFunc(s.SNMPCommunities, func(c SNMPCommunitySim) bool { return c.Index == index })
	if at < 0 {
		panic(fmt.Errorf("virtual: there is no SNMP community %d: %w", index, errInconsistentValue))
	}
	c := &s.SNMPCommunities[at]
	if column != 6 && c.Status != communityConfig {
		panic(fmt.Errorf("virtual: the SNMP community %d is not being configured: %w", index, errInconsistentValue))
	}
	switch column {
	case 2:
		c.Name = checkedCommunityName(asString(value))
	case 3:
		c.Address = asString(value)
	case 4:
		c.Mask = asString(value)
	case 5:
		if c.Access = mustInt(oid, value); c.Access != communityReadOnly && c.Access != communityReadWrite {
			panic(fmt.Errorf("virtual: there is no SNMP access %d", c.Access))
		}
	case 6:
		switch status := mustInt(oid, value); status {
		case communityActive, communityNotInService, communityConfig:
			c.Status = status
		case communityDestroy:
			s.SNMPCommunities = slices.Delete(s.SNMPCommunities, at, at+1)
		default:
			panic(fmt.Errorf("virtual: there is no SNMP community status %d", status))
		}
	}
	return true
}

func checkedCommunityName(name string) string {
	if len(name) < 1 || len(name) > 16 {
		panic(fmt.Errorf("virtual: a name of %d characters for an SNMP community", len(name)))
	}
	return name
}

// createCommunity adds a community with the defaults of the MIB: read-only, for every
// address, and out of service. A name that is there already is ignored.
func (s *State) createCommunity(name string) {
	checkedCommunityName(name)
	index := 1
	for _, c := range s.SNMPCommunities {
		if c.Name == name {
			return
		}
	}
	for slices.ContainsFunc(s.SNMPCommunities, func(c SNMPCommunitySim) bool { return c.Index == index }) {
		index++
	}
	if len(s.SNMPCommunities) >= maxCommunities {
		panic(fmt.Errorf("virtual: there are %d SNMP communities already: %w", maxCommunities, errInconsistentValue))
	}
	s.SNMPCommunities = append(s.SNMPCommunities, SNMPCommunitySim{Index: index, Name: name,
		Address: "0.0.0.0", Mask: "0.0.0.0", Access: communityReadOnly, Status: communityConfig})
}

// accessConfig is the part of the configuration that says who may use SNMP.
func (s *State) accessConfig() json.RawMessage {
	text, err := json.Marshal([]any{append([]SNMPCommunitySim{}, s.SNMPCommunities...), append([]SNMPv3UserSim{}, s.SNMPv3Users...)})
	if err != nil {
		panic(err) // only a bug can do this
	}
	return text
}

// cliCommunityRE matches the commands of the manuals that change a community.
//
// ASSUMED: that an accepted one prints nothing, that they fail outside configuration mode
// and for a community that is not there, and that a new community is on, read-only and for
// every address. The manuals give only the address and mask of a new one.
var cliCommunityRE = regexp.MustCompile(`^(no )?snmp-server community (?:(ipaddr|ipmask) (\S+) |(mode|ro|rw) )?(\S+)$`)

func (f *CliFace) communityCommand(c string) (string, bool) {
	m := cliCommunityRE.FindStringSubmatch(c)
	if m == nil || f.spec.SNMPCommunityCmd == "" {
		return "", false
	}
	no, field, value, name := m[1] != "", m[2]+m[4], m[3], m[5]
	if f.mode() != cliModeConfig || no && field != "" && field != "mode" || len(name) > 16 ||
		slices.Contains([]string{"ipaddr", "ipmask", "mode", "ro", "rw"}, name) {
		return cliInvalid, true
	}
	at := slices.IndexFunc(f.state.SNMPCommunities, func(c SNMPCommunitySim) bool { return c.Name == name })
	if field == "" && !no {
		if at < 0 && len(f.state.SNMPCommunities) >= maxCommunities {
			return cliInvalid, true
		}
		if at < 0 {
			f.state.createCommunity(name)
			f.state.SNMPCommunities[len(f.state.SNMPCommunities)-1].Status = communityActive
		}
		return cliAccepted, true
	}
	if at < 0 {
		return cliInvalid, true
	}
	community := &f.state.SNMPCommunities[at]
	if value != "" {
		if a, err := netip.ParseAddr(value); err != nil || !a.Is4() {
			return cliInvalid, true
		}
	}
	switch field {
	case "":
		f.state.SNMPCommunities = slices.Delete(f.state.SNMPCommunities, at, at+1)
	case "ipaddr":
		community.Address = value
	case "ipmask":
		community.Mask = value
	case "ro":
		community.Access = communityReadOnly
	case "rw":
		community.Access = communityReadWrite
	case "mode":
		if community.Status = communityActive; no {
			community.Status = communityNotInService
		}
	}
	return cliAccepted, true
}

// renderCommunities is "show snmpcommunity", laid out as in the sample of the CN1610's
// manual (IBM SC27-6292-00), with the same lack of a space before "Enable" in a read-write
// row. NETGEAR's manuals have the five columns but no sample. ASSUMED: "Disable" for every
// community that is not active.
func (f *CliFace) renderCommunities() string {
	out := []string{
		"SNMP Community Name Client IP Address Client IP Mask    Access Mode Status",
		"------------------- ----------------- ----------------- ----------- -------",
	}
	list := slices.Clone(f.state.SNMPCommunities)
	slices.SortFunc(list, func(a, b SNMPCommunitySim) int { return a.Index - b.Index })
	for _, c := range list {
		if f.state.HideCommunityNames && !slices.Contains(f.state.ShownCommunities, c.Index) {
			c.Name = "********"
		}
		access := "Read Only   "
		if c.Access == communityReadWrite {
			access = "Read/Write "
		}
		out = append(out, fmt.Sprintf("%-19s %-17s %-17s %s%s", c.Name, c.Address, c.Mask, access, enableDisable(c.Status == communityActive)))
	}
	return strings.Join(out, "\n")
}
