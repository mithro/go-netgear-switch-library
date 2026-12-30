package snmp

import (
	"context"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/mithro/go-netgear-switch-library/model"
)

// The list of communities is agentSnmpCommunityConfigTable in NETGEAR-SWITCHING-MIB and
// NETGEAR-SMART-SWITCHING-MIB. What follows comes from their text; nobody has read or
// written the table on a real switch.

// The columns of the table.
const (
	communityColumnIndex   = 1
	communityColumnName    = 2
	communityColumnAddress = 3
	communityColumnMask    = 4
	communityColumnAccess  = 5
	communityColumnStatus  = 6
)

// The values of the status column.
const (
	communityStatusActive  = 1
	communityStatusConfig  = 3
	communityStatusDestroy = 4
)

var communityStates = map[int64]model.SNMPCommunityState{
	communityStatusActive: model.SNMPCommunityActive,
	2:                     model.SNMPCommunityNotInService,
	communityStatusConfig: model.SNMPCommunityConfiguring,
}

var communityAccess = map[int64]model.SNMPAccessMode{1: model.SNMPReadOnly, 2: model.SNMPReadWrite}

// The columns of the standard list of SNMPv3 users, usmUserTable of RFC 3414. An S3300
// answered it.
const (
	UsmUserSecurityName = "1.3.6.1.6.3.15.1.2.2.1.3"
	UsmUserAuthProtocol = "1.3.6.1.6.3.15.1.2.2.1.5"
	UsmUserPrivProtocol = "1.3.6.1.6.3.15.1.2.2.1.8"
)

// snmpV3Protocols are the methods of RFC 3414, 3826 and 7860.
var snmpV3Protocols = map[string]string{
	"1.3.6.1.6.3.10.1.1.1": "none",
	"1.3.6.1.6.3.10.1.1.2": "HMAC-MD5-96",
	"1.3.6.1.6.3.10.1.1.3": "HMAC-SHA-96",
	"1.3.6.1.6.3.10.1.1.4": "HMAC-SHA-224",
	"1.3.6.1.6.3.10.1.1.5": "HMAC-SHA-256",
	"1.3.6.1.6.3.10.1.1.6": "HMAC-SHA-384",
	"1.3.6.1.6.3.10.1.1.7": "HMAC-SHA-512",
	"1.3.6.1.6.3.10.1.2.1": "none",
	"1.3.6.1.6.3.10.1.2.2": "DES",
	"1.3.6.1.6.3.10.1.2.4": "AES-128",
}

// AccessCaveat is what the operations on communities rest on.
const AccessCaveat = "follows the text of NETGEAR's MIB; nobody has read or changed this table on a real switch"

// AccessRefusal returns why the communities of model m cannot be read or changed over
// SNMP, or "" if they can. unverified is true if only a recording is missing.
func AccessRefusal(m *model.SwitchModel) (reason string, unverified bool) {
	if !HasVendorOids(m) {
		return fmt.Sprintf("model %q registers no Netgear vendor OID subtree, and the list of SNMP communities lives under it", m.Key), false
	}
	switch m.Key {
	case "gsm7252ps", "gsm7228ps", "m4300-24x", "m4300-16x":
		return "", false
	}
	return fmt.Sprintf("model %q: nobody has recorded anything of this model's vendor subtree, "+
		"so it is not known whether NETGEAR's list of SNMP communities is there (UNVERIFIED-pending-capture)", m.Key), true
}

// CommunityUser is an optional extension of [Client] that tells whether it sends a
// community, without giving away which one.
type CommunityUser interface {
	// UsesCommunity reports whether the client sends that community.
	UsesCommunity(name model.SNMPCommunityName) bool
}

// UsesCommunity reports whether c sends that community.
func (c *GoSNMPClient) UsesCommunity(name model.SNMPCommunityName) bool {
	return c.community == name.Reveal()
}

func usesCommunity(c Client, name model.SNMPCommunityName) *bool {
	if user, ok := c.(CommunityUser); ok {
		return model.Ptr(user.UsesCommunity(name))
	}
	return nil
}

func errAccess(format string, a ...any) error {
	return fmt.Errorf("the switch's list of SNMP communities does not fit NETGEAR's MIB: %s: %w", fmt.Sprintf(format, a...), model.ErrSNMP)
}

// ParseCommunities turns the rows of [VendorOids.CommunityTable] into communities, in
// the order of their positions. A row that does not fit the MIB is an error wrapping
// [model.ErrSNMP], which never contains a name.
func ParseCommunities(rows []Row, table string) ([]model.SNMPCommunity, error) {
	cells := map[int]map[int]any{}
	for _, row := range rows {
		tail, ok := strings.CutPrefix(trimLeadingDots(row.OID), table+".1.")
		parts := strings.Split(tail, ".")
		if !ok || len(parts) != 2 {
			return nil, errAccess("%s is not a cell of the table", row.OID)
		}
		column, err1 := strconv.Atoi(parts[0])
		position, err2 := strconv.Atoi(parts[1])
		if err1 != nil || err2 != nil {
			return nil, errAccess("%s is not a cell of the table", row.OID)
		}
		if cells[position] == nil {
			cells[position] = map[int]any{}
		}
		cells[position][column] = row.Value
	}
	out := []model.SNMPCommunity{}
	for position, row := range cells {
		c, err := parseCommunity(position, row)
		if err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	slices.SortFunc(out, func(a, b model.SNMPCommunity) int { return a.Position - b.Position })
	return out, nil
}

func parseCommunity(position int, row map[int]any) (model.SNMPCommunity, error) {
	c := model.SNMPCommunity{Position: position}
	if index, ok := row[communityColumnIndex]; ok && index != int64(position) {
		return c, errAccess("position %d has another index", position)
	}
	name, ok := toOctetBytes(row[communityColumnName])
	if !ok || len(name) == 0 {
		return c, errAccess("position %d has no name", position)
	}
	c.Name, c.NameLength = model.NewSNMPCommunityName(string(name)), len(name)
	c.Address, _ = row[communityColumnAddress].(string)
	c.Mask, _ = row[communityColumnMask].(string)
	var err error
	if c.AllowFrom, err = model.SNMPAllowFrom(c.Address, c.Mask); err != nil {
		return c, errAccess("position %d has no address and mask", position)
	}
	access, _ := row[communityColumnAccess].(int64)
	if c.Access, ok = communityAccess[access]; !ok {
		return c, errAccess("position %d has the unknown access %v", position, row[communityColumnAccess])
	}
	status, _ := row[communityColumnStatus].(int64)
	if c.State, ok = communityStates[status]; !ok {
		return c, errAccess("position %d has the unknown status %v", position, row[communityColumnStatus])
	}
	return c, nil
}

// ParseSNMPv3Users turns the three columns of the user table into users, in the order
// of the table, or nil if there are none.
func ParseSNMPv3Users(names, authentication, encryption []Row) ([]model.SNMPv3User, error) {
	column := func(rows []Row, base string) map[string]any {
		out := map[string]any{}
		for _, row := range rows {
			out[strings.TrimPrefix(trimLeadingDots(row.OID), base+".")] = row.Value
		}
		return out
	}
	auth, priv := column(authentication, UsmUserAuthProtocol), column(encryption, UsmUserPrivProtocol)
	var users []model.SNMPv3User
	for _, row := range names {
		index := strings.TrimPrefix(trimLeadingDots(row.OID), UsmUserSecurityName+".")
		name, ok := toOctetBytes(row.Value)
		a, okA := auth[index].(string)
		p, okP := priv[index].(string)
		if !ok || !okA || !okP {
			return nil, fmt.Errorf("the switch's list of SNMPv3 users has a row that is not complete: %w", model.ErrSNMP)
		}
		u := model.SNMPv3User{Name: string(name), Authentication: protocolName(a), Encryption: protocolName(p), Level: "authPriv"}
		switch {
		case u.Authentication == "none":
			u.Level = "noAuthNoPriv"
		case u.Encryption == "none":
			u.Level = "authNoPriv"
		}
		users = append(users, u)
	}
	return users, nil
}

func protocolName(oid string) string {
	oid = trimLeadingDots(oid)
	if name, ok := snmpV3Protocols[oid]; ok {
		return name
	}
	return oid
}

// communities reads the list. It is an error if there is nothing in it, since the
// community of the request itself must be there.
func (r *Reader) communities(ctx context.Context) ([]model.SNMPCommunity, error) {
	if reason, _ := AccessRefusal(r.model); reason != "" {
		return nil, fmt.Errorf("%s: %w", reason, model.ErrUnsupportedCapability)
	}
	vendor, err := GetVendorOids(r.model)
	if err != nil {
		return nil, err
	}
	rows, err := r.client.Walk(ctx, vendor.CommunityTable)
	if err != nil {
		return nil, err
	}
	if len(rows) == 0 {
		return nil, fmt.Errorf("model %q: the switch answers nothing for NETGEAR's list of SNMP communities (%s), "+
			"so its firmware does not have it or does not show it to this community: %w",
			r.model.Key, vendor.CommunityTable, model.ErrUnsupportedCapability)
	}
	list, err := ParseCommunities(rows, vendor.CommunityTable)
	for i := range list {
		list[i].ThisConnection = usesCommunity(r.client, list[i].Name)
	}
	return list, err
}

// GetSNMPAccess lists the communities and the SNMPv3 users. The names of the
// communities are in the result, but hidden, see [model.SNMPCommunityName].
//
// The list of communities follows the text of NETGEAR's MIB; nobody has read it on a
// real switch. Without the table the error wraps [model.ErrUnsupportedCapability], and
// if it does not fit the MIB, [model.ErrSNMP].
func (r *Reader) GetSNMPAccess(ctx context.Context) (model.SNMPAccess, error) {
	list, err := r.communities(ctx)
	if err != nil {
		return model.SNMPAccess{}, err
	}
	columns, err := walkAll(ctx, r.client, UsmUserSecurityName, UsmUserAuthProtocol, UsmUserPrivProtocol)
	if err != nil {
		return model.SNMPAccess{}, err
	}
	users, err := ParseSNMPv3Users(columns[0], columns[1], columns[2])
	if err != nil {
		return model.SNMPAccess{}, err
	}
	out := model.SNMPAccess{Communities: list, Users: users, Warnings: []string{}}
	for _, c := range list {
		if c.Open() {
			out.Warnings = append(out.Warnings, openWarning(c.Position))
		}
	}
	return out, nil
}

func openWarning(position int) string {
	return fmt.Sprintf("the community at position %d is read-write and open to every address: "+
		"anybody who can reach the switch and knows or guesses its name can change the switch", position)
}

const (
	unsavedAccessWarning = "the change is not saved. save_config saves it on the GSM7252PS and S3300; " +
		"until it is saved, a restart of the switch should undo it, which nobody has tried"
	untriedAccessWarning   = "these requests follow the text of NETGEAR's MIB, and nobody has tried them on a real switch"
	unencryptedNameWarning = "the name of the community crossed the network without encryption, as SNMP version 2c sends it with every request"
)

// accessTimeout is for all the steps of one change, once it has begun.
const accessTimeout = 60 * time.Second

// WithReadCommunity tells the Writer which community the program reads with, if that
// is not the one it writes with. [Writer.ChangeSNMPCommunity] and
// [Writer.RemoveSNMPCommunity] then need force for it. uses returns nil if that is not
// known, which needs force too.
func WithReadCommunity(uses func(name model.SNMPCommunityName) *bool) WriterOption {
	return func(w *Writer) { w.readsWith = uses }
}

func findCommunity(list []model.SNMPCommunity, name model.SNMPCommunityName) *model.SNMPCommunity {
	for i := range list {
		if list[i].Name.Is(name) {
			return &list[i]
		}
	}
	return nil
}

func sameCommunity(a, b model.SNMPCommunity) bool {
	return a.Position == b.Position && a.Name.Is(b.Name) && sameSettings(a, b) && a.State == b.State
}

func sameSettings(a, b model.SNMPCommunity) bool {
	return a.Access == b.Access && a.Address == b.Address && a.Mask == b.Mask
}

// communityStep sends vbs and reads the list back. It is done when done says so of the
// community called name, which is nil if it is not in the list. A failed request can
// have been carried out all the same, so only the list counts. If the step is not
// done, the error says how the community was left; before is how it was at the start.
func (w *Writer) communityStep(ctx context.Context, what string, name model.SNMPCommunityName, before *model.SNMPCommunity,
	vbs []SetVarbind, done func(now *model.SNMPCommunity) bool) (*model.SNMPCommunity, error) {
	sent := w.client.SetMany(ctx, vbs)
	list, err := w.reader.communities(ctx)
	if err != nil {
		if sent != nil {
			err = fmt.Errorf("%w; the request itself: %w", err, sent)
		}
		return nil, fmt.Errorf("%s: the list of communities cannot be read back, so the outcome is NOT KNOWN: %w", what, err)
	}
	now := findCommunity(list, name)
	if done(now) {
		return now, nil
	}
	left := leftCommunity(before, now)
	if sent != nil {
		return now, fmt.Errorf("%s: the switch did not do it. %s: %w", what, left, sent)
	}
	verify := &model.WriteVerificationError{Msg: fmt.Sprintf("%s: the switch accepted the request, but did not do it. %s", what, left)}
	if before != nil {
		verify.Before = *before
	}
	if now != nil {
		verify.After = *now
	}
	return now, verify
}

// leftCommunity says what a write that failed left behind, and what to do about it.
func leftCommunity(before, now *model.SNMPCommunity) string {
	switch {
	case before == nil && now == nil, before != nil && now != nil && sameCommunity(*before, *now):
		return "Nothing was changed"
	case now == nil:
		return "The community is not in the list any more"
	case now.Active():
		return fmt.Sprintf("The switch now has %s, which can be used. To remove it, use remove_snmp_community with position %d", now, now.Position)
	}
	return fmt.Sprintf("The switch now has %s, which cannot be used. To remove it, use remove_snmp_community with position %d and inactive; "+
		"to finish it, change_snmp_community with the same", now, now.Position)
}

func (w *Writer) communityCell(column, position int, value any, letter string) SetVarbind {
	vendor, _ := GetVendorOids(w.model) // the list was read, so there is one
	return SetVarbind{OID: fmt.Sprintf("%s.1.%d.%d", vendor.CommunityTable, column, position), Value: value, TypeLetter: letter}
}

func (w *Writer) communityStatus(position, status int) []SetVarbind {
	return []SetVarbind{w.communityCell(communityColumnStatus, position, status, "i")}
}

// settleCommunity gives the community that is being configured its settings, reads them back,
// and only then turns it on.
func (w *Writer) settleCommunity(ctx context.Context, before *model.SNMPCommunity, now, want model.SNMPCommunity) (*model.SNMPCommunity, error) {
	if !sameSettings(now, want) {
		access := 1
		if want.Access == model.SNMPReadWrite {
			access = 2
		}
		if _, err := w.communityStep(ctx, "setting the access and address", want.Name, before, []SetVarbind{
			w.communityCell(communityColumnAddress, now.Position, want.Address, "a"),
			w.communityCell(communityColumnMask, now.Position, want.Mask, "a"),
			w.communityCell(communityColumnAccess, now.Position, access, "i"),
		}, func(c *model.SNMPCommunity) bool {
			return c != nil && c.Position == now.Position && c.State == model.SNMPCommunityConfiguring && sameSettings(*c, want)
		}); err != nil {
			return nil, err
		}
	}
	return w.communityStep(ctx, "turning the community on", want.Name, before, w.communityStatus(now.Position, communityStatusActive),
		func(c *model.SNMPCommunity) bool {
			return c != nil && c.Position == now.Position && c.Active() && sameSettings(*c, want)
		})
}

// applySettings gives c the settings that are not empty.
func applySettings(c *model.SNMPCommunity, s model.SNMPCommunitySettings) error {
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

// maxCommunities is what the M4300's manual gives. No manual of the others was found.
var maxCommunities = map[string]int{"m4300-24x": 6, "m4300-16x": 6}

// AddSNMPCommunity adds a community. Both settings must be given, and
// [model.AnySNMPAddress] means no restriction. The result has a warning if everybody
// can then change the switch.
//
// The MIB says that a new entry is read-only, for every address, and out of service
// until it is turned on. So it is created first, then given its settings, and turned on
// only when they were read back. If a step fails, the error says what is left behind.
// Nothing is removed again by itself.
//
// The name crosses the network without encryption. A name that is there already, or
// cannot be one, is an error wrapping [model.ErrConfig], as is a full list on the
// M4300s, whose manual allows six. force does nothing.
func (w *Writer) AddSNMPCommunity(ctx context.Context, name model.SNMPCommunityName, settings model.SNMPCommunitySettings, _ bool) (model.SNMPCommunityResult, error) {
	var none model.SNMPCommunityResult
	if err := name.Check(); err != nil {
		return none, err
	}
	if settings.Access == "" || settings.AllowFrom == "" {
		return none, fmt.Errorf("a new SNMP community needs its access and who may use it, which is %q for no restriction: %w", model.AnySNMPAddress, model.ErrConfig)
	}
	want := model.SNMPCommunity{Name: name}
	if err := applySettings(&want, settings); err != nil {
		return none, err
	}
	list, err := w.reader.communities(ctx)
	if err != nil {
		return none, err
	}
	if c := findCommunity(list, name); c != nil {
		return none, fmt.Errorf("a community with this name is there already, at position %d; nothing was sent: %w", c.Position, model.ErrConfig)
	}
	if most := maxCommunities[w.model.Key]; most > 0 && len(list) >= most {
		return none, fmt.Errorf("the switch has %d communities, and its manual allows %d; nothing was sent: %w", len(list), most, model.ErrConfig)
	}
	vendor, err := GetVendorOids(w.model)
	if err != nil {
		return none, err
	}
	if err := ctx.Err(); err != nil {
		return none, fmt.Errorf("nothing was sent: %w", err)
	}
	ctx, cancel := w.finishAccess(ctx)
	defer cancel()
	now, err := w.communityStep(ctx, "creating the community", name, nil,
		[]SetVarbind{{OID: vendor.CommunityCreate, Value: name.Reveal(), TypeLetter: "s"}},
		func(c *model.SNMPCommunity) bool { return c != nil && c.State == model.SNMPCommunityConfiguring })
	if err != nil {
		return none, err
	}
	after, err := w.settleCommunity(ctx, nil, *now, want)
	if err != nil {
		return none, err
	}
	return accessResult(nil, after, unencryptedNameWarning), nil
}

func accessResult(before, after *model.SNMPCommunity, more ...string) model.SNMPCommunityResult {
	r := model.SNMPCommunityResult{Before: before, After: after, Changed: true}
	if after != nil && after.Open() {
		r.Warnings = append(r.Warnings, openWarning(after.Position))
	}
	r.Warnings = append(append(r.Warnings, more...), unsavedAccessWarning, untriedAccessWarning)
	return r
}

// ChangeSNMPCommunity changes the access of a community, or who may use it, or both,
// and reads it back. The MIB wants a community taken out of service for that, so nobody
// can use it for a moment. If a step fails, the error says how it was left.
//
// The community that the Writer itself uses is refused, even with force, with an error
// wrapping [model.ErrLockOut]: once it is out of service, nothing could turn it on
// again. These need force: the community that the program reads with (see
// [WithReadCommunity]), and taking write access or addresses away from the last
// read-write one. For ref see [model.SNMPCommunityRef].
func (w *Writer) ChangeSNMPCommunity(ctx context.Context, ref model.SNMPCommunityRef, settings model.SNMPCommunitySettings, force bool) (model.SNMPCommunityResult, error) {
	var none model.SNMPCommunityResult
	if settings == (model.SNMPCommunitySettings{}) && !ref.Inactive {
		return none, fmt.Errorf("there is nothing to change: give the access, who may use the community, or both: %w", model.ErrConfig)
	}
	if err := applySettings(&model.SNMPCommunity{}, settings); err != nil {
		return none, err
	}
	list, before, err := w.chooseCommunity(ctx, ref)
	if err != nil {
		return none, err
	}
	want := before
	if err := applySettings(&want, settings); err != nil {
		return none, err
	}
	want.State = model.SNMPCommunityActive
	if sameCommunity(before, want) {
		return model.SNMPCommunityResult{Before: &before, After: &before, Warnings: []string{}}, nil
	}
	if before.ThisConnection != nil && *before.ThisConnection {
		return none, fmt.Errorf("this connection itself uses %s. A change takes it out of service for a moment, "+
			"and then nothing could turn it on again. Use another read-write community for the change; force does not help. Nothing was sent: %w",
			before, model.ErrLockOut)
	}
	if err := w.guardCommunity(list, before, &want, force); err != nil {
		return none, err
	}
	if err := w.checkStillThere(ctx, before); err != nil {
		return none, err
	}
	ctx, cancel := w.finishAccess(ctx)
	defer cancel()
	now := &before
	if before.State != model.SNMPCommunityConfiguring {
		if now, err = w.communityStep(ctx, "taking the community out of service", before.Name, &before, w.communityStatus(before.Position, communityStatusConfig),
			func(c *model.SNMPCommunity) bool {
				return c != nil && c.Position == before.Position && c.State == model.SNMPCommunityConfiguring
			}); err != nil {
			return none, err
		}
	}
	after, err := w.settleCommunity(ctx, &before, *now, want)
	if err != nil {
		return none, err
	}
	return accessResult(&before, after), nil
}

// RemoveSNMPCommunity removes a community and reads the list back.
//
// Without force it refuses, with an error wrapping [model.ErrLockOut], to remove the
// community that the Writer itself uses, the one that the program reads with (see
// [WithReadCommunity]) and the last read-write one. With force and the Writer's own
// community, the list cannot be read back, and the error says that the outcome is NOT
// KNOWN. For ref see [model.SNMPCommunityRef].
func (w *Writer) RemoveSNMPCommunity(ctx context.Context, ref model.SNMPCommunityRef, force bool) (model.SNMPCommunityResult, error) {
	var none model.SNMPCommunityResult
	list, before, err := w.chooseCommunity(ctx, ref)
	if err != nil {
		return none, err
	}
	if err := w.guardCommunity(list, before, nil, force); err != nil {
		return none, err
	}
	if err := w.checkStillThere(ctx, before); err != nil {
		return none, err
	}
	ctx, cancel := w.finishAccess(ctx)
	defer cancel()
	if _, err := w.communityStep(ctx, "removing the community", before.Name, &before, w.communityStatus(before.Position, communityStatusDestroy),
		func(c *model.SNMPCommunity) bool { return c == nil }); err != nil {
		return none, err
	}
	return accessResult(&before, nil), nil
}

// finishAccess lets a change that has begun go on when the caller gives up, since half
// of one can leave a community out of service.
func (w *Writer) finishAccess(ctx context.Context) (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.WithoutCancel(ctx), accessTimeout)
}

// chooseCommunity reads the list and finds the community that ref names.
func (w *Writer) chooseCommunity(ctx context.Context, ref model.SNMPCommunityRef) (list []model.SNMPCommunity, c model.SNMPCommunity, err error) {
	byName := ref.Name.Len() > 0
	if byName == (ref.Position != 0) || ref.Position < 0 {
		return nil, c, fmt.Errorf("name the SNMP community by its position, from 1, or by its name, and not by both: %w", model.ErrConfig)
	}
	if list, err = w.reader.communities(ctx); err != nil {
		return nil, c, err
	}
	i := slices.IndexFunc(list, func(c model.SNMPCommunity) bool {
		return byName && c.Name.Is(ref.Name) || !byName && c.Position == ref.Position
	})
	switch {
	case i < 0 && byName:
		return nil, c, fmt.Errorf("the switch has no SNMP community with this name; nothing was sent: %w", model.ErrConfig)
	case i < 0:
		return nil, c, fmt.Errorf("the switch has no SNMP community at position %d; nothing was sent: %w", ref.Position, model.ErrConfig)
	}
	c = list[i]
	if slices.ContainsFunc(list, func(other model.SNMPCommunity) bool { return other.Position != c.Position && other.Name.Is(c.Name) }) {
		return nil, c, errAccess("the name of position %d is there twice; nothing was sent", c.Position)
	}
	if !c.Active() && !ref.Inactive {
		return nil, c, fmt.Errorf("%s is not active, so it may not be the one that is meant; if it is, say so with inactive. Nothing was sent: %w", c, model.ErrConfig)
	}
	return list, c, nil
}

// checkStillThere reads the community once more, just before the write.
func (w *Writer) checkStillThere(ctx context.Context, c model.SNMPCommunity) error {
	var oids []string
	for column := communityColumnName; column <= communityColumnStatus; column++ {
		oids = append(oids, w.communityCell(column, c.Position, nil, "").OID)
	}
	rows, err := w.client.Get(ctx, oids)
	if err != nil {
		return fmt.Errorf("%s cannot be read again just before the change; nothing was sent: %w", c, err)
	}
	vendor, _ := GetVendorOids(w.model)
	now, err := ParseCommunities(rows, vendor.CommunityTable)
	if err != nil {
		return fmt.Errorf("nothing was sent: %w", err)
	}
	if len(now) != 1 || !sameCommunity(now[0], c) {
		return fmt.Errorf("position %d changed while this ran, so it may be another community now; nothing was sent: %w", c.Position, model.ErrSNMP)
	}
	return nil
}

// guardCommunity refuses what can lock everybody out, unless force is true. after is
// nil for a removal.
func (w *Writer) guardCommunity(list []model.SNMPCommunity, c model.SNMPCommunity, after *model.SNMPCommunity, force bool) error {
	if force || !c.Active() {
		return nil
	}
	var why []string
	switch {
	case c.ThisConnection == nil:
		why = append(why, "it is not known whether this connection itself uses it")
	case *c.ThisConnection:
		why = append(why, "this connection itself uses it")
	case !slices.ContainsFunc(list, func(c model.SNMPCommunity) bool { return *c.ThisConnection }):
		why = append(why, "the switch does not list the community that this connection itself uses, so the list does not tell everything")
	}
	if w.readsWith != nil {
		if reads := w.readsWith(c.Name); reads == nil {
			why = append(why, "it is not known whether this program reads with it")
		} else if *reads {
			why = append(why, "this program reads with it")
		}
	}
	writes := func(c model.SNMPCommunity) bool {
		return c.Active() && c.Access == model.SNMPReadWrite && c.AllowFrom != model.NoSNMPAddress
	}
	weaker := after == nil || !writes(*after) || after.AllowFrom != c.AllowFrom && after.AllowFrom != model.AnySNMPAddress
	if writes(c) && weaker && !slices.ContainsFunc(list, func(other model.SNMPCommunity) bool { return other.Position != c.Position && writes(other) }) {
		why = append(why, "it is the last one with write access")
	}
	if len(why) == 0 {
		return nil
	}
	return fmt.Errorf("this could end the access to the switch over SNMP: %s: %s. Nothing was sent; pass force=true to do it all the same: %w",
		c, strings.Join(why, ", and "), model.ErrLockOut)
}
