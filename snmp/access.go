package snmp

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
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

// misfitError is an answer that does not fit the MIB. Asking again does not help.
type misfitError struct{ text string }

func (e misfitError) Error() string { return e.text }
func (misfitError) Unwrap() error   { return model.ErrSNMP }

// errAccess must not be given a value of the switch that can be a name, see [cellKind].
func errAccess(format string, a ...any) error {
	return misfitError{fmt.Sprintf("the switch's list of SNMP communities does not fit NETGEAR's MIB: "+format, a...)}
}

// cellKind describes a value. Text and bytes can be a name, so it gives their type only.
func cellKind(v any) string {
	switch v := v.(type) {
	case nil:
		return "no value"
	case int64:
		return strconv.FormatInt(v, 10)
	}
	return fmt.Sprintf("a value of the type %T", v)
}

// ParseCommunities turns the rows of [VendorOids.CommunityTable] into communities, in
// the order of their positions. A row that does not fit the MIB is an error wrapping
// [model.ErrSNMP], which never contains a name.
func ParseCommunities(rows []Row, table string) ([]model.SNMPCommunity, error) {
	cells := map[int]map[int]any{}
	for _, row := range rows {
		tail, ok := strings.CutPrefix(trimLeadingDots(row.OID), table+".1.")
		if !ok {
			return nil, errAccess("a row is outside its columns")
		}
		// The index of a row can be a name, as numbers.
		first, index, _ := strings.Cut(tail, ".")
		column, err := strconv.Atoi(first)
		if err != nil {
			return nil, errAccess("a row has no column")
		}
		position, err := strconv.Atoi(index)
		if err != nil {
			return nil, errAccess("a row in column %d has an index of %d parts and not one number", column, len(strings.Split(index, ".")))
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
		return c, errAccess("the access of position %d is unknown: %s", position, cellKind(row[communityColumnAccess]))
	}
	status, _ := row[communityColumnStatus].(int64)
	if c.State, ok = communityStates[status]; !ok {
		return c, errAccess("the status of position %d is unknown: %s", position, cellKind(row[communityColumnStatus]))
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
		return nil, hideCells(err, vendor.CommunityTable)
	}
	if len(rows) == 0 {
		return nil, fmt.Errorf("model %q: the switch answers nothing for NETGEAR's list of SNMP communities (%s), "+
			"so its firmware does not have it or does not show it to this community: %w",
			r.model.Key, vendor.CommunityTable, model.ErrUnsupportedCapability)
	}
	list, err := ParseCommunities(rows, vendor.CommunityTable)
	if err != nil {
		return nil, err
	}
	for i := range list {
		list[i].ThisConnection = usesCommunity(r.client, list[i].Name)
	}
	if !slices.ContainsFunc(list, ownCommunity) { // it must be there, so the names are not the real ones
		for i := range list {
			list[i].ThisConnection = nil
		}
	}
	return list, nil
}

func ownCommunity(c model.SNMPCommunity) bool { return c.ThisConnection != nil && *c.ThisConnection }

// hideCells replaces an error of the client that has the OID of a cell, whose index can
// be a name.
func hideCells(err error, table string) error {
	if strings.Contains(err.Error(), table+".") {
		return errAccess("the client could not read one of its cells")
	}
	return err
}

// GetSNMPAccess lists the communities and the SNMPv3 users. The names of the
// communities are in the result, but hidden, see [model.SNMPCommunityName].
//
// The list of communities follows the text of NETGEAR's MIB; nobody has read it on a
// real switch. Without the table the error wraps [model.ErrUnsupportedCapability], and
// if it does not fit the MIB, [model.ErrSNMP]. If the switch refuses to show the users
// only, UsersRefused is true and a warning says so.
func (r *Reader) GetSNMPAccess(ctx context.Context) (model.SNMPAccess, error) {
	list, err := r.communities(ctx)
	if err != nil {
		return model.SNMPAccess{}, err
	}
	out := model.SNMPAccess{Communities: list, Warnings: []string{}}
	columns, err := walkAll(ctx, r.client, UsmUserSecurityName, UsmUserAuthProtocol, UsmUserPrivProtocol)
	switch {
	case errors.Is(err, errRefused):
		out.UsersRefused = true
		out.Warnings = append(out.Warnings, "the switch refused to show the SNMPv3 users to this community, so they are not known")
	case err != nil:
		return model.SNMPAccess{}, err
	default:
		if out.Users, err = ParseSNMPv3Users(columns[0], columns[1], columns[2]); err != nil {
			return model.SNMPAccess{}, err
		}
	}
	if _, tells := r.client.(CommunityUser); tells && !slices.ContainsFunc(list, ownCommunity) {
		out.Warnings = append(out.Warnings, hiddenNames+". "+otherWay(r.model))
	}
	for _, c := range list {
		out.Warnings = append(out.Warnings, openWarnings(c)...)
	}
	return out, nil
}

const hiddenNames = "the list does not have the community that this connection itself uses, so the switch " +
	"seems to hide the names or some of the entries. It is not known which community is in use here"

// otherWay says how to change the communities of model m if this library must refuse.
func otherWay(m *model.SwitchModel) string {
	text := "The switch's web UI and its own command line are other ways to change its communities; nobody has recorded either for this"
	if webLoginSaves(m) {
		text += ", and on this model every login to the web UI saves the configuration, with all unsaved changes"
	}
	return text
}

// openWarnings returns what a person should know about who can change the switch.
func openWarnings(c model.SNMPCommunity) []string {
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

// unsavedWarning says how to save on model m. save_config serves only two of them.
func unsavedWarning(m *model.SwitchModel) string {
	how := "save_config saves it"
	if _, err := GetSaveConfigOids(m); err != nil {
		how = "This library cannot save on this model over SNMP; \"write memory\" on the switch's own command line does"
	}
	text := "the change is not saved. " + how + ". Until it is saved, a restart of the switch should undo it, which nobody has tried"
	if webLoginSaves(m) {
		text += ". On this model the next login to its web UI, by anybody, saves it too, and whether an SNMP write does is not known"
	}
	return text
}

// webLoginSaves reports whether a login to the web UI makes the switch save its
// configuration, as was seen on the S3300.
func webLoginSaves(m *model.SwitchModel) bool { return m.Key == "gsm7228ps" }

const (
	untriedAccessWarning   = "these requests follow the text of NETGEAR's MIB, and nobody has tried them on a real switch"
	unencryptedNameWarning = "the name of the community crossed the network without encryption, as SNMP version 2c sends it with every request"
)

// The times for one change, once it has begun: for all its steps, and between two
// attempts to read the list back.
const (
	accessTimeout = 60 * time.Second
	accessPause   = time.Second
)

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

// communityChange is one write to the list, for its steps and their errors.
type communityChange struct {
	name     model.SNMPCommunityName
	before   *model.SNMPCommunity // nil for a new one
	position int                  // -1 for a new one whose position is not known yet
	listed   int                  // how many there were
	settings model.SNMPCommunitySettings
	removal  bool
	webSaves bool // a login to the web UI saves the configuration
}

// communityTool names the operation that a person can use next, in the words of the MCP
// server. Other programs can turn them into their own, so keep this form.
func communityTool(op string, position int, inactive bool, s model.SNMPCommunitySettings) string {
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
	return text
}

func (c communityChange) saveLater() string {
	if c.webSaves {
		return "Do not save the configuration before that, and do not log in to the web UI, which saves it"
	}
	return "Do not save the configuration before that"
}

func (c communityChange) finishOrRemove(position int) string {
	return fmt.Sprintf("to finish it, use %s; to remove it, use %s. %s",
		communityTool("change_snmp_community", position, true, c.settings),
		communityTool("remove_snmp_community", position, true, model.SNMPCommunitySettings{}), c.saveLater())
}

// maybeLeft says what a write can have left behind if nothing is known, and what to do.
func (c communityChange) maybeLeft() string {
	switch {
	case c.removal:
		return fmt.Sprintf("The community at position %d may be gone or not. Look with get_snmp_access. %s", c.position, c.saveLater())
	case c.position < 0:
		return "A community with this name may exist, unfinished, which cannot be used. Look with get_snmp_access; " + c.finishOrRemove(-1)
	case c.before == nil:
		return fmt.Sprintf("The new community, at position %d, may be unfinished and out of service. Look with get_snmp_access; %s", c.position, c.finishOrRemove(c.position))
	}
	return fmt.Sprintf("The community at position %d may be OUT OF SERVICE, so that nobody can use it. Look with get_snmp_access; if it is not active, "+
		"%s", c.position, c.finishOrRemove(c.position))
}

// left says what a write that failed left behind, and what to do about it. now is the
// community, or nil, in a list of so many.
func (c communityChange) left(now *model.SNMPCommunity, listed int) string {
	switch {
	case c.before == nil && now == nil && listed > c.listed:
		return "The switch has one community more than before, but none with this name, so it may show another name for it. " +
			"Look with get_snmp_access; " + c.finishOrRemove(-1)
	case c.before == nil && now == nil, c.before != nil && now != nil && sameCommunity(*c.before, *now):
		return "Nothing was changed"
	case now == nil:
		return "The community is not in the list any more"
	case now.Active():
		return fmt.Sprintf("The switch now has %s, which can be used. To remove it, use %s", now,
			communityTool("remove_snmp_community", now.Position, false, model.SNMPCommunitySettings{}))
	}
	return fmt.Sprintf("The switch now has %s, which cannot be used; %s", now, c.finishOrRemove(now.Position))
}

// communityStep sends vbs and reads the list back. It is done when done says so of the
// community, which is nil if it is not in the list. A failed request can have been
// carried out all the same, so only the list counts. If the step is not done, the error
// says how the community was left.
func (w *Writer) communityStep(ctx context.Context, what string, c communityChange,
	vbs []SetVarbind, done func(now *model.SNMPCommunity) bool) (*model.SNMPCommunity, error) {
	c.webSaves = webLoginSaves(w.model)
	sent := w.client.SetMany(ctx, vbs)
	list, err := w.communitiesAgain(ctx, c.before != nil && ownCommunity(*c.before))
	if err != nil {
		if sent != nil {
			err = fmt.Errorf("%w; the request itself: %w", err, sent)
		}
		return nil, fmt.Errorf("%s: the list of communities cannot be read back, so the outcome is NOT KNOWN. %s: %w", what, c.maybeLeft(), err)
	}
	now := findCommunity(list, c.name)
	if done(now) {
		return now, nil
	}
	left := c.left(now, len(list))
	if sent != nil {
		return now, fmt.Errorf("%s: the switch did not do it. %s: %w", what, left, sent)
	}
	verify := &model.WriteVerificationError{Msg: fmt.Sprintf("%s: the switch accepted the request, but did not do it. %s", what, left)}
	if c.before != nil {
		verify.Before = *c.before
	}
	if now != nil {
		verify.After = *now
	}
	return now, verify
}

// communitiesAgain reads the list after a request. One lost answer must not leave a
// change half done, so it tries again while there is time, or once for a community that
// the connection itself uses, since that one may be gone.
func (w *Writer) communitiesAgain(ctx context.Context, once bool) ([]model.SNMPCommunity, error) {
	for {
		list, err := w.reader.communities(ctx)
		if err == nil || once || errors.As(err, new(misfitError)) || w.sleep(ctx, w.accessPause) != nil {
			return list, err
		}
	}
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
func (w *Writer) settleCommunity(ctx context.Context, change communityChange, now, want model.SNMPCommunity) (*model.SNMPCommunity, error) {
	if !sameSettings(now, want) {
		access := 1
		if want.Access == model.SNMPReadWrite {
			access = 2
		}
		if _, err := w.communityStep(ctx, "setting the access and address", change, []SetVarbind{
			w.communityCell(communityColumnAddress, now.Position, want.Address, "a"),
			w.communityCell(communityColumnMask, now.Position, want.Mask, "a"),
			w.communityCell(communityColumnAccess, now.Position, access, "i"),
		}, func(c *model.SNMPCommunity) bool {
			return c != nil && c.Position == now.Position && c.State == model.SNMPCommunityConfiguring && sameSettings(*c, want)
		}); err != nil {
			return nil, err
		}
	}
	return w.communityStep(ctx, "turning the community on", change, w.communityStatus(now.Position, communityStatusActive),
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
//
// If the list does not have the community that the Writer itself uses, the switch does
// not show the names as they are, so the new one could not be found in it. Then nothing is
// sent and the error wraps [model.ErrSNMP].
//
// Two programs that change the list at the same time can disturb each other: the table
// has no lock. See also [Writer.ChangeSNMPCommunity].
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
	if _, tells := w.client.(CommunityUser); tells && !slices.ContainsFunc(list, ownCommunity) {
		return none, fmt.Errorf("%s, and a new one could not be found again. %s. Nothing was sent: %w", hiddenNames, otherWay(w.model), model.ErrSNMP)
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
	change := communityChange{name: name, position: -1, listed: len(list), settings: settings}
	now, err := w.communityStep(ctx, "creating the community", change,
		[]SetVarbind{{OID: vendor.CommunityCreate, Value: name.Reveal(), TypeLetter: "s"}},
		func(c *model.SNMPCommunity) bool { return c != nil && c.State == model.SNMPCommunityConfiguring })
	if err != nil {
		return none, err
	}
	change.position = now.Position
	after, err := w.settleCommunity(ctx, change, *now, want)
	if err != nil {
		return none, err
	}
	return w.accessResult(nil, after, unencryptedNameWarning), nil
}

// writesForMore reports whether after lets some addresses change the switch that could not
// with before, which is nil for a new community. openWarnings speaks of every address.
func writesForMore(before *model.SNMPCommunity, after model.SNMPCommunity) bool {
	if !after.Active() || after.Access != model.SNMPReadWrite || after.AllowFrom == model.NoSNMPAddress || len(openWarnings(after)) > 0 {
		return false
	}
	return before == nil || !before.Active() || before.Access != model.SNMPReadWrite || allowsMore(*before, after)
}

func (w *Writer) accessResult(before, after *model.SNMPCommunity, more ...string) model.SNMPCommunityResult {
	r := model.SNMPCommunityResult{Before: before, After: after, Changed: true}
	if after != nil {
		r.Warnings = openWarnings(*after)
		if writesForMore(before, *after) {
			r.Warnings = append(r.Warnings, fmt.Sprintf("the community at position %d is read-write, and addresses can now change the switch with it that could not before", after.Position))
		}
	}
	r.Warnings = append(append(r.Warnings, more...), unsavedWarning(w.model), untriedAccessWarning)
	return r
}

// ChangeSNMPCommunity changes the access of a community, or who may use it, or both,
// and reads it back. The MIB wants a community taken out of service for that, so nobody
// can use it for a moment. If a step fails, the error says how it was left. If the list
// cannot be read back, that is tried again for up to a minute; then the error says that
// the community may be out of service and how to finish the change.
//
// The community that the Writer itself uses is refused, even with force, with an error
// wrapping [model.ErrLockOut]: once it is out of service, nothing could turn it on
// again. So exactly one community in the list must be known to be its own, and another
// than this one. That is not so if the client is no [CommunityUser] or the switch does not
// show the names as they are.
//
// These need force: the community that the program reads with (see [WithReadCommunity]),
// and taking write access or addresses away from the last read-write one. For ref see
// [model.SNMPCommunityRef].
//
// The list is read again just before the first request. Another program that changes it
// after that is not noticed before the next step, and two programs that each take write
// access from the other's community at the same time can lock both out.
func (w *Writer) ChangeSNMPCommunity(ctx context.Context, ref model.SNMPCommunityRef, settings model.SNMPCommunitySettings, force bool) (model.SNMPCommunityResult, error) {
	var none model.SNMPCommunityResult
	if settings.Empty() && !ref.Inactive {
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
	const outage = "A change takes the community out of service for a moment, and then nothing could turn it on again"
	own := 0
	for _, c := range list {
		if ownCommunity(c) {
			own++
		}
	}
	switch {
	case ownCommunity(before):
		return none, fmt.Errorf("this connection itself uses %s. %s. Use another read-write community for the change; force does not help. Nothing was sent: %w",
			before, outage, model.ErrLockOut)
	case own != 1:
		return none, fmt.Errorf("it is not known which community this connection itself uses, so it may be %s. %s. The client does not tell, "+
			"or the switch does not show the names as they are; force does not help. %s. Nothing was sent: %w", before, outage, otherWay(w.model), model.ErrLockOut)
	}
	if err := refuseWithoutForce(before, givesMore(before, want, settings), w.couldLockOut(list, before, &want)); err != nil && !force {
		return none, err
	}
	if err := w.checkStillThere(ctx, before); err != nil {
		return none, err
	}
	ctx, cancel := w.finishAccess(ctx)
	defer cancel()
	change := communityChange{name: before.Name, before: &before, position: before.Position, listed: len(list), settings: settings}
	now := &before
	if before.State != model.SNMPCommunityConfiguring {
		if now, err = w.communityStep(ctx, "taking the community out of service", change, w.communityStatus(before.Position, communityStatusConfig),
			func(c *model.SNMPCommunity) bool {
				return c != nil && c.Position == before.Position && c.State == model.SNMPCommunityConfiguring
			}); err != nil {
			return none, err
		}
	}
	after, err := w.settleCommunity(ctx, change, *now, want)
	if err != nil {
		return none, err
	}
	return w.accessResult(&before, after), nil
}

// allowsMore reports whether an address can use b that cannot use a.
func allowsMore(a, b model.SNMPCommunity) bool {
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

// givesMore says how a change gives access away, if the settings ask for that. A community
// that is not active gives none, so turning it on counts.
func givesMore(before, want model.SNMPCommunity, s model.SNMPCommunitySettings) []string {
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
	case want.AllowFrom != model.AnySNMPAddress && allowsMore(before, want):
		how = append(how, "would let addresses change the switch that could not before")
	}
	if want.AllowFrom == model.AnySNMPAddress && (!before.Active() || before.AllowFrom != model.AnySNMPAddress) {
		how = append(how, "would open it to every address")
	}
	return how
}

// refuseWithoutForce gives every reason in one error, since force lifts them all: more
// is from givesMore, lockOut from couldLockOut.
func refuseWithoutForce(c model.SNMPCommunity, more, lockOut []string) error {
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

// RemoveSNMPCommunity removes a community and reads the list back.
//
// Without force it refuses, with an error wrapping [model.ErrLockOut], to remove the
// community that the Writer itself uses, the one that the program reads with (see
// [WithReadCommunity]) and the last read-write one. With force and the Writer's own
// community, the list cannot be read back, and the error says that the outcome is NOT
// KNOWN. For ref see [model.SNMPCommunityRef]. Two programs at the same time can remove
// each other's community, see [Writer.ChangeSNMPCommunity].
func (w *Writer) RemoveSNMPCommunity(ctx context.Context, ref model.SNMPCommunityRef, force bool) (model.SNMPCommunityResult, error) {
	var none model.SNMPCommunityResult
	list, before, err := w.chooseCommunity(ctx, ref)
	if err != nil {
		return none, err
	}
	if err := refuseWithoutForce(before, nil, w.couldLockOut(list, before, nil)); err != nil && !force {
		return none, err
	}
	if err := w.checkStillThere(ctx, before); err != nil {
		return none, err
	}
	ctx, cancel := w.finishAccess(ctx)
	defer cancel()
	if _, err := w.communityStep(ctx, "removing the community", communityChange{name: before.Name, before: &before, position: before.Position, listed: len(list), removal: true}, w.communityStatus(before.Position, communityStatusDestroy),
		func(c *model.SNMPCommunity) bool { return c == nil }); err != nil {
		return none, err
	}
	return w.accessResult(&before, nil), nil
}

// finishAccess lets a change that has begun go on when the caller gives up, since half
// of one can leave a community out of service, or a port with half its settings.
func (w *Writer) finishAccess(ctx context.Context) (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.WithoutCancel(ctx), w.accessTimeout)
}

// chooseCommunity reads the list and finds the community that ref names.
func (w *Writer) chooseCommunity(ctx context.Context, ref model.SNMPCommunityRef) (list []model.SNMPCommunity, c model.SNMPCommunity, err error) {
	byName := ref.Name.Len() > 0
	if byName == (ref.Position != nil) {
		return nil, c, fmt.Errorf("name the SNMP community by its position or by its name, and not by both: %w", model.ErrConfig)
	}
	if list, err = w.reader.communities(ctx); err != nil {
		return nil, c, fmt.Errorf("nothing was sent: %w", err)
	}
	i := slices.IndexFunc(list, func(c model.SNMPCommunity) bool {
		return byName && c.Name.Is(ref.Name) || !byName && c.Position == *ref.Position
	})
	switch {
	case i < 0 && byName:
		return nil, c, fmt.Errorf("the switch has no SNMP community with this name; nothing was sent: %w", model.ErrConfig)
	case i < 0:
		return nil, c, fmt.Errorf("the switch has no SNMP community at position %d; nothing was sent: %w", *ref.Position, model.ErrConfig)
	}
	c = list[i]
	if slices.ContainsFunc(list, func(other model.SNMPCommunity) bool { return other.Position != c.Position && other.Name.Is(c.Name) }) {
		return nil, c, fmt.Errorf("the name of position %d is in the list twice, so the switch does not seem to show the names as they are, "+
			"and it is not known which community is which. Force does not help. %s. Nothing was sent: %w", c.Position, otherWay(w.model), model.ErrSNMP)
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

// couldLockOut says why a write can lock everybody out. after is nil for a removal.
func (w *Writer) couldLockOut(list []model.SNMPCommunity, c model.SNMPCommunity, after *model.SNMPCommunity) []string {
	if !c.Active() {
		return nil
	}
	var why []string
	switch {
	case c.ThisConnection == nil:
		why = append(why, "it is not known whether this connection itself uses it")
	case *c.ThisConnection:
		why = append(why, "this connection itself uses it")
	}
	if w.readsWith != nil {
		reads := func(c model.SNMPCommunity) bool { r := w.readsWith(c.Name); return r != nil && *r }
		switch {
		case reads(c):
			why = append(why, "this program reads with it")
		case !slices.ContainsFunc(list, reads): // not told, or its name is hidden
			why = append(why, "it is not known whether this program reads with it")
		}
	}
	may := func(c model.SNMPCommunity) bool {
		return c.Active() && c.Access == model.SNMPReadWrite && c.AllowFrom != model.NoSNMPAddress
	}
	writes := func(c model.SNMPCommunity) bool { return may(c) && !c.EmptyMask() } // for sure
	weaker := after == nil || !writes(*after) || after.AllowFrom != c.AllowFrom && after.AllowFrom != model.AnySNMPAddress
	if may(c) && weaker && !slices.ContainsFunc(list, func(other model.SNMPCommunity) bool { return other.Position != c.Position && writes(other) }) {
		why = append(why, "it is the last one with write access")
	}
	return why
}
