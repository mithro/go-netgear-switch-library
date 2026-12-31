package nsdp

// writer.go: model-driven NSDP write facade, ported field-for-field from
// src/netgear_switch/nsdp_write.py at pin b26eb1f in
// python-netgear-switch-library (frozen snapshot worktree
// go-port-pin-b26eb1f). Any discrepancy
// between this file and that pin is a bug in this file, not a deliberate
// deviation, unless called out in a comment.
//
// Every supported write here performs the NSDP WRITE_REQUEST (authenticated
// as the switch asks, v1 or v2, via WriteClient.Write) then re-reads through
// this Writer's own internal Reader to verify (*model.WriteVerificationError with
// before/after on mismatch) -- never a raw client Read call directly,
// mirroring Python's NsdpWriter holding its own private NsdpReader.
// Disruptive per-port writes to a protected port are refused unless
// force=true. VLAN create/delete ARE supported over NSDP (create = write an
// empty VLAN_MEMBERS record for a not-yet-listed id; delete = the
// VLAN_DESTROY action tag 0x2C00), matching the pin's nsdp_write.py, which
// replaced its own earlier unproven "NSDP has no VLAN create/destroy tag"
// refusal. Writes NSDP genuinely has no tag for (PoE, per-port admin) return
// an error wrapping model.ErrUnsupportedCapability -- never a silent no-op.
//
// NOTE on scope: Python's NsdpWriter also defines cycle_poe/clear_poe_fault
// (both unconditionally raising the same PoE-unsupported error as set_poe,
// with an accepted-but-unused timeouts parameter purely to typecheck against
// the facade's SnmpWriter|NsdpWriter union). This package deliberately does
// NOT port those two methods: this slice's progress ledger already recorded
// the decision that the PoeCycleTimeouts type's package "home" is deferred
// to Slice 06, and NSDP's writer has no cycle ops of its own to hang a
// timeouts parameter off. The facade wiring (Slice 05 Task 7) is expected to
// answer CyclePoE/ClearPoEFault for the NSDP backend with a constant
// model.ErrUnsupportedCapability adapter that never calls into this
// package, exactly as it would for any other backend method this package
// doesn't implement.

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/mithro/go-netgear-switch-library/internal/mgmtip"
	"github.com/mithro/go-netgear-switch-library/model"
)

// NoPoEWriteMsg is the reason [Writer.SetPoE] gives for refusing, on a model with
// PoE. See [PoERefusal].
const NoPoEWriteMsg = "NSDP has no PoE control tag: " + nsdpSweepEvidence + "; use the HTTP backend for PoE"

// NoPortAdminMsg is the reason [Writer.SetPortEnabled] gives for refusing. See
// [PortAdminRefusal].
const NoPortAdminMsg = "per-port admin-enable over NSDP is UNPROVEN on these Plus models: the " +
	"measured tag inventory (GS110EMX fw 1.0.2.8) has two candidate per-port config tags " +
	"(0x0800, 0x9400) whose semantics were never settled -- no write has been attempted " +
	"against either, and a wrong guess can drop the port's link"

// PortAdminRefusal returns [NoPortAdminMsg], and on the GS110EMX, the only one of
// these models whose web page for it this library knows, that HTTP does it.
func PortAdminRefusal(m *model.SwitchModel) string {
	if m.Key == "gs110emx" {
		return NoPortAdminMsg + "; use the HTTP backend"
	}
	return NoPortAdminMsg
}

// unsupportedWrite wraps model.ErrUnsupportedCapability with msg verbatim,
// mirroring Python's raise UnsupportedCapabilityError(msg).
func unsupportedWrite(msg string) error {
	return fmt.Errorf("%s: %w", msg, model.ErrUnsupportedCapability)
}

// Writer configures one switch over NSDP. Make it with [NewWriter].
//
// A supported method reads the state, writes, and reads the state again. If the
// change is not there it returns a [*model.WriteVerificationError] with both
// states. A refusal by the switch, such as a wrong password, gives an error
// wrapping [model.ErrNSDP]; see [CheckResult]. If no answer to the write comes, the change
// may have been made. If the switch accepted it and reading back failed, the error wraps
// [model.ErrNotReadBack] too.
//
// Operations NSDP does not have return an error wrapping
// [model.ErrUnsupportedCapability] and send nothing. A Writer does not lock the
// switch against other changes made at the same time.
type Writer struct {
	client         WriteClient
	model          *model.SwitchModel
	password       string
	protectedPorts map[int]bool
	reader         *Reader
}

// String does not show the password.
func (w Writer) String() string { return "nsdp.Writer for " + w.model.Key }

// GoString is String.
func (w Writer) GoString() string { return w.String() }

// WriterOption configures a [Writer] in [NewWriter].
type WriterOption func(*Writer)

// WithProtectedPorts marks ports, such as the uplink, that must not be changed
// by accident. SetPVID, SetVlanMembership and SetPortDescription refuse them
// with [model.ErrProtectedPort] unless force is true. Giving the option twice
// adds to the set.
func WithProtectedPorts(ports ...int) WriterOption {
	return func(w *Writer) {
		for _, p := range ports {
			w.protectedPorts[p] = true
		}
	}
}

// NewWriter returns a Writer for a switch of model m, using its admin password.
// It returns an error wrapping [model.ErrUnsupportedCapability] if that model
// has no NSDP. It does not contact the switch, so a wrong password shows up
// only in the first write.
func NewWriter(c WriteClient, m *model.SwitchModel, password string, opts ...WriterOption) (*Writer, error) {
	reader, err := NewReader(c, m)
	if err != nil {
		return nil, err
	}
	w := &Writer{
		client:         c,
		model:          m,
		password:       password,
		protectedPorts: make(map[int]bool),
		reader:         reader,
	}
	for _, opt := range opts {
		opt(w)
	}
	return w, nil
}

// guard is the single protected-port gate SetPVID/SetVlanMembership call:
// it refuses port when port is protected and force is false, mirroring
// Python's NsdpWriter._guard verbatim (including the exact message text).
func (w *Writer) guard(port int, force bool) error {
	if w.protectedPorts[port] && !force {
		return fmt.Errorf("port %d is protected; pass force=true to override: %w", port, model.ErrProtectedPort)
	}
	return nil
}

// checkPort refuses a port above the model's PortCount, before anything is
// sent.
func (w *Writer) checkPort(port int) error {
	if port < 1 || port > w.model.PortCount {
		return model.ArgumentError(errNSDP("port %d is outside 1-%d, the port range of model %q", port, w.model.PortCount, w.model.Key))
	}
	return nil
}

// vlan returns vlanID's current VLANInfo via the internal reader, or nil if
// absent from the device's VLAN table. Mirrors Python's NsdpWriter._vlan.
func (w *Writer) vlan(ctx context.Context, vlanID int) (*model.VLANInfo, error) {
	vlans, err := w.reader.GetVLANs(ctx)
	if err != nil {
		return nil, err
	}
	for i := range vlans {
		if vlans[i].VlanID == vlanID {
			return &vlans[i], nil
		}
	}
	return nil, nil
}

// pvidMap builds a port->vlan lookup from pairs, mirroring Python's
// `dict(self._reader.get_pvids())`.
func pvidMap(pairs []model.Pvid) map[int]int {
	m := make(map[int]int, len(pairs))
	for _, p := range pairs {
		m[p.Port] = p.Vlan
	}
	return m
}

// pvidLookup returns (m[port], true) rendered as an `any` for
// *model.WriteVerificationError's Before/After fields -- nil when port is
// absent, mirroring Python's `before.get(port)` (None on a missing key).
func pvidLookup(m map[int]int, port int) any {
	if v, ok := m[port]; ok {
		return v
	}
	return nil
}

// SetPVID sets the VLAN given to untagged frames arriving on a port. It does
// not change the port's membership of the VLAN. A protected port needs force.
// If the VLAN does not exist it returns an error wrapping [model.ErrNSDP] and
// writes nothing.
//
// The Python project confirmed this write on a GS110EMX (firmware 1.0.2.8),
// which refuses a VLAN that the port is not a member of.
func (w *Writer) SetPVID(ctx context.Context, port, vlan int, force bool) error {
	if err := w.checkPort(port); err != nil {
		return err
	}
	if err := model.CheckVLANID(vlan, model.ErrNSDP); err != nil {
		return err
	}
	if err := w.guard(port, force); err != nil {
		return err
	}
	targetVlan, err := w.vlan(ctx, vlan)
	if err != nil {
		return err
	}
	if targetVlan == nil {
		return errNSDP("VLAN %d does not exist", vlan)
	}
	beforePairs, err := w.reader.GetPVIDs(ctx)
	if err != nil {
		return err
	}
	before := pvidMap(beforePairs)

	tlv, err := PvidTLV(port, vlan)
	if err != nil {
		return err
	}
	if _, err := w.client.Write(ctx, []TLVEntry{tlv}, w.password); err != nil {
		return err
	}

	afterPairs, err := w.reader.GetPVIDs(ctx)
	if err != nil {
		return model.NotReadBack(fmt.Sprintf("the PVID of port %d", port), err)
	}
	after := pvidMap(afterPairs)

	if gotVlan, ok := after[port]; !ok || gotVlan != vlan {
		return &model.WriteVerificationError{
			Msg:    fmt.Sprintf("PVID for port %d did not read back as %d", port, vlan),
			Before: pvidLookup(before, port),
			After:  pvidLookup(after, port),
		}
	}
	return nil
}

// SetHostname sets the switch's host name, which must be ASCII. The last
// argument, force, is ignored.
//
// An empty or blank name gives an error that wraps none of the model.Err
// values, before anything is sent. A name that is not ASCII gives an error
// wrapping [model.ErrNSDP] and nothing is written.
//
// The Python project confirmed this write on a GS110EMX (firmware 1.0.2.8).
func (w *Writer) SetHostname(ctx context.Context, name string, _ bool) error {
	if strings.TrimSpace(name) == "" {
		return model.ArgumentError(errors.New("hostname must not be empty"))
	}
	before, err := w.reader.GetHostname(ctx)
	if err != nil {
		return err
	}
	tlv, err := HostnameTLV(name)
	if err != nil {
		return err
	}
	if _, err := w.client.Write(ctx, []TLVEntry{tlv}, w.password); err != nil {
		return err
	}
	after, err := w.reader.GetHostname(ctx)
	if err != nil {
		return model.NotReadBack("the host name", err)
	}
	if after != name {
		return &model.WriteVerificationError{
			Msg:    fmt.Sprintf("host name is %q after writing %q", after, name),
			Before: before,
			After:  after,
		}
	}
	return nil
}

// membersAfter computes the read-modify-write (members, tagged) port sets
// for one membership change, mirroring Python's module-level
// _members_after: current is nil when the VLAN doesn't exist yet (treated
// as empty member/tagged sets). Both returned slices are sorted ascending
// and non-nil, matching this package's canonical-port-set convention.
func membersAfter(current *model.VLANInfo, port int, mode model.VlanMode) (members, tagged []int) {
	memberSet := map[int]bool{}
	taggedSet := map[int]bool{}
	if current != nil {
		for _, p := range current.MemberPorts {
			memberSet[p] = true
		}
		for _, p := range current.TaggedPorts {
			taggedSet[p] = true
		}
	}
	if mode == model.VlanExcluded {
		delete(memberSet, port)
		delete(taggedSet, port)
	} else {
		memberSet[port] = true
		if mode == model.VlanTagged {
			taggedSet[port] = true
		} else {
			delete(taggedSet, port)
		}
	}
	return sortedKeys(memberSet), sortedKeys(taggedSet)
}

// sortedKeys returns set's keys in ascending order.
func sortedKeys(set map[int]bool) []int {
	out := make([]int, 0, len(set))
	for p := range set {
		out = append(out, p)
	}
	slices.Sort(out)
	return out
}

// membershipOK reports whether after reflects port having been set to mode,
// mirroring Python's module-level _membership_ok exactly (including its
// after==nil special case: a VLAN that vanished/never existed after the
// write is only "ok" for VlanExcluded, since excluding a port from a
// nonexistent VLAN is trivially satisfied).
func membershipOK(after *model.VLANInfo, port int, mode model.VlanMode) bool {
	if after == nil {
		return mode == model.VlanExcluded
	}
	inMembers := slices.Contains(after.MemberPorts, port)
	inTagged := slices.Contains(after.TaggedPorts, port)
	if mode == model.VlanExcluded {
		return !inMembers
	}
	return inMembers && (inTagged == (mode == model.VlanTagged))
}

// SetVlanMembership makes a port an untagged or tagged member of a VLAN, or
// removes it. The VLAN's other ports stay as they were read. The port's PVID is
// not written; see [Writer.SetPVID]. A protected port needs force. The check
// afterwards covers only this port.
//
// It does not refuse a VLAN that does not exist. It writes a record for it,
// which is also how [Writer.CreateVlan] creates one.
//
// The Python project confirmed this write on a GS110EMX (firmware 1.0.2.8), for a
// port changed between tagged and excluded in an existing VLAN.
func (w *Writer) SetVlanMembership(ctx context.Context, vlanID, port int, mode model.VlanMode, force bool) error {
	if err := mode.Check(); err != nil {
		return err
	}
	if err := model.CheckVLANID(vlanID, model.ErrNSDP); err != nil {
		return err
	}
	if err := w.checkPort(port); err != nil {
		return err
	}
	if err := w.guard(port, force); err != nil {
		return err
	}
	before, err := w.vlan(ctx, vlanID)
	if err != nil {
		return err
	}

	members, tagged := membersAfter(before, port, mode)
	tlv, err := VlanMembersTLV(vlanID, members, tagged, w.model.PortCount)
	if err != nil {
		return err
	}
	if _, err := w.client.Write(ctx, []TLVEntry{tlv}, w.password); err != nil {
		return err
	}

	after, err := w.vlan(ctx, vlanID)
	if err != nil {
		return model.NotReadBack(fmt.Sprintf("VLAN %d of port %d", vlanID, port), err)
	}
	if !membershipOK(after, port, mode) {
		return &model.WriteVerificationError{
			Msg:    fmt.Sprintf("VLAN %d membership for port %d did not read back as %s", vlanID, port, mode),
			Before: before,
			After:  after,
		}
	}
	return nil
}

// mgmtIPMatches reports whether cfg's address/netmask/gateway all equal the
// requested values, mirroring Python's
// `(after.address, after.netmask, after.gateway) != (address, netmask, gateway)`
// tuple comparison: a nil field never matches (Python's `None != "..."` is
// always True), so this deliberately does NOT treat a nil pointer as
// equivalent to the empty string.
func mgmtIPMatches(cfg model.MgmtIPConfig, address, netmask, gateway string) bool {
	return cfg.Address != nil && *cfg.Address == address &&
		cfg.Netmask != nil && *cfg.Netmask == netmask &&
		cfg.Gateway != nil && *cfg.Gateway == gateway
}

// SetMgmtIP sets the switch's own address, netmask and gateway. It cannot turn
// DHCP on or off. A wrong address can put the switch out of reach, so without
// force it always returns an error wrapping [model.ErrProtectedPort]. An
// address, netmask or gateway that cannot be one gives an error wrapping
// [model.ErrConfig], and nothing is sent.
//
// The check afterwards uses the same client. If the switch answers only on its
// new address, that read fails although the write worked. This write has not
// been confirmed on a real switch.
func (w *Writer) SetMgmtIP(ctx context.Context, address, netmask, gateway string, force bool) error {
	if !force {
		return fmt.Errorf("set_mgmt_ip can strand the switch; pass force=true to override: %w", model.ErrProtectedPort)
	}
	if err := mgmtip.Check(address, netmask, gateway); err != nil {
		return err
	}

	before, err := w.reader.GetMgmtIP(ctx)
	if err != nil {
		return err
	}

	addrTLV, err := IPv4TLV(TagIPAddress, address)
	if err != nil {
		return err
	}
	netmaskTLV, err := IPv4TLV(TagNetmask, netmask)
	if err != nil {
		return err
	}
	gatewayTLV, err := IPv4TLV(TagGateway, gateway)
	if err != nil {
		return err
	}
	if _, err := w.client.Write(ctx, []TLVEntry{addrTLV, netmaskTLV, gatewayTLV}, w.password); err != nil {
		return err
	}

	after, err := w.reader.GetMgmtIP(ctx)
	if err != nil {
		return model.NotReadBack("the management address", err)
	}
	if !mgmtIPMatches(after, address, netmask, gateway) {
		return &model.WriteVerificationError{
			Msg:    "management IP did not read back as written",
			Before: before,
			After:  after,
		}
	}
	return nil
}

// SetPoE always returns an error wrapping [model.ErrUnsupportedCapability]:
// NSDP cannot control PoE. Use HTTP.
func (w *Writer) SetPoE(_ context.Context, _ int, _ bool, _ bool) error {
	return unsupportedWrite(PoERefusal(w.model, NoPoEWriteMsg))
}

// SetPortEnabled always returns an error wrapping
// [model.ErrUnsupportedCapability]: no tag has been shown to turn a port on or
// off. See [PortAdminRefusal].
func (w *Writer) SetPortEnabled(_ context.Context, _ int, _ bool, _ bool) error {
	return unsupportedWrite(PortAdminRefusal(w.model))
}

// descriptionMap builds a port->description lookup from statuses, mirroring
// Python's `{p.port: p.description for p in self._reader.get_ports()}`.
func descriptionMap(statuses []model.PortStatus) map[int]*string {
	m := make(map[int]*string, len(statuses))
	for i := range statuses {
		m[statuses[i].Port] = statuses[i].Description
	}
	return m
}

// descriptionLookup returns m[port] rendered as an `any` for
// *model.WriteVerificationError's Before/After fields -- nil when port is
// absent, mirroring Python's `before.get(port)` (None on a missing key).
// m[port] is itself a *string (nil for "no description"), matching
// pvidLookup's sibling shape in this file.
func descriptionLookup(m map[int]*string, port int) any {
	if v, ok := m[port]; ok {
		return v
	}
	return nil
}

// SetPortDescription sets a port's description. An empty description clears it.
// A protected port needs force.
//
// Writing this tag has not been confirmed on a real switch.
func (w *Writer) SetPortDescription(ctx context.Context, port int, description string, force bool) error {
	if err := w.checkPort(port); err != nil {
		return err
	}
	if err := w.guard(port, force); err != nil {
		return err
	}
	beforeStatuses, err := w.reader.GetPorts(ctx)
	if err != nil {
		return err
	}
	before := descriptionMap(beforeStatuses)

	tlv, err := PortNameTLV(port, description)
	if err != nil {
		return err
	}
	if _, err := w.client.Write(ctx, []TLVEntry{tlv}, w.password); err != nil {
		return err
	}

	afterStatuses, err := w.reader.GetPorts(ctx)
	if err != nil {
		return model.NotReadBack(fmt.Sprintf("the description of port %d", port), err)
	}
	after := descriptionMap(afterStatuses)

	var want *string
	if description != "" {
		want = &description
	}
	got, ok := after[port]
	if !ok || !strPtrEqual(got, want) {
		return &model.WriteVerificationError{
			Msg:    fmt.Sprintf("description for port %d did not read back as %s", port, quoteOrNone(want)),
			Before: descriptionLookup(before, port),
			After:  descriptionLookup(after, port),
		}
	}
	return nil
}

// strPtrEqual reports whether a and b are both nil, or both non-nil with the
// same referenced value -- used by SetPortDescription's verify step, on the
// same footing GetPorts reports it (an empty description reads back as a
// nil Description, mirroring Python's `after.get(port) != (description or
// None)`).
func strPtrEqual(a, b *string) bool {
	if (a == nil) != (b == nil) {
		return false
	}
	return a == nil || *a == *b
}

// quoteOrNone renders s quoted, or "None" if s is nil -- mirrors Python's
// `{want!r}` repr for an Optional[str] in SetPortDescription's verification
// message.
func quoteOrNone(s *string) string {
	if s == nil {
		return "None"
	}
	return strconv.Quote(*s)
}

// SetPortSpeed always returns an error wrapping
// [model.ErrUnsupportedCapability]: NSDP reports only the speed a link
// negotiated.
func (w *Writer) SetPortSpeed(_ context.Context, _ int, _ model.PortSpeed, _ bool) error {
	return unsupportedWrite(fmt.Sprintf(
		"model %q: NSDP publishes the negotiated link speed only; no speed/duplex admin tag has been identified",
		w.model.Key,
	))
}

// SetFlowControl always returns an error wrapping
// [model.ErrUnsupportedCapability]: no tag that sets flow control is known.
// [Reader.GetDevice] reports whether it is on.
func (w *Writer) SetFlowControl(_ context.Context, _ int, _ bool, _ bool) error {
	return unsupportedWrite(fmt.Sprintf(
		"model %q: NSDP reports flow control but no write tag for it has been identified",
		w.model.Key,
	))
}

// SetService always returns an error wrapping [model.ErrUnsupportedCapability]: no
// tag for the management services is known.
func (w *Writer) SetService(_ context.Context, _ model.Service, _ bool, _ bool) (model.SetServiceResult, error) {
	return model.SetServiceResult{}, unsupportedWrite(fmt.Sprintf(
		"model %q: no NSDP tag for the management services has been identified", w.model.Key,
	))
}

// GenerateSSHHostKey always returns an error wrapping [model.ErrUnsupportedCapability].
func (w *Writer) GenerateSSHHostKey(_ context.Context, _ model.SSHKeyType, _ bool) (model.SSHHostKeyResult, error) {
	return model.SSHHostKeyResult{}, unsupportedWrite(fmt.Sprintf("model %q: %s", w.model.Key, NoSSHMsg))
}

// DeleteSSHHostKey always returns an error wrapping [model.ErrUnsupportedCapability].
func (w *Writer) DeleteSSHHostKey(_ context.Context, _ model.SSHKeyType, _ bool) (model.SSHHostKeyResult, error) {
	return model.SSHHostKeyResult{}, unsupportedWrite(fmt.Sprintf("model %q: %s", w.model.Key, NoSSHMsg))
}

// UploadSSHHostKeySCP always returns an error wrapping [model.ErrUnsupportedCapability].
func (w *Writer) UploadSSHHostKeySCP(_ context.Context, _ model.SCPHostKey, _ bool) (model.SSHHostKeyResult, error) {
	return model.SSHHostKeyResult{}, unsupportedWrite(fmt.Sprintf("model %q: %s", w.model.Key, NoSSHMsg))
}

// GenerateHTTPSCertificate always returns an error wrapping [model.ErrUnsupportedCapability].
func (w *Writer) GenerateHTTPSCertificate(_ context.Context, _ bool) (model.HTTPSCertificateResult, error) {
	return model.HTTPSCertificateResult{}, unsupportedWrite(fmt.Sprintf("model %q: %s", w.model.Key, NoCertificateMsg))
}

// DeleteHTTPSCertificate always returns an error wrapping [model.ErrUnsupportedCapability].
func (w *Writer) DeleteHTTPSCertificate(_ context.Context, _ bool) (model.HTTPSCertificateResult, error) {
	return model.HTTPSCertificateResult{}, unsupportedWrite(fmt.Sprintf("model %q: %s", w.model.Key, NoCertificateMsg))
}

// SetSyslogEnabled always returns an error wrapping
// [model.ErrUnsupportedCapability]: NSDP has no remote-logging settings.
func (w *Writer) SetSyslogEnabled(_ context.Context, _ bool, _ bool) error {
	return unsupportedWrite(fmt.Sprintf("model %q: this backend does not expose a remote-logging toggle", w.model.Key))
}

// AddSyslogCollector always returns an error wrapping
// [model.ErrUnsupportedCapability]: NSDP has no remote-logging settings.
func (w *Writer) AddSyslogCollector(_ context.Context, _ string, _, _ int, _ bool) error {
	return unsupportedWrite(fmt.Sprintf("model %q: this backend has no grounded syslog-collector row write", w.model.Key))
}

// RemoveSyslogCollector always returns an error wrapping
// [model.ErrUnsupportedCapability]: NSDP has no remote-logging settings.
func (w *Writer) RemoveSyslogCollector(_ context.Context, _ string, _ bool) error {
	return unsupportedWrite(fmt.Sprintf("model %q: this backend has no grounded syslog-collector row write", w.model.Key))
}

// vlanIDs projects a VLAN list to just its ids, mirroring the
// `[v.vlan_id for v in vlans]` comprehensions Python's create_vlan/
// delete_vlan put in their WriteVerificationError before/after payloads.
func vlanIDs(vlans []model.VLANInfo) []int {
	out := make([]int, len(vlans))
	for i := range vlans {
		out[i] = vlans[i].VlanID
	}
	return out
}

// CreateVlan creates an 802.1Q VLAN with no ports. NSDP has no VLAN names, so
// name is ignored. If the VLAN exists already, it returns nil and writes
// nothing. There is no force argument, because this disrupts nothing.
//
// Creating a VLAN this way has not been confirmed on a real switch.
func (w *Writer) CreateVlan(ctx context.Context, vlanID int, name string) error {
	if err := model.CheckVLANID(vlanID, model.ErrNSDP); err != nil {
		return err
	}
	_ = name // see doc comment: no name tag exists; silently unstorable.
	existing, err := w.reader.GetVLANs(ctx)
	if err != nil {
		return err
	}
	if slices.ContainsFunc(existing, func(v model.VLANInfo) bool { return v.VlanID == vlanID }) {
		return nil // already present: creating it again is a no-op, not an error
	}
	tlv, err := VlanMembersTLV(vlanID, nil, nil, w.model.PortCount)
	if err != nil {
		return err
	}
	if _, err := w.client.Write(ctx, []TLVEntry{tlv}, w.password); err != nil {
		return err
	}
	after, err := w.reader.GetVLANs(ctx)
	if err != nil {
		return model.NotReadBack(fmt.Sprintf("VLAN %d", vlanID), err)
	}
	if !slices.ContainsFunc(after, func(v model.VLANInfo) bool { return v.VlanID == vlanID }) {
		return &model.WriteVerificationError{
			Msg:    fmt.Sprintf("VLAN %d was not created over NSDP", vlanID),
			Before: nil,
			After:  vlanIDs(after),
		}
	}
	return nil
}

// DeleteVlan deletes a VLAN and so removes every port from it. Without force it
// always returns an error wrapping [model.ErrProtectedPort], whether or not a
// port is protected. It does not check first that the VLAN exists.
//
// It was tried on a real GS110EMX only; see [VLANDestroyTLV].
func (w *Writer) DeleteVlan(ctx context.Context, vlanID int, force bool) error {
	if err := model.CheckVLANID(vlanID, model.ErrNSDP); err != nil {
		return err
	}
	if !force {
		return fmt.Errorf(
			"deleting VLAN %d removes every member port from it; pass force=true to override: %w",
			vlanID, model.ErrProtectedPort)
	}
	before, err := w.reader.GetVLANs(ctx)
	if err != nil {
		return err
	}
	tlv, err := VLANDestroyTLV(vlanID)
	if err != nil {
		return err
	}
	if _, err := w.client.Write(ctx, []TLVEntry{tlv}, w.password); err != nil {
		return err
	}
	after, err := w.reader.GetVLANs(ctx)
	if err != nil {
		return model.NotReadBack(fmt.Sprintf("VLAN %d", vlanID), err)
	}
	if slices.ContainsFunc(after, func(v model.VLANInfo) bool { return v.VlanID == vlanID }) {
		return &model.WriteVerificationError{
			Msg:    fmt.Sprintf("VLAN %d was not deleted over NSDP", vlanID),
			Before: vlanIDs(before),
			After:  vlanIDs(after),
		}
	}
	return nil
}
