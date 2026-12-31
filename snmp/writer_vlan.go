package snmp

// writer_vlan.go: VLAN lifecycle (SetVlanMembership/CreateVlan/DeleteVlan)
// and the switch's own management-IP write, ported field-for-field from
// src/netgear_switch/snmp_write.py's SnmpWriter (the normative source; see
// D-WR §2.10-§2.13). Any discrepancy between this file and the Python
// source is a bug in this file.

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"sort"
	"strconv"
	"strings"

	"github.com/mithro/go-netgear-switch-library/internal/mgmtip"
	"github.com/mithro/go-netgear-switch-library/model"
)

// vlanEncodeWidth is the width_bytes Python's encode_port_bitmap defaults
// to when re-encoding a `before` VLANInfo's already-decoded port lists back
// to wire bitmaps -- used ONLY as SetVlanMembership's fallback when a fresh
// rawBitmap walk reports nothing for a column (no device octets to
// preserve the width of). The model-derived VlanBitmapWidth is threaded in
// separately, one level down, via MembershipBitmaps' width parameter (see
// SetVlanMembership below), exactly mirroring Python's two-stage
// encode_port_bitmap(...) then membership_bitmaps(..., width_bytes=...).
const vlanEncodeWidth = 8

// vlan returns vlanID's current VLANInfo via the internal reader, or nil if
// absent from the walk. Mirrors Python's SnmpWriter._vlan.
func (w *Writer) vlan(ctx context.Context, vlanID int) (*model.VLANInfo, error) {
	vlans, err := w.reader.GetVLANs(ctx)
	if err != nil {
		return nil, err
	}
	for _, v := range vlans {
		if v.VlanID == vlanID {
			return &v, nil
		}
	}
	return nil, nil
}

// rawBitmap returns vlanID's RAW device octets for the baseOID column
// (Dot1qVlanStaticEgress or Dot1qVlanStaticUntagged) -- the exact bytes the
// device reported, width intact -- or nil if the walk did not report this
// VLAN at all. Ported from Python's SnmpWriter._raw_bitmap (D-REC Topic B,
// reconciliation issue #3): VLANInfo carries DECODED port sets, so
// re-encoding a bitmap from it would size the buffer to the highest port in
// use rather than to the width the device actually uses. Netgear switches
// report a PortList covering LAG and CPU pseudo-ports too -- measured live,
// 79 bytes on a GSM7252PS and 131 bytes on an M4300-24X, both far wider than
// max(8, ceil(port_count/8)) -- so only a fresh walk of the raw column (not
// the already-decoded `before` snapshot) can recover that width. Accepts
// both a []byte and a string-typed OCTET STRING value (see the type switch
// below) -- a deliberate hardening beyond the pinned Python source, which
// (like this function until now) only handled the []byte case.
func (w *Writer) rawBitmap(ctx context.Context, baseOID string, vlanID int) ([]byte, error) {
	rows, err := w.client.Walk(ctx, baseOID)
	if err != nil {
		return nil, err
	}
	suffix := fmt.Sprintf(".%d", vlanID)
	for _, row := range rows {
		if strings.HasSuffix(row.OID, suffix) {
			switch v := row.Value.(type) {
			case []byte:
				return v, nil
			case string:
				// Deliberate hardening beyond the pinned Python source:
				// Python's SnmpWriter._raw_bitmap only handles the bytes
				// case too (the same []byte-only asymmetry versus the
				// reader exists there), but vlanBitmapMap (parse.go) --
				// this same column, read for GetVLANs -- already accepts
				// a string-typed OCTET STRING off the wire (some
				// SNMP libraries/devices surface it that way) and
				// converts it directly to []byte. Mirror that here so a
				// string-typed raw column still preserves the device's
				// real wire width instead of silently falling through to
				// the caller's narrower vlanEncodeWidth re-encode.
				return []byte(v), nil
			}
		}
	}
	return nil, nil
}

// physical returns the switch's physical (ethernetCsmacd) ports via a
// fresh IfType walk, or nil when the agent does not surface ifType at all
// -- mirrors physicalPorts' "no ifType walk -> keep everything" contract
// (see ParseVlans/ParsePortStatus, which use the same helper on the read
// side).
//
// SetVlanMembership's verification decodes the bitmap it just SENT and
// compares it with what GetVLANs reads back -- and GetVLANs now drops LAG
// bridge-ports from VLAN membership (ParseVlans, parity with Python commit
// 3f25b0b). Without the same filter here the two sides would disagree by
// exactly those bits, and every membership write on a switch with a LAG in
// the VLAN would raise a bogus WriteVerificationError. MEASURED: the
// GSM7252PS seed (virtual.SeedGSM7252PS) has a real "lag 1" LAG at ifIndex
// 418/419, a member of several VLANs -- this is the normal case there, not
// an edge case.
func (w *Writer) physical(ctx context.Context) (map[int]bool, error) {
	ifTypes, err := w.client.Walk(ctx, IfType)
	if err != nil {
		return nil, err
	}
	return physicalPorts(ifTypes)
}

// SetVlanMembership makes a port an untagged or tagged member of a VLAN, or
// removes it. A protected port always needs force. If the VLAN does not exist
// it returns an error wrapping [model.ErrSNMP] and writes nothing. The port's
// PVID is not written; see [Writer.SetPVID].
//
// On m4300-24x and m4300-16x the port's switchport mode and VLANs are written
// instead of the VLAN's port lists. This can also change the port's untagged
// VLAN, and some changes are refused with [model.ErrUnsupportedCapability]; see
// [PlanSwitchportMembership]. The check afterwards covers every VLAN of the
// port. These are up to three requests, so a failure can leave the change half
// made.
//
// On other models the VLAN's two port bitmaps are read, changed for this port
// only, and written back at the length the switch reported. The check
// afterwards covers every physical port of that VLAN. On gsm7228ps the bitmaps
// go in two requests; elsewhere one request sets both or neither.
func (w *Writer) SetVlanMembership(ctx context.Context, vlanID, port int, mode model.VlanMode, force bool) error {
	if err := mode.Check(); err != nil {
		return err
	}
	if err := model.CheckVLANID(vlanID, model.ErrSNMP); err != nil {
		return err
	}
	if err := w.checkPort(port); err != nil {
		return err
	}
	if err := w.guard(port, force); err != nil {
		return err
	}
	// Fetch every VLAN once (mirrors Python's `vlans = self._reader.get_vlans()`
	// at the top of set_vlan_membership): the switchport dialect below needs
	// the FULL list (existing_vlans, and every VLAN's current membership of
	// `port`), not just the target VLAN.
	vlans, err := w.reader.GetVLANs(ctx)
	if err != nil {
		return err
	}
	var before *model.VLANInfo
	for i := range vlans {
		if vlans[i].VlanID == vlanID {
			before = &vlans[i]
			break
		}
	}
	if before == nil {
		// Precondition failure: no SET has been attempted, so this is NOT a
		// verification divergence.
		return errSNMP("VLAN %d does not exist", vlanID)
	}
	if w.model.SnmpVlanWrite == model.SNMPVlanWriteFastpathSwitchport {
		// FASTPATH 12.x (both M4300 SKUs): the Q-BRIDGE PortLists below are
		// read-only mirrors on this dialect -- membership must go through
		// the vendor switchport table instead. See writer_switchport.go's
		// PlanSwitchportMembership for the full derivation and live
		// evidence, mirroring Python SnmpWriter.set_vlan_membership's own
		// dispatch (snmp_write.py:673-675).
		return w.setVlanSwitchport(ctx, vlanID, port, mode, before, vlans)
	}
	rawEgress, err := w.rawBitmap(ctx, Dot1qVlanStaticEgress, vlanID)
	if err != nil {
		return err
	}
	rawUntagged, err := w.rawBitmap(ctx, Dot1qVlanStaticUntagged, vlanID)
	if err != nil {
		return err
	}
	egressBitmap := rawEgress
	if egressBitmap == nil {
		egressBitmap = EncodePortBitmap(before.MemberPorts, vlanEncodeWidth)
	}
	untaggedBitmap := rawUntagged
	if untaggedBitmap == nil {
		untaggedBitmap = EncodePortBitmap(before.UntaggedPorts, vlanEncodeWidth)
	}
	width := VlanBitmapWidth(w.model.PortCount)
	newEgress, newUntagged := MembershipBitmaps(egressBitmap, untaggedBitmap, port, mode, width)
	egressVb, err := NewSetVarbind(fmt.Sprintf("%s.%d", Dot1qVlanStaticEgress, vlanID), newEgress, "x")
	if err != nil {
		return err
	}
	untaggedVb, err := NewSetVarbind(fmt.Sprintf("%s.%d", Dot1qVlanStaticUntagged, vlanID), newUntagged, "x")
	if err != nil {
		return err
	}
	if w.model.SnmpVlanSplitMembershipWrites {
		// Egress FIRST, then untagged, in SEPARATE PDUs: this firmware
		// (verified live on the S3300-52X-PoE+, 10.1.5.11) auto-untags a
		// port when its egress bit is set, and that side effect overrides
		// an untagged varbind in the SAME PDU -- see
		// model.SwitchModel.SnmpVlanSplitMembershipWrites's own doc comment
		// for the live before/after evidence. Mirrors Python
		// SnmpWriter.set_vlan_membership (snmp_write.py:702-708).
		if err := w.client.Set(ctx, egressVb); err != nil {
			return err
		}
		if err := w.client.Set(ctx, untaggedVb); err != nil {
			return afterSteps(fmt.Sprintf("VLAN %d of port %d", vlanID, port), []string{"the list of its members"}, err)
		}
	} else {
		// One atomic PDU everywhere else -- the device applies both or
		// neither.
		if err := w.client.SetMany(ctx, []SetVarbind{egressVb, untaggedVb}); err != nil {
			return err
		}
	}
	after, err := w.vlan(ctx, vlanID)
	if err != nil {
		return model.NotReadBack(fmt.Sprintf("VLAN %d of port %d", vlanID, port), err)
	}
	// Compare on the same footing GetVLANs reports -- physical ports only
	// (see the physical method's doc comment).
	keep, err := w.physical(ctx)
	if err != nil {
		return model.NotReadBack(fmt.Sprintf("VLAN %d of port %d", vlanID, port), err)
	}
	wantEgress := filterPhysical(DecodePortBitmap(newEgress), keep)
	wantUntagged := filterPhysical(DecodePortBitmap(newUntagged), keep)
	if after == nil {
		return &model.WriteVerificationError{
			Msg:    fmt.Sprintf("VLAN %d disappeared while setting membership for port %d", vlanID, port),
			Before: before,
			After:  after,
		}
	}
	if !slices.Equal(after.MemberPorts, wantEgress) {
		return &model.WriteVerificationError{
			Msg: fmt.Sprintf(
				"VLAN %d egress (member_ports) for port %d did not verify: wanted %v, got %v",
				vlanID, port, wantEgress, after.MemberPorts,
			),
			Before: before,
			After:  after,
		}
	}
	if !slices.Equal(after.UntaggedPorts, wantUntagged) {
		return &model.WriteVerificationError{
			Msg: fmt.Sprintf(
				"VLAN %d untagged_ports for port %d did not verify: wanted %v, got %v",
				vlanID, port, wantUntagged, after.UntaggedPorts,
			),
			Before: before,
			After:  after,
		}
	}
	return nil
}

// afterSteps is the error err of one request of a change to what, before which the switch
// accepted those for done.
func afterSteps(what string, done []string, err error) error {
	if len(done) == 0 {
		return err
	}
	return fmt.Errorf("%s: the switch accepted %s, but the change stopped after that, so it may be made in part: %w", what, strings.Join(done, " and "), err)
}

// lookForVlan follows the request to create or delete a VLAN that failed with sent. Unless
// the switch refused it, it may have been carried out, so the VLANs are read once. It
// returns nil if done says that the change is there, and else sent and what was read. before is
// what was read before the request, or nil. Only the VLAN and its name are looked at, not its
// members.
func (w *Writer) lookForVlan(ctx context.Context, vlanID int, before *model.VLANInfo, sent error, done func(now *model.VLANInfo) bool) error {
	if errors.Is(sent, errRefused) {
		return sent
	}
	now, err := w.vlan(ctx, vlanID)
	switch {
	case err != nil:
		return fmt.Errorf("%w; whether VLAN %d is there now could not be read either: %w", sent, vlanID, err)
	case done(now):
		return nil
	case now == nil:
		return fmt.Errorf("%w; when read after that, VLAN %d was not there", sent, vlanID)
	}
	asBefore := ""
	if before != nil && derefOrEmpty(before.Name) == derefOrEmpty(now.Name) {
		asBefore = " as before,"
	}
	return fmt.Errorf("%w; when read after that, VLAN %d was there,%s with the name %q", sent, vlanID, asBefore, derefOrEmpty(now.Name))
}

// NoVLANCreateMsg is the reason [Writer.CreateVlan] gives for refusing on a
// model whose agent cannot create a VLAN.
const NoVLANCreateMsg = "this model's SNMP agent cannot create a VLAN: every RowStatus mechanism " +
	"(createAndGo, createAndGo+name in one PDU, createAndWait->name->active, the name column alone, " +
	"and createAndGo carrying an egress PortList) is answered inconsistentValue -- measured on the " +
	"device. Membership, PVID and delete DO work over SNMP; create a VLAN over the HTTP backend"

// requireSNMPVLANCreation refuses a VLAN create BEFORE sending anything on
// a model whose SNMP agent cannot do it, mirroring Python
// snmp_write._require_snmp_vlan_creation. MEASURED on the GS728TPP
// (10.2.5.10, firmware 6.0.1.30, 2026-08-03): every documented RowStatus
// creation mechanism answers inconsistentValue -- see
// model.SwitchModel.SNMPCanCreateVLAN's own doc comment for the full
// per-mechanism list.
func requireSNMPVLANCreation(m *model.SwitchModel) error {
	if !m.SNMPCanCreateVLAN {
		return fmt.Errorf("model %q: %s: %w", m.Key, NoVLANCreateMsg, model.ErrUnsupportedCapability)
	}
	return nil
}

// CreateVlan creates a VLAN with a name and no ports. There is no force
// argument, because this disrupts nothing. The check afterwards covers the name
// as well.
//
// On gs728tpp it returns an error wrapping [model.ErrUnsupportedCapability] and
// writes nothing; create the VLAN over HTTP there. It does not check whether
// the VLAN already exists: the create request is sent anyway. If no answer comes, the
// VLANs are read once: it is no error if the VLAN has the name now and did not before, and
// else the error says what was read. Its members are not compared. [Writer.DeleteVlan] reads
// them once too.
func (w *Writer) CreateVlan(ctx context.Context, vlanID int, name string) error {
	if err := requireSNMPVLANCreation(w.model); err != nil {
		return err
	}
	if err := model.CheckVLANID(vlanID, model.ErrSNMP); err != nil {
		return err
	}
	before, err := w.vlan(ctx, vlanID)
	if err != nil {
		return err
	}
	rowStatusVb, err := NewSetVarbind(fmt.Sprintf("%s.%d", Dot1qVlanStaticRowStatus, vlanID), RowStatusCreateAndGo, "i")
	if err != nil {
		return err
	}
	nameVb, err := NewSetVarbind(fmt.Sprintf("%s.%d", Dot1qVlanStaticName, vlanID), name, "s")
	if err != nil {
		return err
	}
	if err := w.client.SetMany(ctx, []SetVarbind{rowStatusVb, nameVb}); err != nil {
		return w.lookForVlan(ctx, vlanID, before, err, func(now *model.VLANInfo) bool {
			return (before == nil || derefOrEmpty(before.Name) != name) && now != nil && derefOrEmpty(now.Name) == name
		})
	}
	after, err := w.vlan(ctx, vlanID)
	if err != nil {
		return model.NotReadBack(fmt.Sprintf("VLAN %d", vlanID), err)
	}
	if after == nil || derefOrEmpty(after.Name) != name {
		return &model.WriteVerificationError{
			Msg:    fmt.Sprintf("VLAN %d was not created with name %q", vlanID, name),
			Before: before,
			After:  after,
		}
	}
	return nil
}

// DeleteVlan deletes a VLAN and so removes every port from it. It needs force
// if any member is a protected port. A protected port that has the VLAN only as
// its PVID is not noticed here, but by the root package's Switch.DeleteVlan. If
// the VLAN does not exist it returns an error wrapping [model.ErrSNMP] and writes
// nothing.
func (w *Writer) DeleteVlan(ctx context.Context, vlanID int, force bool) error {
	if err := model.CheckVLANID(vlanID, model.ErrSNMP); err != nil {
		return err
	}
	before, err := w.vlan(ctx, vlanID)
	if err != nil {
		return err
	}
	if before == nil {
		return errSNMP("VLAN %d does not exist", vlanID)
	}
	if !force {
		var clash []int
		for _, p := range before.MemberPorts {
			if w.protectedPorts[p] {
				clash = append(clash, p)
			}
		}
		if len(clash) > 0 {
			sort.Ints(clash)
			return fmt.Errorf(
				"VLAN %d includes protected port(s) %s; pass force=true to delete it anyway: %w",
				vlanID, formatIntList(clash), model.ErrProtectedPort,
			)
		}
	}
	vb, err := NewSetVarbind(fmt.Sprintf("%s.%d", Dot1qVlanStaticRowStatus, vlanID), RowStatusDestroy, "i")
	if err != nil {
		return err
	}
	if err := w.client.Set(ctx, vb); err != nil {
		return w.lookForVlan(ctx, vlanID, before, err, func(now *model.VLANInfo) bool { return now == nil })
	}
	after, err := w.vlan(ctx, vlanID)
	if err != nil {
		return model.NotReadBack(fmt.Sprintf("VLAN %d", vlanID), err)
	}
	if after != nil {
		return &model.WriteVerificationError{
			Msg:    fmt.Sprintf("VLAN %d still exists after destroy", vlanID),
			Before: before,
			After:  after,
		}
	}
	return nil
}

// MgmtIPWriteRefusal says why [Writer.SetMgmtIP] is not possible on m, or
// returns "" if it is, which is so only for the M4300-24X. unverified is true
// if the reason is only that no capture of the model shows what its agent
// reports. Package capabilities reports the same text.
func MgmtIPWriteRefusal(m *model.SwitchModel) (reason string, unverified bool) {
	switch {
	case !HasVendorOids(m):
		return fmt.Sprintf("model %q registers no Netgear vendor OID subtree, and the "+
			"management-IP write columns are vendor-only", m.Key), false
	case m.SNMPReportsMgmtIP:
		return "", false
	case !m.Verified:
		return fmt.Sprintf("model %q: no capture shows that this model's SNMP agent reports its "+
			"management address, netmask and gateway, so the write could not be verified "+
			"(UNVERIFIED-pending-capture)", m.Key), true
	default:
		return fmt.Sprintf("model %q: this model's SNMP agent does not report all of its management "+
			"address, netmask and gateway, so the write could not be verified", m.Key), false
	}
}

// SetMgmtIP sets the switch's own address, netmask and gateway. It does not ask to
// turn DHCP on or off; what a switch does with DHCP then is not known. It works only on the M4300-24X. Other models do not report
// all three values over SNMP, or are not known to, so the write could not be
// checked.
//
// The OIDs it writes are placeholders that have not been confirmed on a real
// switch, and a wrong address can put the switch out of reach. Without force it
// always returns an error wrapping [model.ErrProtectedPort]. With force, a
// model that is not supported gives one wrapping
// [model.ErrUnsupportedCapability], and an address, netmask or gateway that cannot be one
// gives one wrapping [model.ErrConfig]; nothing is sent.
//
// The check afterwards uses the same client. If the switch answers only on its
// new address, that read fails although the write worked.
func (w *Writer) SetMgmtIP(ctx context.Context, address, netmask, gateway string, force bool) error {
	if !force {
		return fmt.Errorf(
			"set_mgmt_ip can strand the switch and uses UNVERIFIED OIDs; pass force=true to proceed: %w",
			model.ErrProtectedPort,
		)
	}
	if reason, _ := MgmtIPWriteRefusal(w.model); reason != "" {
		return fmt.Errorf("%s: %w", reason, model.ErrUnsupportedCapability)
	}
	if err := mgmtip.Check(address, netmask, gateway); err != nil {
		return err
	}
	vo, err := GetVendorOids(w.model)
	if err != nil {
		return err
	}
	before, err := w.reader.GetMgmtIP(ctx)
	if err != nil {
		return err
	}
	addrVb, err := NewSetVarbind(vo.MgmtWriteAddrUnverified, address, "a")
	if err != nil {
		return err
	}
	netmaskVb, err := NewSetVarbind(vo.MgmtWriteNetmaskUnverified, netmask, "a")
	if err != nil {
		return err
	}
	gatewayVb, err := NewSetVarbind(vo.MgmtWriteGatewayUnverified, gateway, "a")
	if err != nil {
		return err
	}
	if err := w.client.SetMany(ctx, []SetVarbind{addrVb, netmaskVb, gatewayVb}); err != nil {
		return err
	}
	after, err := w.reader.GetMgmtIP(ctx)
	if err != nil {
		return model.NotReadBack("the management address", err)
	}
	fields := [3]struct {
		name string
		want string
		got  *string
	}{
		{"address", address, after.Address},
		{"netmask", netmask, after.Netmask},
		{"gateway", gateway, after.Gateway},
	}
	for _, f := range fields {
		if f.got == nil || *f.got != f.want {
			return &model.WriteVerificationError{
				Msg: fmt.Sprintf(
					"management %s did not read back as %q (got %q)",
					f.name, f.want, derefOrEmpty(f.got),
				),
				Before: before,
				After:  after,
			}
		}
	}
	return nil
}

// derefOrEmpty returns *s, or "" if s is nil -- mirrors Python's `x or ""`
// idiom used to compare an optional VLAN/mgmt-IP string field against a
// plain string.
func derefOrEmpty(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}

// formatIntList renders ports as a Python-`sorted(...)`-style bracketed,
// comma-separated list (e.g. "[1, 2, 10]") for the protected-port-clash
// message -- this exact rendering must stay byte-identical between
// DeleteVlan's guard here and the facade-level duplicate (D-WR §3.3).
func formatIntList(ports []int) string {
	parts := make([]string, len(ports))
	for i, p := range ports {
		parts[i] = strconv.Itoa(p)
	}
	return "[" + strings.Join(parts, ", ") + "]"
}
