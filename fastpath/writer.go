// writer.go: CliWriter -- shared write-op helpers, the VLAN lifecycle
// (CreateVLAN/DeleteVLAN/SetVLANMembership) and SetPVID (Task 9, dossier
// §4.1-§4.5), plus PoE (SetPoE/CyclePoE/ClearPoEFault), SetPortEnabled,
// SetMgmtIP and Reboot (Task 10, dossier §4.6-§4.9). Ported field-for-field
// from the pinned python-netgear-switch-library @ b26eb1f,
// src/netgear_switch/cli_write.py (666 lines), dossier (protocol dossier
// docs/superpowers/plans/2026-08-01-slice-07-dossier-cli-protocol.md). Any
// discrepancy between this file and the pin is a bug in this file, not a
// deliberate deviation, unless called out in a comment.
//
// The SCP certificate deploy (dossier §4.10, cli_write.py's module-level
// deploy_certificate_scp) lives in cert_scp.go instead, since it is NOT a
// Writer method at all in the pin -- a standalone function over a raw
// Session -- see that file's doc comment.
//
// The `run`/`inMode` config-mode accept/reject convention this file relies
// on is already ported in session.go (Task 5, mirroring Python
// CliWriter._run/_in_mode) -- see that file's doc comment for the
// counted-unwind hazard (protocol dossier risk #5) `inMode` guards against.
// This file does not duplicate that logic, only drives it.

package fastpath

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/mithro/go-netgear-switch-library/internal/adminmode"
	"github.com/mithro/go-netgear-switch-library/internal/cli"
	"github.com/mithro/go-netgear-switch-library/internal/mgmtip"
	"github.com/mithro/go-netgear-switch-library/model"
	"github.com/mithro/go-netgear-switch-library/snmp"
)

// Writer changes a switch's settings with configuration commands on one
// [Session], and confirms each change by reading it back on the same session. A
// Writer does not own its session, and is not safe for concurrent use.
//
// Unless a method says otherwise, a command the switch refuses gives an error
// wrapping [ErrCliCommandRejected], and a value that does not read back as
// requested gives a [*model.WriteVerificationError]. In the second case the
// command was accepted and may have had some effect. Nothing is saved to the
// startup configuration, except by [Writer.SaveConfig].
type Writer struct {
	session        Session
	spec           *CliModelSpec
	model          *model.SwitchModel
	protectedPorts map[int]bool
	serviceUse     func(model.Service) string // from WithServiceUse, or nil

	pinnedCertificate string                     // from WithPinnedCertificate, or ""
	hostKeyCheck      func(sha256 string) string // from WithHostKeyCheck, or nil
	reader            *Reader

	// clock/sleep are the injectable time seam SetPoE/CyclePoE/
	// ClearPoEFault's verify-after-write poll loops use (Task 10, dossier
	// §4.6) -- default to time.Now/defaultSleep, mirroring
	// snmp.Writer.clock/sleep (snmp/writer.go, snmp/writer_cycle.go)
	// exactly, including the WithClock option below. Every other Writer
	// method (VLAN/PVID, Task 9; SetPortEnabled/SetMgmtIP/Reboot, Task 10)
	// ignores these -- their verification is a single immediate read, never
	// a poll.
	clock func() time.Time
	sleep func(ctx context.Context, d time.Duration) error

	usesCommunity func(name model.SNMPCommunityName) *bool // see WithSNMPCommunityUse
}

// PoeCycleTimeouts holds the deadlines of the PoE operations. It is the same
// type as [snmp.PoeCycleTimeouts].
type PoeCycleTimeouts = snmp.PoeCycleTimeouts

// DefaultPoeCycleTimeouts returns 30 seconds for off, 60 seconds for on and a 2
// second poll interval. [Writer.SetPoE] always uses these.
func DefaultPoeCycleTimeouts() PoeCycleTimeouts {
	return snmp.DefaultPoeCycleTimeouts()
}

// defaultSleep is the production Sleep implementation: waits for d (a
// no-op if d <= 0) unless ctx is cancelled first, in which case it returns
// ctx.Err() -- identical to snmp package's defaultSleep (snmp/
// writer_cycle.go), duplicated here rather than exported from snmp since
// it is a private implementation detail of the polling seam, not part of
// that package's public API.
func defaultSleep(ctx context.Context, d time.Duration) error {
	if d <= 0 {
		select {
		case <-ctx.Done():
			return ctx.Err()
		default:
			return nil
		}
	}
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-timer.C:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// WithClock replaces the clock and the sleep function used while polling PoE
// state, so tests need not wait. A nil argument keeps the default. sleep should
// return early with an error when its context is cancelled.
func WithClock(now func() time.Time, sleep func(ctx context.Context, d time.Duration) error) WriterOption {
	return func(w *Writer) {
		if now != nil {
			w.clock = now
		}
		if sleep != nil {
			w.sleep = sleep
		}
	}
}

// WriterOption configures a [Writer]; see [WithProtectedPorts],
// [WithServiceUse], [WithPinnedCertificate], [WithHostKeyCheck] and [WithClock].
type WriterOption func(*Writer)

// WithProtectedPorts names ports that disruptive writes must not touch unless
// force is true. Repeated use adds ports.
func WithProtectedPorts(ports ...int) WriterOption {
	return func(w *Writer) {
		for _, p := range ports {
			w.protectedPorts[p] = true
		}
	}
}

// WithServiceUse makes use say why the caller needs HTTP or HTTPS, or return "" if it does
// not. [Writer.SetService] then does not turn that one off without force. For SSH and
// telnet the Writer knows it itself.
func WithServiceUse(use func(model.Service) string) WriterOption {
	return func(w *Writer) { w.serviceUse = use }
}

// WithPinnedCertificate says in why, a clause for people, that the caller accepts only
// certain certificates of the switch. [Writer.GenerateHTTPSCertificate] then needs force.
func WithPinnedCertificate(why string) WriterOption {
	return func(w *Writer) { w.pinnedCertificate = why }
}

// WithHostKeyCheck makes check say, in a clause for people, why the caller would not accept
// an SSH host key with that SHA-256 fingerprint, or return "" if it would.
// [Writer.UploadSSHHostKeySCP] then needs force for such a key.
func WithHostKeyCheck(check func(sha256 string) string) WriterOption {
	return func(w *Writer) { w.hostKeyCheck = check }
}

// NewWriter returns a Writer for a switch of model m. It sends nothing. A model
// without a command line gives an error wrapping
// [model.ErrUnsupportedCapability]. [CliModelSpec].WritesVerified is not
// checked.
func NewWriter(session Session, m *model.SwitchModel, opts ...WriterOption) (*Writer, error) {
	spec, err := CLISpec(m)
	if err != nil {
		return nil, err
	}
	reader, err := NewReader(session, m)
	if err != nil {
		return nil, err
	}
	w := &Writer{
		session:        session,
		spec:           spec,
		model:          m,
		protectedPorts: make(map[int]bool),
		reader:         reader,
		clock:          time.Now,
		sleep:          defaultSleep,
	}
	for _, opt := range opts {
		opt(w)
	}
	return w, nil
}

// errCliCommand wraps ErrCliCommandRejected with a formatted message,
// mirroring Python's CliCommandError, which cli_write.py raises from TWO
// distinct call sites with the identical exception type: (1) session.go's
// `run` helper, for an actual device-side rejection (non-empty output);
// (2) library-side PRECONDITION failures below (e.g. "VLAN %d does not
// exist") where no command has been sent at all yet. Both are the same
// sentinel here too, exactly as the Python source uses one exception class
// for both.
func errCliCommand(format string, a ...any) error {
	return fmt.Errorf("%w: %s", ErrCliCommandRejected, fmt.Sprintf(format, a...))
}

// errCliArgument is the same for an argument that is refused before anything is sent. It
// matches [model.ErrConfig] too.
func errCliArgument(format string, a ...any) error {
	return model.ArgumentError(errCliCommand(format, a...))
}

// errAnswer is the error of a command that was answered with text, which is not what
// it prints: a refusal, or else [ErrCliWrongAnswer].
func errAnswer(text, format string, a ...any) error {
	err := ErrCliWrongAnswer
	if rejectionRE.MatchString(text) {
		err = ErrCliCommandRejected
	}
	return fmt.Errorf("%w: %s", err, fmt.Sprintf(format, a...))
}

// errNotReadBack is the error of a write that was sent, when reading the setting
// back failed with err. Without it an [ErrCliCommandRejected] from that read would
// look like a write that was refused, and an [ErrNotSent] like one that was not made.
// After an [ErrCliWrongAnswer] the silence that the change got may not have been its answer.
func errNotReadBack(what string, err error) error {
	if errors.Is(err, ErrCliWrongAnswer) {
		return cli.Without(fmt.Errorf("%s: the change was sent, but it could not be read back. The session may be one answer behind, so it is not known whether the switch accepted the change: %w", what, err), ErrNotSent)
	}
	return cli.Without(model.NotReadBack(what, err), ErrNotSent)
}

// guard is the single protected-port gate several write ops call: it
// refuses port when port is protected and force is false, mirroring Python
// CliWriter._guard (cli_write.py:235-239, dossier §6.1). It also refuses a port
// above the model's PortCount, an upper bound, whatever force says.
func (w *Writer) guard(port int, force bool) error {
	if port < 1 || port > w.model.PortCount {
		return errCliArgument("port %d is outside 1-%d, the port range of model %q", port, w.model.PortCount, w.model.Key)
	}
	if w.protectedPorts[port] && !force {
		return fmt.Errorf("port %d is protected; pass force=true to override: %w", port, model.ErrProtectedPort)
	}
	return nil
}

// generalMode returns the one-element command slice
// []string{spec.SwitchportGeneralCmd} to prepend to a per-port VLAN write's
// body, or nil on a model with no switchport-mode concept
// (SwitchportGeneralCmd == "", gsm7252ps only), mirroring Python
// CliWriter._general_mode (cli_write.py:268-278, dossier §4.1/§6.6).
//
// MANDATORY prelude, not an optimization: per dossier §4.4 and the live CLI
// finding it quotes, per-port `vlan participation`/`vlan tagging`/`vlan
// pvid` writes are silently INERT (accepted, but non-functional) while a
// port sits in `switchport mode access` -- every per-port VLAN write in
// this file MUST send this first (idempotent, so sending it unconditionally
// on every call is safe) or the write does nothing on real hardware. Sent
// unconditionally on every model that has the command at all; omitted
// entirely on gsm7252ps, whose firmware REJECTS it outright ("%
// Unrecognized command" -- this XE image has no switchport-mode concept).
func (w *Writer) generalMode() []string {
	if w.spec.SwitchportGeneralCmd == "" {
		return nil
	}
	return []string{w.spec.SwitchportGeneralCmd}
}

// guardTrunk refuses, without force, to put a trunk port in general mode. The
// port then follows its general-mode VLAN lists, which usually hold only VLAN 1,
// so it can drop out of the VLANs it carries.
//
// The mode is worked out. "show running-config interface" prints it, but no output
// of that was saved, so it cannot be parsed yet (docs/hardware-findings.md,
// TRUNK-1). Where the spec says that filtering shows a trunk, a trunk is a port
// that is tagged in some VLAN and filters incoming frames: in the captures of both
// M4300s all 32 access and trunk ports filter, and the 8 general ones do not.
// Elsewhere, on the S3300, every port with a tagged VLAN is refused.
//
// A port without tagged VLANs passes, also a trunk that carries only its native
// VLAN: moving an access port is ordinary use, and what else would change is in
// its general-mode lists, which cannot be read. LAG members are not recognised.
//
// tagged is what taggedVLANs returned, which is empty with force.
func (w *Writer) guardTrunk(ctx context.Context, port int, tagged []int) error {
	if len(tagged) == 0 {
		return nil
	}
	what := fmt.Sprintf("port %d is tagged in VLANs %s and may be a trunk; this library cannot tell on this model", port, formatIntList(tagged))
	if w.spec.FilteringShowsTrunk {
		text, err := w.reader.show(ctx, w.spec.PvidCmd, isPVIDTable)
		var filters bool
		if err == nil {
			filters, err = parseIngressFiltering(text, w.spec.Iface(port))
		}
		if err != nil {
			return cannotTellTrunk(port, err)
		}
		if !filters {
			return nil // general mode already
		}
		what = fmt.Sprintf("port %d looks like a trunk (tagged in VLANs %s, with ingress filtering on)", port, formatIntList(tagged))
	}
	return fmt.Errorf(
		"%s. This write would put it in switchport mode general, which can take it out of its other VLANs and cut off what is behind it. "+
			"Nothing was changed; pass force=true to do it anyway: %w", what, model.ErrProtectedPort,
	)
}

// taggedVLANs returns the VLANs in which port is tagged, for guardTrunk. A list or
// page that is incomplete or not understood is an error, because a tagged VLAN that
// goes unnoticed would let a trunk pass. With force, and on a model without
// switchport modes, nothing is checked and the result is empty.
func (w *Writer) taggedVLANs(port int, output vlanOutput, force bool) ([]int, error) {
	if force || w.spec.SwitchportGeneralCmd == "" {
		return nil, nil
	}
	if err := checkVLANCount(output.brief); err != nil {
		return nil, cannotTellTrunk(port, err)
	}
	var tagged []int
	for _, page := range output.pages {
		is, err := taggedInVLAN(page.text, page.asked, w.spec.Iface(port))
		if err != nil {
			return nil, cannotTellTrunk(port, err)
		}
		if is {
			tagged = append(tagged, page.asked)
		}
	}
	sort.Ints(tagged)
	return tagged, nil
}

func cannotTellTrunk(port int, err error) error {
	return fmt.Errorf("cannot tell whether port %d is a trunk, so nothing was changed; pass force=true to write anyway: %w", port, err)
}

// vlan returns what the switch shows of vlanID now, or nil if it does not have
// it. Python's CliWriter._vlan reads every VLAN for that, one command each.
func (w *Writer) vlan(ctx context.Context, vlanID int) (*model.VLANInfo, error) {
	return w.reader.GetVLAN(ctx, vlanID)
}

// findVLAN returns the entry of vlanID in vlans, or nil.
func findVLAN(vlans []model.VLANInfo, vlanID int) *model.VLANInfo {
	for i := range vlans {
		if vlans[i].VlanID == vlanID {
			return &vlans[i]
		}
	}
	return nil
}

// portMode derives port's 3-way model.VlanMode (Excluded/Tagged/Untagged)
// from info's membership sets, mirroring Python CliWriter._port_mode
// (cli_write.py:284-289). info == nil (VLAN absent entirely) or port not a
// member of info.MemberPorts both mean VlanExcluded.
func portMode(info *model.VLANInfo, port int) model.VlanMode {
	if info == nil || !slices.Contains(info.MemberPorts, port) {
		return model.VlanExcluded
	}
	if slices.Contains(info.TaggedPorts, port) {
		return model.VlanTagged
	}
	return model.VlanUntagged
}

// derefOrEmpty returns *s, or "" if s is nil -- mirrors Python's `x or ""`
// idiom CreateVLAN's verification uses to compare an optional VLAN name
// field against a plain string (same helper snmp.Writer's CreateVlan uses).
func derefOrEmpty(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}

// pvidFor returns port's vlan from pvids, or nil if port is absent --
// mirrors Python's `dict(self._reader.get_pvids()).get(port)` (a dict built
// from the (port, vlan) pair list, then `.get`, which returns None for a
// missing key).
func pvidFor(pvids []model.Pvid, port int) *int {
	for _, p := range pvids {
		if p.Port == port {
			v := p.Vlan
			return &v
		}
	}
	return nil
}

// formatIntList renders ports as a Python-`sorted(...)`-style bracketed,
// comma-separated list (e.g. "[1, 2, 10]") for the DeleteVLAN protected-
// port-clash message -- the same rendering snmp.Writer.DeleteVlan's
// sibling helper uses, so the two backends' clash messages read alike.
func formatIntList(ports []int) string {
	parts := make([]string, len(ports))
	for i, p := range ports {
		parts[i] = strconv.Itoa(p)
	}
	return "[" + strings.Join(parts, ", ") + "]"
}

// CreateVLAN creates vlan with the given name and checks that it exists under
// that name. It does not check first whether the VLAN already exists. name must
// be one word, of printable ASCII without quotes or "?". Otherwise the error
// wraps [ErrCliCommandRejected] and nothing is sent.
func (w *Writer) CreateVLAN(ctx context.Context, vlan int, name string) error {
	if err := model.CheckVLANID(vlan, ErrCliCommandRejected); err != nil {
		return err
	}
	if err := checkWord("VLAN name", name); err != nil {
		return err
	}
	before, err := w.vlan(ctx, vlan)
	if err != nil {
		return err
	}
	if err := inMode(
		ctx, w.session,
		[]string{w.spec.VlanDatabaseCmd},
		[]string{w.spec.VlanCreate(vlan), w.spec.VlanName(vlan, name)},
		w.spec.ExitCmd,
	); err != nil {
		return err
	}
	after, err := w.vlan(ctx, vlan)
	if err != nil {
		return errNotReadBack(fmt.Sprintf("VLAN %d", vlan), err)
	}
	if after == nil || derefOrEmpty(after.Name) != name {
		return &model.WriteVerificationError{
			Msg:    fmt.Sprintf("VLAN %d was not created with name %q", vlan, name),
			Before: before,
			After:  after,
		}
	}
	return nil
}

// DeleteVLAN deletes vlan and checks that it is gone. A VLAN that does not
// exist gives an error wrapping [ErrCliCommandRejected]. If any member port is
// protected and force is false, the error wraps [model.ErrProtectedPort].
// Nothing is changed in either case. A protected port that has the VLAN only as
// its PVID is not noticed here, but by the root package's Switch.DeleteVlan.
func (w *Writer) DeleteVLAN(ctx context.Context, vlan int, force bool) error {
	if err := model.CheckVLANID(vlan, ErrCliCommandRejected); err != nil {
		return err
	}
	before, err := w.vlan(ctx, vlan)
	if err != nil {
		return err
	}
	if before == nil {
		return errCliCommand("VLAN %d does not exist", vlan)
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
				vlan, formatIntList(clash), model.ErrProtectedPort,
			)
		}
	}
	if err := inMode(
		ctx, w.session,
		[]string{w.spec.VlanDatabaseCmd},
		[]string{w.spec.VlanDelete(vlan)},
		w.spec.ExitCmd,
	); err != nil {
		return err
	}
	after, err := w.vlan(ctx, vlan)
	if err != nil {
		return errNotReadBack(fmt.Sprintf("VLAN %d", vlan), err)
	}
	if after != nil {
		return &model.WriteVerificationError{
			Msg:    fmt.Sprintf("VLAN %d still exists after %q", vlan, w.spec.VlanDelete(vlan)),
			Before: before,
			After:  after,
		}
	}
	return nil
}

// SetVLANMembership makes port a tagged or untagged member of vlan, or removes
// it. A protected port needs force. A VLAN that does not exist gives an error
// wrapping [ErrCliCommandRejected], and nothing is changed.
//
// On every model except gsm7252ps the port is first put in "switchport mode
// general", because membership commands have no effect on a port in access
// mode. That mode stays in place and can change the port's membership of other
// VLANs. Only the requested VLAN is checked afterwards.
//
// So without force a trunk port is refused with [model.ErrProtectedPort], and
// nothing is changed. This package cannot read the mode yet: "show running-config
// interface" prints it, but no output was saved to parse. Instead:
//
//   - On the M4300s a port counts as a trunk if it is tagged in a VLAN and "show
//     vlan port all" says that it filters incoming frames. A general-mode port on
//     which filtering was turned on looks the same.
//   - On gsm7228ps that output does not tell, so every port that is tagged in a
//     VLAN is refused.
//
// If that output or a VLAN page is incomplete or cannot be understood, the error
// wraps [ErrCliCommandRejected], and nothing is changed.
//
// Force skips the check. Whether filtering goes off when the port enters general
// mode was not measured; if it stays on, the next write to the port needs force
// again.
//
// Not recognised are a trunk that carries only its native VLAN, and a member of a
// link aggregation group. Those are changed without force. Like an access port, a
// trunk without tagged VLANs can leave its VLAN for VLAN 1, so read its VLANs back.
func (w *Writer) SetVLANMembership(ctx context.Context, vlan, port int, mode model.VlanMode, force bool) error {
	if err := mode.Check(); err != nil {
		return err
	}
	if err := model.CheckVLANID(vlan, ErrCliCommandRejected); err != nil {
		return err
	}
	if err := w.guard(port, force); err != nil {
		return err
	}
	vlans, output, err := w.reader.readVLANs(ctx)
	if err != nil {
		return err
	}
	tagged, err := w.taggedVLANs(port, output, force)
	if err != nil {
		return err
	}
	before := findVLAN(vlans, vlan)
	if before == nil {
		return errCliCommand("VLAN %d does not exist", vlan)
	}
	if err := w.guardTrunk(ctx, port, tagged); err != nil {
		return err
	}
	body := w.generalMode()
	if mode == model.VlanExcluded {
		body = append(body, w.spec.VlanParticipation(vlan, false))
	} else {
		body = append(body, w.spec.VlanParticipation(vlan, true))
		body = append(body, w.spec.VlanTagging(vlan, mode == model.VlanTagged))
	}
	if err := inMode(
		ctx, w.session,
		[]string{w.spec.ConfigureCmd, w.spec.Interface(port)},
		body,
		w.spec.ExitCmd,
	); err != nil {
		return err
	}
	after, err := w.vlan(ctx, vlan)
	if err != nil {
		return errNotReadBack(fmt.Sprintf("VLAN %d", vlan), err)
	}
	if after == nil {
		return &model.WriteVerificationError{
			Msg:    fmt.Sprintf("VLAN %d disappeared while setting membership for port %d", vlan, port),
			Before: before,
			After:  after,
		}
	}
	got := portMode(after, port)
	if got != mode {
		return &model.WriteVerificationError{
			Msg: fmt.Sprintf(
				"VLAN %d port %d did not read back as %s (got %s)",
				vlan, port, mode, got,
			),
			Before: portMode(before, port),
			After:  got,
		}
	}
	return nil
}

// SetPVID sets the PVID of port, the VLAN that untagged incoming frames join,
// and checks it. A protected port needs force. A VLAN that does not exist gives
// an error wrapping [ErrCliCommandRejected], and nothing is changed.
//
// On every model except gsm7252ps the port is first put in "switchport mode
// general", and a trunk port needs force; see [Writer.SetVLANMembership], also for
// the trunks that are not recognised.
func (w *Writer) SetPVID(ctx context.Context, port, vlan int, force bool) error {
	if err := model.CheckVLANID(vlan, ErrCliCommandRejected); err != nil {
		return err
	}
	if err := w.guard(port, force); err != nil {
		return err
	}
	vlans, output, err := w.reader.readVLANs(ctx)
	if err != nil {
		return err
	}
	tagged, err := w.taggedVLANs(port, output, force)
	if err != nil {
		return err
	}
	if findVLAN(vlans, vlan) == nil {
		return errCliCommand("VLAN %d does not exist", vlan)
	}
	if err := w.guardTrunk(ctx, port, tagged); err != nil {
		return err
	}
	before, err := w.reader.GetPVIDs(ctx)
	if err != nil {
		return err
	}
	body := append(w.generalMode(), w.spec.VlanPvid(vlan))
	if err := inMode(
		ctx, w.session,
		[]string{w.spec.ConfigureCmd, w.spec.Interface(port)},
		body,
		w.spec.ExitCmd,
	); err != nil {
		return err
	}
	after, err := w.reader.GetPVIDs(ctx)
	if err != nil {
		return errNotReadBack(fmt.Sprintf("the PVID of port %d", port), err)
	}
	afterVal := pvidFor(after, port)
	if afterVal == nil || *afterVal != vlan {
		return &model.WriteVerificationError{
			Msg:    fmt.Sprintf("PVID for port %d did not read back as %d (got %s)", port, vlan, formatIntPtr(afterVal)),
			Before: pvidFor(before, port),
			After:  afterVal,
		}
	}
	return nil
}

// formatIntPtr renders p as its decimal value, or "none" if p is nil --
// used only for SetPVID's verification-error message text.
func formatIntPtr(p *int) string {
	if p == nil {
		return "none"
	}
	return strconv.Itoa(*p)
}

// ---------------------------------------------------------------------
// SetPortDescription / SetPortSpeed / SetFlowControl (C3 slice)
// ---------------------------------------------------------------------

// described returns port's current description via `show port description
// <iface>`, mirroring Python CliWriter's inline `described()` closure in
// set_port_description: NOT GetPorts -- `show port all` carries no
// description column, so the reader honestly reports nil there. This
// per-port command is the only one that reports a label back.
func (w *Writer) described(ctx context.Context, port int) (*string, error) {
	text, err := w.session.Run(ctx, w.spec.PortDescriptionShow(port))
	if err != nil {
		return nil, err
	}
	return parsePortDescription(text, w.spec.Iface(port))
}

// strPtrEqual reports whether a and b are both nil, or both non-nil with
// the same referenced value -- used by SetPortDescription's verify step.
func strPtrEqual(a, b *string) bool {
	if (a == nil) != (b == nil) {
		return false
	}
	return a == nil || *a == *b
}

// CheckPortDescription returns the error that [Writer.SetPortDescription] would give for
// text without asking the switch, or nil.
func CheckPortDescription(text string) error {
	if strings.Contains(text, "'") {
		return errCliArgument("description %q contains a single quote, which would end the text early; nothing was sent", text)
	}
	return checkText("description", text)
}

// SetPortDescription labels port, or removes the label if description is empty,
// and checks it. A protected port needs force. The text may contain spaces, but
// no single quote, no "?" and only printable ASCII. Otherwise the error wraps
// [ErrCliCommandRejected] and nothing is sent.
func (w *Writer) SetPortDescription(ctx context.Context, port int, description string, force bool) error {
	if err := w.guard(port, force); err != nil {
		return err
	}
	if err := CheckPortDescription(description); err != nil {
		return err
	}
	before, err := w.described(ctx, port)
	if err != nil {
		return err
	}
	if err := inMode(
		ctx, w.session,
		[]string{w.spec.ConfigureCmd, w.spec.Interface(port)},
		[]string{w.spec.PortDescription(description)},
		w.spec.ExitCmd,
	); err != nil {
		return err
	}
	after, err := w.described(ctx, port)
	if err != nil {
		return errNotReadBack(fmt.Sprintf("the description of port %d", port), err)
	}
	var want *string
	if description != "" {
		want = &description
	}
	if !strPtrEqual(after, want) {
		return &model.WriteVerificationError{
			Msg: fmt.Sprintf(
				"description for port %d did not read back as %s (got %s)",
				port, formatStrPtr(want), formatStrPtr(after),
			),
			Before: before,
			After:  after,
		}
	}
	return nil
}

// speedConfig returns port's CONFIGURED speed, from `show port all`'s
// Physical Mode column, mirroring Python CliWriter._speed_config.
// Deliberately the Physical MODE column, not Physical Status: the latter is
// what the link negotiated and is blank on a down port, which is the only
// kind of port this writer is meant to touch.
func (w *Writer) speedConfig(ctx context.Context, port int) (*model.PortSpeed, error) {
	status, err := w.portStatus(ctx, port)
	if err != nil {
		return nil, err
	}
	if status == nil {
		return nil, errCliCommand("switch reports no port %d", port)
	}
	return status.SpeedConfig, nil
}

// portToChange returns port as "show port all" has it before a change of its speed or
// flow control. Without force it refuses a member of a LAG: the ports of a LAG must be
// alike, so one that is not can drop out of it.
func (w *Writer) portToChange(ctx context.Context, port int, force bool) (*model.PortStatus, error) {
	text, err := w.reader.show(ctx, w.spec.PortStatusCmd, isPortTable)
	if err != nil {
		return nil, err
	}
	status, err := findPort(text, port)
	if err != nil {
		return nil, err
	}
	if status == nil {
		return nil, errCliCommand("switch reports no port %d", port)
	}
	if !force && inLAG(text, port) {
		return nil, fmt.Errorf("port %d is a member of a LAG, and the change may take it out of it. "+
			"Nothing was changed; pass force=true to do it anyway: %w", port, model.ErrProtectedPort)
	}
	return status, nil
}

// SetPortSpeed forces the speed and duplex of port, or returns it to
// auto-negotiation, and checks the configured value
// ([model.PortStatus].SpeedConfig), not the negotiated one. The link goes down
// briefly, or for good if the other end does not match. A protected port needs
// force, and so does a member of a LAG.
//
// A forced speed that the port plainly has already is not sent again.
// [model.AutoPortSpeed] is always sent: a port that negotiates from a limited list
// reads as Auto too, as a GSM7252PS did after "speed auto 1000". So the check
// afterwards does not show that the list is gone. On an M4300 the bare "speed auto" was
// never tried, and its manual may want a list of speeds after it.
//
// Build speed with [model.AutoPortSpeed] or [model.ForcedPortSpeed]. The zero
// PortSpeed, and a forced speed without a rate or duplex, are refused with an
// error wrapping [ErrCliCommandRejected] and [model.ErrConfig]. A forced 1000 Mbit/s
// is refused with [ErrCliCommandRejected] and [model.ErrUnsupportedCapability]:
// 1000BASE-T requires auto-negotiation, and the switch rejects the command
// (measured on a GSM7252PS). Nothing is sent in these cases. Other rates are
// sent as given, since what a port accepts depends on its hardware; the
// switch's refusal comes back the same way.
func (w *Writer) SetPortSpeed(ctx context.Context, port int, speed model.PortSpeed, force bool) error {
	if err := w.guard(port, force); err != nil {
		return err
	}
	if !speed.Autonegotiate && (speed.SpeedMbps == nil || speed.FullDuplex == nil) {
		return errCliArgument("a forced speed needs both a rate and a duplex; use model.ForcedPortSpeed or model.AutoPortSpeed")
	}
	if !speed.Autonegotiate && *speed.SpeedMbps < 1 {
		return errCliArgument("a forced speed must be positive, got %d Mbit/s", *speed.SpeedMbps)
	}
	if !speed.Autonegotiate && *speed.SpeedMbps == 1000 {
		return fmt.Errorf("%w: %w", errCliCommand(
			"1000 Mbit/s cannot be FORCED on this firmware -- 1000BASE-T "+
				"requires auto-negotiation, so the CLI offers 1000 only as an "+
				"advertised rate. Use model.AutoPortSpeed() instead.",
		), model.ErrUnsupportedCapability)
	}
	was, err := w.portToChange(ctx, port, force)
	if err != nil {
		return err
	}
	before := was.SpeedConfig
	if !speed.Autonegotiate && before != nil && before.Equal(speed) {
		return nil
	}
	if err := inMode(
		ctx, w.session,
		[]string{w.spec.ConfigureCmd, w.spec.Interface(port)},
		[]string{w.spec.PortSpeed(speed)},
		w.spec.ExitCmd,
	); err != nil {
		return err
	}
	after, err := w.speedConfig(ctx, port)
	if err != nil {
		return errNotReadBack(fmt.Sprintf("the speed of port %d", port), err)
	}
	if after == nil || !after.Equal(speed) {
		got := "an unreadable Physical Mode"
		if after != nil {
			got = after.String()
		}
		return &model.WriteVerificationError{
			Msg:    fmt.Sprintf("speed for port %d did not read back as %s (got %s)", port, speed, got),
			Before: before,
			After:  after,
		}
	}
	return nil
}

// flowControl returns port's Flow Mode column (the CONFIGURED setting),
// mirroring Python CliWriter._flow_control.
func (w *Writer) flowControl(ctx context.Context, port int) (*bool, error) {
	status, err := w.portStatus(ctx, port)
	if err != nil {
		return nil, err
	}
	if status == nil {
		return nil, errCliCommand("switch reports no port %d", port)
	}
	return status.FlowControl, nil
}

// SetFlowControl turns IEEE 802.3x flow control on port on or off, and checks
// the configured value, which can be read while the link is down. A protected
// port needs force, and so does a member of a LAG. The link may drop for a moment.
//
// If the port plainly has this setting already, nothing is sent. On an M4300, on
// means symmetric: the port sends and obeys pause frames. One that is set to
// asymmetric, where it only obeys them, counts as on and is left alone.
func (w *Writer) SetFlowControl(ctx context.Context, port int, enabled bool, force bool) error {
	if err := w.guard(port, force); err != nil {
		return err
	}
	was, err := w.portToChange(ctx, port, force)
	if err != nil {
		return err
	}
	before := was.FlowControl
	if before != nil && *before == enabled {
		return nil
	}
	if err := inMode(
		ctx, w.session,
		[]string{w.spec.ConfigureCmd, w.spec.Interface(port)},
		[]string{w.spec.PortFlowControl(enabled)},
		w.spec.ExitCmd,
	); err != nil {
		return err
	}
	after, err := w.flowControl(ctx, port)
	if err != nil {
		return errNotReadBack(fmt.Sprintf("the flow control of port %d", port), err)
	}
	if after == nil || *after != enabled {
		return &model.WriteVerificationError{
			Msg:    fmt.Sprintf("flow control for port %d did not read back as %v", port, enabled),
			Before: before,
			After:  after,
		}
	}
	return nil
}

// ---------------------------------------------------------------------
// PoE (dossier §4.6) -- the m4300-24x device-limit gate
// ---------------------------------------------------------------------

// requirePoE mirrors Python CliWriter._require_poe (dossier §4.6,
// cli_write.py:419-439): the write-side echo of GetPoE's read-side gate
// (reader.go's unsupportedReadOp, "PoE (model has no PSE ports)") -- the
// SAME underlying hardware fact. This is a REAL device limitation, not a
// missing op to build: the M4300-24X has zero PSE ports and its firmware
// therefore does not carry the `poe` command at ALL, live-probed 2026-07-30
// on 10.1.5.13 ("poe ?" in interface config mode answers "%% Unrecognized
// command", vs full help on the PoE-equipped M4300-16X). SetPoE/CyclePoE/
// ClearPoEFault all reach this before issuing a single command on a gated
// model -- SetPoE calls it FIRST (before its own guard); CyclePoE/
// ClearPoEFault call their shared guard FIRST and only reach this via
// poeReset second, exactly mirroring the pin's differing call order for
// the two shapes (cli_write.py:441-569).
func (w *Writer) requirePoE() error {
	if w.model.PoEPortCount == 0 {
		return fmt.Errorf(
			"model %q has no PSE ports, so its firmware has no 'poe' command (verified live: 'poe ?' -> '%% Unrecognized command'): %w",
			w.model.Key, model.ErrUnsupportedCapability,
		)
	}
	return nil
}

// poeStatus returns the state of port without its power and configuration, or
// nil if the port is absent from the table. The values of other ports are not
// read.
func (w *Writer) poeStatus(ctx context.Context, port int) (*model.PoEStatus, error) {
	rows, err := w.reader.poeRows(ctx)
	if err != nil {
		return nil, err
	}
	for _, row := range rows {
		if row.Port == port {
			status, err := row.State()
			if err != nil {
				return nil, err
			}
			return &status, nil
		}
	}
	return nil, nil
}

// portStatus returns port's current operational status via w's internal
// reader, or nil if the port is absent from the table, mirroring Python
// CliWriter._port_status (cli_write.py:596-597, used by SetPortEnabled
// below). An unknown link status of another port is no error.
func (w *Writer) portStatus(ctx context.Context, port int) (*model.PortStatus, error) {
	text, err := w.reader.show(ctx, w.spec.PortStatusCmd, isPortTable)
	if err != nil {
		return nil, err
	}
	return findPort(text, port)
}

// findPort returns port from the output of "show port all", or nil if it is not there.
func findPort(text string, port int) (*model.PortStatus, error) {
	statuses, odd, err := parsePortRows(text)
	if err != nil {
		return nil, err
	}
	for i := range statuses {
		if statuses[i].Port == port {
			return &statuses[i], odd[port]
		}
	}
	return nil, nil
}

// SetPoE turns PoE on port on or off. Turning it off on a protected port needs
// force; turning it on does not. The reported state follows the command with a
// delay, so the method polls every 2 seconds, for up to 60 seconds when turning
// on and 30 when turning off. A cancelled ctx ends the wait. A status that this
// library does not know does not confirm the change.
//
// On a model without PoE ports (m4300-24x) the error wraps
// [model.ErrUnsupportedCapability] and nothing is sent.
func (w *Writer) SetPoE(ctx context.Context, port int, on bool, force bool) error {
	if err := w.requirePoE(); err != nil {
		return err
	}
	if err := w.guard(port, force || on); err != nil {
		return err
	}
	before, err := w.poeStatus(ctx, port)
	if err != nil {
		return err
	}
	if err := inMode(
		ctx, w.session,
		[]string{w.spec.ConfigureCmd, w.spec.Interface(port)},
		[]string{w.spec.PoeAdmin(on)},
		w.spec.ExitCmd,
	); err != nil {
		return err
	}
	timeouts := DefaultPoeCycleTimeouts()
	limit := timeouts.On
	if !on {
		limit = timeouts.Off
	}
	deadline := w.clock().Add(limit)
	for {
		after, err := w.poeStatus(ctx, port)
		if err != nil {
			return errNotReadBack(fmt.Sprintf("PoE of port %d", port), err)
		}
		// A status that is not known reads as on, but does not confirm it.
		if after != nil && after.AdminEnabled == on && after.Detect != model.PoEDetectUnknown {
			return nil
		}
		if !w.clock().Before(deadline) {
			return &model.WriteVerificationError{
				Msg:    fmt.Sprintf("PoE admin for port %d did not read back as %v", port, on),
				Before: before,
				After:  after,
			}
		}
		if err := w.sleep(ctx, timeouts.Poll); err != nil {
			return err
		}
	}
}

// poeReset issues the device's own atomic `poe reset` re-arm command on
// port then polls until recovered is satisfied, mirroring Python
// CliWriter._poe_reset (cli_write.py:489-522) -- the shared PoE-recovery-
// polling primitive behind CyclePoE and ClearPoEFault below, parameterized
// by a recovery predicate and a timeout-message format function exactly as
// the pin's own `recovered`/`timeout_message` callback parameters are.
// requirePoE() runs FIRST, before any command -- but AFTER the caller's own
// guard (CyclePoE/ClearPoEFault call guard(port, force) before calling
// this), mirroring the pin's exact ordering. Always uses timeouts.On as
// the deadline, regardless of which caller invokes it (cli_write.py:522,
// "same PoE-recovery-polling helper").
func (w *Writer) poeReset(
	ctx context.Context, port int, timeouts PoeCycleTimeouts,
	recovered func(before, now *model.PoEStatus) bool, timeoutMessage func(time.Duration) string,
) error {
	if err := w.requirePoE(); err != nil {
		return err
	}
	before, err := w.poeStatus(ctx, port)
	if err != nil {
		return err
	}
	if err := inMode(
		ctx, w.session,
		[]string{w.spec.ConfigureCmd, w.spec.Interface(port)},
		[]string{w.spec.PoeResetCmd},
		w.spec.ExitCmd,
	); err != nil {
		return err
	}
	deadline := w.clock().Add(timeouts.On)
	for {
		after, err := w.poeStatus(ctx, port)
		if err != nil {
			return errNotReadBack(fmt.Sprintf("PoE of port %d", port), err)
		}
		if recovered(before, after) {
			return nil
		}
		if !w.clock().Before(deadline) {
			return &model.WriteVerificationError{
				Msg:    timeoutMessage(timeouts.On),
				Before: before,
				After:  after,
			}
		}
		if err := w.sleep(ctx, timeouts.Poll); err != nil {
			return err
		}
	}
}

// CyclePoE power-cycles port with the switch's "poe reset" command and waits
// for it to come back, for up to timeouts.On, polling every timeouts.Poll.
// timeouts.Off is not used. A protected port needs force.
//
// A port that was delivering power must deliver it again; for any other it is
// enough that the port searches for a device. If that does not happen in time,
// the result is a [*model.WriteVerificationError], although the reset was
// carried out. On a model without PoE ports the error wraps
// [model.ErrUnsupportedCapability].
func (w *Writer) CyclePoE(ctx context.Context, port int, timeouts PoeCycleTimeouts, force bool) error {
	if err := w.guard(port, force); err != nil {
		return err
	}
	return w.poeReset(ctx, port, timeouts,
		model.PoeCycleComplete,
		func(timeout time.Duration) string {
			return fmt.Sprintf("PoE port %d did not come back after the power cycle within %s", port, timeout)
		},
	)
}

// ClearPoEFault clears a PoE fault on port with the same command as
// [Writer.CyclePoE], which interrupts power. It succeeds once the port is
// delivering power or searching for a device. Timeouts, force and models
// without PoE are treated as in CyclePoE.
func (w *Writer) ClearPoEFault(ctx context.Context, port int, timeouts PoeCycleTimeouts, force bool) error {
	if err := w.guard(port, force); err != nil {
		return err
	}
	return w.poeReset(ctx, port, timeouts,
		func(_, status *model.PoEStatus) bool {
			return status != nil && (status.Detect == model.PoEDetectDelivering || status.Detect == model.PoEDetectSearching)
		},
		func(timeout time.Duration) string {
			return fmt.Sprintf("PoE port %d still in FAULT after clear within %s", port, timeout)
		},
	)
}

// ---------------------------------------------------------------------
// SetPortEnabled (dossier §4.7)
// ---------------------------------------------------------------------

// SetPortEnabled brings port up or takes it down administratively, and checks
// the setting. Taking down a protected port needs force; bringing it up does
// not.
func (w *Writer) SetPortEnabled(ctx context.Context, port int, enabled bool, force bool) error {
	if err := w.guard(port, force || enabled); err != nil {
		return err
	}
	before, err := w.portStatus(ctx, port)
	if err != nil {
		return err
	}
	if err := inMode(
		ctx, w.session,
		[]string{w.spec.ConfigureCmd, w.spec.Interface(port)},
		[]string{w.spec.PortAdmin(enabled)},
		w.spec.ExitCmd,
	); err != nil {
		return err
	}
	after, err := w.portStatus(ctx, port)
	if err != nil {
		return errNotReadBack(fmt.Sprintf("the admin state of port %d", port), err)
	}
	if !adminmode.Confirms(after, enabled) {
		return &model.WriteVerificationError{
			Msg:    fmt.Sprintf("admin state for port %d did not read back as %v%s", port, enabled, adminmode.Said(after)),
			Before: adminmode.Seen(before),
			After:  adminmode.Seen(after),
		}
	}
	return nil
}

// ---------------------------------------------------------------------
// SetHostname
// ---------------------------------------------------------------------

// SetHostname sets the switch's host name and checks it with "show hosts". name
// must be one word, of printable ASCII without quotes or "?"; otherwise the
// error wraps [ErrCliCommandRejected] and nothing is sent. An empty or blank
// name is refused too, as clearing the name is not implemented; that error
// wraps no sentinel. The final bool, force, is ignored.
func (w *Writer) SetHostname(ctx context.Context, name string, _ bool) error {
	if strings.TrimSpace(name) == "" {
		// `hostname` with no argument is rejected by the device itself
		// ("Command not found / Incomplete command"), so sending it would
		// surface as a confusing ErrCliCommandRejected from deep in inMode.
		// CLEARING a host name is a different operation -- FASTPATH spells
		// it "no hostname" -- and that has not been driven against real
		// hardware here, so it is not offered rather than guessed at.
		return model.ArgumentError(errors.New("hostname must not be empty; clearing a switch's host name is `no hostname` on FASTPATH, which this library does not implement because it has not been verified on a device"))
	}
	if err := checkWord("hostname", name); err != nil {
		return err
	}
	before, err := w.reader.GetHostname(ctx)
	if err != nil {
		return err
	}
	if err := inMode(ctx, w.session, []string{w.spec.ConfigureCmd}, []string{w.spec.HostnameConfig(name)}, w.spec.ExitCmd); err != nil {
		return err
	}
	after, err := w.reader.GetHostname(ctx)
	if err != nil {
		return errNotReadBack("the host name", err)
	}
	if after != name {
		return &model.WriteVerificationError{
			Msg:    fmt.Sprintf("`show hosts` reports %q after setting hostname %q", after, name),
			Before: before,
			After:  after,
		}
	}
	return nil
}

// ---------------------------------------------------------------------
// SetSyslogEnabled
// ---------------------------------------------------------------------

// SetSyslogEnabled turns remote logging on or off and checks it. The list of
// collectors is not changed. The final bool, force, is ignored.
func (w *Writer) SetSyslogEnabled(ctx context.Context, enabled bool, _ bool) error {
	before, err := w.reader.GetSyslog(ctx)
	if err != nil {
		return err
	}
	if err := inMode(ctx, w.session, []string{w.spec.ConfigureCmd}, []string{w.spec.LoggingSyslog(enabled)}, w.spec.ExitCmd); err != nil {
		return err
	}
	after, err := w.reader.GetSyslog(ctx)
	if err != nil {
		return errNotReadBack("the syslog settings", err)
	}
	if after.Enabled != enabled {
		return &model.WriteVerificationError{
			Msg:    fmt.Sprintf("remote logging did not read back as enabled=%v", enabled),
			Before: before.Enabled,
			After:  after.Enabled,
		}
	}
	return nil
}

// ---------------------------------------------------------------------
// AddSyslogCollector / RemoveSyslogCollector
// ---------------------------------------------------------------------

// AddSyslogCollector adds a remote syslog collector and checks it. host is an
// IPv4 or IPv6 address or a host name, port a UDP port, and severity a number
// from 0 (emergency) to 7 (debug); [model.DefaultSyslogPort] and
// [model.DefaultSyslogSeverity] are the usual values.
//
// If a collector for host already exists, the error wraps
// [ErrCliCommandRejected] and nothing is changed. A port or severity out of
// range wraps [model.ErrConfig], and nothing is sent. This does not turn remote logging on; see
// [Writer.SetSyslogEnabled]. The final bool, force, is ignored.
func (w *Writer) AddSyslogCollector(ctx context.Context, host string, port, severity int, _ bool) error {
	if err := checkWord("syslog collector", host); err != nil {
		return err
	}
	if port < 1 || port > 65535 {
		return errCliArgument("syslog port must be 1-65535, got %d", port)
	}
	cmd, err := w.spec.LoggingHostAdd(host, port, severity)
	if err != nil {
		return err
	}
	before, err := w.reader.GetSyslog(ctx)
	if err != nil {
		return err
	}
	for _, srv := range before.Servers {
		if srv.Host == host {
			return errCliCommand("a syslog collector for %q already exists", host)
		}
	}
	if err := inMode(ctx, w.session, []string{w.spec.ConfigureCmd}, []string{cmd}, w.spec.ExitCmd); err != nil {
		return err
	}
	after, err := w.reader.GetSyslog(ctx)
	if err != nil {
		return errNotReadBack("the syslog settings", err)
	}
	var added *model.SyslogServer
	for i := range after.Servers {
		if after.Servers[i].Host == host {
			added = &after.Servers[i]
			break
		}
	}
	if added == nil || added.Port != port || added.Severity != severity {
		return &model.WriteVerificationError{
			Msg:    fmt.Sprintf("syslog collector %q did not read back as port=%d severity=%d", host, port, severity),
			Before: before.Servers,
			After:  after.Servers,
		}
	}
	return nil
}

// RemoveSyslogCollector removes the collector whose address is exactly host,
// and checks that it is gone. If there is none, the error wraps
// [ErrCliCommandRejected] and nothing is changed. The final bool, force, is
// ignored.
func (w *Writer) RemoveSyslogCollector(ctx context.Context, host string, _ bool) error {
	before, err := w.reader.GetSyslog(ctx)
	if err != nil {
		return err
	}
	var row *model.SyslogServer
	for i := range before.Servers {
		if before.Servers[i].Host == host {
			row = &before.Servers[i]
			break
		}
	}
	if row == nil {
		return errCliCommand("no syslog collector for %q to remove", host)
	}
	if row.Index == nil {
		return errCliCommand("the syslog collector for %q carries no table index, so it cannot be addressed for removal", host)
	}
	cmd := w.spec.LoggingHostRemove(*row.Index)
	if err := inMode(ctx, w.session, []string{w.spec.ConfigureCmd}, []string{cmd}, w.spec.ExitCmd); err != nil {
		return err
	}
	after, err := w.reader.GetSyslog(ctx)
	if err != nil {
		return errNotReadBack("the syslog settings", err)
	}
	for _, s := range after.Servers {
		if s.Host == host {
			return &model.WriteVerificationError{
				Msg:    fmt.Sprintf("syslog collector %q is still configured after removal", host),
				Before: before.Servers,
				After:  after.Servers,
			}
		}
	}
	return nil
}

// ---------------------------------------------------------------------
// SetMgmtIP (dossier §4.8)
// ---------------------------------------------------------------------

// SetMgmtIP sets the switch's management address, netmask and gateway, and
// checks all three. Without force it always refuses, with an error wrapping
// [model.ErrProtectedPort], whatever ports are protected. An address,
// netmask or gateway that cannot be one gives an error wrapping
// [model.ErrConfig], and nothing is sent. What a switch does with DHCP then is not known.
//
// A session that runs over the old address is likely to break when the address
// changes. The method then returns an error although the change was made;
// connect to the new address to find out. A serial console avoids this.
//
// This operation has not been tried on a real switch.
func (w *Writer) SetMgmtIP(ctx context.Context, address, netmask, gateway string, force bool) error {
	if !force {
		return fmt.Errorf("set_mgmt_ip can strand the switch (and drops the CLI session it is issued over); pass force=true to proceed: %w", model.ErrProtectedPort)
	}
	if err := mgmtip.Check(address, netmask, gateway); err != nil {
		return err
	}
	execCmds, configCmds := w.spec.MgmtIP(address, netmask, gateway)
	before, err := w.reader.GetMgmtIP(ctx)
	if err != nil {
		return err
	}
	if err := runChanges(ctx, w.session, execCmds); err != nil {
		return err
	}
	if len(configCmds) > 0 {
		// Not inMode: a new session could reach another device at the old address.
		if _, err := inModeOnce(ctx, w.session, []string{w.spec.ConfigureCmd}, configCmds, w.spec.ExitCmd); err != nil {
			return err
		}
	}
	after, err := w.reader.GetMgmtIP(ctx)
	if err != nil {
		return errNotReadBack("the management address", err)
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
				Msg:    fmt.Sprintf("management %s did not read back as %q (got %s)", f.name, f.want, formatStrPtr(f.got)),
				Before: before,
				After:  after,
			}
		}
	}
	return nil
}

// formatStrPtr renders *p quoted, or "none" if p is nil -- used only for
// SetMgmtIP's verification-error message text, mirroring formatIntPtr's
// SetPVID sibling.
func formatStrPtr(p *string) string {
	if p == nil {
		return "none"
	}
	return strconv.Quote(*p)
}

// ---------------------------------------------------------------------
// Reboot (dossier §4.9)
// ---------------------------------------------------------------------

// Reboot restarts the switch, losing unsaved changes. It never saves them: if the
// switch offers to, the answer is no. Without force it always refuses, with an
// error wrapping [model.ErrProtectedPort].
//
// It first runs a harmless "show" command, so that a session that had already
// ended is not taken for a reboot, and then sends the reload command once. It
// returns nil only if the switch asked whether to reboot, yes was sent, and the
// connection then turned out to be closed by the switch. That suggests that the
// switch went down, not that it came back, and Reboot does not wait for it. A
// connection that the switch closed just before the yes looks the same.
//
// If the error wraps [ErrCliCommandRejected], the switch has not rebooted: it
// refused, or asked a question that this package does not know, which is left
// without an answer. Nor has it if the error wraps [ErrNotSent], or only the
// error of ctx. If the error wraps [ErrCliTransport] and not [ErrNotSent], the
// outcome is not known and the switch may be rebooting. After the yes that is
// always so, whatever the switch prints. Over a serial console that is the best
// there is, see [NewSerialTransport]. Close the session afterwards.
//
// The question of an M4300 was reported by one of its users, and the others are
// assumed: no reload was captured, and none was run on a real switch.
func (w *Writer) Reboot(ctx context.Context, force bool) error {
	if !force {
		return fmt.Errorf("reboot is disruptive; pass force=true: %w", model.ErrProtectedPort)
	}
	if _, err := w.session.Run(ctx, w.spec.VersionCmd); err != nil {
		if errors.Is(err, ErrCliTransport) && !errors.Is(err, ErrNotSent) {
			err = fmt.Errorf("%w: %w", ErrNotSent, err) // reload was not
		}
		return fmt.Errorf("the switch was not rebooted: %w", err)
	}
	return w.session.RunReload(ctx, w.spec.ReloadCmd)
}
