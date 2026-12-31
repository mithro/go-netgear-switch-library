package snmp

// writer.go: model-driven Writer for the "simple set" write operations
// (PoE admin, port admin, PVID), ported field-for-field from
// src/netgear_switch/snmp_write.py's SnmpWriter (the normative source; that
// repo is read-only from here). Any discrepancy between this file and the
// Python source is a bug in this file.
//
// Every write here follows the same three-step shape: read "before" via the
// Writer's own internal Reader, issue the SET(s), read "after" via the same
// Reader, and compare -- a mismatch raises *model.WriteVerificationError
// carrying both observed states, never a silent failure. A transport error
// from either the SET or either read propagates unwrapped: only a
// successful round-trip that reads back wrong is a verification error.

import (
	"context"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/mithro/go-netgear-switch-library/internal/adminmode"
	"github.com/mithro/go-netgear-switch-library/model"
)

// poeAdminOID returns the pethPsePortTable admin-status column instance OID
// for port, mirroring Python's _poe_admin_oid.
func poeAdminOID(port int) string {
	return fmt.Sprintf("%s.3.1.%d", PethPsePortTable, port)
}

// Writer configures one switch over SNMP. Make it with [NewWriter].
//
// Unless its comment says otherwise, a method reads the state, writes, and
// reads the state again. If the change is not there it returns a
// [*model.WriteVerificationError] with both states. A failed request gives an
// error wrapping [model.ErrSNMP]; if that was the write, the change may have been made. If
// the switch accepted the write and reading back failed, it wraps [model.ErrNotReadBack] too.
//
// Changes that would disrupt a port given to [WithProtectedPorts] return an
// error wrapping [model.ErrProtectedPort] unless force is true. Operations the
// model or SNMP cannot do return an error wrapping
// [model.ErrUnsupportedCapability] and send no write.
//
// A Writer does not lock the switch against other changes made at the same
// time.
type Writer struct {
	client         WriteClient
	model          *model.SwitchModel
	protectedPorts map[int]bool
	reader         *Reader
	readsWith      func(name model.SNMPCommunityName) *bool // see WithReadCommunity
	accessTimeout  time.Duration
	accessPause    time.Duration

	// clock/sleep are the injectable time seam CyclePoE/ClearPoEFault's
	// poll loops use (see writer_cycle.go's WithClock); they default to
	// time.Now/defaultSleep and are otherwise unused by every other
	// Writer method.
	clock func() time.Time
	sleep func(ctx context.Context, d time.Duration) error
}

// WriterOption configures a [Writer] in [NewWriter].
type WriterOption func(*Writer)

// WithProtectedPorts marks ports, such as the uplink, that must not be
// disrupted by accident. Writes that would do so are refused with
// [model.ErrProtectedPort] unless force is true. Giving the option twice adds
// to the set.
func WithProtectedPorts(ports ...int) WriterOption {
	return func(w *Writer) {
		for _, p := range ports {
			w.protectedPorts[p] = true
		}
	}
}

// NewWriter returns a Writer for a switch of model m. It returns an error
// wrapping [model.ErrUnsupportedCapability] if that model has no SNMP. It does
// not contact the switch, so a community without write access shows up only in
// the first write.
func NewWriter(c WriteClient, m *model.SwitchModel, opts ...WriterOption) (*Writer, error) {
	reader, err := NewReader(c, m)
	if err != nil {
		return nil, err
	}
	w := &Writer{
		client:         c,
		model:          m,
		protectedPorts: make(map[int]bool),
		reader:         reader,
		accessTimeout:  accessTimeout,
		accessPause:    accessPause,
		clock:          time.Now,
		sleep:          defaultSleep,
	}
	for _, opt := range opts {
		opt(w)
	}
	return w, nil
}

// guard is the single protected-port gate every disruptive op calls: it
// refuses port when port is protected and force is false, mirroring
// Python's SnmpWriter._guard. Python's message says "force=True".
func (w *Writer) guard(port int, force bool) error {
	if w.protectedPorts[port] && !force {
		return fmt.Errorf("port %d is protected; pass force=true to override: %w", port, model.ErrProtectedPort)
	}
	return nil
}

// checkPort refuses a port above the model's PortCount, before anything is
// sent. PortCount is an upper bound: the M4300-24X has 24 ports, but 25-28
// pass. A LAG's interface number is refused too: the reader leaves LAGs out,
// so a write to one could not be verified.
func (w *Writer) checkPort(port int) error {
	if port < 1 || port > w.model.PortCount {
		return model.ArgumentError(errSNMP("port %d is outside 1-%d, the port range of model %q", port, w.model.PortCount, w.model.Key))
	}
	return nil
}

// poeStatus returns whether PoE is on for port and what the port is doing, or nil
// if the port is absent from the walk. It does not read the power, nor the values
// of other ports: one that is not understood must not stop a write.
func (w *Writer) poeStatus(ctx context.Context, port int) (*model.PoEStatus, error) {
	rows, err := w.reader.poeStateRows(ctx)
	if err != nil {
		return nil, err
	}
	rows = slices.DeleteFunc(rows, func(row Row) bool { return !strings.HasSuffix(row.OID, fmt.Sprintf(".%d", port)) })
	statuses, err := ParsePoe(rows, nil)
	if err != nil || len(statuses) == 0 {
		return nil, err
	}
	return &statuses[0], nil
}

// portStatus returns port's current operational status via the internal
// reader, or nil if the port is absent from the walk. Mirrors Python's
// SnmpWriter._port_status.
func (w *Writer) portStatus(ctx context.Context, port int) (*model.PortStatus, error) {
	statuses, err := w.reader.portStatuses(ctx)
	if err != nil {
		return nil, err
	}
	for _, s := range statuses {
		if s.Port == port {
			return &s, nil
		}
	}
	return nil, nil
}

// SetPoE turns PoE on a port on or off. Turning a protected port off needs
// force; turning it on does not. A model without PoE ports gives an error
// wrapping [model.ErrUnsupportedCapability].
//
// Only the setting is checked afterwards, not whether power has stopped or
// started. See [Writer.CyclePoE] for that.
func (w *Writer) SetPoE(ctx context.Context, port int, on bool, force bool) error {
	if err := w.checkPort(port); err != nil {
		return err
	}
	if !on {
		if err := w.guard(port, force); err != nil {
			return err
		}
	}
	before, err := w.poeStatus(ctx, port)
	if err != nil {
		return err
	}
	value := 2
	if on {
		value = 1
	}
	vb, err := NewSetVarbind(poeAdminOID(port), value, "i")
	if err != nil {
		return err
	}
	if err := w.client.Set(ctx, vb); err != nil {
		return err
	}
	after, err := w.poeStatus(ctx, port)
	if err != nil {
		return model.NotReadBack(fmt.Sprintf("PoE of port %d", port), err)
	}
	if after == nil || after.AdminEnabled != on {
		return &model.WriteVerificationError{
			Msg:    fmt.Sprintf("PoE admin for port %d did not read back as %v", port, on),
			Before: before,
			After:  after,
		}
	}
	return nil
}

// SetPortEnabled brings a port administratively up or down. Taking a protected
// port down needs force; bringing it up does not.
func (w *Writer) SetPortEnabled(ctx context.Context, port int, enabled bool, force bool) error {
	if err := w.checkPort(port); err != nil {
		return err
	}
	if !enabled {
		if err := w.guard(port, force); err != nil {
			return err
		}
	}
	before, err := w.portStatus(ctx, port)
	if err != nil {
		return err
	}
	value := 2
	if enabled {
		value = 1
	}
	vb, err := NewSetVarbind(fmt.Sprintf("%s.%d", IfAdminStatus, port), value, "i")
	if err != nil {
		return err
	}
	if err := w.client.Set(ctx, vb); err != nil {
		return err
	}
	after, err := w.portStatus(ctx, port)
	if err != nil {
		return model.NotReadBack(fmt.Sprintf("the admin state of port %d", port), err)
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

// SetPortDescription sets a port's description (ifAlias). An empty description
// clears it. A protected port needs force.
//
// The Python project confirmed this write on a GS728TPP (10.2.5.10, firmware
// 6.0.1.30) on 2026-08-03.
func (w *Writer) SetPortDescription(ctx context.Context, port int, description string, force bool) error {
	if err := w.checkPort(port); err != nil {
		return err
	}
	if err := w.guard(port, force); err != nil {
		return err
	}
	before, err := w.portStatus(ctx, port)
	if err != nil {
		return err
	}
	vb, err := NewSetVarbind(fmt.Sprintf("%s.%d", IfAlias, port), description, "s")
	if err != nil {
		return err
	}
	if err := w.client.Set(ctx, vb); err != nil {
		return err
	}
	after, err := w.portStatus(ctx, port)
	if err != nil {
		return model.NotReadBack(fmt.Sprintf("the description of port %d", port), err)
	}
	var want *string
	if description != "" {
		want = &description
	}
	if after == nil || !strPtrEqual(after.Description, want) {
		var beforeDesc, afterDesc *string
		if before != nil {
			beforeDesc = before.Description
		}
		if after != nil {
			afterDesc = after.Description
		}
		return &model.WriteVerificationError{
			Msg:    fmt.Sprintf("description for port %d did not read back as %s", port, quoteOrNone(want)),
			Before: beforeDesc,
			After:  afterDesc,
		}
	}
	return nil
}

// strPtrEqual reports whether a and b are both nil, or both non-nil with the
// same referenced value -- used by SetPortDescription's verify step to
// compare an optional description against the requested one on the same
// footing GetPorts reports it (an empty alias reads back as a nil
// Description, mirroring Python's `after.description != (description or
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

// SetHostname sets the switch's host name (sysName). It works on every SNMP
// model. The last argument, force, is ignored.
func (w *Writer) SetHostname(ctx context.Context, name string, _ bool) error {
	before, err := w.reader.GetHostname(ctx)
	if err != nil {
		return err
	}
	vb, err := NewSetVarbind(SysName, name, "s")
	if err != nil {
		return err
	}
	if err := w.client.SetMany(ctx, []SetVarbind{vb}); err != nil {
		return err
	}
	after, err := w.reader.GetHostname(ctx)
	if err != nil {
		return model.NotReadBack("the host name", err)
	}
	if after != name {
		return &model.WriteVerificationError{
			Msg:    fmt.Sprintf("sysName is %q after writing %q", after, name),
			Before: before,
			After:  after,
		}
	}
	return nil
}

// SetSyslogEnabled turns remote logging on or off. It does not change the
// collectors. The last argument, force, is ignored.
//
// It writes a vendor column, so gs728tpp gives an error wrapping
// [model.ErrUnsupportedCapability]. The Python project found the column writable
// on m4300-24x, gsm7252ps and gsm7228ps on 2026-08-02, by writing back the value
// each already had.
func (w *Writer) SetSyslogEnabled(ctx context.Context, enabled bool, _ bool) error {
	if !HasVendorOids(w.model) {
		return fmt.Errorf(
			"model %q registers no Netgear vendor OID subtree, and the logging columns are vendor-only: %w",
			w.model.Key, model.ErrUnsupportedCapability,
		)
	}
	vendor, err := GetVendorOids(w.model)
	if err != nil {
		return err
	}
	before, err := w.reader.GetSyslog(ctx)
	if err != nil {
		return err
	}
	value := 2
	if enabled {
		value = 1
	}
	vb, err := NewSetVarbind(vendor.SyslogAdminMode, value, "i")
	if err != nil {
		return err
	}
	if err := w.client.SetMany(ctx, []SetVarbind{vb}); err != nil {
		return err
	}
	after, err := w.reader.GetSyslog(ctx)
	if err != nil {
		return model.NotReadBack("the syslog settings", err)
	}
	if after.Enabled != enabled {
		return &model.WriteVerificationError{
			Msg:    fmt.Sprintf("syslog enabled is %v after writing %v", after.Enabled, enabled),
			Before: before,
			After:  after,
		}
	}
	return nil
}

// AddSyslogCollector always returns an error wrapping
// [model.ErrUnsupportedCapability]. Add a collector over the CLI, if the model has one.
//
// The agent refuses to create the row. On an m4300-24x (10.1.5.13, FASTPATH
// 12.0.13.8, 2026-08-05) the Python project tried five ways of creating one, and
// each was answered with inconsistentValue or commitFailed. The same agent does
// let a row be deleted.
func (w *Writer) AddSyslogCollector(_ context.Context, _ string, _, _ int, _ bool) error {
	reason := "the SNMP agent of an M4300-24X refused to create a syslog collector, and we know of nobody who tried it on this model"
	if w.model.Key == "m4300-24x" {
		reason = "this SNMP agent refuses to create a syslog collector (measured: createAndGo and createAndWait give inconsistentValue, the values alone commitFailed)"
	}
	if w.model.HasBackend(model.BackendTelnet) {
		reason += "; the command line can add one"
	}
	return fmt.Errorf("model %q: %s: %w", w.model.Key, reason, model.ErrUnsupportedCapability)
}

// RemoveSyslogCollector deletes the collector whose address is exactly host, as
// [Reader.GetSyslog] reports it. The last argument, force, is ignored.
//
// If there is no such collector it returns an error wrapping [model.ErrSNMP]
// and writes nothing. On gs728tpp it returns an error wrapping
// [model.ErrUnsupportedCapability]. If host is listed more than once, only the
// first row is deleted, and the check afterwards then fails.
//
// The Python project removed a collector this way from an m4300-24x (10.1.5.13)
// on 2026-08-05, and the switch's CLI confirmed it.
func (w *Writer) RemoveSyslogCollector(ctx context.Context, host string, _ bool) error {
	if !HasVendorOids(w.model) {
		return fmt.Errorf(
			"model %q registers no Netgear vendor OID subtree, and the logging columns are vendor-only: %w",
			w.model.Key, model.ErrUnsupportedCapability,
		)
	}
	vendor, err := GetVendorOids(w.model)
	if err != nil {
		return err
	}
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
		// A PRECONDITION failure, not a capability limit -- the backend can
		// serve this op, the switch simply has no such row.
		return errSNMP("no syslog collector for %q to remove", host)
	}
	if row.Index == nil {
		// The SNMP reader always fills Index; a SyslogServer from another
		// backend landing here would not.
		return errSNMP("the syslog collector for %q carries no table index", host)
	}
	vb, err := NewSetVarbind(fmt.Sprintf("%s.%d", vendor.SyslogHostStatus, *row.Index), RowStatusDestroy, "i")
	if err != nil {
		return err
	}
	if err := w.client.Set(ctx, vb); err != nil {
		return err
	}
	after, err := w.reader.GetSyslog(ctx)
	if err != nil {
		return model.NotReadBack("the syslog settings", err)
	}
	for _, s := range after.Servers {
		if s.Host == host {
			return &model.WriteVerificationError{
				Msg:    fmt.Sprintf("syslog collector %q is still configured after destroy", host),
				Before: before.Servers,
				After:  after.Servers,
			}
		}
	}
	return nil
}

// SetService always returns an error wrapping [model.ErrUnsupportedCapability]. No
// SNMP object for the management services has been located.
func (w *Writer) SetService(_ context.Context, _ model.Service, _ bool, _ bool) (model.SetServiceResult, error) {
	return model.SetServiceResult{}, fmt.Errorf(
		"model %q: turning services on and off is implemented over the command line only: %w",
		w.model.Key, model.ErrUnsupportedCapability,
	)
}

// GenerateSSHHostKey always returns an error wrapping [model.ErrUnsupportedCapability].
func (w *Writer) GenerateSSHHostKey(_ context.Context, _ model.SSHKeyType, _ bool) (model.SSHHostKeyResult, error) {
	return model.SSHHostKeyResult{}, fmt.Errorf("model %q: host keys are generated and deleted over telnet only: %w", w.model.Key, model.ErrUnsupportedCapability)
}

// DeleteSSHHostKey always returns an error wrapping [model.ErrUnsupportedCapability].
func (w *Writer) DeleteSSHHostKey(_ context.Context, _ model.SSHKeyType, _ bool) (model.SSHHostKeyResult, error) {
	return model.SSHHostKeyResult{}, fmt.Errorf("model %q: host keys are generated and deleted over telnet only: %w", w.model.Key, model.ErrUnsupportedCapability)
}

// UploadSSHHostKeySCP always returns an error wrapping [model.ErrUnsupportedCapability].
func (w *Writer) UploadSSHHostKeySCP(_ context.Context, _ model.SCPHostKey, _ bool) (model.SSHHostKeyResult, error) {
	return model.SSHHostKeyResult{}, fmt.Errorf("model %q: a host key is copied over telnet only: %w", w.model.Key, model.ErrUnsupportedCapability)
}

// GenerateHTTPSCertificate always returns an error wrapping [model.ErrUnsupportedCapability].
func (w *Writer) GenerateHTTPSCertificate(_ context.Context, _ bool) (model.HTTPSCertificateResult, error) {
	return model.HTTPSCertificateResult{}, fmt.Errorf("model %q: the certificate is generated and deleted over ssh and telnet only: %w", w.model.Key, model.ErrUnsupportedCapability)
}

// DeleteHTTPSCertificate always returns an error wrapping [model.ErrUnsupportedCapability].
func (w *Writer) DeleteHTTPSCertificate(_ context.Context, _ bool) (model.HTTPSCertificateResult, error) {
	return model.HTTPSCertificateResult{}, fmt.Errorf("model %q: the certificate is generated and deleted over ssh and telnet only: %w", w.model.Key, model.ErrUnsupportedCapability)
}

// SetPVID sets the VLAN given to untagged frames arriving on a port. It does
// not change the port's membership of the VLAN. A protected port needs force.
//
// If the VLAN does not exist it returns an error wrapping [model.ErrSNMP] and
// writes nothing. The switch does not check this itself: a GS728TPP (10.2.5.10,
// firmware 6.0.1.30, 2026-08-03) accepted a PVID with no VLAN behind it.
//
// Only the PVID is read back. What an M4300 does with it on an access or trunk
// port, where the mode decides the PVID, is not known.
func (w *Writer) SetPVID(ctx context.Context, port, vlan int, force bool) error {
	if err := w.checkPort(port); err != nil {
		return err
	}
	if err := model.CheckVLANID(vlan, model.ErrSNMP); err != nil {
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
		return errSNMP("VLAN %d does not exist", vlan)
	}
	before, err := w.reader.GetPVIDs(ctx)
	if err != nil {
		return err
	}
	vb, err := NewSetVarbind(fmt.Sprintf("%s.%d", Dot1qPvid, port), vlan, "u")
	if err != nil {
		return err
	}
	if err := w.client.Set(ctx, vb); err != nil {
		return err
	}
	after, err := w.reader.GetPVIDs(ctx)
	if err != nil {
		return model.NotReadBack(fmt.Sprintf("the PVID of port %d", port), err)
	}
	found := false
	for _, p := range after {
		if p.Port == port && p.Vlan == vlan {
			found = true
			break
		}
	}
	if !found {
		return &model.WriteVerificationError{
			Msg:    fmt.Sprintf("PVID for port %d did not read back as %d", port, vlan),
			Before: before,
			After:  after,
		}
	}
	return nil
}
