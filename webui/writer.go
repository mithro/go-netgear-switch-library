package webui

// writer.go: model-driven web-UI write facade, ported field-for-field from
// src/netgear_switch/http_write.py at pin b26eb1f in
// python-netgear-switch-library (frozen snapshot worktree
// go-port-pin-b26eb1f). Any discrepancy between this file and that pin is a
// bug in this file, not a deliberate deviation, unless called out in a
// comment. Cert upload (upload_certificate + its helpers) lives in cert.go,
// a deliberate split from the Python source's single http_write.py.
//
// Every mutating op here: (1) enforces protected ports on a disruptive
// per-port op unless force=true; (2) GETs the target page to scrape a fresh
// CSRF token where the dialect needs one; (3) POSTs the encoded form; (4)
// re-GETs and re-parses to confirm the change actually took, returning
// *model.WriteVerificationError on divergence -- NEVER silently succeeding.
// FASTPATH applies additionally check the page's own err_flag/err_msg
// (Writer.apply): these pages answer HTTP 200 even when they
// refuse a write.
//
// Unlike snmp.Writer's CyclePoE/ClearPoEFault (which poll with injectable
// deadlines, snmp.PoeCycleTimeouts), CyclePoE/ClearPoEFault below take no
// timeouts parameter: on every dialect but ONE, HTTP's mechanism is
// fire-and-forget (a hidden write-only "Port Reset" column, or the Plus
// CGI's reset form) with no polling loop, mirroring Python's cycle_poe/
// clear_poe_fault accepting a timeouts parameter purely so the
// SnmpWriter|NsdpWriter|HttpWriter union typechecks -- it is unused there
// too. This package deliberately does not import the snmp package to avoid
// a needless cross-backend dependency; the eventual backend_http.go adapter
// (root package, which already imports snmp) is expected to drop the
// timeouts argument when satisfying BackendWriter.CyclePoE/ClearPoEFault,
// exactly as backend_nsdp.go's adapter does for nsdp.Writer (which has no
// CyclePoE/ClearPoEFault of its own at all -- see nsdp/writer.go's package
// doc comment).
//
// The ONE exception is the GoAhead dialect (gs728tpp): that UI has no reset
// control at all (see poeAdminBody's doc comment, goahead_write.go), so
// CyclePoE/ClearPoEFault drive an admin off-then-on re-arm THAT IS
// genuinely verifiable -- goaheadPoERearm below polls the port's detect
// status afterward, mirroring Python's _goahead_poe_rearm (http_write.py,
// pin b26eb1f / commit f8a890f) exactly, using package-local default
// timeouts (goaheadPoEOnTimeout/goaheadPoEPollInterval) and an injectable
// Writer.clock/sleep pair (WithClock below, mirroring snmp.WithClock)
// rather than a caller-supplied PoeCycleTimeouts: this package's exported
// CyclePoE/ClearPoEFault signature has no timeouts parameter (the design
// decision above), so there is nowhere for a caller to thread one through.
//
// SetPVID/CreateVlan/DeleteVlan verify with ParseGS105PEPVIDs/ParseVLANIDs:
// only the GS105PE reaches those paths. The GS305EP (vlan_gs305ep.go), GS110EMX
// and GS728TPP have their own, and the FASTPATH models are refused.

import (
	"context"
	"errors"
	"fmt"
	"net"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/mithro/go-netgear-switch-library/internal/adminmode"
	"github.com/mithro/go-netgear-switch-library/internal/mgmtip"
	"github.com/mithro/go-netgear-switch-library/model"
)

// --- FASTPATH XUI column coordinates, mirroring http_write.py's module
// constants verbatim (lines 358-397) ---

const (
	xuiPortAdmin  = "v_1_2_6"
	xuiPortIfname = "v_1_2_1"

	xuiPoEIfname     = "v_1_2_1"
	xuiPoEAdmin      = "v_1_2_2"
	xuiPoEReset      = "v_1_2_20"
	xuiPoEResetValue = "Reset"

	xuiEnableValue  = "Enable"
	xuiDisableValue = "Disable"
)

// xuiPoEApplyOmits/xuiPoEResetOmits mirror Python's
// _XUI_POE_APPLY_OMITS/_XUI_POE_RESET_OMITS: the two PoE buttons' own "shed
// lists" (see writer.go's package doc + dossier D-HTTP-F §2.6) -- APPLY must
// omit the write-only Port Reset column, RESET must omit every config
// column, or the write-only action doubles as an unwanted rewrite.
var (
	xuiPoEApplyOmits = []string{xuiPoEReset}
	xuiPoEResetOmits = func() []string {
		out := make([]string, 0, 18)
		for n := 2; n < 20; n++ {
			out = append(out, fmt.Sprintf("v_1_2_%d", n))
		}
		return out
	}()
)

// xuiEnabled mirrors Python forms/_xui_enabled: the wire value of both
// admin-mode columns.
func xuiEnabled(v bool) string {
	if v {
		return xuiEnableValue
	}
	return xuiDisableValue
}

// fastpathIfnames returns the ifName spellings a FASTPATH page may use for
// physical port, mirroring Python's _fastpath_ifnames: the Fully-Managed/
// M4300 firmwares write "1/0/N", the Smart-Managed-Pro S3300 writes "1/gN"
// (and "1/xgN" for its 10G ports). Both are tried and the row is confirmed
// by MATCHING the device's own cell, never by computing a row index from
// the port number.
func fastpathIfnames(port int) []string {
	return []string{
		fmt.Sprintf("1/0/%d", port),
		fmt.Sprintf("1/g%d", port),
		fmt.Sprintf("1/xg%d", port),
	}
}

// errNoPort refuses a write to a port the switch does not list on the page the
// write needs. ports is what the page does list. A writer must check this before
// it sends anything: a missing port has no description, is in no VLAN and gives
// no PoE, so writing exactly that to it would pass verification.
func errNoPort(what string, port int, ports any) error {
	return fmt.Errorf("%s: port %d is not on this page (it renders %v): %w", what, port, ports, model.ErrConfig)
}

// findXUIRow returns the row of page whose column names physical port, or
// errNoPort naming what was rendered, mirroring Python's _find_xui_row (which
// raises UnsupportedCapabilityError).
func findXUIRow(page XuiListPage, port int, column, what string) (XuiRow, error) {
	for _, ifname := range fastpathIfnames(port) {
		if row, ok := page.RowFor(column, ifname); ok {
			return row, nil
		}
	}
	rendered := make([]string, 0, len(page.Rows))
	for _, r := range page.Rows {
		v, _ := r.Field(column)
		rendered = append(rendered, v)
	}
	sort.Strings(rendered)
	return XuiRow{}, errNoPort(what, port, rendered)
}

// apply submits a change and judges the reply. It returns nil only if nothing
// in the reply says that the change was not made; what names the change.
//
// The FASTPATH pages answer HTTP 200 even when they refuse, and say so in their
// hidden err_flag and err_msg, which every captured page has and its own script
// checks. A reply without an err_flag is therefore not one of these pages.
//
// What a Plus switch (GS305EP, GS105PE) answers a change with was never
// captured, except on the PoE page, see applyGS305EP. Refusing what looks odd
// would be a guess that could fail good writes, so only the login page is
// recognised. The callers read the change back. Reboot does not use apply.
func (w *Writer) apply(ctx context.Context, path string, form map[string]string, what string) error {
	reply, err := w.session.PostForm(ctx, path, form)
	if err != nil {
		return errWrite(what, err)
	}
	if isLoginPage(w.spec, reply) {
		return errLoginReply(what)
	}
	if !isFastpathDialect(w.spec) {
		return nil
	}
	if !fastpathErrFlagRE.MatchString(reply) {
		return errUnknownReply(what)
	}
	if msg, refused := ParseFastpathErr(reply); refused {
		return fmt.Errorf("switch refused %s: %s: %w", what, msg, model.ErrHTTP)
	}
	return nil
}

// errUnknownReply is a change answered by a page that is not a reply to it.
func errUnknownReply(what string) error {
	return errUnexpectedPage("%s: the change was sent, but the switch's reply was not recognised, so it is not known whether it was applied", what)
}

// errLoginReply is a change answered by the login page.
func errLoginReply(what string) error {
	return errHTTPAuth("%s: the change was sent, but the switch answered with its login page, so the session is gone and it is not known whether the change was applied", what)
}

// errSentUnverified is errUnverified for a change whose reply does not show that
// the switch accepted it.
func errSentUnverified(what string, err error) error {
	return fmt.Errorf("%s: the change was sent, but it is not known whether it was applied, because it could not be read back: %w", what, err)
}

// requireFastpathMembershipFor mirrors Python's
// _require_fastpath_membership_for: refuse a membership page showing a
// DIFFERENT VLAN than requested (see reader.go's checkFastpathMembershipIsFor,
// which this duplicates for the write path's own error wording -- Python
// keeps two near-identical checks too, _check_fastpath_membership_is_for on
// the read side and _require_fastpath_membership_for on the write side). Unlike
// Python, it also refuses a page that names no VLAN: the write sends the whole port
// list, so it would give vlan the members of whichever VLAN that is.
func requireFastpathMembershipFor(page FastpathMembership, vlan int, path string) error {
	if page.VlanID == nil {
		return errUnexpectedPage(
			"%s: asked for VLAN %d but the page does not say which VLAN it shows -- refusing to edit its membership", path, vlan)
	}
	if *page.VlanID != vlan {
		return errUnexpectedPage(
			"%s: asked for VLAN %d but the page shows VLAN %d -- refusing to write to the wrong VLAN", path, vlan, *page.VlanID)
	}
	return nil
}

// poeResetButton returns the PoE page's reset/power-cycle button field,
// mirroring Python's _poe_reset_button: "v_2_1_3" on every managed model,
// but only present when the page actually renders a button there (an
// honest capability check, not an invented one).
func poeResetButton(page XuiListPage, modelKey string) (string, error) {
	if _, ok := page.Buttons["v_2_1_3"]; ok {
		return "v_2_1_3", nil
	}
	names := make([]string, 0, len(page.Buttons))
	for k := range page.Buttons {
		names = append(names, k)
	}
	sort.Strings(names)
	return "", fmt.Errorf("model %q PoE page has no reset button (it renders %v): %w", modelKey, names, model.ErrUnsupportedCapability)
}

// vlanCheckboxRE/vlanCheckboxIndex mirror Python's _vlan_checkbox_index:
// scans STANDARD-dialect 8021qCf.cgi checkbox inputs named "vlanckN" whose
// value is the VLAN ID, returning the N whose value matches vlan.
var vlanCheckboxRE = regexp.MustCompile(`name="vlanck(\d+)"[^>]*value="(\d+)"`)

func vlanCheckboxIndex(html string, vlan int) (int, bool) {
	for _, m := range vlanCheckboxRE.FindAllStringSubmatch(html, -1) {
		v, err := strconv.Atoi(m[2])
		if err != nil {
			continue
		}
		if v == vlan {
			idx, err := strconv.Atoi(m[1])
			if err != nil {
				continue
			}
			return idx, true
		}
	}
	return 0, false
}

// requireXUIMgmtFields returns (page path, field map) for a model's mgmt-IP
// write, or an error wrapping model.ErrUnsupportedCapability, mirroring
// Python's _require_xui_mgmt_fields.
func requireXUIMgmtFields(spec *HTTPModelSpec) (string, *XuiMgmtIPFields, error) {
	if spec.MgmtIPPath == "" || spec.MgmtIPFields == nil {
		return "", nil, fmt.Errorf("model %q has no known web management-IP form (no MgmtIPPath/MgmtIPFields in its endpoint spec): %w", spec.ModelKey, model.ErrUnsupportedCapability)
	}
	return spec.MgmtIPPath, spec.MgmtIPFields, nil
}

// mgmtIPChanges returns the field overrides for a STATIC mgmt-IP apply,
// mirroring Python's _mgmt_ip_changes: the method field is set FIRST (map
// iteration order is irrelevant on the wire since these are POST form
// fields, but the comment matters) -- see forms.go's XuiFormApplyForm doc
// comment for why the method must accompany the address for the firmware to
// treat the address boxes as meaningful at all.
func mgmtIPChanges(fields *XuiMgmtIPFields, address, netmask, gateway string) map[string]string {
	return map[string]string{
		fields.Mode:    fields.StaticValue,
		fields.Address: address,
		fields.Netmask: netmask,
		fields.Gateway: gateway,
	}
}

// requireCSRF returns html's CSRF hash or raises honestly, mirroring
// Python's _csrf.
//
// The Plus login page has a hash too, but it is no use for a write.
func requireCSRF(spec *HTTPModelSpec, html string) (string, error) {
	if isLoginPage(spec, html) {
		return "", errHTTPAuth("the switch answered with its login page; nothing was changed")
	}
	token, ok := ParseCSRFHash(html)
	if !ok {
		return "", errUnexpectedPage("no CSRF 'hash' token on page before write")
	}
	return token, nil
}

// requireCSRFDialect refuses op on a dialect whose pages carry no CSRF token, for a
// write that needs one. Nothing has been sent then.
func requireCSRFDialect(spec *HTTPModelSpec, modelKey, op string) error {
	if !DialectHasCSRFHash(spec.HTMLDialect) {
		return fmt.Errorf("model %q web UI carries no CSRF 'hash' token, which the HTTP %s writer requires: %w", modelKey, op, model.ErrUnsupportedCapability)
	}
	return nil
}

// pvidLookupMap builds a port->vlan lookup from pairs, for set_pvid's
// verify step.
func pvidLookupMap(pairs []model.Pvid) map[int]int {
	m := make(map[int]int, len(pairs))
	for _, p := range pairs {
		m[p.Port] = p.Vlan
	}
	return m
}

// sortedRowPorts returns rows' keys in ascending order, for an honest
// "it renders %v" capability-check message.
func sortedRowPorts(rows map[int]map[string]string) []int {
	out := make([]int, 0, len(rows))
	for p := range rows {
		out = append(out, p)
	}
	sort.Ints(out)
	return out
}

// --- Writer ---

// Writer changes the configuration of one switch through its web interface.
//
// Unless a method says otherwise, it reads the setting back and returns a
// [*model.WriteVerificationError] if the switch does not show the new value.
// The change may have been made even when an error is returned, for example
// when the connection is lost after the request; the error then says that the
// change was sent or accepted. No method sends a separate request to save the
// running configuration. Where [HTTPModelSpec].LoginSavesConfig is true, the login before
// a change saves what was there before it, and the next login saves the change. That is
// inferred from logins that were watched; none was watched with a change after it.
//
// Methods with a force argument return an error wrapping
// [model.ErrProtectedPort] for a port given to [WithProtectedPorts], unless
// force is true. An operation the model does not support returns an error
// wrapping [model.ErrUnsupportedCapability]. A port that the switch's page does
// not list returns one wrapping [model.ErrConfig], and nothing is changed.
type Writer struct {
	session        Session
	spec           *HTTPModelSpec
	model          *model.SwitchModel
	protectedPorts map[int]bool

	// clock/sleep are the injectable time seam goaheadPoERearm's poll loop
	// uses (see WithClock below); they default to time.Now/
	// defaultGoAheadSleep and are otherwise unused by every other Writer
	// method -- no other GoAhead write, and no non-GoAhead write on any
	// dialect, polls at all.
	clock func() time.Time
	sleep func(ctx context.Context, d time.Duration) error
}

// WriterOption changes an optional setting of [NewWriter].
type WriterOption func(*Writer)

// WithProtectedPorts makes the per-port methods refuse these ports unless they
// are called with force. Use it for the port that the management connection
// runs over. [Writer.CreateVlan] and [Writer.DeleteVlan] do not check it.
func WithProtectedPorts(ports ...int) WriterOption {
	return func(w *Writer) {
		for _, p := range ports {
			w.protectedPorts[p] = true
		}
	}
}

// NewWriter returns a Writer for a switch of model m. It sends nothing. The
// error wraps [model.ErrUnsupportedCapability] if m has no web interface here.
func NewWriter(session Session, m *model.SwitchModel, opts ...WriterOption) (*Writer, error) {
	spec, err := HTTPSpec(m)
	if err != nil {
		return nil, err
	}
	w := &Writer{
		session:        session,
		spec:           spec,
		model:          m,
		protectedPorts: make(map[int]bool),
		clock:          time.Now,
		sleep:          defaultGoAheadSleep,
	}
	for _, opt := range opts {
		opt(w)
	}
	return w, nil
}

// defaultGoAheadSleep is the production Sleep implementation goaheadPoERearm
// uses: it waits for d (a no-op if d <= 0) unless ctx is cancelled first, in
// which case it returns ctx.Err() -- mirrors snmp package's defaultSleep
// (writer_cycle.go) exactly, letting a caller's context cancellation abort a
// stuck poll loop.
func defaultGoAheadSleep(ctx context.Context, d time.Duration) error {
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

// WithClock replaces the clock and the sleep function used while waiting for a
// PoE port to come back on a gs728tpp. It is meant for tests. A nil argument
// keeps the default.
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

// guard refuses port when it is protected and force is false, mirroring
// Python's HttpWriter._guard verbatim (including the exact message text).
// It also refuses a port above the model's PortCount, whatever force says, as the other
// backends do. That is an upper bound: which ports a page has only the switch can say.
func (w *Writer) guard(port int, force bool) error {
	if port < 1 || port > w.model.PortCount {
		return fmt.Errorf("port %d is outside 1-%d, the port range of model %q: %w", port, w.model.PortCount, w.model.Key, model.ErrConfig)
	}
	if w.protectedPorts[port] && !force {
		return fmt.Errorf("port %d is protected on %q; pass force=true: %w", port, w.model.Key, model.ErrProtectedPort)
	}
	return nil
}

// poeAdmin reads port's current PoE admin-enabled state, mirroring Python's
// HttpWriter._poe_admin.
func (w *Writer) poeAdmin(ctx context.Context, port int) (bool, error) {
	status, err := w.poeStatus(ctx, port)
	if err != nil {
		return false, err
	}
	return status.AdminEnabled, nil
}

// poeStatus returns the state of port from the PoE status page. It does not read
// the configuration, nor the values of other ports, and a power it cannot read
// is no error. A port the page does not list is one.
func (w *Writer) poeStatus(ctx context.Context, port int) (*model.PoEStatus, error) {
	path, err := requirePath(w.model.Key, w.spec.PoEStatusPath, "PoE status")
	if err != nil {
		return nil, err
	}
	html, err := w.session.GetPage(ctx, path)
	if err != nil {
		return nil, err
	}
	rows, err := poeRows(w.spec, html)
	if err != nil {
		return nil, err
	}
	row, err := poeRowOf(rows, port)
	if err != nil {
		return nil, err
	}
	status, err := row.State()
	if err != nil {
		return nil, err
	}
	return &status, nil
}

// SetPoE switches PoE on or off for port. Supported by gs305ep, gsm7228ps,
// gsm7252ps, m4300-16x and gs728tpp.
//
// On the gs305ep the request also carries the port's priority, power mode, power
// limit and detection settings. They are read first and sent back as they are; if
// one cannot be read, by this package or by the switch itself, nothing is sent and
// the error wraps [model.ErrHTTPUnexpectedPage]. The request has one more field,
// DISCONNECT_TYP, that the captured page of a GS305EP does not have. It is sent
// empty. If the switch keeps such a setting without showing it, this might change
// it, and the check afterwards would not see that.
func (w *Writer) SetPoE(ctx context.Context, port int, on, force bool) error {
	if isGoAheadDialect(w.spec) {
		if err := w.guard(port, force); err != nil {
			return err
		}
		return w.goaheadPoEAdmin(ctx, port, on)
	}
	path, err := requirePath(w.model.Key, w.spec.PoEConfigPath, "web PoE config")
	if err != nil {
		return err
	}
	if err := w.guard(port, force); err != nil {
		return err
	}
	if isFastpathDialect(w.spec) {
		return w.xuiPoEAdmin(ctx, path, port, on)
	}
	return w.changeGS305EPPoE(ctx, path, port, &on, model.PoEConfig{})
}

// xuiPoEAdmin drives poeInterfaceConfiguration.html's admin-mode column,
// mirroring Python HttpWriter._xui_poe_admin (http_write.py:537-570) -- the
// gsm7252ps PoE-over-HTTP fix (dossier D-HTTP-F §2.6): the page's own nav
// block MUST ride along (XuiRowApplyForm always sends page.Nav) and the
// write-only Port Reset column must NOT (xuiPoEApplyOmits).
func (w *Writer) xuiPoEAdmin(ctx context.Context, path string, port int, on bool) error {
	html, err := w.session.GetPage(ctx, path)
	if err != nil {
		return err
	}
	row, err := w.applyXUIPoE(ctx, path, html, port, map[string]string{xuiPoEAdmin: xuiEnabled(on)},
		fmt.Sprintf("PoE port %d admin -> %v", port, on))
	if err != nil {
		return err
	}
	before, _ := row.Field(xuiPoEAdmin)
	after, err := w.poeAdmin(ctx, port)
	if err != nil {
		return errUnverified(fmt.Sprintf("PoE port %d", port), err)
	}
	if after != on {
		return &model.WriteVerificationError{
			Msg:    fmt.Sprintf("PoE port %d did not read back as on=%v on %s", port, on, path),
			Before: before, // the row's own pre-write text ("Enable"/"Disable"), mismatched in TYPE from After (bool) -- a Python source quirk (before is a string, after is a bool) preserved verbatim.
			After:  after,
		}
	}
	return nil
}

// applyXUIPoE sends the row of port as html, the page at path, has it, but for
// changes. It returns that row.
func (w *Writer) applyXUIPoE(ctx context.Context, path, html string, port int, changes map[string]string, what string) (XuiRow, error) {
	page, err := ParseXUIListPage(html, path)
	if err != nil {
		return XuiRow{}, err
	}
	row, err := findXUIRow(page, port, xuiPoEIfname, fmt.Sprintf("%q PoE", w.model.Key))
	if err != nil {
		return XuiRow{}, err
	}
	body, err := XuiRowApplyForm(page, row, changes, "v_2_1_2", xuiPoEApplyOmits)
	if err != nil {
		return XuiRow{}, err
	}
	return row, w.apply(ctx, page.Action, body, what)
}

// CyclePoE turns the power of a PoE port off and on again. It supports the same
// models as [Writer.SetPoE].
//
// On the gs305ep and the managed models it presses the reset button of the page
// and returns when the switch has answered. It does not check that the port
// came back.
//
// The gs728tpp has no such button, so PoE is switched off and on, and the
// method waits up to 60 seconds for the port: until it delivers power if it did
// so before, and otherwise until it is searching for a device. PoE is then on,
// even if it was off before. If the method fails or ctx ends in between, it
// puts PoE back as it was, which takes up to another 60 seconds and goes on
// after ctx has ended. The error says how PoE was left.
func (w *Writer) CyclePoE(ctx context.Context, port int, force bool) error {
	if isGoAheadDialect(w.spec) {
		if err := w.guard(port, force); err != nil {
			return err
		}
		return w.goaheadPoERearm(ctx, port, goaheadPoECycleComplete, "did not come back after the power cycle")
	}
	path, err := requirePath(w.model.Key, w.spec.PoEConfigPath, "web PoE config")
	if err != nil {
		return err
	}
	if err := w.guard(port, force); err != nil {
		return err
	}
	if isFastpathDialect(w.spec) {
		return w.xuiPoEReset(ctx, path, port)
	}
	return w.resetGS305EPPoE(ctx, path, port)
}

// ClearPoEFault makes a PoE port detect its device again, which clears a fault.
// The web interfaces have no separate action for this, so it does the same as
// [Writer.CyclePoE], and a device on the port loses power. On the gs728tpp it
// succeeds once the port is delivering power or searching for a device.
func (w *Writer) ClearPoEFault(ctx context.Context, port int, force bool) error {
	if isGoAheadDialect(w.spec) {
		if err := w.guard(port, force); err != nil {
			return err
		}
		return w.goaheadPoERearm(ctx, port, goaheadPoEFaultCleared, "still in FAULT after clear")
	}
	path, err := requirePath(w.model.Key, w.spec.PoEConfigPath, "web PoE config")
	if err != nil {
		return err
	}
	if err := w.guard(port, force); err != nil {
		return err
	}
	if isFastpathDialect(w.spec) {
		return w.xuiPoEReset(ctx, path, port)
	}
	return w.resetGS305EPPoE(ctx, path, port)
}

// xuiPoEReset presses the FASTPATH PoE page's per-port RESET for port,
// mirroring Python HttpWriter._xui_poe_reset (http_write.py:624-649). No
// verify-after-write: v_1_2_20 is a WRITE-ONLY field with no persistent
// state to read back (exactly like cycle_poe on every other backend) --
// what IS checked is the page's own err_flag/err_msg.
func (w *Writer) xuiPoEReset(ctx context.Context, path string, port int) error {
	html, err := w.session.GetPage(ctx, path)
	if err != nil {
		return err
	}
	page, err := ParseXUIListPage(html, path)
	if err != nil {
		return err
	}
	row, err := findXUIRow(page, port, xuiPoEIfname, fmt.Sprintf("%q PoE", w.model.Key))
	if err != nil {
		return err
	}
	button, err := poeResetButton(page, w.model.Key)
	if err != nil {
		return err
	}
	body, err := XuiRowApplyForm(page, row, map[string]string{xuiPoEReset: xuiPoEResetValue}, button, xuiPoEResetOmits)
	if err != nil {
		return err
	}
	return w.apply(ctx, page.Action, body, fmt.Sprintf("PoE reset of port %d", port))
}

// --- GoAhead XML API (GS728TPP) PoE -- pin b26eb1f / commit f8a890f ------

// goaheadPoEOnTimeout/goaheadPoEPollInterval are goaheadPoERearm's
// injectable-by-default poll deadlines, mirroring Python's
// PoeCycleTimeouts() default (snmp_write.py: off_timeout=30/on_timeout=60/
// poll_interval=2, matching snmp.DefaultPoeCycleTimeouts) -- only
// on_timeout/poll_interval are used here since, unlike SnmpWriter._poe_
// rearm, _goahead_poe_rearm has no separate "poll until off" phase: each
// admin write is already synchronously verified by goaheadPoEAdmin before
// the next one is sent (an ordinary GET/POST/GET, not a poll loop), so only
// the FINAL detect-recovery wait needs a deadline.
const (
	goaheadPoEOnTimeout    = 60 * time.Second
	goaheadPoEPollInterval = 2 * time.Second
)

// goaheadPoEAdmin sets port's PoE admin state via PoEPSEInterfaceList and
// verifies the readback, mirroring Python HttpWriter._goahead_poe_admin
// (http_write.py, pin b26eb1f). The single-write primitive SetPoE's GoAhead
// branch uses directly, and goaheadPoERearm below drives TWICE (off, then
// on) for CyclePoE/ClearPoEFault.
func (w *Writer) goaheadPoEAdmin(ctx context.Context, port int, on bool) error {
	before, err := w.poeAdmin(ctx, port)
	if err != nil {
		return err
	}
	return w.goaheadPoEWrite(ctx, port, before, on)
}

// goaheadPoEWrite is goaheadPoEAdmin for a caller that already knows the state
// before.
func (w *Writer) goaheadPoEWrite(ctx context.Context, port int, before, on bool) error {
	body := poeAdminBody(portInterfaceName(port), on)
	if err := w.goaheadWrite(ctx, body, fmt.Sprintf("PoE port %d admin -> %v", port, on)); err != nil {
		return err
	}
	after, err := w.poeAdmin(ctx, port)
	if err != nil {
		state := "off"
		if on {
			state = "on"
		}
		return errUnverified(fmt.Sprintf("turning PoE of port %d %s", port, state), err)
	}
	if after != on {
		return &model.WriteVerificationError{
			Msg:    fmt.Sprintf("PoE port %d did not read back as on=%v", port, on),
			Before: before,
			After:  after,
		}
	}
	return nil
}

// goaheadPoECycleComplete reports whether a power-cycled port has finished
// coming back. A thin wrapper around model.PoeCycleComplete -- the SAME
// predicate snmp.Writer's CyclePoE now uses (python-netgear-switch-library
// commit f8a890f: "models.poe_cycle_complete, shared by both writers because
// 'has it come back' is a property of the port, not of the protocol")
// -- kept as its own named function here (rather than calling
// model.PoeCycleComplete directly at goaheadPoERearm's one call site) purely
// so this package's own white-box test (writer_internal_test.go) has a
// package-local symbol to exercise without reaching into package model.
// ClearPoEFault has its own, goaheadPoEFaultCleared. (Python's
// _goahead_poe_rearm uses this one for both.)
func goaheadPoECycleComplete(before, now *model.PoEStatus) bool {
	return model.PoeCycleComplete(before, now)
}

// goaheadPoEFaultCleared reports whether a port is out of FAULT and detecting
// again, whatever it did before: poeRecovered in package snmp.
func goaheadPoEFaultCleared(_, now *model.PoEStatus) bool {
	return now.Detect == model.PoEDetectDelivering || now.Detect == model.PoEDetectSearching
}

// goaheadPoERearm power-cycles port's PD by driving its admin state off
// then on, mirroring Python HttpWriter._goahead_poe_rearm (http_write.py,
// pin b26eb1f / commit f8a890f) -- CyclePoE and ClearPoEFault's shared
// GoAhead mechanism (this file's package doc comment explains why this is
// the ONE GoAhead write that genuinely polls). This UI publishes NO PoE
// reset control -- Behaviour/UnitsPoe.js has no reset/cycle/reboot action
// and the page's only buttons are Refresh, Cancel and Apply -- so a power
// cycle is an admin re-arm of the same field: the mechanism snmp.Writer
// already uses on agents with no reset column (see snmp/writer_cycle.go's
// poeRearm).
//
// Two SEPARATE writes (each verified by goaheadPoEWrite), then a
// poll for the port to come back using goaheadPoECycleComplete, checked
// BEFORE ever sleeping so an already-recovered port returns on the very
// first check with zero sleeps.
//
// Any failure after the off write is sent, a cancelled ctx included, goes
// through restoreGoAheadPoE, so the port is not silently left without power.
//
// recovered says when the port is back, and timedOut what to say if that takes
// longer than goaheadPoEOnTimeout.
func (w *Writer) goaheadPoERearm(ctx context.Context, port int, recovered func(before, now *model.PoEStatus) bool, timedOut string) (retErr error) {
	before, err := w.poeStatus(ctx, port)
	if err != nil {
		return err
	}
	onWrite := onNotSent
	defer func() {
		if retErr != nil {
			retErr = w.restoreGoAheadPoE(ctx, port, before.AdminEnabled, onWrite, retErr)
		}
	}()
	if err := w.goaheadPoEWrite(ctx, port, before.AdminEnabled, false); err != nil {
		return err
	}
	onWrite = onUnconfirmed
	if err := w.goaheadPoEWrite(ctx, port, false, true); err != nil {
		return err
	}
	onWrite = onConfirmed
	deadline := w.clock().Add(goaheadPoEOnTimeout)
	for {
		status, err := w.poeStatus(ctx, port)
		if err != nil {
			return err // PoE itself did read back as on
		}
		if recovered(before, status) {
			return nil
		}
		if !w.clock().Before(deadline) {
			return &model.WriteVerificationError{
				Msg:    fmt.Sprintf("PoE port %d %s within %gs", port, timedOut, goaheadPoEOnTimeout.Seconds()),
				Before: before,
				After:  status,
			}
		}
		if err := w.sleep(ctx, goaheadPoEPollInterval); err != nil {
			return err
		}
	}
}

// goaheadPoERestoreTimeout bounds restoreGoAheadPoE, as poeRestoreTimeout does
// in package snmp.
const goaheadPoERestoreTimeout = 60 * time.Second

// onWriteState is how far goaheadPoERearm's on write got.
type onWriteState int

const (
	onNotSent     onWriteState = iota
	onUnconfirmed              // sent, but not read back as on: the switch may still act on it
	onConfirmed
)

// restoreGoAheadPoE runs after goaheadPoERearm failed with cause. It puts
// port's PoE admin back to wasOn, reads the port back, and returns cause with
// the measured outcome added. It ignores ctx's cancellation, so a cancelled
// cycle returns only after the port has been dealt with. The outcomes and their
// wording are those of restorePoE in package snmp.
//
// Unless the port was on and read back as on, the setting is sent again
// whatever the port reads now: a request whose answer was lost may yet be acted
// on. If the port then still reads as the wrong state, or cannot be read, it is
// sent and read once more. All of this has goaheadPoERestoreTimeout to finish,
// and the web client's limit on useless logins does not apply to it.
func (w *Writer) restoreGoAheadPoE(ctx context.Context, port int, wasOn bool, onWrite onWriteState, cause error) error {
	if !wasOn && onWrite == onNotSent {
		return addToError(cause, fmt.Sprintf("PoE on port %d was already off before this call and was not turned on", port))
	}
	ctx, cancel := context.WithTimeout(withoutLoginLimit(context.WithoutCancel(ctx)), goaheadPoERestoreTimeout)
	defer cancel()

	state, wrong := "on", "OFF"
	if !wasOn {
		state, wrong = "off", "ON"
	}
	send := !wasOn || onWrite != onConfirmed
	if send {
		// If the web session expired, a read logs in again and a write does not.
		// Only the read after the write says how the port was left.
		_, _ = w.poeStatus(ctx, port)
	}
	var writeErr, readErr error
	for range 2 {
		if send {
			writeErr = w.goaheadWrite(ctx, poeAdminBody(portInterfaceName(port), wasOn), fmt.Sprintf("turning PoE port %d back %s", port, state))
		}
		var status *model.PoEStatus
		status, readErr = w.poeStatus(ctx, port)
		if readErr == nil && status.AdminEnabled == wasOn {
			note := fmt.Sprintf("PoE on port %d is %s, as before this call", port, state)
			var notSent *notSentError
			switch {
			case !wasOn:
			case onWrite != onNotSent: // the off write was read back
				note += ", but it was off in between"
			case !errors.As(cause, &notSent):
				note += ", but it may have been off in between"
			}
			return addToError(cause, note)
		}
		send = true
	}
	note := fmt.Sprintf("PoE ON PORT %d WAS LEFT %s", port, wrong)
	if readErr != nil {
		note = fmt.Sprintf("PoE ON PORT %d MAY HAVE BEEN LEFT %s", port, wrong)
	}
	if writeErr != nil {
		note += fmt.Sprintf(": turning it back %s failed: %v", state, writeErr)
	}
	if readErr != nil {
		note += fmt.Sprintf(": its state could not be read: %v", readErr)
	}
	return addToError(cause, note)
}

// addToError adds note to err's message, keeping its type and chain.
func addToError(err error, note string) error {
	var verr *model.WriteVerificationError
	if errors.As(err, &verr) {
		verr.Msg += "; " + note
		return err
	}
	return fmt.Errorf("%w; %s", err, note)
}

// requireVlanExists refuses a PVID pointing at a VLAN this switch does not
// have, mirroring Python HttpWriter._require_vlan_exists (http_write.py:
// 622-644, added by commit 98fb935). A precondition, so nothing is sent
// when it fails.
//
// MEASURED on a GS728TPP (10.2.5.10, firmware 6.0.1.30, 2026-08-03):
// dot1qPvid.17 := a VLAN that does not exist is ACCEPTED, reads back as
// that value, and creates no VLAN -- so verify-after-write cannot catch
// it. Only a precondition can.
//
// Skipped where this UI cannot enumerate VLANs at all (VlanConfigPath ==
// ""): refusing against a list this backend cannot read would be worse
// than the risk it prevents.
//
// The page is read with the same per-dialect parser GetVLANs uses.
func (w *Writer) requireVlanExists(ctx context.Context, vlan int) error {
	if w.spec.VlanConfigPath == "" {
		return nil
	}
	page, err := w.session.GetPage(ctx, w.spec.VlanConfigPath)
	if err != nil {
		return err
	}
	var known []int
	switch {
	case isGoAheadDialect(w.spec):
		names, err := ParseGoAheadVlanNames(page)
		if err != nil {
			return err
		}
		for id := range names {
			known = append(known, id)
		}
	case isFastpathDialect(w.spec):
		vlans, err := parseVlans(w.spec, page)
		if err != nil {
			return err
		}
		for _, v := range vlans {
			known = append(known, v.VlanID)
		}
	default:
		known, err = parseVlanIDs(w.spec, page)
		if err != nil {
			return err
		}
	}
	for _, id := range known {
		if id == vlan {
			return nil
		}
	}
	sort.Ints(known)
	return &vlanError{errUnexpectedPage("VLAN %d does not exist (known: %v)", vlan, known)}
}

// SetPVID sets the PVID of port. The VLAN must exist; if not, the error wraps
// [model.ErrHTTPUnexpectedPage] and nothing is changed. The gs110emx refuses a
// VLAN that the port is not a member of.
//
// On the managed models only the port's row is sent, and afterwards every setting on the
// page is compared, so a change by someone else at that moment is an error too. A port in
// a LAG is refused there with an error wrapping [model.ErrUnsupportedCapability], since
// nobody knows what becomes of it. The Python project ran the same request on a gsm7252ps
// (10.1.5.23, firmware 10.0.0.53, 2026-12-30). There a change took 9 to 12 seconds, and a
// VLAN that the port is not in was accepted.
//
// On the gsm7228ps and m4300-24x this was NEVER RUN ON A REAL SWITCH, and is not held back
// here; see [PVIDWriteUnverified]. There a port with tagged VLANs, which may be a trunk,
// needs force, and a VLAN that the port is not in gives an error wrapping
// [model.ErrConfig]. The m4300-16x is refused, see [PVIDWriteRefusal].
func (w *Writer) SetPVID(ctx context.Context, port, vlan int, force bool) error {
	if reason := PVIDWriteRefusal(w.spec); reason != "" {
		return fmt.Errorf("%s: %w", reason, model.ErrUnsupportedCapability)
	}
	if err := model.CheckVLANID(vlan, model.ErrHTTP); err != nil {
		return err
	}
	if err := w.guard(port, force); err != nil {
		return err
	}
	if isStandardDialect(w.spec) {
		return w.setGS305EPPVID(ctx, port, vlan)
	}
	path, err := requirePath(w.model.Key, w.spec.PvidPath, "port PVIDs")
	if err != nil {
		return err
	}
	if err := w.requireVlanExists(ctx, vlan); err != nil {
		return err
	}
	if isGoAheadDialect(w.spec) {
		return w.setGoAheadPVID(ctx, path, port, vlan)
	}
	if isFastpathDialect(w.spec) {
		return w.setXUIPVID(ctx, path, port, vlan, force)
	}
	if isGS110EMXDialect(w.spec) {
		return w.setGS110EMXPVID(ctx, path, port, vlan)
	}
	page, err := w.session.GetPage(ctx, path)
	if err != nil {
		return err
	}
	beforePairs, err := ParseGS105PEPVIDs(page)
	if err != nil {
		return err
	}
	before, err := pvidOf(beforePairs, port)
	if err != nil {
		return err
	}
	csrf, err := requireCSRF(w.spec, page)
	if err != nil {
		return err
	}
	if err := w.apply(ctx, path, PvidForm(port, vlan, csrf), fmt.Sprintf("PVID for port %d -> %d", port, vlan)); err != nil {
		return err
	}
	afterHTML, err := w.session.GetPage(ctx, path)
	if err != nil {
		return errSentUnverified(fmt.Sprintf("PVID for port %d", port), err)
	}
	afterPairs, err := ParseGS105PEPVIDs(afterHTML)
	if err != nil {
		return errSentUnverified(fmt.Sprintf("PVID for port %d", port), err)
	}
	after := pvidLookupMap(afterPairs)
	if got, ok := after[port]; !ok || got != vlan {
		var gotAny any
		if ok {
			gotAny = got
		}
		return &model.WriteVerificationError{
			Msg:    fmt.Sprintf("PVID for port %d did not read back as %d", port, vlan),
			Before: before,
			After:  gotAny,
		}
	}
	return nil
}

// pvidOf is port's PVID, or errNoPort.
func pvidOf(pairs []model.Pvid, port int) (int, error) {
	ports := make([]int, 0, len(pairs))
	for _, p := range pairs {
		if p.Port == port {
			return p.Vlan, nil
		}
		ports = append(ports, p.Port)
	}
	return 0, errNoPort("port PVIDs", port, ports)
}

// goaheadPVIDs fetches path and parses it as GoAhead (port, pvid) pairs,
// mirroring Python's inline `dict(parse.parse_goahead_pvids(...))` calls in
// HttpWriter.set_pvid's XML-API branch.
func (w *Writer) goaheadPVIDs(ctx context.Context, path string) ([]model.Pvid, error) {
	html, err := w.session.GetPage(ctx, path)
	if err != nil {
		return nil, err
	}
	return ParseGoAheadPVIDs(html)
}

// setGoAheadPVID sets port's PVID via VLANInterfaceList and verifies the
// readback using the DIALECT-AWARE ParseGoAheadPVIDs (not the plain
// STANDARD-dialect ParsePVIDs the rest of SetPVID uses -- see this file's
// package doc comment on that source quirk, which this branch is NOT
// subject to: Python's set_pvid uses parse.parse_goahead_pvids here
// specifically). Mirrors Python HttpWriter.set_pvid's XML-API branch
// (http_write.py, pin b26eb1f / commit f8a890f) exactly.
func (w *Writer) setGoAheadPVID(ctx context.Context, path string, port, vlan int) error {
	beforePairs, err := w.goaheadPVIDs(ctx, path)
	if err != nil {
		return err
	}
	before, err := pvidOf(beforePairs, port)
	if err != nil {
		return err
	}
	body := pvidBody(portInterfaceName(port), vlan)
	if err := w.goaheadWrite(ctx, body, fmt.Sprintf("PVID for port %d -> %d", port, vlan)); err != nil {
		return err
	}
	afterPairs, err := w.goaheadPVIDs(ctx, path)
	if err != nil {
		return errUnverified(fmt.Sprintf("PVID for port %d", port), err)
	}
	after := pvidLookupMap(afterPairs)
	got, ok := after[port]
	if !ok || got != vlan {
		var gotAny any
		if ok {
			gotAny = got
		}
		return &model.WriteVerificationError{
			Msg:    fmt.Sprintf("PVID for port %d did not read back as %d", port, vlan),
			Before: before,
			After:  gotAny,
		}
	}
	return nil
}

// SetVlanMembership makes port a tagged or untagged member of vlanID, or
// excludes it. Other ports keep their mode. All models support it. The PVID of
// the port is not changed.
//
// On the managed models the check afterwards looks at the configured
// membership, which can differ from the current one that [Reader.GetVLANs]
// returns.
//
// On the gs105pe, if the switch answers with the page of another VLAN, or one that
// does not say which VLAN it shows, the error wraps
// [model.ErrHTTPUnexpectedPage] and nothing is changed.
//
// On the gs305ep, excluding a port from the VLAN that is its PVID is refused with
// an error wrapping [model.ErrConfig], because the switch would silently ignore it.
// See [Writer.CreateVlan] for what else is refused there.
func (w *Writer) SetVlanMembership(ctx context.Context, vlanID, port int, mode model.VlanMode, force bool) error {
	if err := mode.Check(); err != nil {
		return err
	}
	if err := model.CheckVLANID(vlanID, model.ErrHTTP); err != nil {
		return err
	}
	if err := w.guard(port, force); err != nil {
		return err
	}
	if isFastpathDialect(w.spec) {
		return w.setFastpathMembership(ctx, vlanID, port, mode)
	}
	if isGoAheadDialect(w.spec) {
		return w.setGoAheadMembership(ctx, vlanID, port, mode)
	}
	if isStandardDialect(w.spec) {
		return w.setGS305EPMembership(ctx, vlanID, port, mode)
	}
	path, err := requirePath(w.model.Key, w.spec.VlanMembershipPath, "VLAN membership")
	if err != nil {
		return err
	}
	if isGS110EMXDialect(w.spec) {
		return w.setGS110EMXMembership(ctx, path, vlanID, port, mode)
	}
	html, err := w.readPlusMembership(ctx, path, vlanID)
	if err != nil {
		return err
	}
	states, err := ParseMembership(html, w.model.PortCount)
	if err != nil {
		return err
	}
	before, ok := states[port]
	if !ok {
		return errNoPort(membershipPageName(path), port, fmt.Sprintf("1-%d", w.model.PortCount))
	}
	states[port] = mode
	hidden := MembershipHiddenMem(states, w.model.PortCount)
	csrf, err := requireCSRF(w.spec, html)
	if err != nil {
		return err
	}
	if err := w.apply(ctx, path, MembershipForm(vlanID, hidden, csrf), fmt.Sprintf("VLAN %d port %d -> %s", vlanID, port, mode)); err != nil {
		return err
	}
	what := fmt.Sprintf("VLAN %d port %d", vlanID, port)
	verifyHTML, err := w.readPlusMembership(ctx, path, vlanID)
	if err != nil {
		return errSentUnverified(what, err)
	}
	after, err := ParseMembership(verifyHTML, w.model.PortCount)
	if err != nil {
		return errSentUnverified(what, err)
	}
	if after[port] != mode {
		return &model.WriteVerificationError{
			Msg:    fmt.Sprintf("%s did not read back as %s", what, mode),
			Before: before,
			After:  after[port],
		}
	}
	return nil
}

// readPlusMembership returns vlan's 8021qMembe.cgi page, or an error: never
// another VLAN's. A write sends the whole port list, so starting from the wrong
// page overwrites vlan with some other VLAN's membership. The selection is the
// reader's (GetVLANs): the GS105PE needs the page's hash, and closes the
// connection when asked for the VLAN it is already showing.
func (w *Writer) readPlusMembership(ctx context.Context, path string, vlan int) (string, error) {
	html, err := w.session.GetPage(ctx, path)
	if err != nil {
		return "", err
	}
	csrf, err := requireCSRFHash(html)
	if err != nil {
		return "", err
	}
	if shown, ok := ParseSelectedVlan(html); !ok || shown != vlan {
		if html, err = w.session.PostForm(ctx, path, membershipForm(vlan, csrf)); err != nil {
			return "", errSelect(vlan, err)
		}
	}
	return html, checkMembershipIsFor(html, vlan)
}

// --- GoAhead XML API (GS728TPP) VLAN -- pin b26eb1f / commit f8a890f -----

// goaheadMembership fetches path (the SAME per-port PVID/JoinVLANList page
// GetVLANs itself derives membership from -- see requireVlanExists's own
// doc comment on always reusing GetVLANs' dialect-aware parsers) and parses
// it into {vlan: tagged/untagged port sets}, mirroring Python
// HttpWriter._goahead_membership: verification cannot pass against a
// different projection than the one callers see.
//
// A page without port is an error: its absence would read as "in no VLAN".
func (w *Writer) goaheadMembership(ctx context.Context, path string, port int) (map[int]GoAheadMembership, error) {
	html, err := w.session.GetPage(ctx, path)
	if err != nil {
		return nil, err
	}
	pvids, err := ParseGoAheadPVIDs(html) // the same page, one row per port
	if err != nil {
		return nil, err
	}
	if _, err := pvidOf(pvids, port); err != nil {
		return nil, err
	}
	return ParseGoAheadPortVlanMembership(html)
}

// goaheadModeOf returns port's model.VlanMode within vlan per membership,
// mirroring Python HttpWriter._goahead_mode_of.
func goaheadModeOf(membership map[int]GoAheadMembership, vlan, port int) model.VlanMode {
	m := membership[vlan]
	if intSliceContains(m.Untagged, port) {
		return model.VlanUntagged
	}
	if intSliceContains(m.Tagged, port) {
		return model.VlanTagged
	}
	return model.VlanExcluded
}

// setGoAheadMembership sets port's membership mode within vlan via
// VLANMembershipList, mirroring Python HttpWriter._set_goahead_membership
// (http_write.py, pin b26eb1f / commit f8a890f) exactly.
func (w *Writer) setGoAheadMembership(ctx context.Context, vlan, port int, mode model.VlanMode) error {
	path, err := requirePath(w.model.Key, w.spec.PvidPath, "port VLAN membership")
	if err != nil {
		return err
	}
	before, err := w.goaheadMembership(ctx, path, port)
	if err != nil {
		return err
	}
	beforeMode := goaheadModeOf(before, vlan, port)
	body := vlanMembershipBody(vlan, portInterfaceName(port), mode)
	if err := w.goaheadWrite(ctx, body, fmt.Sprintf("VLAN %d membership for port %d -> %s", vlan, port, mode)); err != nil {
		return err
	}
	after, err := w.goaheadMembership(ctx, path, port)
	if err != nil {
		return errUnverified(fmt.Sprintf("VLAN %d port %d", vlan, port), err)
	}
	afterMode := goaheadModeOf(after, vlan, port)
	if afterMode != mode {
		return &model.WriteVerificationError{
			Msg:    fmt.Sprintf("VLAN %d port %d did not read back as %s", vlan, port, mode),
			Before: beforeMode,
			After:  afterMode,
		}
	}
	return nil
}

// setFastpathMembership sets one port's participation in vlan on the
// managed FASTPATH web UI, mirroring Python
// HttpWriter._set_fastpath_membership (http_write.py:693-736). Verification
// reads the page's CONFIGURED view (hiddenMem), never its CURRENT
// (hiddenTagged/hiddenUnTagged) egress lists -- see dossier D-HTTP-F §1.3/
// §2.1: those legitimately disagree for a port that is configured into a
// VLAN but currently link-down.
func (w *Writer) setFastpathMembership(ctx context.Context, vlan, port int, mode model.VlanMode) error {
	getPath, postPath, err := fastpathMembershipPaths(w.spec, w.model.Key)
	if err != nil {
		return err
	}
	before, err := w.readFastpathMembership(ctx, vlan, getPath, postPath)
	if err != nil {
		return err
	}
	hidden, err := FastpathHiddenMemWith(before, port, mode)
	if err != nil {
		return err
	}
	if err := w.apply(ctx, postPath, FastpathMembershipForm(before, vlan, &hidden, true), fmt.Sprintf("VLAN %d port %d -> %s", vlan, port, mode)); err != nil {
		return err
	}
	after, err := w.readFastpathMembership(ctx, vlan, getPath, postPath)
	if err != nil {
		return errUnverified(fmt.Sprintf("VLAN %d port %d", vlan, port), err)
	}
	if got, ok := after.Configured[port]; !ok || got != mode {
		var gotAny, beforeAny any
		if ok {
			gotAny = got
		}
		if v, ok2 := before.Configured[port]; ok2 {
			beforeAny = v
		}
		return &model.WriteVerificationError{
			Msg: fmt.Sprintf("VLAN %d port %d did not read back as %s on %s (hiddenMem slot %d)",
				vlan, port, mode, postPath, before.PortSlots[port]),
			Before: beforeAny,
			After:  gotAny,
		}
	}
	return nil
}

// readFastpathMembership mirrors Python
// HttpWriter._read_fastpath_membership (http_write.py:738-749) -- the same
// GET-then-conditional-select-POST flow as Reader.ReadFastpathMembership,
// duplicated here (as the Python source duplicates it) so the Writer needs
// no Reader dependency and can reuse the getPath/postPath it already
// resolved.
func (w *Writer) readFastpathMembership(ctx context.Context, vlan int, getPath, postPath string) (FastpathMembership, error) {
	html, err := w.session.GetPage(ctx, getPath)
	if err != nil {
		return FastpathMembership{}, err
	}
	page, err := ParseFastpathMembership(html)
	if err != nil {
		return FastpathMembership{}, err
	}
	if page.VlanID != nil && *page.VlanID == vlan {
		return page, nil
	}
	body := FastpathMembershipForm(page, vlan, nil, false)
	respHTML, err := w.session.PostForm(ctx, postPath, body)
	if err != nil {
		return FastpathMembership{}, errSelect(vlan, err)
	}
	page2, err := ParseFastpathMembership(respHTML)
	if err != nil {
		return FastpathMembership{}, err
	}
	if err := requireFastpathMembershipFor(page2, vlan, postPath); err != nil {
		return FastpathMembership{}, err
	}
	return page2, nil
}

// CreateVlan creates a VLAN without ports. Supported by gs305ep, gs105pe, gs728tpp,
// gsm7252ps, gsm7228ps and gs110emx; for the others [VLANWriteRefusal] gives the reason. The
// gs105pe and gs110emx have no field for name and ignore it.
//
// On the gs305ep the name must have 1 to 14 printable ASCII characters, without
// < > & quotes and spaces at the ends, and a VLAN that exists is refused, both with
// an error wrapping [model.ErrConfig]. While that switch has a voice VLAN, or is not
// in the VLAN mode "advanced 802.1Q", it is refused with one wrapping
// [model.ErrUnsupportedCapability].
//
// On the gs110emx this was NEVER RUN ON A REAL SWITCH, and this package does not hold
// it back; see [VLANWriteUnverified]. The page also turns 802.1Q VLANs on and off,
// which erases every VLAN, and that setting has to be sent with each request. The
// writer sends nothing unless they are on, and reports any other change to the VLANs
// afterwards. If somebody turns them off at that moment, everything may be erased.
//
// The gsm7252ps takes the numbers 1 to 4093 and names of up to 32 letters,
// digits, dashes, spaces and underscores; anything else gives an error wrapping
// [model.ErrHTTP], and a VLAN that exists already one wrapping
// [model.ErrHTTPUnexpectedPage]. Nothing is changed in these cases. The Python
// project confirmed creating and deleting a VLAN there (10.1.5.23, firmware
// 10.0.0.53, 2026-12-30). One write took 8 to 18 seconds. Afterwards every VLAN on
// the page is compared, so a change by someone else at that moment is an error too.
//
// The gsm7228ps has almost the same page and the same rules, but does not take an empty
// name. On it this was NEVER RUN ON A REAL SWITCH either, and is not held back here. Its
// request has to carry the page's Reset Configuration, which erases every VLAN when it
// is on. The writer sends it as off, and sends nothing if the page shows anything else.
// The login that comes before saves the switch's running configuration.
func (w *Writer) CreateVlan(ctx context.Context, vlanID int, name string) error {
	if err := model.CheckVLANID(vlanID, model.ErrHTTP); err != nil {
		return err
	}
	if isGoAheadDialect(w.spec) {
		return w.goaheadCreateVlan(ctx, vlanID, name)
	}
	if isStandardDialect(w.spec) {
		return w.createGS305EPVLAN(ctx, vlanID, name)
	}
	if isGS110EMXDialect(w.spec) {
		return w.writeEMXVlan(ctx, vlanID, true)
	}
	if w.spec.VlanRowsPath != "" {
		return w.xuiCreateVlan(ctx, vlanID, name)
	}
	if err := requireVLANWrite(w.spec, "create_vlan"); err != nil {
		return err
	}
	path, err := requirePath(w.model.Key, w.spec.VlanConfigPath, "VLAN config")
	if err != nil {
		return err
	}
	page, err := w.session.GetPage(ctx, path)
	if err != nil {
		return err
	}
	csrf, err := requireCSRF(w.spec, page)
	if err != nil {
		return err
	}
	if err := w.apply(ctx, path, VlanAddForm(vlanID, csrf), fmt.Sprintf("create VLAN %d", vlanID)); err != nil {
		return err
	}
	afterHTML, err := w.session.GetPage(ctx, path)
	if err != nil {
		return errSentUnverified(fmt.Sprintf("VLAN %d", vlanID), err)
	}
	after, err := ParseVLANIDs(afterHTML)
	if err != nil {
		return errSentUnverified(fmt.Sprintf("VLAN %d", vlanID), err)
	}
	if !intSliceContains(after, vlanID) {
		return &model.WriteVerificationError{
			Msg:    fmt.Sprintf("VLAN %d was not created", vlanID),
			Before: nil,
			After:  after,
		}
	}
	return nil
}

// DeleteVlan deletes a VLAN, on the models of [Writer.CreateVlan]. force has no
// effect, and protected ports in the VLAN are not checked. What becomes of ports
// that have the VLAN as their PVID is not known: no capture shows it. The gs305ep
// refuses that, VLAN 1 and the voice VLAN with an error wrapping [model.ErrConfig]. On the
// gs305ep, gs105pe, gsm7252ps and gsm7228ps, deleting a VLAN that does not exist returns an
// error wrapping [model.ErrHTTPUnexpectedPage].
//
// The gsm7252ps deletes only VLANs of type Static, so not VLAN 1. Its request names
// the VLAN by its place in the table as well as by its number. If the table changes
// just before, another VLAN may be deleted; the error then names it. Deleting a VLAN
// that has ports was not tried on a real switch. The gsm7228ps does the same, and its
// Auto-Video VLAN 4089 is not of type Static either; there no delete was ever run on a
// real switch. The login that comes before saves the switch's running configuration.
//
// The gs110emx does not delete VLAN 1, nor a VLAN that is a port's PVID. As with
// [Writer.CreateVlan], this was never run on a real switch, and the request also
// carries the setting that turns 802.1Q VLANs on and off, a change of which erases
// every VLAN. Nothing is sent unless they are on; if somebody turns them off at that
// moment, everything may be erased.
func (w *Writer) DeleteVlan(ctx context.Context, vlanID int, force bool) error {
	_ = force
	if err := model.CheckVLANID(vlanID, model.ErrHTTP); err != nil {
		return err
	}
	if isGoAheadDialect(w.spec) {
		return w.goaheadDeleteVlan(ctx, vlanID)
	}
	if isStandardDialect(w.spec) {
		return w.deleteGS305EPVLAN(ctx, vlanID)
	}
	if isGS110EMXDialect(w.spec) {
		return w.writeEMXVlan(ctx, vlanID, false)
	}
	if w.spec.VlanRowsPath != "" {
		return w.xuiDeleteVlan(ctx, vlanID)
	}
	if err := requireVLANWrite(w.spec, "delete_vlan"); err != nil {
		return err
	}
	path, err := requirePath(w.model.Key, w.spec.VlanConfigPath, "VLAN config")
	if err != nil {
		return err
	}
	page, err := w.session.GetPage(ctx, path)
	if err != nil {
		return err
	}
	idx, ok := vlanCheckboxIndex(page, vlanID)
	if !ok {
		missing := errUnexpectedPage("VLAN %d not present to delete", vlanID)
		if ids, err := parseVlanIDs(w.spec, page); err != nil || len(ids) == 0 {
			return missing // not a page with VLANs at all
		}
		return &vlanError{missing}
	}
	csrf, err := requireCSRF(w.spec, page)
	if err != nil {
		return err
	}
	if err := w.apply(ctx, path, VlanDeleteForm(vlanID, idx, csrf), fmt.Sprintf("delete VLAN %d", vlanID)); err != nil {
		return err
	}
	afterHTML, err := w.session.GetPage(ctx, path)
	if err != nil {
		return errSentUnverified(fmt.Sprintf("VLAN %d", vlanID), err)
	}
	after, err := ParseVLANIDs(afterHTML)
	if err != nil {
		return errSentUnverified(fmt.Sprintf("VLAN %d", vlanID), err)
	}
	if intSliceContains(after, vlanID) {
		return &model.WriteVerificationError{
			Msg:    fmt.Sprintf("VLAN %d was not deleted", vlanID),
			Before: nil,
			After:  after,
		}
	}
	return nil
}

// --- GoAhead XML API (GS728TPP) VLAN create/delete -- pin b26eb1f / commit
// f8a890f ---

// goaheadVlanIDs returns every VLAN id this switch's VLANList currently
// reports, sorted, mirroring Python HttpWriter._goahead_vlan_ids (which
// returns an unordered set -- Go's port sorts it purely so the
// WriteVerificationError's before/after fields render deterministically).
func (w *Writer) goaheadVlanIDs(ctx context.Context) ([]int, error) {
	path, err := requirePath(w.model.Key, w.spec.VlanConfigPath, "VLAN config")
	if err != nil {
		return nil, err
	}
	html, err := w.session.GetPage(ctx, path)
	if err != nil {
		return nil, err
	}
	names, err := ParseGoAheadVlanNames(html)
	if err != nil {
		return nil, err
	}
	out := make([]int, 0, len(names))
	for id := range names {
		out = append(out, id)
	}
	sort.Ints(out)
	return out, nil
}

// goaheadCreateVlan creates vlan with name via VLANList and verifies it now
// exists, mirroring Python HttpWriter._goahead_create_vlan exactly.
func (w *Writer) goaheadCreateVlan(ctx context.Context, vlan int, name string) error {
	before, err := w.goaheadVlanIDs(ctx)
	if err != nil {
		return err
	}
	if err := w.goaheadWrite(ctx, vlanCreateBody(vlan, name), fmt.Sprintf("create VLAN %d", vlan)); err != nil {
		return err
	}
	after, err := w.goaheadVlanIDs(ctx)
	if err != nil {
		return errUnverified(fmt.Sprintf("VLAN %d", vlan), err)
	}
	if !intSliceContains(after, vlan) {
		return &model.WriteVerificationError{
			Msg:    fmt.Sprintf("VLAN %d was not created", vlan),
			Before: before,
			After:  after,
		}
	}
	return nil
}

// goaheadDeleteVlan deletes vlan via VLANList and verifies it is gone,
// mirroring Python HttpWriter._goahead_delete_vlan exactly.
func (w *Writer) goaheadDeleteVlan(ctx context.Context, vlan int) error {
	before, err := w.goaheadVlanIDs(ctx)
	if err != nil {
		return err
	}
	if err := w.goaheadWrite(ctx, vlanDeleteBody(vlan), fmt.Sprintf("delete VLAN %d", vlan)); err != nil {
		return err
	}
	after, err := w.goaheadVlanIDs(ctx)
	if err != nil {
		return errUnverified(fmt.Sprintf("VLAN %d", vlan), err)
	}
	if intSliceContains(after, vlan) {
		return &model.WriteVerificationError{
			Msg:    fmt.Sprintf("VLAN %d was not deleted", vlan),
			Before: before,
			After:  after,
		}
	}
	return nil
}

func intSliceContains(xs []int, v int) bool {
	for _, x := range xs {
		if x == v {
			return true
		}
	}
	return false
}

// Reboot asks the switch to restart. Without force the error wraps
// [model.ErrProtectedPort].
//
// It always returns an error, also when the switch does restart. No reply to this
// request was ever captured, so nothing that a switch answers is known to mean
// yes or no. After any reply the error wraps [model.ErrHTTPUnexpectedPage], quotes
// the reply and says that the outcome is not known. If the connection dropped, as
// the restart itself may cause, it wraps [model.ErrHTTP], and if the login page
// came, [model.ErrHTTPAuth]. The request is sent once. Look at the switch itself
// before trying again.
//
// It works on gs305ep and gs105pe; whether their form needs more than its hash is
// not known either. The other models return an error wrapping
// [model.ErrUnsupportedCapability].
func (w *Writer) Reboot(ctx context.Context, force bool) error {
	rebootPath, err := requirePath(w.model.Key, w.spec.RebootPath, "web reboot")
	if err != nil {
		return err
	}
	if err := requireCSRFDialect(w.spec, w.model.Key, "reboot"); err != nil {
		return err
	}
	if !force {
		return fmt.Errorf("reboot is disruptive; pass force=true: %w", model.ErrProtectedPort)
	}
	landing := w.spec.VlanConfigPath
	if landing == "" {
		landing = w.spec.DashboardPath
	}
	landingPath, err := requirePath(w.model.Key, landing, "web reboot")
	if err != nil {
		return err
	}
	const notRebooted = "reboot: the switch was not rebooted: %w"
	page, err := w.session.GetPage(ctx, landingPath)
	if err != nil {
		return fmt.Errorf(notRebooted, err)
	}
	csrf, err := requireCSRF(w.spec, page)
	if err != nil {
		return fmt.Errorf(notRebooted, err)
	}
	form := RebootForm(csrf)
	reply, err := w.session.PostForm(ctx, rebootPath, form)
	if err == nil && isLoginPage(w.spec, reply) {
		err = errLoginReply("reboot")
	}
	var notSent *notSentError
	var unknown *unknownOutcomeError
	var redirect *redirectedError
	switch {
	case err == nil:
	case errors.As(err, &notSent):
		return fmt.Errorf(notRebooted, err)
	case errors.As(err, &unknown), errors.As(err, &redirect): // which say that it is not known
		return fmt.Errorf("reboot: the switch may be rebooting: %w", err)
	default:
		return fmt.Errorf("reboot: it is not known whether the switch took the request, so it may be rebooting: %w", err)
	}
	return errUnexpectedPage("reboot: the request was sent, but it is not known whether the switch took it, so it may be rebooting: no reply to a reboot was ever captured from this model to compare with; the switch answered %s", w.quoteReply(reply, form))
}

// SetPortEnabled enables or disables port. All models except gs305ep and
// gs105pe support it. On the gs110emx, enabling a port that is off also sets it to
// auto-negotiation, and for a port that is plainly on nothing is sent.
func (w *Writer) SetPortEnabled(ctx context.Context, port int, enabled, force bool) error {
	if err := w.guard(port, force); err != nil {
		return err
	}
	if isGoAheadDialect(w.spec) {
		path, err := requirePath(w.model.Key, w.spec.DashboardPath, "the ports page")
		if err != nil {
			return err
		}
		return w.setGoAheadPortEnabled(ctx, path, port, enabled)
	}
	path, err := requirePath(w.model.Key, w.spec.PortConfigPath, "the port-configuration page")
	if err != nil {
		return err
	}
	if w.spec.HTMLDialect == HTMLDialectGS110EMX {
		return w.setGS110EMXPortEnabled(ctx, path, port, enabled)
	}
	html, err := w.session.GetPage(ctx, path)
	if err != nil {
		return err
	}
	page, err := ParseXUIListPage(html, path)
	if err != nil {
		return err
	}
	row, err := findXUIRow(page, port, xuiPortIfname, fmt.Sprintf("%q port configuration", w.model.Key))
	if err != nil {
		return err
	}
	before := xuiPortMode(row)
	body, err := XuiRowApplyForm(page, row, map[string]string{xuiPortAdmin: xuiEnabled(enabled)}, "v_2_1_2", nil)
	if err != nil {
		return err
	}
	if err := w.apply(ctx, page.Action, body, fmt.Sprintf("port %d admin mode -> %v", port, enabled)); err != nil {
		return err
	}
	afterHTML, err := w.session.GetPage(ctx, path)
	if err != nil {
		return errUnverified(fmt.Sprintf("port %d admin mode", port), err)
	}
	afterPage, err := ParseXUIListPage(afterHTML, path)
	if err != nil {
		return errUnverified(fmt.Sprintf("port %d admin mode", port), err)
	}
	afterRow, err := findXUIRow(afterPage, port, xuiPortIfname, fmt.Sprintf("%q port configuration", w.model.Key))
	if err != nil {
		return errUnverified(fmt.Sprintf("port %d admin mode", port), err)
	}
	after := xuiPortMode(afterRow)
	if !adminmode.Confirms(after, enabled) {
		return &model.WriteVerificationError{
			Msg:    fmt.Sprintf("port %d admin mode did not read back as %q on %s%s", port, xuiEnabled(enabled), path, adminmode.Said(after)),
			Before: adminmode.Seen(before),
			After:  adminmode.Seen(after),
		}
	}
	return nil
}

// xuiPortMode has only what row says about whether the port is turned on.
func xuiPortMode(row XuiRow) *model.PortStatus {
	var status model.PortStatus
	word, _ := row.Field(xuiPortAdmin)
	adminmode.Set(&status, adminmode.Word(word))
	return &status
}

// setGoAheadPortEnabled sets port's admin state through the GoAhead ports
// page's Standard802_3List (the SAME object/page SetPortDescription/
// SetPortSpeed already write), mirroring Python
// HttpWriter._set_goahead_port_enabled (http_write.py, pin b26eb1f / commit
// f8a890f) exactly: path is read back from the SAME page get_ports uses,
// while the write itself goes to the single wcd endpoint like every other
// GoAhead write.
func (w *Writer) setGoAheadPortEnabled(ctx context.Context, path string, port int, enabled bool) error {
	beforeRow, err := w.goaheadPortRow(ctx, path, port)
	if err != nil {
		return err
	}
	body := portConfigBody(portInterfaceName(port), port, &enabled, nil)
	if err := w.goaheadWrite(ctx, body, fmt.Sprintf("port %d admin -> %v", port, enabled)); err != nil {
		return err
	}
	afterRow, err := w.goaheadPortRow(ctx, path, port)
	if err != nil {
		return errUnverified(fmt.Sprintf("port %d admin mode", port), err)
	}
	if !adminmode.Confirms(afterRow, enabled) {
		return &model.WriteVerificationError{
			Msg:    fmt.Sprintf("port %d did not read back as enabled=%v%s", port, enabled, adminmode.Said(afterRow)),
			Before: adminmode.Seen(beforeRow),
			After:  adminmode.Seen(afterRow),
		}
	}
	return nil
}

// applyGS110EMXPort sends a change to port_settings.html.
func (w *Writer) applyGS110EMXPort(ctx context.Context, path string, form map[string]string, what string) error {
	reply, err := w.session.PostForm(ctx, path, form)
	if err != nil {
		return errWrite(what, err)
	}
	if isLoginPage(w.spec, reply) {
		return errLoginReply(what)
	}
	if msg := w.gs110emxRefusal(reply); msg != "" {
		return errHTTP("switch refused %s; it said: %s", what, msg)
	}
	// The page's script shows an error unless the whole reply is SUCCESS, which
	// is also what the switch answered when this was measured (10.1.5.25,
	// 2026-07-30). SUCCESS does not mean that a port was changed: see
	// GS110EMXPortAdminForm. What a refusal looks like was never captured.
	if strings.TrimSpace(reply) != "SUCCESS" {
		return errUnknownReply(what)
	}
	return nil
}

// setGS110EMXPortEnabled sets port admin mode on the GS110EMX's
// port_settings.html, mirroring Python
// HttpWriter._set_gs110emx_port_enabled (http_write.py:846-882). A
// genuinely different mechanism from the FASTPATH grid: this page has no
// admin column at all -- disabling means POSTing Physical Mode as Disable.
// flowControlMode is ECHOED from the port's own current row, never
// defaulted (see forms.go's GS110EMXPortAdminForm doc comment).
func (w *Writer) setGS110EMXPortEnabled(ctx context.Context, path string, port int, enabled bool) error {
	html, err := w.session.GetPage(ctx, path)
	if err != nil {
		return err
	}
	rows, err := ParseGS110EMXPortFormFields(html)
	if err != nil {
		return err
	}
	fields, ok := rows[port]
	if !ok {
		return errNoPort(fmt.Sprintf("%q port configuration", w.model.Key), port, sortedRowPorts(rows))
	}
	beforeRows, err := parseGS110EMXPorts(html)
	if err != nil {
		return err
	}
	before, err := beforeRows.port(port)
	if err != nil {
		return err
	}
	// The page has one setting for on or off and for the speed, so the request
	// would undo a fixed speed.
	if enabled && adminmode.Confirms(before, true) {
		return nil
	}
	flow := fields["FLOW_CONTROL_MODE"]
	if flow == "" {
		flow = "0"
	}
	what := fmt.Sprintf("port %d admin mode -> %v", port, enabled)
	form := GS110EMXPortAdminForm(port, enabled, flow)
	if before.Description != nil {
		// The page's own script sends it. The request was tried without it on a port
		// that has none, so whether the switch would clear one is not known.
		form["PORT_DESCRIPTION"] = *before.Description
	}
	if err := w.applyGS110EMXPort(ctx, path, form, what); err != nil {
		return err
	}
	afterHTML, err := w.session.GetPage(ctx, path)
	if err != nil {
		return errUnverified(fmt.Sprintf("port %d admin mode", port), err)
	}
	afterRows, err := parseGS110EMXPorts(afterHTML)
	if err != nil {
		return errUnverified(fmt.Sprintf("port %d admin mode", port), err)
	}
	after, err := afterRows.port(port)
	if err != nil {
		return errUnverified(fmt.Sprintf("port %d admin mode", port), err)
	}
	if !adminmode.Confirms(after, enabled) {
		return &model.WriteVerificationError{
			Msg:    fmt.Sprintf("port %d admin mode did not read back as %v on %s%s", port, enabled, path, adminmode.Said(after)),
			Before: adminmode.Seen(before),
			After:  adminmode.Seen(after),
		}
	}
	if !strPtrEqual(before.Description, after.Description) {
		return &model.WriteVerificationError{
			Msg:    what + " was made, but the port's description changed too",
			Before: before.Description,
			After:  after.Description,
		}
	}
	return nil
}

// strPtrEqual reports whether a and b are both nil, or both non-nil with
// the same referenced value -- used by SetPortDescription's verify step.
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

// goaheadWrite POSTs body to this model's single shared "wcd" XML-API write
// endpoint and raises unless the switch's own status reports success,
// mirroring Python HttpWriter._goahead_write.
func (w *Writer) goaheadWrite(ctx context.Context, body, what string) error {
	path, err := requirePath(w.model.Key, w.spec.XMLWritePath, "XML-API write endpoint")
	if err != nil {
		return err
	}
	resp, err := w.session.PostXML(ctx, path, body)
	if err != nil {
		return errWrite(what, err)
	}
	return checkGoAheadStatus(resp, what)
}

// goaheadPortRow returns port's current model.PortStatus off the GoAhead
// ports page at path, or errNoPort.
func (w *Writer) goaheadPortRow(ctx context.Context, path string, port int) (*model.PortStatus, error) {
	html, err := w.session.GetPage(ctx, path)
	if err != nil {
		return nil, err
	}
	rows, err := parseGoAheadPortRows(html)
	if err != nil {
		return nil, err
	}
	if row, err := rows.port(port); row != nil {
		return row, err
	}
	ports := make([]int, 0, len(rows.ports))
	for _, p := range rows.ports {
		ports = append(ports, p.Port)
	}
	return nil, errNoPort("the ports page", port, ports)
}

// SetPortDescription sets the description of port. An empty string removes it. If the
// port has it already, nothing is sent but on the gs728tpp.
//
// The m4300-16x, m4300-24x, gsm7252ps and gs105pe cannot; the error wraps
// [model.ErrUnsupportedCapability]. The others but the gs728tpp take up to 64 (gsm7228ps),
// 20 (gs110emx) or 16 (gs305ep) characters of printable ASCII, without
// & < > " ' \ % and without spaces that a web page would not show. Any other text returns
// an error wrapping [model.ErrConfig] before the login.
//
// Their request carries the port's other settings too, as the page shows them, and all are
// compared afterwards. On the gs110emx it has no known code for a fixed speed, so a port
// that has one is refused with an error wrapping [model.ErrUnsupportedCapability]. A
// gs305ep port whose PoE priority is not low is refused as by [Writer.SetPortSpeed].
func (w *Writer) SetPortDescription(ctx context.Context, port int, description string, force bool) error {
	if err := CheckPortDescription(w.spec, description); err != nil {
		return err
	}
	if err := w.guard(port, force); err != nil {
		return err
	}
	if !isGoAheadDialect(w.spec) {
		return w.changePort(ctx, port, portChange{description: &description}, force)
	}
	path, err := requirePath(w.model.Key, w.spec.DashboardPath, "the ports page")
	if err != nil {
		return err
	}
	beforeRow, err := w.goaheadPortRow(ctx, path, port)
	if err != nil {
		return err
	}
	body := portConfigBody(portInterfaceName(port), port, nil, &description)
	if err := w.goaheadWrite(ctx, body, fmt.Sprintf("port %d description", port)); err != nil {
		return err
	}
	afterRow, err := w.goaheadPortRow(ctx, path, port)
	if err != nil {
		return errUnverified(fmt.Sprintf("port %d description", port), err)
	}
	var want *string
	if description != "" {
		want = &description
	}
	if !strPtrEqual(afterRow.Description, want) {
		return &model.WriteVerificationError{
			Msg:    fmt.Sprintf("description for port %d did not read back as %s", port, quoteOrNone(want)),
			Before: beforeRow.Description,
			After:  afterRow.Description,
		}
	}
	return nil
}

// linkWait is how long a read is tried again after a change that drops the link,
// which may be the one to the switch, and linkPoll how often. The last read may
// start just before the end, so all of it can take about 50 s. How long a link takes
// to come back was not measured. A few seconds are usual, and 30 are what the old
// spanning tree protocol waits.
const (
	linkWait = 40 * time.Second
	linkPoll = 2 * time.Second
)

// readAfterLinkDrop calls read until the switch answers, well or badly, or linkWait
// is over. It never sends the change again.
func (w *Writer) readAfterLinkDrop(ctx context.Context, read func() error) error {
	deadline := w.clock().Add(linkWait)
	for {
		err := read()
		var noAnswer net.Error
		again := errors.As(err, &noAnswer) || isDroppedConnection(err)
		if !again || !w.clock().Before(deadline) {
			return err
		}
		if w.sleep(ctx, linkPoll) != nil { // ctx has ended
			return err
		}
	}
}

// SetPortSpeed sets the speed and duplex of port, which interrupts its link, for
// good if the other end does not match. A forced speed that the port plainly has
// already is not sent again. Auto-negotiation is always sent, since a port limited to
// some speeds may look the same. The page of the gs728tpp has codes for the speeds that
// a port offers, but what they mean is not known, and the request does not have them.
//
// Every model can be set to auto-negotiation. The fixed speeds are:
//   - gs728tpp: 10 and 100 Mbps half or full duplex, 1000 Mbps full duplex;
//   - gs305ep, gs105pe: 10 and 100 Mbps half or full duplex;
//   - m4300-16x, m4300-24x: 100 Mbps half or full duplex, 10 Gbps full duplex;
//   - gsm7228ps: the same and 10 Mbps;
//   - gsm7252ps: 10 Gbps full duplex;
//   - gs110emx: none.
//
// Any other returns an error wrapping [model.ErrUnsupportedCapability].
//
// On the gs305ep, gs105pe and gs110emx a port that is turned off has no speed, so
// it is refused with an error wrapping [model.ErrConfig]. So is a gs305ep port whose
// PoE priority is not low, since the request sends the priority 0: see PORT-2 in
// docs/hardware-findings.md.
//
// On the managed switches a member of a LAG needs force; the error wraps
// [model.ErrProtectedPort]. The other pages do not show whether a port is in one.
func (w *Writer) SetPortSpeed(ctx context.Context, port int, speed model.PortSpeed, force bool) error {
	if err := w.guard(port, force); err != nil {
		return err
	}
	if err := CheckPortSpeed(w.spec, speed); err != nil {
		return err
	}
	if !isGoAheadDialect(w.spec) {
		return w.changePort(ctx, port, portChange{speed: &speed}, force)
	}
	path, err := requirePath(w.model.Key, w.spec.DashboardPath, "the ports page")
	if err != nil {
		return err
	}
	beforeRow, err := w.goaheadPortRow(ctx, path, port)
	if err != nil {
		return err
	}
	if before := beforeRow.SpeedConfig; !speed.Autonegotiate && before != nil && before.Equal(speed) {
		return nil
	}
	body := portSpeedBody(portInterfaceName(port), port, speed)
	if err := w.goaheadWrite(ctx, body, fmt.Sprintf("port %d speed -> %s", port, speed)); err != nil {
		return err
	}
	var afterRow *model.PortStatus
	err = w.readAfterLinkDrop(ctx, func() (err error) {
		afterRow, err = w.goaheadPortRow(ctx, path, port)
		return err
	})
	if err != nil {
		return errUnverified(fmt.Sprintf("port %d speed", port), err)
	}
	after := afterRow.SpeedConfig
	if after == nil || !after.Equal(speed) {
		return &model.WriteVerificationError{
			Msg:    fmt.Sprintf("speed for port %d did not read back as %s", port, speed),
			Before: beforeRow.SpeedConfig,
			After:  after,
		}
	}
	return nil
}

// SetFlowControl turns flow control on port on or off. If the port plainly has this
// setting already, nothing is sent, also if it is on for one direction only, which an
// M4300 can do. What it turns on is for both. The link may be interrupted.
//
// The gs728tpp and gsm7252ps cannot, and the gs110emx only for a port that is set to
// auto-negotiation or turned off; the error wraps [model.ErrUnsupportedCapability].
// A gs305ep port whose PoE priority is not low, and a member of a LAG, are refused as by
// [Writer.SetPortSpeed].
func (w *Writer) SetFlowControl(ctx context.Context, port int, enabled bool, force bool) error {
	if reason := FlowControlRefusal(w.spec); reason != "" {
		return fmt.Errorf("%s: %w", reason, model.ErrUnsupportedCapability)
	}
	if err := w.guard(port, force); err != nil {
		return err
	}
	return w.changePort(ctx, port, portChange{flow: &enabled}, force)
}

// SetService always returns an error wrapping [model.ErrUnsupportedCapability].
// The switches have pages for it, but nobody has captured what they answer to a
// change.
func (w *Writer) SetService(_ context.Context, _ model.Service, _ bool, _ bool) (model.SetServiceResult, error) {
	return model.SetServiceResult{}, fmt.Errorf("model %q: turning services on and off is not implemented over the web UI, only over the command line: %w", w.model.Key, model.ErrUnsupportedCapability)
}

// GenerateSSHHostKey always returns an error wrapping [model.ErrUnsupportedCapability].
func (w *Writer) GenerateSSHHostKey(_ context.Context, _ model.SSHKeyType, _ bool) (model.SSHHostKeyResult, error) {
	return model.SSHHostKeyResult{}, fmt.Errorf("model %q: host keys are generated and deleted over telnet only; the page for it in the manual was never captured: %w", w.model.Key, model.ErrUnsupportedCapability)
}

// DeleteSSHHostKey always returns an error wrapping [model.ErrUnsupportedCapability].
func (w *Writer) DeleteSSHHostKey(_ context.Context, _ model.SSHKeyType, _ bool) (model.SSHHostKeyResult, error) {
	return model.SSHHostKeyResult{}, fmt.Errorf("model %q: host keys are generated and deleted over telnet only; the page for it in the manual was never captured: %w", w.model.Key, model.ErrUnsupportedCapability)
}

// UploadSSHHostKeySCP always returns an error wrapping [model.ErrUnsupportedCapability].
func (w *Writer) UploadSSHHostKeySCP(_ context.Context, _ model.SCPHostKey, _ bool) (model.SSHHostKeyResult, error) {
	return model.SSHHostKeyResult{}, fmt.Errorf("model %q: a host key is copied over telnet only; the page for it in the manual was never captured: %w", w.model.Key, model.ErrUnsupportedCapability)
}

// GenerateHTTPSCertificate always returns an error wrapping [model.ErrUnsupportedCapability].
func (w *Writer) GenerateHTTPSCertificate(_ context.Context, _ bool) (model.HTTPSCertificateResult, error) {
	return model.HTTPSCertificateResult{}, fmt.Errorf("model %q: the certificate is generated and deleted over ssh and telnet only, and no web page for it was captured: %w", w.model.Key, model.ErrUnsupportedCapability)
}

// DeleteHTTPSCertificate always returns an error wrapping [model.ErrUnsupportedCapability].
func (w *Writer) DeleteHTTPSCertificate(_ context.Context, _ bool) (model.HTTPSCertificateResult, error) {
	return model.HTTPSCertificateResult{}, fmt.Errorf("model %q: the certificate is generated and deleted over ssh and telnet only, and no web page for it was captured: %w", w.model.Key, model.ErrUnsupportedCapability)
}

// SetSyslogEnabled always returns an error wrapping
// [model.ErrUnsupportedCapability]. It is not implemented for the web
// interface.
func (w *Writer) SetSyslogEnabled(_ context.Context, _ bool, _ bool) error {
	return fmt.Errorf("model %q: this backend does not expose a remote-logging toggle: %w", w.model.Key, model.ErrUnsupportedCapability)
}

// syslogPath returns w.spec.SyslogPath or refuses honestly, mirroring
// Python HttpWriter._syslog_path.
func (w *Writer) syslogPath() (string, error) {
	return requirePath(w.model.Key, w.spec.SyslogPath, "remote-logging configuration")
}

// syslogPage fetches and parses the syslog page as an XUI list, mirroring
// Python HttpWriter._syslog_page.
//
// Only the two M4300 pages inline the cell metadata this write depends on
// and render the template row; gsm7252ps/gsm7228ps declare nine xeData
// entries and load the rest from a resource no capture has followed, so
// their coordinates are NOT established and they are refused here rather
// than posted at on the assumption they match.
func (w *Writer) syslogPage(ctx context.Context) (XuiListPage, error) {
	if w.spec.HTMLDialect != HTMLDialectM4300 {
		return XuiListPage{}, fmt.Errorf(
			"model %q: no syslog-collector row write is grounded for this web UI dialect (only the M4300 pages render the template row and declare their cell metadata): %w",
			w.model.Key, model.ErrUnsupportedCapability)
	}
	path, err := w.syslogPath()
	if err != nil {
		return XuiListPage{}, err
	}
	html, err := w.session.GetPage(ctx, path)
	if err != nil {
		return XuiListPage{}, err
	}
	page, err := ParseXUIListPage(html, "syslog configuration")
	if err != nil {
		return XuiListPage{}, err
	}
	if len(page.Template) == 0 {
		return XuiListPage{}, errUnexpectedPage(
			"the syslog page renders no v_g_* template row, so a collector cannot be added through it")
	}
	return page, nil
}

// AddSyslogCollector always returns an error wrapping
// [model.ErrUnsupportedCapability]; use a CLI backend. The M4300 page has a
// form for it, but an m4300-24x (10.1.5.13, 2026-08-05) refused the request
// with "Failed to Set 'Host Address'" and added nothing.
func (w *Writer) AddSyslogCollector(_ context.Context, _ string, _, _ int, _ bool) error {
	var reason string
	switch {
	case w.model.Key == "m4300-24x":
		reason = `this web UI refuses to add a syslog collector (measured: HTTP 200 and "Failed to Set 'Host Address'"); its page can remove one, and the command line can add one`
	case isM4300Dialect(w.spec):
		reason = "the web UI of an M4300-24X refused to add a syslog collector, and we know of nobody who tried it on this model; the command line can add one"
	default:
		reason = "this library knows no web page that adds a syslog collector"
	}
	return fmt.Errorf("model %q: %s: %w", w.model.Key, reason, model.ErrUnsupportedCapability)
}

// RemoveSyslogCollector removes the remote logging collector whose address is
// exactly host. Supported by the M4300 models only. If there is no such
// collector the error wraps [model.ErrHTTPUnexpectedPage]. The last argument
// has no effect.
func (w *Writer) RemoveSyslogCollector(ctx context.Context, host string, _ bool) error {
	page, err := w.syslogPage(ctx)
	if err != nil {
		return err
	}
	path, err := w.syslogPath()
	if err != nil {
		return err
	}
	beforeHTML, err := w.session.GetPage(ctx, path)
	if err != nil {
		return err
	}
	before, err := ParseXUISyslog(beforeHTML)
	if err != nil {
		return err
	}
	beforeHas := false
	for _, s := range before.Servers {
		if s.Host == host {
			beforeHas = true
			break
		}
	}
	if !beforeHas {
		return errUnexpectedPage("no syslog collector for %q to remove", host)
	}
	row, ok := page.RowFor(xuiSyslogHostAddressCol, host)
	if !ok {
		return errUnexpectedPage("the syslog page renders no row for %q", host)
	}
	body, err := XuiRowApplyForm(page, row, map[string]string{xuiSyslogHostRowStatus: xuiSyslogRowStatusDelete}, xuiSyslogDeleteButton, nil)
	if err != nil {
		return err
	}
	if err := w.apply(ctx, page.Action, body, fmt.Sprintf("deleting syslog collector %q", host)); err != nil {
		return err
	}
	afterHTML, err := w.session.GetPage(ctx, path)
	if err != nil {
		return errUnverified(fmt.Sprintf("syslog collector %q", host), err)
	}
	after, err := ParseXUISyslog(afterHTML)
	if err != nil {
		return errUnverified(fmt.Sprintf("syslog collector %q", host), err)
	}
	for _, s := range after.Servers {
		if s.Host == host {
			return &model.WriteVerificationError{
				Msg:    fmt.Sprintf("syslog collector %q is still configured after delete", host),
				Before: before.Servers,
				After:  after.Servers,
			}
		}
	}
	return nil
}

// emxNameMax is the GS110EMX sysInfo name box's maxlength="20"; its own
// checkValidName() additionally rejects anything outside printable ASCII.
// Both read off the live page (10.1.5.27, 2026-08-05), mirroring Python
// http_write._EMX_NAME_MAX.
const emxNameMax = 20

// isASCIIPrintable reports whether every byte of s is printable ASCII
// (0x20-0x7E inclusive), mirroring Python's `name.isascii() and
// name.isprintable()` combination for an ASCII-only string: for ASCII text,
// Python's isprintable() is false for exactly the control characters
// (0x00-0x1F, 0x7F), so the combined check is equivalent to "every
// character is in 0x20-0x7E" -- precisely the range the GS110EMX page's own
// checkValidName() builds from `for (var i = 32; i < 127; i++)`. Checking
// BYTES (not runes) is deliberate and still correct: any multi-byte UTF-8
// sequence for a non-ASCII rune is made of bytes >= 0x80, so it fails this
// same byte-range test without needing a separate isascii() pass -- an em
// dash is rejected exactly as Python's isascii()-then-isprintable() combo
// rejects it (isprintable() alone is Unicode-aware and would have let it
// through).
func isASCIIPrintable(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] > 0x7E {
			return false
		}
	}
	return true
}

// SetHostname sets the host name. Supported by gs110emx and gs728tpp. The last
// argument has no effect.
//
// The gs110emx takes 1 to 20 printable ASCII characters; any other name returns
// an error wrapping [model.ErrUnsupportedCapability]. Its form also contains
// the management address, which is sent back unchanged. If the address differs
// afterwards, the [*model.WriteVerificationError] says so. The Python project
// confirmed this form on a gs110emx (10.1.5.27, firmware 1.0.2.8, 2026-08-05).
func (w *Writer) SetHostname(ctx context.Context, name string, _ bool) error {
	if w.spec.HTMLDialect == HTMLDialectGS110EMX {
		return w.setGS110EMXHostname(ctx, name)
	}
	if !isGoAheadDialect(w.spec) {
		return fmt.Errorf("model %q: this backend does not expose a host-name write: %w", w.model.Key, model.ErrUnsupportedCapability)
	}
	path, err := requirePath(w.model.Key, w.spec.SysinfoPath, "the system-information page")
	if err != nil {
		return err
	}
	beforeHTML, err := w.session.GetPage(ctx, path)
	if err != nil {
		return err
	}
	before, err := ParseGoAheadHostname(beforeHTML)
	if err != nil {
		return err
	}
	// DeviceBasicInfo is a SCALAR section, so the body carries the field
	// directly rather than a repeated <Entry>. The page's own JS rejects
	// '&' in this field client-side; the value is XML-escaped here, and the
	// switch's own verdict is what checkGoAheadStatus reports.
	if err := w.goaheadWrite(ctx, deviceBasicInfoBody(name), fmt.Sprintf("hostname -> %q", name)); err != nil {
		return err
	}
	afterHTML, err := w.session.GetPage(ctx, path)
	if err != nil {
		return errUnverified("hostname", err)
	}
	after, err := ParseGoAheadHostname(afterHTML)
	if err != nil {
		return errUnverified("hostname", err)
	}
	if after != name {
		return &model.WriteVerificationError{
			Msg:    fmt.Sprintf("hostname did not read back as %q", name),
			Before: before,
			After:  after,
		}
	}
	return nil
}

// setGS110EMXHostname renames a GS110EMX through its sysInfo form, without
// moving its address, mirroring Python HttpWriter._set_gs110emx_hostname
// (http_write.py:1388-1472).
//
// THE DANGEROUS ONE. That page posts the host name in the SAME form as
// dhcp_mode/IP_ADDRESS/SUBNET_MASK/GATEWAY_ADDRESS, so a rename is
// unavoidably a read-modify-write: the current addressing is read from the
// page and echoed back verbatim, and the write is only considered done once
// a re-read shows the new name AND every addressing field unchanged.
// Getting that wrong does not fail the rename, it reconfigures the address
// the caller is talking to.
//
// The envelope is the page's own submitSwitchInfoForm() (read from the live
// switch's /function.js, 2026-08-05) -- see GS110EMXSwitchInfoForm.
//
// LIVE-VERIFIED 2026-08-05 on gs110emx3 (10.1.5.27, firmware 1.0.2.8):
// renamed to a throwaway, confirmed the addressing was byte-identical,
// restored the original name and confirmed again.
func (w *Writer) setGS110EMXHostname(ctx context.Context, name string) error {
	// The page's own checkValidName() builds its allowed set from
	// `for (var i = 32; i < 127; i++)` -- so ASCII 32..126, and nothing
	// else. The input carries maxlength="20". Enforced here so the caller
	// gets a reason rather than a silently blanked field (that validator
	// sets the box to "" and pops an alert on failure).
	if name == "" || len(name) > emxNameMax || !isASCIIPrintable(name) {
		return model.ArgumentError(fmt.Errorf(
			"GS110EMX host name %q is not acceptable to this page: it takes 1-%d printable ASCII characters: %w",
			name, emxNameMax, model.ErrUnsupportedCapability,
		))
	}
	path, err := requirePath(w.model.Key, w.spec.SysinfoPath, "the system-information page")
	if err != nil {
		return err
	}
	beforeHTML, err := w.session.GetPage(ctx, path)
	if err != nil {
		return err
	}
	before, err := ParseSysInfo(beforeHTML)
	if err != nil {
		return err
	}
	dhcpMode := emxDHCPOff
	if before.IPMode == model.IPModeDHCP {
		dhcpMode = emxDHCPOn
	}
	// What the switch answers an accepted rename with was not recorded, so only a
	// login page or a filled-in errMsg is a failure here; the page read below
	// decides the rest.
	what := fmt.Sprintf("hostname -> %q", name)
	reply, err := w.session.PostForm(ctx, path, GS110EMXSwitchInfoForm(name, dhcpMode, before.IPAddress, before.SubnetMask, before.GatewayAddress))
	if err != nil {
		return err
	}
	if isLoginPage(w.spec, reply) {
		return errLoginReply(what)
	}
	if msg := w.gs110emxRefusal(reply); msg != "" {
		return errHTTP("switch refused %s; it said: %s", what, msg)
	}
	afterHTML, err := w.session.GetPage(ctx, path)
	if err != nil {
		return errSentUnverified("hostname", err)
	}
	after, err := ParseSysInfo(afterHTML)
	if err != nil {
		return errSentUnverified("hostname", err)
	}
	// The addressing check comes FIRST and is the one that matters: a
	// rename that moved the management address is a far worse outcome than
	// a rename that did not happen, and the caller must hear about it even
	// if the name did change.
	if after.IPMode != before.IPMode || after.IPAddress != before.IPAddress ||
		after.SubnetMask != before.SubnetMask || after.GatewayAddress != before.GatewayAddress {
		return &model.WriteVerificationError{
			Msg:    "the host-name write CHANGED this switch's management addressing -- it may be unreachable at the old address",
			Before: [4]string{string(before.IPMode), before.IPAddress, before.SubnetMask, before.GatewayAddress},
			After:  [4]string{string(after.IPMode), after.IPAddress, after.SubnetMask, after.GatewayAddress},
		}
	}
	shown, err := after.hostname()
	if err != nil {
		return errSentUnverified("hostname", err)
	}
	if shown != name {
		return &model.WriteVerificationError{
			Msg:    fmt.Sprintf("hostname did not read back as %q", name),
			Before: before.SwitchName,
			After:  shown,
		}
	}
	return nil
}

// SetMgmtIP gives the switch a static management address. Supported by the four
// managed models and the gs110emx. Without force the error wraps [model.ErrProtectedPort].
//
// The change moves the address that the session itself uses. The method then
// reads the page back from the old address, so an error can mean that the
// change worked. It has not been tested on a real switch, only against the fake
// one.
//
// DHCP is turned off with the same request. An address, netmask or gateway that cannot be
// one gives an error wrapping [model.ErrConfig], and nothing is sent. Nor is it on the
// gs110emx if the switch has all three already and no DHCP.
func (w *Writer) SetMgmtIP(ctx context.Context, address, netmask, gateway string, force bool) error {
	if w.spec.HTMLDialect == HTMLDialectGS110EMX {
		return w.setGS110EMXMgmtIP(ctx, address, netmask, gateway, force)
	}
	path, fields, err := requireXUIMgmtFields(w.spec)
	if err != nil {
		return err
	}
	if !force {
		return fmt.Errorf("set_mgmt_ip moves the address this session is using and can leave the switch unreachable; pass force=true: %w", model.ErrProtectedPort)
	}
	if err := mgmtip.Check(address, netmask, gateway); err != nil {
		return err
	}
	html, err := w.session.GetPage(ctx, path)
	if err != nil {
		return err
	}
	page, err := ParseXUIFormPage(html, path)
	if err != nil {
		return err
	}
	body, err := XuiFormApplyForm(page, mgmtIPChanges(fields, address, netmask, gateway), fields.ApplyButton)
	if err != nil {
		return err
	}
	if err := w.apply(ctx, page.Action, body, fmt.Sprintf("management IP -> %s/%s", address, netmask)); err != nil {
		return err
	}
	afterHTML, err := w.session.GetPage(ctx, path)
	if err != nil {
		return errUnverified("management IP", err)
	}
	afterPage, err := ParseXUIFormPage(afterHTML, path)
	if err != nil {
		return errUnverified("management IP", err)
	}
	gotAddr, gotMask, gotGw := afterPage.Fields[fields.Address], afterPage.Fields[fields.Netmask], afterPage.Fields[fields.Gateway]
	if gotAddr != address || gotMask != netmask || gotGw != gateway {
		return &model.WriteVerificationError{
			Msg: fmt.Sprintf("management IP did not read back as %s/%s via %s on %s", address, netmask, gateway, path),
			Before: [3]string{
				page.Fields[fields.Address], page.Fields[fields.Netmask], page.Fields[fields.Gateway],
			},
			After: [3]string{gotAddr, gotMask, gotGw},
		}
	}
	return nil
}
