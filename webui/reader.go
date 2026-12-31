package webui

// reader.go: model-driven web-UI read facade, ported field-for-field from
// src/netgear_switch/http_read.py at pin b26eb1f in
// python-netgear-switch-library (frozen snapshot worktree
// go-port-pin-b26eb1f). Any discrepancy between this file and that pin is a
// bug in this file, not a deliberate deviation, unless called out in a
// comment.
//
// Parallel to nsdp/reader.go and snmp/reader.go: maps each dialect's parsed
// HTML/XML onto the SAME shared model types (model.PortStatus/PoEStatus/
// VLANInfo/Pvid/LLDPNeighbor/MacEntry/Sensor/PortStats/MgmtIPConfig) so a
// caller sees one uniform shape regardless of backend. Reader's eleven
// Get* methods (GetPorts/GetStats/GetVLANs/GetPVIDs/GetLLDP/GetMACs/GetPoE/
// GetSensors/GetMgmtIP/GetUsers/GetServices) satisfy the root package's
// BackendReader interface verbatim -- see dispatch.go there.
//
// Python has NO separate "http_reads_supported" table distinct from
// HTTPModelSpec.ReadsVerified (dossier D-HTTP-F §1.5): NewReader gates
// construction on it, once, before any session use -- there is no per-op
// re-check after that. Ops a model's HTTP surface genuinely does not expose
// (e.g. gs110emx has no PoE) raise an error wrapping
// model.ErrUnsupportedCapability honestly rather than silently returning an
// empty slice, via requirePath's per-op ""-path check below.
//
// Message-wording note (dossier §1.6): Python's read-side "_unsupported"
// message ("model %r web UI does not expose %s") and write-side
// "_require_path" message ("model %r has no %s page in its HTTP endpoint
// spec (see protocols/http/endpoints.py for whether that is a measured
// absence or an undiscovered page)") are two DIFFERENT strings for the same
// condition. This Go port standardizes on the more informative write-side
// wording for every "no page for this op" error reached via requirePath
// (below) -- covering both the write side and the majority of reads, since
// in http_read.py those same ops ALSO route through _require_path, which
// (in that file) happens to just call _unsupported; picking the more
// informative wording for the Go equivalent avoids a bare "does not expose
// X" reading as a measured fact when the underlying gap may simply be
// undiscovered (CLAUDE.md principle 4, "no fabricated device
// limitations").
//
// Three reads -- GetSensors/GetHostname/GetMgmtIP -- are different: their
// Python counterparts (http_read.py get_sensors/get_hostname/get_mgmt_ip)
// bypass _require_path entirely and raise _unsupported(model_key, op)
// directly, with op phrases ("box sensors", "a host name field",
// "management-IP config") chosen to read naturally after "does not
// expose". Routing those same op strings through the write-style "has no
// %s page..." template (as this file used to) produced ungrammatical
// prose for the hostname case specifically ("has no a host name field
// page..."). unsupportedRead below mirrors _unsupported verbatim and is
// used ONLY at those three call sites, matching Python's own structural
// split rather than papering over it with one template.

import (
	"context"
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/mithro/go-netgear-switch-library/model"
)

// unsupportedOp wraps model.ErrUnsupportedCapability naming modelKey and
// op, mirroring http_write.py's _require_path message shape (see the
// package-level "Message-wording note" above) rather than http_read.py's
// own (older, vaguer) _unsupported string.
func unsupportedOp(modelKey, op string) error {
	return fmt.Errorf(
		"model %q has no %s page in its HTTP endpoint spec (see webui/endpoints.go for whether that is a measured absence or an undiscovered page): %w",
		modelKey, op, model.ErrUnsupportedCapability,
	)
}

// requirePath returns path or raises unsupportedOp honestly, mirroring
// Python's _require_path (http_read.py:68-72): "" is this Go port's
// convention for Python's None (see endpoints.go's package doc comment).
func requirePath(modelKey, path, op string) (string, error) {
	if path == "" {
		return "", unsupportedOp(modelKey, op)
	}
	return path, nil
}

// unsupportedRead wraps model.ErrUnsupportedCapability naming modelKey and
// op, mirroring http_read.py's own "_unsupported" message VERBATIM
// (http_read.py:65-68, pin b26eb1f: `f"model {model_key!r} web UI does not
// expose {op}"`). Used only by GetSensors/GetHostname/GetMgmtIP, whose
// Python counterparts raise _unsupported directly rather than routing
// through _require_path -- see the package-level "Message-wording note"
// above for why those three keep Python's own read-side prose instead of
// unsupportedOp's write-style template.
func unsupportedRead(modelKey, op string) error {
	return fmt.Errorf("model %q web UI does not expose %s: %w", modelKey, op, model.ErrUnsupportedCapability)
}

// requireUnverifiedReads mirrors Python's _require_verified_reads
// (http_read.py:55-59) verbatim, including the exact message text.
func requireVerifiedReads(spec *HTTPModelSpec) error {
	if !spec.ReadsVerified {
		return fmt.Errorf("model %q HTTP reads are UNVERIFIED-pending-capture: %w", spec.ModelKey, model.ErrUnsupportedCapability)
	}
	return nil
}

// --- dialect predicates, mirroring http_read.py's _is_*_dialect/_uses_xe_grid/_is_fastpath_dialect (lines 75-124) ---

func isGS110EMXDialect(spec *HTTPModelSpec) bool { return spec.HTMLDialect == HTMLDialectGS110EMX }
func isGS105PEDialect(spec *HTTPModelSpec) bool  { return spec.HTMLDialect == HTMLDialectGS105PE }
func isStandardDialect(spec *HTTPModelSpec) bool { return spec.HTMLDialect == HTMLDialectStandard }
func isM4300Dialect(spec *HTTPModelSpec) bool    { return spec.HTMLDialect == HTMLDialectM4300 }
func isXEFastpathDialect(spec *HTTPModelSpec) bool {
	return spec.HTMLDialect == HTMLDialectXEFastpath
}
func isS3300Dialect(spec *HTTPModelSpec) bool   { return spec.HTMLDialect == HTMLDialectS3300 }
func isGoAheadDialect(spec *HTTPModelSpec) bool { return spec.HTMLDialect == HTMLDialectGoAheadXML }

// usesXEGrid is true for the models that share the XE_FASTPATH cell grid for
// ports/stats/PVIDs/VLANs/PoE/LLDP: gsm7252ps (XE_FASTPATH) and the
// S3300-52X (gsm7228ps), whose MAC/mgmt/sensor pages diverge but whose six
// other reads are byte-identical.
func usesXEGrid(spec *HTTPModelSpec) bool {
	return isXEFastpathDialect(spec) || isS3300Dialect(spec)
}

// isFastpathDialect is true for the managed FASTPATH/Cheetah models
// (gsm7252ps, gsm7228ps and both M4300 SKUs), which share the
// switching/dot1q/vlan_port_cfg.html VLAN-membership page.
func isFastpathDialect(spec *HTTPModelSpec) bool {
	return isM4300Dialect(spec) || usesXEGrid(spec)
}

// --- per-op dialect dispatch, mirroring http_read.py's _parse_* helpers (lines 126-246) ---

func parsePorts(spec *HTTPModelSpec, html string) ([]model.PortStatus, error) {
	switch {
	case isGS110EMXDialect(spec):
		return ParseGS110EMXPortStatus(html)
	case isGS105PEDialect(spec):
		return ParseGS105PEPortStatus(html)
	case isM4300Dialect(spec):
		return ParseM4300PortStatus(html)
	case usesXEGrid(spec):
		return ParseXEPortStatus(html)
	case isGoAheadDialect(spec):
		return ParseGoAheadPorts(html)
	default:
		return ParsePortStatus(html)
	}
}

func parseStats(spec *HTTPModelSpec, html string) ([]model.PortStats, error) {
	switch {
	case isGS110EMXDialect(spec):
		return ParseInterfaceStats(html)
	case isGS105PEDialect(spec):
		return ParseGS105PEStats(html)
	case isM4300Dialect(spec):
		return ParseM4300Stats(html)
	case usesXEGrid(spec):
		return ParseXEStats(html)
	default:
		return ParsePortStats(html)
	}
}

func parseLLDP(spec *HTTPModelSpec, html string) ([]model.LLDPNeighbor, error) {
	if isGoAheadDialect(spec) {
		return ParseGoAheadLLDP(html)
	}
	return ParseXELLDP(html)
}

// SupportsSensors reports whether [Reader.GetSensors] works for the model of
// spec: gsm7252ps, both M4300 models and gs728tpp.
func SupportsSensors(spec *HTTPModelSpec) bool {
	return (isM4300Dialect(spec) || isXEFastpathDialect(spec) || isGoAheadDialect(spec)) &&
		spec.SysinfoPath != ""
}

func parseSensors(spec *HTTPModelSpec, html string) ([]model.Sensor, error) {
	if isGoAheadDialect(spec) {
		return ParseGoAheadSensors(html)
	}
	if isXEFastpathDialect(spec) {
		return ParseXESensors(html), nil
	}
	return ParseM4300Sensors(html), nil
}

func parseMACs(spec *HTTPModelSpec, html string) ([]model.MacEntry, error) {
	switch {
	case isGoAheadDialect(spec):
		return ParseGoAheadMacs(html)
	case isS3300Dialect(spec):
		return ParseS3300Macs(html)
	case isXEFastpathDialect(spec):
		return ParseXEMacs(html)
	default:
		return ParseM4300Macs(html)
	}
}

func parsePVIDs(spec *HTTPModelSpec, html string) ([]model.Pvid, error) {
	switch {
	case isGS110EMXDialect(spec):
		return ParseGS110EMXPVIDs(html)
	case isGS105PEDialect(spec):
		return ParseGS105PEPVIDs(html)
	case isM4300Dialect(spec):
		return ParseM4300PVIDs(html)
	case usesXEGrid(spec):
		return ParseXEPVIDs(html)
	case isGoAheadDialect(spec):
		return ParseGoAheadPVIDs(html)
	default:
		return ParsePVIDs(html)
	}
}

// parseVlans dispatches an inline-egress VLAN page (VlanConfigPath) to its
// dialect's parser -- only reached from the isFastpathDialect branch of
// GetVLANs (M4300 or usesXEGrid), mirroring Python's module-level
// _parse_vlans.
func parseVlans(spec *HTTPModelSpec, html string) ([]model.VLANInfo, error) {
	if isS3300Dialect(spec) {
		return ParseS3300Vlans(html)
	}
	if usesXEGrid(spec) {
		return ParseXEVlans(html)
	}
	return ParseM4300Vlans(html)
}

// parseVlanIDs dispatches the VLAN-list page of the gs110emx and gs105pe.
func parseVlanIDs(spec *HTTPModelSpec, html string) ([]int, error) {
	if isGS110EMXDialect(spec) {
		return ParseGS110EMXVlanIDs(html)
	}
	return ParseVLANIDs(html)
}

// --- Plus-class (GS105PE/GS110EMX) per-VLAN membership loop, mirroring http_read.py lines 249-300 ---

// membershipForm builds the POST body that selects VLAN vid's membership
// page on the gs105pe. The GS110EMX needs more; see gs110emxSelectForm.
func membershipForm(vid int, csrfHash string) map[string]string {
	return map[string]string{"VLAN_ID": itoa(vid), "hash": csrfHash}
}

// requireCSRFHash mirrors Python's _require_csrf_hash, raising honestly
// when gs105pe's 8021qMembe.cgi page carries no CSRF hash field.
func requireCSRFHash(memberHTML string) (string, error) {
	csrf, ok := ParseCSRFHash(memberHTML)
	if !ok {
		return "", errUnexpectedPage(
			"8021qMembe.cgi: no CSRF 'hash' field -- without it the switch ignores VLAN_ID and every VLAN would report the selected VLAN's membership")
	}
	return csrf, nil
}

// checkMembershipIsFor mirrors Python's _check_membership_is_for: refuse a
// GS105PE membership page that shows a different VLAN, or names none. Every
// capture marks one as selected.
func checkMembershipIsFor(html string, vid int) error {
	shown, ok := ParseSelectedVlan(html)
	if !ok {
		return errUnexpectedPage("8021qMembe.cgi: asked for VLAN %d but the page does not say which VLAN it shows", vid)
	}
	if shown != vid {
		return errUnexpectedPage(
			"8021qMembe.cgi: asked for VLAN %d but the page shows VLAN %d -- refusing to report the wrong VLAN's membership", vid, shown)
	}
	return nil
}

// vlanInfoFromMembership is the pure conversion of one 8021qMembe.cgi
// response into a model.VLANInfo, mirroring Python's _vlan_info.
func vlanInfoFromMembership(vid int, membershipHTML string, portCount int, page string) (model.VLANInfo, error) {
	states, err := parseMembership(membershipHTML, portCount, page)
	if err != nil {
		return model.VLANInfo{}, err
	}
	return vlanInfo(vid, states), nil
}

// vlanInfo is a VLAN without a name from the mode of each of its ports.
func vlanInfo(vid int, states map[int]model.VlanMode) model.VLANInfo {
	tagged := make([]int, 0, len(states))
	untagged := make([]int, 0, len(states))
	member := make([]int, 0, len(states))
	for _, p := range slices.Sorted(maps.Keys(states)) {
		switch states[p] {
		case model.VlanTagged:
			tagged = append(tagged, p)
			member = append(member, p)
		case model.VlanUntagged:
			untagged = append(untagged, p)
			member = append(member, p)
		}
	}
	return model.VLANInfo{
		VlanID:        vid,
		MemberPorts:   member,
		TaggedPorts:   tagged,
		UntaggedPorts: untagged,
	}
}

// --- FASTPATH VLAN-Membership page (the managed models), mirroring http_read.py lines 302-380/586-608 ---

// fastpathMembershipPaths returns (GET page, POST target) for the managed
// FASTPATH VLAN-membership page, mirroring Python's
// fastpath_membership_paths. Both must be populated for a managed model; a
// "" here is a spec defect, not a device limitation.
func fastpathMembershipPaths(spec *HTTPModelSpec, modelKey string) (string, string, error) {
	getPath, err := requirePath(modelKey, spec.VlanMembershipPath, "VLAN membership")
	if err != nil {
		return "", "", err
	}
	postPath, err := requirePath(modelKey, spec.VlanMembershipPostPath, "the VLAN-membership form target")
	if err != nil {
		return "", "", err
	}
	return getPath, postPath, nil
}

// checkFastpathMembershipIsFor mirrors Python's
// _check_fastpath_membership_is_for: refuse a membership page that is
// showing a DIFFERENT VLAN than requested (the firmware re-renders whichever
// VLAN was last selected on a rejected POST). Unlike Python, it also refuses a
// page that names no VLAN; every capture names one.
func checkFastpathMembershipIsFor(page FastpathMembership, vid int) (FastpathMembership, error) {
	if page.VlanID == nil {
		return FastpathMembership{}, errUnexpectedPage("vlan_port_cfg_rw.html: asked for VLAN %d but the page does not say which VLAN it shows", vid)
	}
	if *page.VlanID != vid {
		return FastpathMembership{}, errUnexpectedPage(
			"vlan_port_cfg_rw.html: asked for VLAN %d but the page shows VLAN %d -- refusing to report the wrong VLAN's membership", vid, *page.VlanID)
	}
	return page, nil
}

// withFastpathEgress rebuilds each VLAN's egress sets from its
// VLAN-Membership page, mirroring Python's _with_fastpath_egress
// (http_read.py:335-380) -- THE 1841111 headline fix. All three sets come
// from the membership page (tagged/untagged from its hiddenTagged/
// hiddenUnTagged ifName lists, member as their union), NEVER from
// VlanConfigPath's ("vlanStatus.html") own Member Ports cell: the two pages
// legitimately disagree on real hardware (dossier D-HTTP-F §1.3 -- that
// cell reports the CONFIGURED set on some firmware despite its field name),
// and the membership page's two lists are the one source that agreed with
// `show vlan <id>` on every VLAN of every managed switch measured. A VLAN
// with no membership page (pages[v.VlanID] absent -- it disappeared between
// the two reads) is left exactly as VlanConfigPath reported it.
func withFastpathEgress(vlans []model.VLANInfo, pages map[int]FastpathMembership) []model.VLANInfo {
	out := make([]model.VLANInfo, 0, len(vlans))
	for _, v := range vlans {
		page, ok := pages[v.VlanID]
		if !ok {
			out = append(out, v)
			continue
		}
		memberSet := make(map[int]bool, len(page.TaggedPorts)+len(page.UntaggedPorts))
		for _, p := range page.TaggedPorts {
			memberSet[p] = true
		}
		for _, p := range page.UntaggedPorts {
			memberSet[p] = true
		}
		v.MemberPorts = sortedPortSet(memberSet)
		v.TaggedPorts = page.TaggedPorts
		v.UntaggedPorts = page.UntaggedPorts
		out = append(out, v)
	}
	return out
}

// --- mgmt-IP dispatch, mirroring http_read.py lines 383-484 ---

// MgmtIPPath returns the page that [Reader.GetMgmtIP] reads for the model of
// spec, or "" if there is none, which is the case for the gs305ep.
func MgmtIPPath(spec *HTTPModelSpec) string {
	if spec.MgmtIPPath != "" {
		return spec.MgmtIPPath
	}
	return spec.SysinfoPath
}

// parseSysInfoForModel dispatches the device-identity/mgmt-IP page,
// mirroring Python's _parse_sysinfo: gs105pe's switch_info.cgi (its own
// parser) vs gs110emx's sysInfo.html (the default, shared by every other
// dialect this function is ever called for -- see mgmtIPFor).
func parseSysInfoForModel(spec *HTTPModelSpec, html string) (HTTPSysInfo, error) {
	if isGS105PEDialect(spec) {
		return ParseGS105PESysInfo(html)
	}
	return ParseSysInfo(html)
}

// mgmtIPFromSysInfo maps GS110EMX/GS105PE/gs305ep's HTTPSysInfo onto the
// shared model.MgmtIPConfig, mirroring Python's _mgmt_ip_from_sysinfo
// verbatim: Address/Netmask/Gateway are always populated (never nil) --
// only BaseMac follows the "uppercase or absent" rule (the real capture's
// page text is lowercase).
func mgmtIPFromSysInfo(info HTTPSysInfo) model.MgmtIPConfig {
	var baseMac *string
	if mac := strings.ToUpper(info.MacAddress); mac != "" {
		baseMac = model.Ptr(mac)
	}
	return model.MgmtIPConfig{
		Mode:    info.IPMode,
		Address: model.Ptr(info.IPAddress),
		Netmask: model.Ptr(info.SubnetMask),
		Gateway: model.Ptr(info.GatewayAddress),
		BaseMac: baseMac,
	}
}

// mgmtIPFor dispatches the mgmt-IP page's HTML to the dialect's reader,
// mirroring Python's _mgmt_ip. The managed FASTPATH models' two older
// sysInfo-based mgmt-IP readers (ParseXEMgmtIP/ParseS3300Mgmt/
// ParseM4300Sysinfo) are used ONLY for the base MAC these dedicated XUI
// pages do not carry -- see fastpathBaseMac/needsFastpathBaseMac below.
func mgmtIPFor(spec *HTTPModelSpec, page string) (model.MgmtIPConfig, error) {
	if isGoAheadDialect(spec) {
		return ParseGoAheadMgmtIP(page)
	}
	if spec.MgmtIPFields != nil {
		f := spec.MgmtIPFields
		return ParseXUIMgmtIP(page, f.Address, f.Netmask, f.Gateway, f.Mode, spec.MgmtIPPath)
	}
	if isS3300Dialect(spec) {
		return ParseS3300Mgmt(page)
	}
	if isXEFastpathDialect(spec) {
		return ParseXEMgmtIP(page)
	}
	if isM4300Dialect(spec) {
		return ParseM4300Sysinfo(page)
	}
	info, err := parseSysInfoForModel(spec, page)
	if err != nil {
		return model.MgmtIPConfig{}, err
	}
	return mgmtIPFromSysInfo(info), nil
}

// fastpathBaseMac reads the switch's BASE MAC from a managed model's
// sysInfo page, mirroring Python's _fastpath_base_mac: read separately from
// the management address because no FASTPATH mgmt-IP page carries it, and
// it must be the BASE MAC (dot1dBaseBridgeAddress parity) -- NOT the
// M4300's mgmt page's own v_4_4_1, which is the management INTERFACE's MAC,
// one off from the base MAC.
func fastpathBaseMac(spec *HTTPModelSpec, sysinfoHTML string) (*string, error) {
	if isS3300Dialect(spec) {
		cfg, err := ParseS3300Mgmt(sysinfoHTML)
		if err != nil {
			return nil, err
		}
		return cfg.BaseMac, nil
	}
	if isXEFastpathDialect(spec) {
		cfg, err := ParseXEMgmtIP(sysinfoHTML)
		if err != nil {
			return nil, err
		}
		return cfg.BaseMac, nil
	}
	cfg, err := ParseM4300Sysinfo(sysinfoHTML)
	if err != nil {
		return nil, err
	}
	return cfg.BaseMac, nil
}

// needsFastpathBaseMac mirrors Python's _needs_fastpath_base_mac: whether a
// second GET of SysinfoPath is needed to fill BaseMac.
func needsFastpathBaseMac(spec *HTTPModelSpec, cfg model.MgmtIPConfig) bool {
	return spec.MgmtIPFields != nil && cfg.BaseMac == nil && spec.SysinfoPath != ""
}

// --- Reader ---

// Reader reads one switch through its web interface. Every method fetches fresh
// pages; nothing is cached. A read that the model has no page for returns an
// error wrapping [model.ErrUnsupportedCapability] without contacting the
// switch. The other errors are listed in the package comment.
type Reader struct {
	session Session
	spec    *HTTPModelSpec
	model   *model.SwitchModel
}

// NewReader returns a Reader for a switch of model m. It sends nothing. The
// error wraps [model.ErrUnsupportedCapability] if m has no web interface here
// or its reads are not verified (see [HTTPModelSpec].ReadsVerified).
func NewReader(session Session, m *model.SwitchModel) (*Reader, error) {
	spec, err := HTTPSpec(m)
	if err != nil {
		return nil, err
	}
	if err := requireVerifiedReads(spec); err != nil {
		return nil, err
	}
	return &Reader{session: session, spec: spec, model: m}, nil
}

// GetPorts reads the link, speed and administrative state of every port. All
// models support it. SpeedMbps is nil on a port that is down. A page without its
// end is an error wrapping [model.ErrHTTPUnexpectedPage], and so is one of a Plus
// model with fewer ports than that has.
func (r *Reader) GetPorts(ctx context.Context) ([]model.PortStatus, error) {
	path, err := requirePath(r.model.Key, r.spec.DashboardPath, "port status")
	if err != nil {
		return nil, err
	}
	html, err := r.session.GetPage(ctx, path)
	if err != nil {
		return nil, err
	}
	ports, err := parsePorts(r.spec, html)
	if err != nil {
		return nil, err
	}
	// Every captured port page has this end. On the gs728tpp the parser needs the end
	// of the XML instead.
	if r.spec.Scheme != LoginSchemeXMLAPI && !strings.Contains(strings.ToLower(html), "</html>") {
		return nil, errUnexpectedPage("%s: no </html> after %d ports; the page was cut short, or is not the one expected", path, len(ports))
	}
	// The key of a Plus model means one product. Another key can stand for a family
	// with smaller switches, such as gsm7228ps for the S3300s.
	if want := r.model.PortCount; r.model.Class == model.ClassPlus && len(ports) < want {
		return nil, errUnexpectedPage("%s: %d ports, but a %s has %d", path, len(ports), r.model.Key, want)
	}
	return ports, nil
}

// GetStats reads the traffic counters of every port. The gs305ep, gs105pe and
// gs110emx report bytes and CRC errors (RxFCSErrors), the four managed models packets,
// broadcast packets received, errors, collisions and, but for the gsm7252ps, how often
// the link went down; the other fields are nil. The gs728tpp does not support it.
func (r *Reader) GetStats(ctx context.Context) ([]model.PortStats, error) {
	path, err := requirePath(r.model.Key, r.spec.StatsPath, "port statistics")
	if err != nil {
		return nil, err
	}
	html, err := r.session.GetPage(ctx, path)
	if err != nil {
		return nil, err
	}
	return parseStats(r.spec, html)
}

// GetPVIDs reads the PVID (the VLAN for untagged traffic) of every port. All
// models support it.
func (r *Reader) GetPVIDs(ctx context.Context) ([]model.Pvid, error) {
	pvidPath := r.spec.PvidPath
	if isStandardDialect(r.spec) {
		pvidPath = r.spec.VlanConfigPath
	}
	path, err := requirePath(r.model.Key, pvidPath, "port PVIDs")
	if err != nil {
		return nil, err
	}
	html, err := r.session.GetPage(ctx, path)
	if err != nil {
		return nil, err
	}
	return parsePVIDs(r.spec, html)
}

// GetVLANs reads every VLAN with its tagged and untagged ports. All models
// support it. Name is nil on the gs105pe and gs110emx.
//
// Except on the gs728tpp and gs305ep this takes about one request for each VLAN,
// so allow for that in the context's deadline. The requests change which VLAN the
// session shows, but no configuration. If the switch answers with a different
// VLAN than the one asked for, or does not say which VLAN it shows, the result is
// an error wrapping [model.ErrHTTPUnexpectedPage].
//
// A gs305ep must be in the VLAN mode "advanced 802.1Q", also for
// [Reader.GetPVIDs]. In another the error wraps
// [model.ErrUnsupportedCapability].
func (r *Reader) GetVLANs(ctx context.Context) ([]model.VLANInfo, error) {
	return r.vlans(ctx, func(int) bool { return true })
}

// GetVLAN is [Reader.GetVLANs] for one VLAN, in at most three requests. It returns
// nil if the switch does not have the VLAN.
func (r *Reader) GetVLAN(ctx context.Context, vlan int) (*model.VLANInfo, error) {
	found, err := r.vlans(ctx, func(id int) bool { return id == vlan })
	if err != nil {
		return nil, err
	}
	return onlyVLAN(found, vlan)
}

// onlyVLAN returns the VLAN in found, which must be the one asked for, or nil if
// there is none.
func onlyVLAN(found []model.VLANInfo, vlan int) (*model.VLANInfo, error) {
	if len(found) == 0 {
		return nil, nil
	}
	if found[0].VlanID != vlan {
		return nil, errUnexpectedPage("asked for VLAN %d, but got VLAN %d", vlan, found[0].VlanID)
	}
	return &found[0], nil
}

// vlans reads the VLANs whose number wanted accepts.
func (r *Reader) vlans(ctx context.Context, wanted func(vlan int) bool) ([]model.VLANInfo, error) {
	others := func(v model.VLANInfo) bool { return !wanted(v.VlanID) }
	spec := r.spec
	cfgPath, err := requirePath(r.model.Key, spec.VlanConfigPath, "VLAN configuration")
	if err != nil {
		return nil, err
	}

	if isGoAheadDialect(spec) {
		// The GoAhead VLANList carries names only; membership comes from the
		// per-port JoinVLANList on the PVID page. Fetch both and combine.
		pvidPath, err := requirePath(r.model.Key, spec.PvidPath, "VLAN membership")
		if err != nil {
			return nil, err
		}
		cfgHTML, err := r.session.GetPage(ctx, cfgPath)
		if err != nil {
			return nil, err
		}
		pvidHTML, err := r.session.GetPage(ctx, pvidPath)
		if err != nil {
			return nil, err
		}
		vlans, err := ParseGoAheadVlans(cfgHTML, pvidHTML)
		return slices.DeleteFunc(vlans, others), err
	}

	if isStandardDialect(spec) {
		html, err := r.session.GetPage(ctx, cfgPath)
		if err != nil {
			return nil, err
		}
		vlans, err := ParseVLANs(html)
		return slices.DeleteFunc(vlans, others), err
	}

	if isFastpathDialect(spec) {
		// vlanStatus.html gives the VLAN list, names and CURRENT member
		// ports; the separate VLAN-Membership page is what splits those
		// members into tagged vs untagged. Both are read here -- returning
		// empty tagged/untagged sets from vlanStatus alone was the defect
		// this replaces.
		cfgHTML, err := r.session.GetPage(ctx, cfgPath)
		if err != nil {
			return nil, err
		}
		vlans, err := parseVlans(spec, cfgHTML)
		if err != nil {
			return nil, err
		}
		if vlans = slices.DeleteFunc(vlans, others); len(vlans) == 0 {
			return vlans, nil
		}
		pages, err := r.fastpathMembership(ctx, vlans)
		if err != nil {
			return nil, err
		}
		return withFastpathEgress(vlans, pages), nil
	}

	memberPath, err := requirePath(r.model.Key, spec.VlanMembershipPath, "VLAN membership")
	if err != nil {
		return nil, err
	}
	cfgHTML, err := r.session.GetPage(ctx, cfgPath)
	if err != nil {
		return nil, err
	}

	if isGS110EMXDialect(spec) {
		vlanIDs, err := parseVlanIDs(spec, cfgHTML)
		if err != nil {
			return nil, err
		}
		vlanIDs = slices.DeleteFunc(vlanIDs, func(id int) bool { return !wanted(id) })
		return r.getGS110EMXVLANs(ctx, memberPath, vlanIDs)
	}

	memberPage, err := r.session.GetPage(ctx, memberPath)
	if err != nil {
		return nil, err
	}
	csrf, err := requireCSRFHash(memberPage)
	if err != nil {
		return nil, err
	}
	selected, haveSelected := ParseSelectedVlan(memberPage)

	vlanIDs, err := parseVlanIDs(spec, cfgHTML)
	if err != nil {
		return nil, err
	}
	result := make([]model.VLANInfo, 0, len(vlanIDs))
	for _, vid := range vlanIDs {
		if !wanted(vid) {
			continue
		}
		var html string
		if haveSelected && vid == selected {
			html = memberPage // already shown; re-POSTing it drops the link
		} else {
			form := membershipForm(vid, csrf)
			html, err = r.session.PostForm(ctx, memberPath, form)
			if err != nil {
				return nil, errSelect(vid, err)
			}
		}
		if err := checkMembershipIsFor(html, vid); err != nil {
			return nil, err
		}
		info, err := vlanInfoFromMembership(vid, html, r.model.PortCount, membershipPageName(memberPath))
		if err != nil {
			return nil, err
		}
		result = append(result, info)
	}
	return result, nil
}

// ReadFastpathMembership reads the membership page of one VLAN, with both the
// current and the configured state. It works on the four managed models only.
// It changes no configuration.
func (r *Reader) ReadFastpathMembership(ctx context.Context, vlan int) (FastpathMembership, error) {
	getPath, postPath, err := fastpathMembershipPaths(r.spec, r.model.Key)
	if err != nil {
		return FastpathMembership{}, err
	}
	html, err := r.session.GetPage(ctx, getPath)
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
	respHTML, err := r.session.PostForm(ctx, postPath, body)
	if err != nil {
		return FastpathMembership{}, errSelect(vlan, err)
	}
	page2, err := ParseFastpathMembership(respHTML)
	if err != nil {
		return FastpathMembership{}, err
	}
	return checkFastpathMembershipIsFor(page2, vlan)
}

// fastpathMembership reads every VLAN's membership page, reusing ONE base
// GET, mirroring Python HttpReader._fastpath_membership (http_read.py:
// 586-608). Deliberately not ReadFastpathMembership per VLAN: that would
// re-GET the base page for each of the (up to) 14 VLANs these switches
// carry.
func (r *Reader) fastpathMembership(ctx context.Context, vlans []model.VLANInfo) (map[int]FastpathMembership, error) {
	return r.fastpathMembershipUntil(ctx, vlans, func(FastpathMembership) bool { return false })
}

// fastpathMembershipUntil is fastpathMembership, but stops after the first page that is
// enough.
func (r *Reader) fastpathMembershipUntil(ctx context.Context, vlans []model.VLANInfo, enough func(FastpathMembership) bool) (map[int]FastpathMembership, error) {
	getPath, postPath, err := fastpathMembershipPaths(r.spec, r.model.Key)
	if err != nil {
		return nil, err
	}
	baseHTML, err := r.session.GetPage(ctx, getPath)
	if err != nil {
		return nil, err
	}
	base, err := ParseFastpathMembership(baseHTML)
	if err != nil {
		return nil, err
	}
	pages := make(map[int]FastpathMembership, len(vlans))
	for _, v := range vlans {
		if base.VlanID != nil && *base.VlanID == v.VlanID {
			pages[v.VlanID] = base
			if enough(base) {
				break
			}
			continue
		}
		body := FastpathMembershipForm(base, v.VlanID, nil, false)
		respHTML, err := r.session.PostForm(ctx, postPath, body)
		if err != nil {
			return nil, errSelect(v.VlanID, err)
		}
		page, err := ParseFastpathMembership(respHTML)
		if err != nil {
			return nil, err
		}
		checked, err := checkFastpathMembershipIsFor(page, v.VlanID)
		if err != nil {
			return nil, err
		}
		pages[v.VlanID] = checked
		if enough(checked) {
			break
		}
	}
	return pages, nil
}

// GetMACs reads the MAC address table, for addresses learned on physical ports.
// Supported by the four managed models and the gs728tpp.
//
// The managed models show a long table in pages. In that case the result is an
// error wrapping [model.ErrHTTPUnexpectedPage] and not a partial table; use
// SNMP to read it all.
func (r *Reader) GetMACs(ctx context.Context) ([]model.MacEntry, error) {
	path, err := requirePath(r.model.Key, r.spec.MacTablePath, "a MAC/FDB table")
	if err != nil {
		return nil, err
	}
	html, err := r.session.GetPage(ctx, path)
	if err != nil {
		return nil, err
	}
	return parseMACs(r.spec, html)
}

// GetLLDP reads the LLDP neighbours. Supported by the four managed models and
// the gs728tpp. RemotePortDesc is nil on the managed models, whose page does
// not show it.
func (r *Reader) GetLLDP(ctx context.Context) ([]model.LLDPNeighbor, error) {
	path, err := requirePath(r.model.Key, r.spec.LLDPPath, "LLDP neighbours")
	if err != nil {
		return nil, err
	}
	html, err := r.session.GetPage(ctx, path)
	if err != nil {
		return nil, err
	}
	return parseLLDP(r.spec, html)
}

// GetSensors reads temperatures, fans and power supplies. Temperatures are in
// degrees Celsius; fans and power supplies have the unit "state", with 1 for
// OK. Supported by gsm7252ps, the M4300 models (temperatures only) and
// gs728tpp.
func (r *Reader) GetSensors(ctx context.Context) ([]model.Sensor, error) {
	if !SupportsSensors(r.spec) {
		return nil, unsupportedRead(r.model.Key, "box sensors")
	}
	html, err := r.session.GetPage(ctx, r.spec.SysinfoPath)
	if err != nil {
		return nil, err
	}
	return parseSensors(r.spec, html)
}

// HasSysinfoHostname reports whether [Reader.GetHostname] works for the model of spec.
func HasSysinfoHostname(spec *HTTPModelSpec) bool { return HostnameReadRefusal(spec) == "" }

// HostnameReadRefusal returns why the host name cannot be read from the web UI of the
// model of spec, or "" if it can.
func HostnameReadRefusal(spec *HTTPModelSpec) string {
	switch {
	case spec.ModelKey == "m4300-16x":
		// The -24X's page has the field, but the two run other firmware.
		return fmt.Sprintf("model %q: nobody has captured its system information page, so whether that shows the host name is not known. Use SNMP or the CLI", spec.ModelKey)
	case spec.SysinfoPath == "" || spec.HTMLDialect == HTMLDialectStandard:
		return fmt.Sprintf("model %q web UI does not expose a host name field", spec.ModelKey)
	}
	return ""
}

// GetHostname reads the host name. Every model has it but the gs305ep and m4300-16x,
// see [HostnameReadRefusal]. An empty name means the switch has not been named.
func (r *Reader) GetHostname(ctx context.Context) (string, error) {
	if reason := HostnameReadRefusal(r.spec); reason != "" {
		return "", fmt.Errorf("%s: %w", reason, model.ErrUnsupportedCapability)
	}
	page, err := r.session.GetPage(ctx, r.spec.SysinfoPath)
	if err != nil {
		return "", err
	}
	if isGoAheadDialect(r.spec) {
		return ParseGoAheadHostname(page)
	}
	if isFastpathDialect(r.spec) {
		return ParseXUIHostname(page)
	}
	info, err := parseSysInfoForModel(r.spec, page)
	if err != nil {
		return "", err
	}
	return info.SwitchName, nil
}

// GetMgmtIP reads the management address of the switch. All models except the
// gs305ep support it. Mode is [model.IPModeUnknown] on the gs728tpp, whose page
// does not say. On the managed models and the gs728tpp a second page is fetched
// for the base MAC address.
func (r *Reader) GetMgmtIP(ctx context.Context) (model.MgmtIPConfig, error) {
	path := MgmtIPPath(r.spec)
	if path == "" {
		return model.MgmtIPConfig{}, unsupportedRead(r.model.Key, "management-IP config")
	}
	page, err := r.session.GetPage(ctx, path)
	if err != nil {
		return model.MgmtIPConfig{}, err
	}
	cfg, err := mgmtIPFor(r.spec, page)
	if err != nil {
		return model.MgmtIPConfig{}, err
	}

	switch {
	case isGoAheadDialect(r.spec) && r.spec.SysinfoPath != "":
		// GoAhead: the IPConf page has no MAC row, so read the base MAC from
		// the SystemInfo page to reach SNMP parity on BaseMac.
		sysHTML, err := r.session.GetPage(ctx, r.spec.SysinfoPath)
		if err != nil {
			return model.MgmtIPConfig{}, err
		}
		mac, ok, err := ParseGoAheadBaseMAC(sysHTML)
		if err != nil {
			return model.MgmtIPConfig{}, err
		}
		if ok {
			cfg.BaseMac = model.Ptr(mac)
		} else {
			cfg.BaseMac = nil
		}
	case needsFastpathBaseMac(r.spec, cfg):
		sysHTML, err := r.session.GetPage(ctx, r.spec.SysinfoPath)
		if err != nil {
			return model.MgmtIPConfig{}, err
		}
		mac, err := fastpathBaseMac(r.spec, sysHTML)
		if err != nil {
			return model.MgmtIPConfig{}, err
		}
		cfg.BaseMac = mac
	}
	return cfg, nil
}

// GetUsers reads the login accounts, without passwords. Supported by gsm7252ps
// and the M4300 models.
func (r *Reader) GetUsers(ctx context.Context) ([]model.SwitchUser, error) {
	path, err := requirePath(r.model.Key, r.spec.UsersPath, "local user accounts")
	if err != nil {
		return nil, err
	}
	html, err := r.session.GetPage(ctx, path)
	if err != nil {
		return nil, err
	}
	return ParseXUIUsers(html)
}

// HasServicePaths reports whether [Reader.GetServices] works for the model of
// spec: gsm7252ps and the M4300 models. All four service pages are required.
// The gsm7228ps has usable pages for HTTPS and telnet only, and a partial list
// could be read as "this switch has no SSH".
func HasServicePaths(spec *HTTPModelSpec) bool {
	return spec.HTTPServicePath != "" && spec.HTTPSServicePath != "" && spec.SSHServicePath != "" && spec.TelnetServicePath != ""
}

// requireServicePaths returns the (service, path) pairs for spec, in
// ServiceNames order, or refuses honestly unless ALL FOUR are populated
// (HasServicePaths), mirroring Python _require_service_paths (http_read.py:
// 96-104).
func requireServicePaths(modelKey string, spec *HTTPModelSpec) ([]struct{ Service, Path string }, error) {
	if !HasServicePaths(spec) {
		return nil, unsupportedOp(modelKey, "management-service state (http/https/telnet/ssh)")
	}
	pathFor := map[string]string{
		"http":   spec.HTTPServicePath,
		"https":  spec.HTTPSServicePath,
		"ssh":    spec.SSHServicePath,
		"telnet": spec.TelnetServicePath,
	}
	out := make([]struct{ Service, Path string }, 0, len(ServiceNames))
	for _, service := range ServiceNames {
		out = append(out, struct{ Service, Path string }{service, pathFor[service]})
	}
	return out, nil
}

// GetServices reads whether the HTTP, HTTPS, SSH and telnet servers are
// enabled, in the order of [ServiceNames]. Port is nil where the page shows
// none. Supported by gsm7252ps and the M4300 models. It fetches four pages.
func (r *Reader) GetServices(ctx context.Context) ([]model.ServiceStatus, error) {
	paths, err := requireServicePaths(r.model.Key, r.spec)
	if err != nil {
		return nil, err
	}
	out := make([]model.ServiceStatus, 0, len(paths))
	for _, p := range paths {
		html, err := r.session.GetPage(ctx, p.Path)
		if err != nil {
			return nil, err
		}
		status, err := ParseServicePage(html, p.Service)
		if err != nil {
			return nil, err
		}
		out = append(out, status)
	}
	return out, nil
}

// GetSSHHostKeyStatus reads which SSH host keys the switch has. Supported by gsm7252ps
// and the M4300 models. The page does not say if one is being generated.
func (r *Reader) GetSSHHostKeyStatus(ctx context.Context) (model.SSHHostKeyStatus, error) {
	path, err := requirePath(r.model.Key, r.spec.SSHServicePath, "SSH configuration")
	if err != nil {
		return model.SSHHostKeyStatus{}, err
	}
	html, err := r.session.GetPage(ctx, path)
	if err != nil {
		return model.SSHHostKeyStatus{}, err
	}
	return ParseSSHHostKeyStatus(html)
}

// GetSyslog reads the remote logging settings and collectors. Supported by the
// four managed models.
func (r *Reader) GetSyslog(ctx context.Context) (model.SyslogConfig, error) {
	path, err := requirePath(r.model.Key, r.spec.SyslogPath, "remote-logging configuration")
	if err != nil {
		return model.SyslogConfig{}, err
	}
	html, err := r.session.GetPage(ctx, path)
	if err != nil {
		return model.SyslogConfig{}, err
	}
	return ParseXUISyslog(html)
}

// itoa is a tiny local alias so membershipForm doesn't need a second
// stdlib import purely for one-line int->string conversions.
func itoa(v int) string { return fmt.Sprintf("%d", v) }

// GetEventLog always returns an error wrapping model.ErrUnsupportedCapability:
// this backend does not serve the switch's own event log. It is refused by
// name because an empty answer would look like a switch that has logged
// nothing. No page has been captured for it, so this is a missing
// implementation, not a proven device limit.
func (r *Reader) GetEventLog(_ context.Context) (model.EventLog, error) {
	return model.EventLog{}, fmt.Errorf("model %q: this backend does not expose the switch's own event log: %w",
		r.model.Key, model.ErrUnsupportedCapability)
}
