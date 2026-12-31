package webui

import (
	"fmt"

	"github.com/mithro/go-netgear-switch-library/model"
)

// Ported field-for-field from src/netgear_switch/protocols/http/endpoints.py
// (pure data: LoginScheme, HTMLDialect, HTTPModelSpec, HTTP_SPECS, http_spec)
// at pin b26eb1f. Field mapping notes (Python -> Go):
//
//   - Every `str | None` field on the Python HTTPModelSpec dataclass becomes
//     a plain Go string, with "" standing in for Python's None -- exactly
//     the same convention model.SwitchModel.SNMPVendorBase already uses.
//     None of these fields (URL/query paths, form field names) can
//     legitimately be the empty string, so "" is an unambiguous sentinel.
//     CookieName is the one field where "" is a *meaningful* spec value
//     (not "unset" but "this model uses a token session instead") -- see
//     its doc comment.
//   - `XuiMgmtIPFields | None` becomes *XuiMgmtIPFields (nil = Python None):
//     unlike the string fields, a zero-value XuiMgmtIPFields (all "") would
//     be indistinguishable from "not configured" if this were a plain
//     struct field, so it stays a pointer.
//   - `int | None` (WebPort) becomes *int for the same reason (0 is not
//     "unset", 49152 is; nil is the only unambiguous "not set" value).
//   - `Mapping[str, str]` (CertUploadFormFields), defaulted via
//     `default_factory=lambda: MappingProxyType({})` to dodge a Python
//     3.11 dataclass-mutable-default error irrelevant to Go, becomes a
//     plain map[string]string. Every HTTPModelSpec value in this file is a
//     package-level var populated once and never mutated after init --
//     treat every map/pointer field as read-only, exactly as the Python
//     frozen dataclass + MappingProxyType enforce at runtime there.
//
// SOURCE DISCREPANCIES vs the D-HTTP-P §1 dossier (source wins; see
// task-1-report.md for detail):
//   - HTMLDialect has 7 members, not 6: the dossier's own enum listing
//     (and prose) includes S3300 ("s3300", used by gsm7228ps) alongside the
//     6 the section header claims.
//   - HTTPModelSpec has 43 fields, not 34: a literal field-by-field count
//     of the dataclass (dossier's own §1.4 code block) totalled 36 when this
//     note was first written; the pin's dataclass has since grown to 43
//     fields (recounted directly against pin b26eb1f), so the Go struct
//     below (also 43) still matches it field-for-field.
//   - gsm7228ps's cert_upload_form_fields has 22 entries, not the "19-key"
//     the dossier's §1.5 prose claims; the transcribed table below has all
//     22, copied verbatim from source lines 567-590.

// LoginScheme is the way a model's web interface logs in. The package comment
// describes each one.
type LoginScheme string

const (
	// LoginSchemeMergeHashCGI posts [MergeHashMD5] of the password and a random
	// value from the login page, and receives a cookie. Used by gs305ep and
	// gs105pe.
	LoginSchemeMergeHashCGI LoginScheme = "merge_hash_cgi"
	// LoginSchemeGambit posts the same hash but receives a token instead of a
	// cookie, which every later request must carry. Used by gs110emx.
	LoginSchemeGambit LoginScheme = "gambit"
	// LoginSchemeCheetahForm posts the user name and password unhashed and
	// receives a cookie. Used by gsm7228ps and gsm7252ps.
	LoginSchemeCheetahForm LoginScheme = "cheetah_form"
	// LoginSchemeCheetahV1 posts the user name and password unhashed, with the
	// CSRFToken of the login page if it has one, and receives a cookie.
	// Requests need a Referer header. Used by m4300-24x and m4300-16x.
	LoginSchemeCheetahV1 LoginScheme = "cheetah_v1"
	// LoginSchemeXMLAPI sends the user name and password in the query string of
	// a GET, under a session path that the switch hands out first, and receives
	// a session ID in a response header. Used by gs728tpp.
	LoginSchemeXMLAPI LoginScheme = "xml_api"
)

// HTMLDialect is the format of a model's pages, and selects the parsers that
// [Reader] uses. It is independent of the [LoginScheme].
type HTMLDialect string

const (
	// HTMLDialectStandard is the gs305ep format: lists of ports and VLANs
	// instead of tables.
	HTMLDialectStandard HTMLDialect = "standard"
	// HTMLDialectGS110EMX is the gs110emx format. Its portID rows are never
	// closed, and VLANs are listed in rows of their own.
	HTMLDialectGS110EMX HTMLDialect = "gs110emx"
	// HTMLDialectGS105PE is the gs105pe format. It has a port status page of
	// its own, and the counters are in hidden inputs, each split into two
	// 32-bit halves.
	HTMLDialectGS105PE HTMLDialect = "gs105pe"
	// HTMLDialectM4300 is the format of both M4300 models: hidden inputs, each
	// followed by a comment that names the field. See [ParseCheetahRows].
	HTMLDialectM4300 HTMLDialect = "m4300"
	// HTMLDialectXEFastpath is the gsm7252ps format: the same kind of inputs
	// without the comments, so a cell is known only by its column number. See
	// [ParseXERows].
	HTMLDialectXEFastpath HTMLDialect = "xe_fastpath"
	// HTMLDialectS3300 is the gsm7228ps (S3300-52X-PoE+) format. It is
	// HTMLDialectXEFastpath with a different MAC address table, port names such
	// as "1/g7" and "1/xg49", and a system page without sensors.
	HTMLDialectS3300 HTMLDialect = "s3300"
	// HTMLDialectGoAheadXML is the gs728tpp format: XML data instead of HTML.
	HTMLDialectGoAheadXML HTMLDialect = "goahead_xml"
)

// DialectHasCSRFHash reports whether the pages of dialect carry the CSRF input
// named "hash". Only the gs305ep and gs105pe dialects do. [Writer.CreateVlan]
// and [Writer.DeleteVlan] need it there. The gsm7252ps, gsm7228ps, gs110emx and gs728tpp
// have writes of their own, without a token; see [VLANWriteRefusal] for the M4300s.
//
// Measured on 2026-08-02: no such input on any write page of a gsm7252ps
// (10.1.5.22) or a gs110emx (10.1.5.25).
func DialectHasCSRFHash(dialect HTMLDialect) bool {
	return dialect == HTMLDialectStandard || dialect == HTMLDialectGS105PE
}

// XuiMgmtIPFields names the inputs of a managed switch's management address
// page. The names differ between the GSM72xx and M4300 families.
type XuiMgmtIPFields struct {
	// Address is the input holding the IPv4 address.
	Address string
	// Netmask is the input holding the netmask.
	Netmask string
	// Gateway is the input holding the default gateway.
	Gateway string
	// Mode is the input that says how the address is assigned.
	Mode string
	// StaticValue is the value of Mode for a static address.
	StaticValue string
	// DHCPValue is the value of Mode for DHCP.
	DHCPValue string
	// ApplyButton is the input name of the Apply button. Its label is read from
	// the page when writing.
	ApplyButton string
}

// mgmtIPFieldsGSM72xx is shared by gsm7252ps and gsm7228ps's
// /ipConfiguration.html page (dossier §1.3 / source lines 179-187).
var mgmtIPFieldsGSM72xx = XuiMgmtIPFields{
	Address: "v_1_1_1",
	Netmask: "v_1_2_1",
	Gateway: "v_1_3_1",
	// Mode is the HIDDEN twin of the visible radio (v_1_8_1 on gsm7252ps,
	// v_1_4_1 on gsm7228ps -- same name, different meaning per box, so only
	// the hidden one is used).
	Mode:        "v_1_18_1", // allWebEnums e_v_1_18_1 = ["None","Bootp","DHCP"]
	StaticValue: "None",
	DHCPValue:   "DHCP",
	ApplyButton: "v_3_1_1",
}

// mgmtIPFieldsM4300 is shared by both M4300 SKUs'
// /v1/mgmtVlanIpv4Configuration.html page (dossier §1.3 / source lines
// 188-196).
var mgmtIPFieldsM4300 = XuiMgmtIPFields{
	Address:     "v_1_6_1",
	Netmask:     "v_1_7_1",
	Gateway:     "v_1_71_1",
	Mode:        "v_1_5_3", // xeData["xew_1_5_3_Enable"] = "DHCP" (page's own JS)
	StaticValue: "Disable", // xew_1_5_3_Disable = "Manual"
	DHCPValue:   "Enable",  // xew_1_5_3_Enable = "DHCP"
	ApplyButton: "v_3_1_1",
}

// HTTPModelSpec describes the web interface of one model: how to log in and
// which page serves which operation. Get one from [HTTPSpec], and treat it as
// read-only, because the package shares it.
//
// An empty path means that no page for the operation is known. Either the
// switch has none, or it has not been found. A path is what
// [HTTPClient.GetPage] accepts; on the gs728tpp it is a query and not a file.
type HTTPModelSpec struct {
	// ModelKey is the key of the model in package model, such as "gs305ep".
	ModelKey string
	// Scheme is the login scheme.
	Scheme LoginScheme
	// SchemeVerified records that the login scheme is based on known working
	// implementations or captures. It is true for every model and nothing in
	// this module checks it.
	SchemeVerified bool
	// LoginPath is the page fetched first when logging in.
	LoginPath string
	// PasswordField is the login form input for the password, or for its hash.
	PasswordField string
	// CookieName is the session cookie that a successful login must set. It is
	// empty on the gs110emx, which uses SessionTokenField instead.
	CookieName string
	// OtherCookieName is a second name that the session cookie may have. It is set only by
	// [HTTPModelSpec.OverHTTPS], since the name there was seen on the m4300-16x alone.
	OtherCookieName string
	// NeedsRand is true if the password is hashed with a random value from the
	// login page.
	NeedsRand bool

	// DashboardPath is the port status page.
	DashboardPath string
	// StatsPath is the port counter page. It is empty for the gs728tpp, whose
	// counters are available over SNMP.
	StatsPath string
	// PoEConfigPath is the page that changes PoE settings. It is also empty for
	// the gs728tpp, which can change them through XMLWritePath.
	PoEConfigPath string
	// PoEStatusPath is the PoE status page.
	PoEStatusPath string
	// PoEBudgetPath is the page with the PoE power available and in use. It is
	// empty where no capture has it; see [PoEBudgetRefusal].
	PoEBudgetPath string
	// VlanConfigPath is the page listing the VLANs.
	VlanConfigPath string
	// VlanRowsPath is the page that creates and deletes VLANs, where that is a
	// table with a row for each VLAN. Set for the gsm7252ps, gsm7228ps and gs110emx; the gs305ep
	// and gs105pe use VlanConfigPath for it.
	VlanRowsPath string
	// VlanRowsVerified says that a create and a delete through VlanRowsPath have been
	// run on a real switch. While it is false the root package refuses both. [Writer]
	// does not check it.
	VlanRowsVerified bool
	// VlanMembershipPath is the page showing the ports of one VLAN. It is empty
	// for the gs728tpp, where membership is on the PVID page.
	VlanMembershipPath string
	// PvidPath is the PVID page.
	PvidPath string
	// PvidRowsVerified says that a PVID was set on a real switch through PvidPath, where
	// that is a table with a checkbox for each port, as on the managed models. While it is
	// false the root package refuses it. [Writer] does not check it.
	PvidRowsVerified bool
	// RebootPath is the page that reboots the switch.
	RebootPath string
	// LogoutPath is the page that ends the session. If empty,
	// [HTTPClient.Logout] does nothing.
	LogoutPath string

	// LoginSavesConfig is true if every login makes the switch save its running
	// configuration, so that even a read makes all unsaved changes permanent, whoever
	// made them. False means only that nobody has seen it. Seen on the gsm7228ps, see
	// WEB-2 in docs/hardware-findings.md.
	LoginSavesConfig bool

	// ReadsVerified says that this model's reads may be used. [NewReader]
	// refuses a model where it is false. It is true for all eight models.
	ReadsVerified bool

	// SessionTokenField is the name of the parameter that carries the session
	// token on every request: "Gambit" on the gs110emx, empty on the cookie
	// models.
	SessionTokenField string
	// LoginPostPath is where the login form is posted. Empty means LoginPath.
	LoginPostPath string
	// SysinfoPath is the system information page. What it holds depends on the
	// model: see [SupportsSensors], [HasSysinfoHostname] and [MgmtIPPath]. It
	// is empty for the gs305ep.
	SysinfoPath string
	// MgmtIPPath is the management address page, on models that have a separate
	// one. Empty means SysinfoPath is used; the function [MgmtIPPath] applies
	// that rule.
	MgmtIPPath string
	// HTMLDialect is the format of the pages.
	HTMLDialect HTMLDialect
	// MacTablePath is the MAC address table page. It is empty for the three
	// Plus models.
	MacTablePath string
	// UsernameField is the login input for the user name. It is empty on models
	// that ask only for a password.
	UsernameField string
	// Username is the user name sent with the password where the scheme needs
	// one. It is always "admin" there.
	Username string
	// NeedsReferer is true if every request must carry Referer and Origin
	// headers. The M4300 answers 403 otherwise.
	NeedsReferer bool
	// LLDPPath is the LLDP neighbour page. It is empty for the three Plus
	// models.
	LLDPPath string

	// CertUploadPath is where an HTTPS certificate is posted. Set for gsm7228ps
	// and gs728tpp only.
	CertUploadPath string
	// CertUploadFileField is the form field for the certificate file. It is
	// empty for the gs728tpp, which takes XML.
	CertUploadFileField string
	// CertUploadFormFields holds the fixed fields sent along with the
	// certificate file. Set for the gsm7228ps only, and nil otherwise.
	CertUploadFormFields map[string]string

	// Secure is true if the web interface uses HTTPS. Only the m4300-16x sets
	// it, and [HTTPModelSpec.OverHTTPS] for some others.
	Secure bool
	// HTTPSOnRequest is true in what [HTTPModelSpec.OverHTTPS] returns for a model that is
	// used over plain HTTP otherwise.
	HTTPSOnRequest bool
	// OldTLS is true if the client has to accept TLS 1.0 and its ciphers. They are allowed
	// for the connections of this one client only.
	OldTLS bool
	// VlanMembershipPostPath is where the VLAN membership form is posted. Empty
	// means VlanMembershipPath.
	VlanMembershipPostPath string
	// WebPort is the TCP port of the web interface, or nil for the usual 80 or
	// 443. It is 49152 on the m4300-16x. [NewHTTPClient] does not apply it.
	WebPort *int
	// PortConfigPath is the page that enables and disables ports. It is empty
	// for gs305ep and gs105pe, where none is known, and for the gs728tpp, which
	// uses XMLWritePath.
	PortConfigPath string
	// IPv6Path is the page with the IPv6 addresses of the management interface.
	IPv6Path string

	// MgmtIPFields names the inputs of the page at MgmtIPPath. It is set for
	// the four managed models and nil for the others.
	MgmtIPFields *XuiMgmtIPFields

	// UsersPath is the page listing the login accounts. Set for gsm7252ps and
	// the M4300 models. The gsm7228ps answers 404 for the page the others use.
	UsersPath string
	// HTTPServicePath is the page with the state of the HTTP server. The four
	// service paths are used only when all are set, see [HasServicePaths]:
	// gsm7252ps and the M4300 models.
	HTTPServicePath string
	// HTTPSServicePath is the page with the state of the HTTPS server.
	HTTPSServicePath string
	// SSHServicePath is the page with the state of the SSH server.
	SSHServicePath string
	// TelnetServicePath is the page with the state of the telnet server.
	TelnetServicePath string
	// SyslogPath is the remote logging page. Set for the four managed models.
	SyslogPath string

	// XMLWritePath is the one address that takes every write on the gs728tpp;
	// the XML body says what to change. It is empty for the other models.
	XMLWritePath string
}

// Shared FASTPATH/XUI path fragments, mirroring the Python module-level
// string constants they are transcribed from (source lines 341-356).
// Deliberately NOT per-model literals where the source isn't: the same
// relative path was confirmed live on every SKU that uses it, so a
// divergence would be a real finding, not a typo.
const (
	fastpathVlanMembership   = "/switching/dot1q/vlan_port_cfg.html"
	fastpathVlanMembershipRW = "/switching/dot1q/vlan_port_cfg_rw.html"
	m4300VlanMembership      = "/v1" + fastpathVlanMembership
	m4300VlanMembershipRW    = "/v1" + fastpathVlanMembershipRW
	fastpathPortConfig       = "/portsConfiguration.html"
	fastpathPoEConfig        = "/poeInterfaceConfiguration.html"
	gsm72xxMgmtIPPath        = "/ipConfiguration.html"
	m4300MgmtIPPath          = "/v1/mgmtVlanIpv4Configuration.html"
	m4300PortConfigPath      = "/v1" + fastpathPortConfig
	m4300PoEConfigPath       = "/v1" + fastpathPoEConfig

	// fastpathUsers is the LOGIN-ACCOUNT page, transcribed from Python's
	// _FASTPATH_USERS: "the obvious name is a trap" -- both families' nav
	// trees also list userConfiguration.html, and on every managed switch
	// that page is the SNMPv3 user page, carrying no login accounts at all.
	// LIVE-FETCHED 2026-08-03: 10.1.5.22 -> 200 "NetGear - User
	// Management", admin/Super User + guest; 10.1.5.13 -> 200 "NETGEAR -
	// User Management", the same two rows.
	fastpathUsers  = "/userManagement.html"
	m4300UsersPath = "/v1" + fastpathUsers
	// fastpathHTTPServicePath/.../fastpathTelnetServicePath are the four
	// management-service pages, transcribed from Python's
	// _FASTPATH_SERVICE_PAGES. Same filenames on both families; only the
	// /v1 prefix differs (applied per model below).
	fastpathHTTPServicePath   = "/httpConfiguration.html"
	fastpathHTTPSServicePath  = "/httpsConfiguration.html"
	fastpathSSHServicePath    = "/sshConfiguration.html"
	fastpathTelnetServicePath = "/telnet.html"
	m4300HTTPServicePath      = "/v1" + fastpathHTTPServicePath
	// fastpathSyslog is the remote-logging page, shared by every managed
	// model, transcribed from Python's _FASTPATH_SYSLOG. Found the same way
	// the VLAN-membership page was -- read out of the switch's own nav JS
	// rather than guessed. LIVE-FETCHED 2026-08-03 on all four managed
	// switches (10.1.5.22, 10.1.5.11, 10.1.5.13, 10.1.5.20): each answered
	// 200 with a Syslog/Server Log title.
	fastpathSyslog         = "/syslogConfiguration.html"
	m4300SyslogPath        = "/v1" + fastpathSyslog
	m4300HTTPSServicePath  = "/v1" + fastpathHTTPSServicePath
	m4300SSHServicePath    = "/v1" + fastpathSSHServicePath
	m4300TelnetServicePath = "/v1" + fastpathTelnetServicePath
)

func intPtr(v int) *int { return &v }

// gs305epSpec: GROUNDED in py_netgear_plus/models.py (GS30xSeries /
// GS30xEPxSeries: CRYPT_FUNCTION="merge_hash", LOGIN_TEMPLATE, PoE/VLAN CGI
// paths) and rcfiles/bin/netgear-smp-vlan (identical merge-hash login
// observed on GS105PE). Both SchemeVerified and ReadsVerified are true. What
// each page rests on is WEB-1 in docs/hardware-findings.md.
//
// SysinfoPath is deliberately still "" -- copying gs105pe's
// /switch_info.cgi here was tried and rejected: the fleet units were all
// powered off during the capture session, so it was never confirmed live
// (source lines 359-395).
var gs305epSpec = HTTPModelSpec{
	ModelKey:       "gs305ep",
	Scheme:         LoginSchemeMergeHashCGI,
	SchemeVerified: true,
	LoginPath:      "/login.cgi",
	PasswordField:  "password",
	CookieName:     "SID",
	NeedsRand:      true,

	DashboardPath:      "/dashboard.cgi",
	StatsPath:          "/portStatistics.cgi",
	PoEConfigPath:      "/PoEPortConfig.cgi",
	PoEStatusPath:      "/getPoePortStatus.cgi",
	VlanConfigPath:     "/vlan.cgi",          // has the PVIDs too
	VlanMembershipPath: "/8021qAdvanced.cgi", // only for changes
	PvidPath:           "/portPVID.cgi",      // only for changes
	RebootPath:         "/device_reboot.cgi",
	LogoutPath:         "/logout.cgi",

	ReadsVerified: true,
	HTMLDialect:   HTMLDialectStandard,
	Username:      "admin",
}

// gs110emxSpec: GROUNDED in real captures from a physical GS110EMX
// (tests/fixtures/http/gs110emx_*.html) plus live 2026-07-21/07-30/07-31
// discovery on 10.1.5.25 (fw 1.0.2.8). HTTP covers the FULL NSDP read
// surface here: an earlier probe guessed /iss/specific/{vlan,port,pvid}.html,
// got 404s and WRONGLY concluded "NSDP-only" -- the real URLs live only as
// JS string literals in /frame.js and were harvested live (source lines
// 397-497).
//
// ReadsVerified=true caveat: only VLAN 1's membership page was captured;
// the DHCP branch of sysInfo parsing is inferred, not captured.
// mac_table_path/lldp_path/poe_*_path stay "" -- ENUMERATED absent (39
// harvested page literals contain none of them; plausible-name probes
// 404'd; the NSDP tag sweep found no such tag either).
var gs110emxSpec = HTTPModelSpec{
	ModelKey:       "gs110emx",
	Scheme:         LoginSchemeGambit,
	SchemeVerified: true,
	LoginPath:      "/",
	LoginPostPath:  "/redirect.html",
	PasswordField:  "LoginPassword",
	CookieName:     "", // unused: token session (see SessionTokenField)
	NeedsRand:      true,

	DashboardPath: "/iss/specific/port_settings.html",
	// Same page, but a genuinely different write mechanism from the
	// FASTPATH grid: gs110emx has no admin column, so an admin change is
	// its "Physical Mode" select (PORT_CTRL_MODE). LIVE-VERIFIED
	// 2026-07-31 on 10.1.5.25.
	PortConfigPath: "/iss/specific/port_settings.html",
	StatsPath:      "/iss/specific/interface_stats.html",
	SysinfoPath:    "/iss/specific/sysInfo.html",
	// poe_config_path / poe_status_path: confirmed 404 -- no PoE on this
	// model.
	VlanConfigPath:     "/iss/specific/Cf8021q.html",
	VlanRowsPath:       "/iss/specific/Cf8021q.html", // never run on a switch
	VlanMembershipPath: "/iss/specific/vlanMembership.html",
	PvidPath:           "/iss/specific/vlan_pvidsetting.html",
	// LIVE-DISCOVERED 2026-07-31, by harvesting the firmware's own page
	// literals rather than guessing (see source comment lines 471-480).
	RebootPath: "/iss/specific/sys_reload.html",
	LogoutPath: "/iss/specific/logout.html",

	ReadsVerified:     true,
	SessionTokenField: "Gambit",
	HTMLDialect:       HTMLDialectGS110EMX,
}

// gsm7228psSpec (S3300-52X-PoE+): login GROUNDED in
// certbot-hook-netgear-switches/netgear-updater.py (S3300Updater). Read
// pages LIVE-VERIFIED on the real S3300-52X (10.1.5.11, 2026-07-30):
// ports/stats/PVIDs/VLANs/PoE/LLDP EQUAL SNMP exactly (52/5/52/48/52/2).
// MgmtIPPath is a 1841111 CORRECTION -- this spec used to claim the IPv4
// address was on an "unreachable JS-menu-only page"; that was wrong (source
// lines 499-592).
var gsm7228psSpec = HTTPModelSpec{
	ModelKey:       "gsm7228ps",
	Scheme:         LoginSchemeCheetahForm,
	SchemeVerified: true,
	LoginPath:      "/base/cheetah_login.html",
	PasswordField:  "pwd",
	UsernameField:  "uname",
	Username:       "admin",
	CookieName:     "SID",
	NeedsRand:      false,

	DashboardPath:  "/portsConfiguration.html",
	PortConfigPath: fastpathPortConfig,
	StatsPath:      "/portStatistics.html",
	SysinfoPath:    "/base/system/management/sysInfo.html",
	MgmtIPPath:     gsm72xxMgmtIPPath, // CORRECTED 2026-07-30
	MgmtIPFields:   &mgmtIPFieldsGSM72xx,
	MacTablePath:   "/basicAddressTable.html",
	LLDPPath:       "/lldpRemoteInventory.html",
	PoEConfigPath:  "/poeInterfaceConfiguration.html",
	PoEStatusPath:  "/poeInterfaceConfiguration.html",
	PoEBudgetPath:  "/poeConfiguration.html",
	VlanConfigPath: "/vlanStatus.html",
	// Captured by the Python project on 10.1.5.11 on 2026-12-30. No write was ever sent
	// to it, so VlanRowsVerified stays false; see fastpath_vlan.go.
	VlanRowsPath: "/vlanConfiguration.html",
	// LIVE-DISCOVERED 2026-07-30: a leaf of the firmware's own JS nav tree
	// (GET /base/js/ng_sideNav.js), not one of the fifteen plausible
	// FASTPATH names that all 404'd.
	VlanMembershipPath:     fastpathVlanMembership,
	VlanMembershipPostPath: fastpathVlanMembershipRW,
	PvidPath:               "/portPvidConfiguration.html",
	// reboot_path / logout_path: never captured, not guessed -- stay "".

	// SyslogPath: LIVE-FETCHED 2026-08-03 on 10.1.5.11 -- see
	// fastpathSyslog's doc comment.
	SyslogPath: fastpathSyslog,

	// Measured by the Python project on 10.1.5.11, firmware 6.6.4.26, on 2026-12-30:
	// four web logins, only to read, and four saves in the same second.
	LoginSavesConfig: true,

	ReadsVerified: true,
	HTMLDialect:   HTMLDialectS3300,

	// HTTPS SSL-cert upload IS grounded even though reads are not: copied
	// field-for-field from S3300Updater.upload_certificate (source lines
	// 559-591). All 22 keys transcribed verbatim (the dossier's "19-key"
	// claim undercounts them).
	CertUploadPath:      "/http_file_download.html/a1",
	CertUploadFileField: ".v_1_3_1_handle",
	CertUploadFormFields: map[string]string{
		"v_1_1_3":           "HTTP",
		"v_1_1_2":           "SSL Server Certificate PEM File",
		"v_1_2_1":           "",
		"v_1_3_2":           " not in progress",
		"v_1_3_3":           "",
		"v_1_3_4":           "",
		"v_1_9_1":           "image1",
		"v_1_9_5":           "",
		"v_1_9_2":           "1",
		"v_1_9_3":           "Enable",
		"v_1_19_1":          "32",
		"v_1_20_1":          "",
		"v_1_200_1":         "",
		"v_2_3_1":           " not in progress",
		"v_2_4_3":           "None",
		"v_2_4_2":           " not in progress",
		"v_4_1_1":           "",
		"submit_flag":       "8",
		"submit_target":     "http_file_download.html",
		"err_flag":          "0",
		"err_msg":           "",
		"clazz_information": "http_file_download.html",
	},
}

// gs105peSpec: LIVE-VERIFIED 2026-07-21 on real units (10.1.5.29/.30). The
// login scheme is BYTE-IDENTICAL to gs305ep's, but the READ paths are NOT
// gs305ep's -- those copies were PARTLY WRONG on real hardware
// (dashboard.cgi and getPoePortStatus.cgi both 404) (source lines 594-630).
var gs105peSpec = HTTPModelSpec{
	ModelKey:       "gs105pe",
	Scheme:         LoginSchemeMergeHashCGI,
	SchemeVerified: true,
	LoginPath:      "/login.cgi",
	PasswordField:  "password",
	CookieName:     "SID",
	NeedsRand:      true,

	DashboardPath: "/status.cgi", // NOT dashboard.cgi
	StatsPath:     "/portStatistics.cgi",
	SysinfoPath:   "/switch_info.cgi",
	// poe_config_path / poe_status_path: CONFIRMED 404 -- PoE
	// pass-through, not a PSE (matches poe_port_count=0 in the registry).
	VlanConfigPath:     "/8021qCf.cgi",
	VlanMembershipPath: "/8021qMembe.cgi",
	PvidPath:           "/portPVID.cgi",
	RebootPath:         "/device_reboot.cgi",
	LogoutPath:         "/logout.cgi",

	ReadsVerified: true,
	HTMLDialect:   HTMLDialectGS105PE,
	Username:      "admin",
}

// m430024xSpec: LIVE-VERIFIED 2026-07-21/07-30/07-31 against a real
// M4300-24X (10.1.5.13). URLs recovered by harvesting SetLinkPage('<page>')
// handlers from a real browser session (the Cheetah /v1 menu is built at
// runtime in JS). LLDPPath is a 1841111 CORRECTION -- was "" with a claim of
// "no chassis/port-id table available"; wrong, see below (source lines
// 632-720).
var m430024xSpec = HTTPModelSpec{
	ModelKey:       "m4300-24x",
	Scheme:         LoginSchemeCheetahV1,
	SchemeVerified: true,
	LoginPath:      "/",
	LoginPostPath:  "/v1/base/cheetah_login.html",
	PasswordField:  "pwd",
	UsernameField:  "uname",
	Username:       "admin",
	CookieName:     "SID",
	NeedsRand:      false,
	NeedsReferer:   true,

	DashboardPath:  "/v1/portsConfiguration.html",
	PortConfigPath: m4300PortConfigPath,
	StatsPath:      "/v1/portStatistics.html",
	SysinfoPath:    "/v1/base/system/management/sysInfo.html",
	// LIVE-MEASURED 2026-07-30 on BOTH M4300 SKUs: the management address
	// is on the MANAGEMENT-VLAN page, not the (unused, 0.0.0.0/0.0.0.0)
	// network-interface page -- see mgmtIPFieldsM4300's doc comment.
	MgmtIPPath:   m4300MgmtIPPath,
	MgmtIPFields: &mgmtIPFieldsM4300,
	MacTablePath: "/v1/basicAddressTable.html",
	// CORRECTION, live 2026-07-31 on BOTH SKUs: the real neighbour page is
	// the SAME lldpRemoteInventory.html the XE models use, found by reading
	// the firmware's own nav tree (GET /v1/base/js/ng_sideNav.js) instead
	// of guessing. parse_xe_lldp reads it EXACTLY equal to SNMP (11/11
	// neighbours).
	LLDPPath: "/v1/lldpRemoteInventory.html",
	// poe_config_path / poe_status_path: LIVE-MEASURED 2026-07-30 -- the
	// 24X genuinely has no PoE (a 200 with the full button set and ZERO
	// <TR p=...> rows, not a 404).
	VlanConfigPath: "/v1/vlanStatus.html",
	// LIVE-DISCOVERED 2026-07-30 -- see fastpathVlanMembership.
	VlanMembershipPath:     m4300VlanMembership,
	VlanMembershipPostPath: m4300VlanMembershipRW,
	PvidPath:               "/v1/portPvidConfiguration.html",
	// reboot_path / logout_path: never captured -- stay "".

	// UsersPath/*ServicePath: LIVE-FETCHED 2026-08-03 on 10.1.5.13 -- see
	// fastpathUsers/fastpathHTTPServicePath's doc comments. m430016xSpec
	// (below) inherits these unchanged, exactly as Python's
	// dataclasses.replace(_M4300, ...) never touches them.
	UsersPath:         m4300UsersPath,
	HTTPServicePath:   m4300HTTPServicePath,
	HTTPSServicePath:  m4300HTTPSServicePath,
	SSHServicePath:    m4300SSHServicePath,
	TelnetServicePath: m4300TelnetServicePath,

	// SyslogPath: LIVE-FETCHED 2026-08-03 on 10.1.5.13 -- see
	// fastpathSyslog/m4300SyslogPath's doc comments. m430016xSpec (below)
	// inherits this unchanged, exactly as Python's dataclasses.replace(_M4300,
	// ...) never touches it.
	SyslogPath: m4300SyslogPath,

	ReadsVerified: true,
	HTMLDialect:   HTMLDialectM4300,
}

// m430016xSpec is INHERITED, NOT INDEPENDENTLY CAPTURED, mirroring Python's
// dataclasses.replace(_M4300, ...) (source lines 722-762): the M4300-16X
// runs the same FASTPATH firmware image and Cheetah /v1 web UI as the 24X,
// so the login scheme and page URLs carry over verbatim. Only the fields
// listed in the initializer below are overridden; every other field is a
// straight copy of m430024xSpec. Its PoE fields and ReadsVerified ARE
// independently live-verified on the real unit (10.1.5.20:49152): the real
// 16X Cheetah "Main UI" is HTTPS on :49152 (the AV-era two-UI firmware moves
// it off port 80), so Secure/WebPort/CookieName all diverge from the 24X.
var m430016xSpec = func() HTTPModelSpec {
	s := m430024xSpec
	s.ModelKey = "m4300-16x"
	// LIVE cross-verified 2026-07-30 on the real M4300-16X-PoE
	// (10.1.5.20:49152): every HTTP read (ports/stats/PVIDs/VLANs/MACs/
	// mgmt-IP + PoE) matches SNMP.
	s.ReadsVerified = true
	// The HTTPS variant names its session cookie SIDSSL, not SID --
	// confirmed live.
	s.CookieName = "SIDSSL"
	// Per-port PoE: the 16X (unlike the non-PoE 24X) serves the FASTPATH
	// poeInterfaceConfiguration.html under /v1/, and it WRITES -- live-proven
	// 2026-07-30 by toggling Port Priority Low->High->Low and reading it
	// back.
	s.PoEStatusPath = m4300PoEConfigPath
	s.PoEConfigPath = m4300PoEConfigPath
	s.Secure = true
	s.WebPort = intPtr(49152)
	return s
}()

// gsm7252psSpec: LOGIN LIVE-VALIDATED against 10.1.5.22 (2026-07-22). Read
// pages at the ROOT prefix (not /base/ or /v1/), GROUNDED in real captures
// (tests/fixtures/http/gsm7252ps_*.html). PoEConfigPath is a 1841111
// CORRECTION -- was "" with a wrongly-blamed "the form refuses every write"
// note (source lines 776-856).
var gsm7252psSpec = HTTPModelSpec{
	ModelKey:       "gsm7252ps",
	Scheme:         LoginSchemeCheetahForm,
	SchemeVerified: true,
	LoginPath:      "/base/cheetah_login.html",
	PasswordField:  "pwd",
	UsernameField:  "uname",
	Username:       "admin",
	CookieName:     "SID",
	NeedsRand:      false,

	DashboardPath:  "/portsConfiguration.html",
	PortConfigPath: fastpathPortConfig,
	StatsPath:      "/portStatistics.html",
	SysinfoPath:    "/base/system/management/sysInfo.html",
	// moved off sysInfo (which lacks gateway/DHCP indicator)
	MgmtIPPath:   gsm72xxMgmtIPPath,
	MgmtIPFields: &mgmtIPFieldsGSM72xx,
	MacTablePath: "/basicAddressTable.html",
	LLDPPath:     "/lldpRemoteInventory.html",
	// NOW WRITABLE, LIVE-VERIFIED 2026-07-31 (Enable->Disable->Enable on
	// port 1/0/35, err_flag=0 each time) -- the earlier refusal was the
	// caller's bug: every write attempt omitted the page's own
	// urlListUnit scope field (v_1_1_1/v_1_3_1), which this firmware --
	// uniquely among the four managed models -- requires to resolve which
	// row is being addressed.
	PoEConfigPath:  fastpathPoEConfig,
	PoEStatusPath:  fastpathPoEConfig,
	PoEBudgetPath:  "/poeConfiguration.html",
	VlanConfigPath: "/vlanStatus.html",
	// Written on 10.1.5.23 on 2026-12-30, see fastpath_vlan.go.
	VlanRowsPath:     "/vlanConfiguration.html",
	VlanRowsVerified: true,
	// LIVE-DISCOVERED 2026-07-30 -- see fastpathVlanMembership.
	VlanMembershipPath:     fastpathVlanMembership,
	VlanMembershipPostPath: fastpathVlanMembershipRW,
	PvidPath:               "/portPvidConfiguration.html",
	// Written on 10.1.5.23 on 2026-12-30, see fastpath_pvid.go.
	PvidRowsVerified: true,
	// reboot_path / logout_path: never captured -- stay "".

	// UsersPath/*ServicePath: LIVE-FETCHED 2026-08-03 on 10.1.5.22 -- see
	// fastpathUsers/fastpathHTTPServicePath's doc comments.
	UsersPath:         fastpathUsers,
	HTTPServicePath:   fastpathHTTPServicePath,
	HTTPSServicePath:  fastpathHTTPSServicePath,
	SSHServicePath:    fastpathSSHServicePath,
	TelnetServicePath: fastpathTelnetServicePath,

	// SyslogPath: LIVE-FETCHED 2026-08-03 on 10.1.5.22 -- see
	// fastpathSyslog's doc comment.
	SyslogPath: fastpathSyslog,

	ReadsVerified: true, // live HTTP<->SNMP cross-verified 2026-07-23
	HTMLDialect:   HTMLDialectXEFastpath,
}

// gs728tppSpec: login GROUNDED in
// certbot-hook-netgear-switches/netgear-updater.py (GS728TPPUpdater) AND
// real captures (tmp/gs728tpp_ground_truth.json, 10.2.5.10). ReadsVerified
// REQUIRED a separate live cross-check against the switch's own config (not
// SNMP -- this model's SNMP OID family is itself unverified-pending-capture,
// so cross-checking HTTP against SNMP here would have proven nothing)
// (source lines 858-941).
//
// The wcd?{...} path strings themselves ARE the endpoint paths on this
// model -- they are not placeholders; the transport just prepends the
// session-path prefix in front of the literal string.
var gs728tppSpec = HTTPModelSpec{
	ModelKey:       "gs728tpp",
	Scheme:         LoginSchemeXMLAPI,
	SchemeVerified: true,
	LoginPath:      "/",
	PasswordField:  "password",
	UsernameField:  "user",
	Username:       "admin",
	CookieName:     "sessionID",
	NeedsRand:      false,

	DashboardPath: "wcd?{file=/Switching/Ports/portConfiguration_master_jq.htm}{Standard802_3List}",
	// per-port stats unreachable (behind unresolvable JS nav on this UI);
	// get_stats raises UnsupportedCapabilityError, SNMP is the source.
	StatsPath: "",
	SysinfoPath: "wcd?{file=/System/Management/SystemInfo_master_745.xml}" +
		"{DeviceBasicInfo}{TimeSetting}{DiagnosticsUnitList}",
	MgmtIPPath: "wcd?{file=/System/Management/IPConf_master.xml}" +
		"{IPv4InterfaceList}{IPv4GatewayList}",
	IPv6Path: "wcd?{file=/System/Management/IPConf_master.xml}" +
		"{IPv6InterfaceList}{IPv6AddressList}{IPv6GatewayList}{IPv4InterfaceList}",
	// poe_config_path: "" (no HTTP write flow for PoE on this model).
	PoEStatusPath:  "wcd?{file=/System/PoE/PoeInterfaceConf_master.xml}{PoEPSEInterfaceList}",
	VlanConfigPath: "wcd?{file=/Switching/VLAN/VlanConfBasic_master.xml}{VLANList}",
	// VLAN membership is derived from the per-port JoinVLANList carried
	// inline in the PVID page -- no separate membership request needed.
	VlanMembershipPath: "",
	PvidPath:           "wcd?{file=/Switching/VLAN/PortPvidConf_master_745.xml}{VLANInterfaceList}",
	MacTablePath: "wcd?{file=/Switching/Address Table/DynamicAddresses_master.xml}" +
		"{ForwardingTable}",
	LLDPPath: "wcd?{file=/System/LLDP/NeighborsInformation_master.xml}{LLDPMEDNeighborList}",
	// reboot_path / logout_path: "".

	// A raw XML POST (SSLCryptoCertificateImportList body to the
	// session-path-prefixed wcd endpoint), NOT the gsm7228ps multipart
	// form -- CertUploadFileField stays "" (no multipart file part).
	CertUploadPath: "wcd",
	// Every write on this UI POSTs an XML body here; the object name and
	// action verb in the body select the operation. See goahead_write.go
	// for the body shapes and where each was transcribed from.
	XMLWritePath: "wcd",

	// LIVE-VERIFIED 2026-07-29 against 28 g1..g28 ports, 24 PoE ports, real
	// VLAN names, PVIDs, membership, 135 MAC entries, 4 LLDP neighbours,
	// Fan1/Fan2/PSU sensors, mgmt-IP -- all cross-checked vs the switch's
	// own known config.
	ReadsVerified: true,
	HTMLDialect:   HTMLDialectGoAheadXML,
}

// httpSpecs is the private, canonical model_key -> *HTTPModelSpec registry,
// mirroring Python's `_SPECS`. HTTPSpecs is the exported read-only view.
var httpSpecs = map[string]*HTTPModelSpec{
	gs305epSpec.ModelKey:   &gs305epSpec,
	gs110emxSpec.ModelKey:  &gs110emxSpec,
	gsm7228psSpec.ModelKey: &gsm7228psSpec,
	gs105peSpec.ModelKey:   &gs105peSpec,
	m430024xSpec.ModelKey:  &m430024xSpec,
	m430016xSpec.ModelKey:  &m430016xSpec,
	gsm7252psSpec.ModelKey: &gsm7252psSpec,
	gs728tppSpec.ModelKey:  &gs728tppSpec,
}

// HTTPSpecs maps a model key to its [HTTPModelSpec], for all eight models with
// a web interface. Aliases such as "s3300" are not keys; resolve them with
// [model.GetModel] first. Treat the map and its values as read-only.
var HTTPSpecs = httpSpecs

// HTTPSpec returns the web interface description of m. The error wraps
// [model.ErrUnsupportedCapability] if m has no HTTP backend.
func HTTPSpec(m *model.SwitchModel) (*HTTPModelSpec, error) {
	if !m.HasBackend(model.BackendHTTP) {
		return nil, fmt.Errorf("model %q has no HTTP backend: %w", m.Key, model.ErrUnsupportedCapability)
	}
	spec, ok := httpSpecs[m.Key]
	if !ok {
		return nil, fmt.Errorf("model %q has an HTTP backend but no endpoint spec: %w", m.Key, model.ErrUnsupportedCapability)
	}
	return spec, nil
}
