package webui

// Ported field-for-field from
// src/netgear_switch/protocols/http/{session,types}.py at pin b26eb1f in
// python-netgear-switch-library (frozen snapshot worktree
// go-port-pin-b26eb1f). Any discrepancy between this file and that pin is a
// bug in this file, not a deliberate deviation, unless called out in a
// comment.
//
// This file carries:
//   - MultipartFile + the Session interface (source: session.py's
//     MultipartFile dataclass and HttpSession/AsyncHttpSession Protocols,
//     59 lines total). Go has no separate sync/async client split -- one
//     interface with context.Context-first methods covers what Python
//     needed two Protocols for (dossier D-HTTP-P §7.4/§5.1).
//   - HTTPSysInfo (source: types.py's HttpSysInfo dataclass, dossier §5.2).
//   - XuiRow/XuiListPage/XuiFormPage (source: types.py, dossier §5.3). Note
//     that types.py's fourth dataclass, FastpathMembership, is deliberately
//     NOT here: Task 2/3 already defined it in parse_xe.go (it is the
//     return type of ParseFastpathMembership, which they implemented), and
//     the brief for this task says not to redefine it -- see that file's
//     "FastpathMembership" doc comment for its field-for-field mapping.
//
// The forms.py write-form encoders that consume these types live in
// forms.go; the parse.py functions that PRODUCE XuiListPage/XuiFormPage/
// HTTPSysInfo values (parse_xui_list_page/parse_xui_form_page in
// parse_xe.go, parse_sysinfo/parse_gs105pe_sysinfo in parse_gs110emx.go/
// parse_gs105pe.go) were deferred by Tasks 2/3 to this task, since they
// depend on the types defined here.

import (
	"context"
	"fmt"

	"github.com/mithro/go-netgear-switch-library/model"
)

// MultipartFile is the file part of a multipart/form-data POST, used to upload
// a certificate.
type MultipartFile struct {
	// Field is the name of the form field that carries the file.
	Field string
	// Filename is the file name sent to the switch.
	Filename string
	// Content is the file itself.
	Content []byte
	// ContentType is the MIME type sent with the file.
	ContentType string
}

// Session is a logged-in connection to the web interface of one switch.
// [Reader] and [Writer] use nothing else, so a test can supply its own.
// [HTTPClient] is the implementation for a real switch; the behaviour described
// there is what Reader and Writer expect.
type Session interface {
	// Login logs in. The other methods must log in by themselves when needed.
	Login(ctx context.Context) error
	// GetPage fetches path and returns the body. It may repeat a request whose
	// connection was dropped.
	GetPage(ctx context.Context, path string) (string, error)
	// PostForm posts data as application/x-www-form-urlencoded and returns the
	// body. It must not repeat a request whose connection was dropped, because
	// the switch may have applied it.
	PostForm(ctx context.Context, path string, data map[string]string) (string, error)
	// PostMultipart posts data and file as multipart/form-data and returns the
	// body. It must not repeat the request.
	PostMultipart(ctx context.Context, path string, data map[string]string, file MultipartFile) (string, error)
	// PostXML posts body as application/xml and returns the body of the answer.
	// It must not repeat the request.
	PostXML(ctx context.Context, path string, body string) (string, error)
}

// HTTPSysInfo is the identity and management address on the system page of a
// gs110emx ([ParseSysInfo]) or gs105pe ([ParseGS105PESysInfo]).
type HTTPSysInfo struct {
	// ProductName is the product name shown by the switch.
	ProductName string
	// SwitchName is the host name. It is empty on a switch that has not been
	// named, and if NameUnreadable is set.
	SwitchName string
	// NameUnreadable is set if the page has a host name but does not show where it ends,
	// as with a quote in it that is not escaped. The other fields are right even so.
	NameUnreadable bool
	// SerialNumber is the serial number.
	SerialNumber string
	// MacAddress is the base MAC address in the letter case of the page.
	MacAddress string
	// FirmwareVersion is the version of the running firmware.
	FirmwareVersion string
	// IPMode is static or DHCP. On the gs110emx only a page showing a static
	// address has been captured, so the DHCP value is inferred from the order
	// of the options.
	IPMode model.IPMode
	// IPAddress is the management address.
	IPAddress string
	// SubnetMask is the dotted netmask of the management address.
	SubnetMask string
	// GatewayAddress is the default gateway.
	GatewayAddress string
}

// XuiRow is one row of a table on a managed switch's page (see [XuiListPage]).
// Every cell is an input named "<unit>.<row>.<count>.v_<a>_<b>_<c>", for
// example "1.35.52.v_1_2_6" for column v_1_2_6 of the 36th of 52 rows on unit
// 1.
type XuiRow struct {
	// Prefix is the "<unit>.<row>.<count>." part of the names, copied from the
	// page. It must not be worked out from a port number: the order and number
	// of rows are the switch's own.
	Prefix string
	// Checkbox is the name of the input that selects this row, which differs
	// between firmware versions. It is nil if the row has none.
	Checkbox *string
	// Fields maps the full input name, prefix included, to its value.
	// [XuiRow.Field] looks up a bare column.
	Fields map[string]string
}

// Field returns the value of column, for example "v_1_2_6". ok is false if the
// row does not have that column, which is different from an empty value.
func (r XuiRow) Field(column string) (string, bool) {
	v, ok := r.Fields[r.Prefix+column]
	return v, ok
}

// XuiListPage is a table page of a managed switch (gsm7228ps, gsm7252ps, M4300)
// with everything needed to post a change back. [ParseXUIListPage] makes one
// and [XuiRowApplyForm] turns it into a request.
type XuiListPage struct {
	// Action is the path to post the form to.
	Action string
	// Hidden holds the form's control fields: submit_flag, submit_target,
	// err_flag, err_msg and clazz_information.
	Hidden map[string]string
	// Buttons maps the name of each button to its label, for example "v_2_1_2"
	// to "APPLY". The label is sent as the value and differs between models.
	Buttons map[string]string
	// Rows holds the rows in page order. It is empty, not an error, for a table
	// with no rows, such as the PoE page of an m4300-24x.
	Rows []XuiRow
	// Tokens holds the CSRFToken of the page, if there is one. Some M4300
	// firmware answers 403 to a POST without it.
	Tokens map[string]string
	// Nav holds the fields of the navigation bars around the table, which say
	// what part of the list the form is about. The gsm7252ps refuses a PoE
	// change that leaves them out.
	Nav map[string]string
	// NavDisabled names the fields there that the page shows as disabled, in page
	// order. A browser sends one only if a button's script enables it, so they are not
	// in Nav.
	NavDisabled []string
	// Template holds the blank row that the page uses to add an entry, keyed by
	// full field name ("v_g_..."). It is empty on most pages, and is never sent
	// when changing an existing row.
	Template map[string]string
}

// RowFor returns the first row whose column has the given value, for example
// the interface name "1/0/7". ok is false if there is none.
func (p XuiListPage) RowFor(column, value string) (XuiRow, bool) {
	for _, r := range p.Rows {
		if v, ok := r.Field(column); ok && v == value {
			return r, true
		}
	}
	return XuiRow{}, false
}

// XuiFormPage is a page of a managed switch with single fields instead of a
// table, such as the management address page. [ParseXUIFormPage] makes one and
// [XuiFormApplyForm] turns it into a request.
type XuiFormPage struct {
	// Action is the path to post the form to.
	Action string
	// Hidden holds the form's control fields, as in [XuiListPage].
	Hidden map[string]string
	// Buttons maps the name of each button to its label.
	Buttons map[string]string
	// Fields maps every other input the form would submit to its value,
	// including a CSRFToken if there is one.
	Fields map[string]string
}

// errHTTP wraps model.ErrHTTP with a formatted message -- the general
// HTTP-protocol-error shape used by forms.go's echo-back builders for a
// caller-usage mistake (e.g. a column/button the page never rendered),
// mirroring Python's uncaught KeyError there. Contrast errUnexpectedPage
// (parse_standard.go), which wraps the more specific
// model.ErrHTTPUnexpectedPage for "the wrong page came back".
func errHTTP(format string, a ...any) error {
	return fmt.Errorf("%s: %w", fmt.Sprintf(format, a...), model.ErrHTTP)
}
