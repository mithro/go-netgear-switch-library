package webui_test

// Creating and deleting VLANs on the GS110EMX's web page, against the fake. The
// form is known from the page and its scripts; the switch's answers are assumed.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"net/url"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/mithro/go-netgear-switch-library/model"
	"github.com/mithro/go-netgear-switch-library/virtual"
	"github.com/mithro/go-netgear-switch-library/webui"
)

const emxVlanPath = "/iss/specific/Cf8021q.html"

func emxVlanWriter(t *testing.T) (*virtual.State, *webui.Writer, *xeVlanWire) {
	t.Helper()
	st := emxState(t)
	_, client := emxFace(t, st)
	wire := &xeVlanWire{path: emxVlanPath, left: map[string]time.Duration{}}
	_, w := emxOver(t, client(webui.WithTransport(wire)))
	return st, w, wire
}

// emxAll is every VLAN setting of the switch, as text.
func emxAll(st *virtual.State) string {
	st.LockState()
	defer st.UnlockState()
	out := fmt.Sprint(st.Dot1qVLANsOff, st.Pvids)
	for vid := range 4096 {
		if v := st.Vlans[vid]; v != nil {
			out += fmt.Sprintln(vid, v.Name, v.Member, v.Untagged)
		}
	}
	return out
}

func isMismatch(err error) bool {
	var mismatch *model.WriteVerificationError
	return errors.As(err, &mismatch)
}

func emxTurnOff(st *virtual.State) {
	st.LockState()
	defer st.UnlockState()
	st.Dot1qVLANsOff = true
}

// emxVlanWrites are a create and a delete that work.
var emxVlanWrites = map[string]func(*webui.Writer) error{
	"add":    func(w *webui.Writer) error { return w.CreateVlan(context.Background(), 4007, "ignored") },
	"delete": func(w *webui.Writer) error { return w.DeleteVlan(context.Background(), 121, false) },
}

// The writer sends what the real page sent in a browser, and nothing else changes.
func TestEMXVlanWritesSendWhatThePageSends(t *testing.T) {
	var doc struct {
		Runs map[string]struct {
			Sent []struct {
				Method, Action string
				Fields         [][2]string
			}
		}
	}
	if err := json.Unmarshal([]byte(readFixture(t, "gs110emx_vlan_submitted_forms.json")), &doc); err != nil {
		t.Fatal(err)
	}
	for name, write := range emxVlanWrites {
		st, w, wire := emxVlanWriter(t)
		want := emxState(t)
		if name == "add" {
			want.Vlans[4007] = &virtual.VlanSim{Member: map[int]bool{}, Untagged: map[int]bool{}}
		} else {
			delete(want.Vlans, 121)
		}
		if err := write(w); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if got := emxAll(st); got != emxAll(want) {
			t.Errorf("%s: the switch now has\n%s, want\n%s", name, got, emxAll(want))
		}
		if !reflect.DeepEqual(wire.log, []string{"GET", "POST", "GET"}) {
			t.Fatalf("%s: requests %v", name, wire.log)
		}
		sent := doc.Runs[name].Sent[0]
		form := map[string]string{}
		for _, f := range sent.Fields {
			form[f[0]] = f[1]
		}
		if sent.Method != "post" || sent.Action != emxVlanPath || wire.forms[0]["Gambit"] == "" {
			t.Errorf("%s: %+v, token %q", name, sent, wire.forms[0]["Gambit"])
		}
		form["Gambit"] = wire.forms[0]["Gambit"]
		if !maps.Equal(wire.forms[0], form) {
			t.Errorf("%s: sent %v, the page sends %v", name, wire.forms[0], form)
		}
		if left := wire.left["POST "+emxVlanPath]; left < 50*time.Second {
			t.Errorf("%s: only %v for the write", name, left)
		}
		if left := wire.left["GET "+emxVlanPath]; left > 15*time.Second {
			t.Errorf("%s: %v for reading the page", name, left)
		}
	}
}

// The form would turn 802.1Q VLANs on, and that erases every VLAN. So nothing is
// sent if they are off, nor from a page that is not the captured one.
func TestEMXVlanWritesSendNothingFromAnotherPage(t *testing.T) {
	const (
		errMsg = `<input type="hidden" name="errMsg"`
		id121  = `<td class="def">121</td>`
		end    = "\t\t     </table>\n\t\t   </td>\n\t\t </tr>\n      </table>"
		newRow = `<td><input name="checkbox"></td><td>4007</td><td></td></tr>`
		status = `data-select-value="Enable"`
		row    = `<tr data-select-value="Enable">`
		off    = `name='status' disabled /><span>Disable`
		enable = `<input class="radioStyle" type='radio' value='Enable' name='status' disabled />`
	)
	for _, c := range []struct{ old, new, want string }{
		{status, `data-select-value="Disable"`, `are "Disable", not "Enable"`},
		{status, `data-select-value=""`, `are "", not "Enable"`},
		{status, "", "802.1Q VLAN status, found 0"},
		{row, row + `<tr class="a" data-select-value="Disable">`, "data-select-value 2 times"},
		{row, "<!--" + row + "--><tr data-select-value='Disable'>", "data-select-value 2 times"},
		{row, row + `<TR DATA-SELECT-VALUE=Disable>`, "data-select-value 2 times"},
		{row, "<!--" + row + "-->", "has a comment"},
		{off, `checked ` + off, "the buttons for the 802.1Q VLAN status"},
		{enable, "", "the buttons for the 802.1Q VLAN status"},
		{enable, enable + enable, "the buttons for the 802.1Q VLAN status"},
		{errMsg, `<input type="hidden" name="reset" value="1">` + errMsg, "reset"},
		{errMsg, "<select name=mode></select>" + errMsg, "mode"},
		{errMsg, "<button>x</button>" + errMsg, "controls"},
		{errMsg, `<input type="hidden" `, "controls"},
		{errMsg, "<form>" + errMsg, "one form"},
		{`action="` + emxVlanPath, `action="/iss/specific/other.html`, "does not post to"},
		{`name="ACTION"`, `name="ACT"`, "ACT"},
		{id121, `<td class="def">99</td>`, "is not a checkbox, a new VLAN ID"},
		{id121, `<td class="def">all</td>`, "is not a checkbox, a new VLAN ID"},
		{id121, `<td class="def">0</td>`, "is not a checkbox, a new VLAN ID"},
		{id121, "", "is not a checkbox, a new VLAN ID"},
		{end, `<tr class="vlanID">` + newRow + end, "not understood"},
		{end, "<TR class='vlanID tableTr'>" + newRow + end, "not understood"},
		{end, "<tr>" + newRow + end, "not understood"},
		{"</form>", `<tr class="vlanID tableTr">` + newRow + "</form>", "rows on the page"},
		{`id="tbl1"`, `id="tbl2"`, "one table 'tbl1'"},
	} {
		for name, write := range emxVlanWrites {
			st, w, wire := emxVlanWriter(t)
			wire.edit = func(_, html string) string {
				if n := strings.Count(html, c.old); n != 1 {
					t.Errorf("%q is %d times on the page", c.old, n)
				}
				return strings.Replace(html, c.old, c.new, 1)
			}
			before := emxAll(st)
			err := write(w)
			if !errors.Is(err, model.ErrHTTPUnexpectedPage) || !strings.Contains(err.Error(), c.want) {
				t.Errorf("%s, %q: %v, want %q", name, c.new, err, c.want)
			}
			if !reflect.DeepEqual(wire.log, []string{"GET"}) || emxAll(st) != before {
				t.Errorf("%s, %q: requests %v", name, c.new, wire.log)
			}
		}
	}
}

// With 802.1Q VLANs off the page may have no rows. Reading says why.
func TestEMXVlanListSaysThatVLANsAreOff(t *testing.T) {
	html := readFixture(t, "gs110emx_cf8021q.html")
	i, j := strings.Index(html, `<tr class="vlanID tableTr">`), strings.LastIndex(html, "\t\t     </table>")
	none := html[:i] + html[j:]
	if _, err := webui.ParseGS110EMXVlanIDs(none); err == nil || strings.Contains(err.Error(), "Disable") {
		t.Errorf("no rows: %v", err)
	}
	off := strings.Replace(none, `data-select-value="Enable"`, `data-select-value="Disable"`, 1)
	if _, err := webui.ParseGS110EMXVlanIDs(off); err == nil || !strings.Contains(err.Error(), "VLANs are 'Disable'") {
		t.Errorf("no rows, and off: %v", err)
	}
}

func TestEMXVlanWritesThatCannotWork(t *testing.T) {
	ctx := context.Background()
	for _, c := range []struct {
		create bool
		vlan   int
		want   string
	}{
		{true, 121, "VLAN 121 already exists"},
		{false, 4007, "VLAN 4007 not present to delete"},
		{false, 4, "VLAN 4 is still the PVID of port(s) [6]"},
		{true, 1, "VLAN 1 is the default VLAN"},
		{false, 1, "VLAN 1 is the default VLAN"},
		{true, 4095, "4095"},
		{false, 0, "got 0"},
	} {
		st, w, wire := emxVlanWriter(t)
		before := emxAll(st)
		var err error
		if c.create {
			err = w.CreateVlan(ctx, c.vlan, "")
		} else {
			err = w.DeleteVlan(ctx, c.vlan, true) // force does not help
		}
		if !errors.Is(err, model.ErrHTTP) || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%+v: %v", c, err)
		}
		if len(wire.forms) != 0 || emxAll(st) != before {
			t.Errorf("%+v: sent %v", c, wire.forms)
		}
	}
}

// A PVID page that is not one row for each port must not allow a delete. Read
// loosely, the first two rows would hide that port 6 has VLAN 4.
func TestEMXVlanDeleteNeedsEveryPVID(t *testing.T) {
	const row, end = `<tr class="portID">`, "\t\t     </table>"
	for in, want := range map[string]string{
		row + "<td></td><td>6</td><td>1</td>":                "port 6 is shown twice",
		row + "<td></td><td>LAG6</td><td>1</td>":             "could not parse port/PVID",
		row + "<td></td><td>11</td><td>VLAN 4</td>":          "could not parse port/PVID",
		row + "<td></td><td>11</td><td>1</td>":               "cannot tell whether VLAN 121 is still a PVID",
		`<tr class="lagID"><td></td><td>1</td><td>4</td>`:    "not understood",
		"</table>" + row + "<td></td><td>6</td><td>1</td>\n": "rows on the page",
	} {
		_, w, wire := emxVlanWriter(t)
		wire.path = emxPVID
		wire.edit = func(_, html string) string {
			if strings.Count(html, end) != 1 {
				t.Error("the PVID page has changed")
			}
			return strings.Replace(html, end, in+end, 1)
		}
		err := w.DeleteVlan(context.Background(), 121, false)
		if !errors.Is(err, model.ErrHTTPUnexpectedPage) || !strings.Contains(err.Error(), want) {
			t.Errorf("%q: %v, want %q", in, err, want)
		}
	}
	st, w, wire := emxVlanWriter(t)
	st.LockState()
	delete(st.Pvids, 6)
	st.UnlockState()
	if err := w.DeleteVlan(context.Background(), 4, false); err == nil || !strings.Contains(err.Error(), "cannot tell whether VLAN 4") || len(wire.log) != 0 {
		t.Errorf("a port without a PVID: %v, %v", err, wire.log)
	}
}

// What the table shows afterwards decides, and any other change is reported.
func TestEMXVlanWritesReadBack(t *testing.T) {
	refused := strings.Replace(readFixture(t, "gs110emx_cf8021q.html"), `id="errMsg" value=""`, `id="errMsg" value="No more room!"`, 1)
	replace := func(old, repl string) func(string) string {
		return func(html string) string { return strings.Replace(html, old, repl, 1) }
	}
	busy := func(string) string { return "<html>busy</html>" }
	for name, c := range map[string]struct {
		answer   string                   // instead of doing the write
		after    func(html string) string // edits the read-back
		mismatch bool
		want     []string
	}{
		"refused":                {answer: refused, want: []string{"switch refused to", "No more room!"}},
		"refused, yet changed":   {answer: refused, after: replace(`<td class="def">99</td>`, `<td class="def">98</td>`), mismatch: true, want: []string{"No more room!", "VLAN 98", "VLAN 99"}},
		"refused, then no page":  {answer: refused, after: busy, want: []string{"No more room!", "was sent, but"}},
		"ignored":                {answer: " ", mismatch: true, want: []string{`answered " "`}},
		"the page is unreadable": {after: busy, want: []string{"could not be read back"}},
		"another VLAN's ports":   {after: replace("<td class=\"def\">99</td>\n\t\t         <td class=\"def\">1 2 ", "<td class=\"def\">99</td>\n\t\t         <td class=\"def\">1 "), mismatch: true, want: []string{"VLAN 99"}},
		"the setting":            {after: replace(`data-select-value="Enable"`, `data-select-value="Disable"`), mismatch: true, want: []string{"802.1Q VLANs", "Disable"}},
	} {
		for op, write := range emxVlanWrites {
			_, w, wire := emxVlanWriter(t)
			wire.answer = c.answer
			wire.edit = func(method, html string) string {
				if c.after == nil || method != http.MethodGet || len(wire.forms) == 0 {
					return html
				}
				edited := c.after(html)
				if edited == html {
					t.Errorf("%s: the edit does not fit the page", name)
				}
				return edited
			}
			err := write(w)
			if isMismatch(err) != c.mismatch || errors.Is(err, model.ErrHTTP) == c.mismatch {
				t.Errorf("%s, %s: %v", name, op, err)
				continue
			}
			for _, want := range c.want {
				if !strings.Contains(err.Error(), want) {
					t.Errorf("%s, %s: %v, want %q", name, op, err, want)
				}
			}
			if !reflect.DeepEqual(wire.log, []string{"GET", "POST", "GET"}) {
				t.Errorf("%s, %s: requests %v", name, op, wire.log)
			}
		}
	}
}

// The switch says that it refused, but the table shows the change.
func TestEMXVlanWriteRefusedButMade(t *testing.T) {
	for op, write := range emxVlanWrites {
		_, w, wire := emxVlanWriter(t)
		wire.edit = func(method, html string) string {
			if method == http.MethodPost {
				return strings.Replace(html, `id="errMsg" value=""`, `id="errMsg" value="No more room!"`, 1)
			}
			return html
		}
		err := write(w)
		if !errors.Is(err, model.ErrHTTP) || isMismatch(err) || !strings.Contains(err.Error(), `the switch refused, saying "No more room!", but the change was made`) {
			t.Errorf("%s: %v", op, err)
		}
	}
}

// The race that cannot be closed must at least not look like success.
func TestEMXVlansTurnedOffBeforeTheWrite(t *testing.T) {
	for op, write := range emxVlanWrites {
		st, w, wire := emxVlanWriter(t)
		wire.edit = func(_, html string) string {
			if len(wire.log) == 1 {
				emxTurnOff(st)
			}
			return html
		}
		if err := write(w); !isMismatch(err) || !strings.Contains(err.Error(), "VLAN 99") {
			t.Errorf("%s: %v, want every VLAN that is gone", op, err)
		}
		if len(st.Vlans) != 1 {
			t.Errorf("%s: the fake kept %d VLANs", op, len(st.Vlans))
		}
	}
}

func TestEMXNewVLANWithPortsIsReported(t *testing.T) {
	st, w, wire := emxVlanWriter(t)
	wire.afterWrite = func() {
		st.LockState()
		defer st.UnlockState()
		st.Vlans[4007].Member[2] = true
	}
	if err := emxVlanWrites["add"](w); !isMismatch(err) || !strings.Contains(err.Error(), "4007") {
		t.Errorf("a new VLAN with a port: %v", err)
	}
}

// The switch has done it, but the answer was lost. It is not sent again.
func TestEMXVlanWriteWithoutAnAnswer(t *testing.T) {
	for op, write := range emxVlanWrites {
		_, w, wire := emxVlanWriter(t)
		wire.afterWrite = func() { wire.fail = &url.Error{Op: "Post", URL: emxVlanPath, Err: context.DeadlineExceeded} }
		err := write(w)
		if !errors.Is(err, model.ErrHTTP) || !strings.Contains(err.Error(), "not known whether the request was applied") || len(wire.forms) != 1 {
			t.Errorf("%s: %v after %v", op, err, wire.log)
		}
	}
}

// The session was lost, so the table is not asked for: the switch would refuse that.
func TestEMXVlanWriteAnsweredByTheLoginPage(t *testing.T) {
	for op, write := range emxVlanWrites {
		_, w, wire := emxVlanWriter(t)
		wire.answer = readFixture(t, "gs110emx_login.html")
		if err := write(w); !errors.Is(err, model.ErrHTTPAuth) || !strings.Contains(err.Error(), "login page") || !reflect.DeepEqual(wire.log, []string{"GET", "POST"}) {
			t.Errorf("%s: %v after %v", op, err, wire.log)
		}
	}
}

// On its redirect to the login page the switch has not acted, so nothing may say
// that this is unknown.
func TestVlanWriteWithoutASession(t *testing.T) {
	bounce := readFixture(t, "gs110emx_fw1028_session_lost.html")
	for op, write := range emxVlanWrites {
		_, w, wire := emxVlanWriter(t)
		wire.answer = bounce
		if err := write(w); !errors.Is(err, model.ErrHTTPAuth) || !strings.Contains(err.Error(), "NOT applied") || strings.Contains(err.Error(), "not known") {
			t.Errorf("%s: %v", op, err)
		}
	}
	// The session ends before the write, and there is no new one.
	for op, write := range xeVlanWrites {
		_, addr := startFace(t, "gsm7252ps", virtual.SeedGSM7252PS())
		client := webui.NewHTTPClient(addr, "password", webui.HTTPSpecs["gsm7252ps"])
		m, err := model.GetModel("gsm7252ps")
		if err != nil {
			t.Fatal(err)
		}
		w, err := webui.NewWriter(closedBeforePost{client}, m)
		if err != nil {
			t.Fatal(err)
		}
		if err := write(w); !errors.Is(err, model.ErrHTTP) || !strings.Contains(err.Error(), "this request was not sent") || strings.Contains(err.Error(), "not known") {
			t.Errorf("%s: %v", op, err)
		}
	}
}

// closedBeforePost is a session that ends just before a write.
type closedBeforePost struct{ *webui.HTTPClient }

func (c closedBeforePost) PostForm(ctx context.Context, path string, data map[string]string) (string, error) {
	_ = c.Close()
	return c.HTTPClient.PostForm(ctx, path, data)
}

// loginReply is a session that does not notice a login page itself.
type loginReply struct {
	webui.Session
	page string
}

func (l loginReply) PostForm(context.Context, string, map[string]string) (string, error) {
	return l.page, nil
}

func TestEMXVlanWriterNoticesTheLoginPage(t *testing.T) {
	_, client := emxFace(t, emxState(t))
	m, err := model.GetModel("gs110emx")
	if err != nil {
		t.Fatal(err)
	}
	w, err := webui.NewWriter(loginReply{client(), readFixture(t, "gs110emx_login.html")}, m)
	if err != nil {
		t.Fatal(err)
	}
	for op, write := range emxVlanWrites {
		if err := write(w); !errors.Is(err, model.ErrHTTPAuth) || !strings.Contains(err.Error(), "login page") {
			t.Errorf("%s: %v", op, err)
		}
	}
}
