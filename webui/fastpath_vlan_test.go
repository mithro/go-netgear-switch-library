package webui_test

// Creating and deleting VLANs on the GSM7252PS's web page, against the fake. The
// fake is compared with the captures in virtual/web_gsm7252ps_vlan_test.go, which
// also feeds it what the real page sends.

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/url"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/mithro/go-netgear-switch-library/model"
	"github.com/mithro/go-netgear-switch-library/virtual"
	"github.com/mithro/go-netgear-switch-library/webui"
)

const (
	xeVlanPath = "/vlanConfiguration.html"
	xeNewVLAN  = 4007
)

// xeVlanWire carries the requests to the fake. It records those for the VLAN page,
// path, and can change what comes back.
type xeVlanWire struct {
	path  string
	log   []string // "GET" or "POST"
	forms []map[string]string
	left  map[string]time.Duration // time limit, by method and path
	edit  func(method, html string) string
	// answer, if any, is what a write gets instead of being carried out.
	answer     string
	afterWrite func()
	fail       error
}

func (w *xeVlanWire) RoundTrip(r *http.Request) (*http.Response, error) {
	if deadline, ok := r.Context().Deadline(); ok {
		w.left[r.Method+" "+r.URL.Path] = time.Until(deadline)
	}
	if !strings.HasPrefix(r.URL.Path, w.path) {
		return http.DefaultTransport.RoundTrip(r)
	}
	w.log = append(w.log, r.Method)
	if r.Method == http.MethodPost {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			return nil, err
		}
		r = r.Clone(r.Context())
		r.Body = io.NopCloser(bytes.NewReader(body))
		values, err := url.ParseQuery(string(body))
		if err != nil {
			return nil, err
		}
		form := map[string]string{}
		for k := range values {
			form[k] = values.Get(k)
		}
		w.forms = append(w.forms, form)
	}
	var resp *http.Response
	var err error
	if r.Method == http.MethodPost && w.answer != "" {
		resp = &http.Response{StatusCode: http.StatusOK, Header: http.Header{}, Request: r, Body: io.NopCloser(strings.NewReader(w.answer))}
	} else {
		resp, err = http.DefaultTransport.RoundTrip(r)
	}
	if err == nil && r.Method == http.MethodPost && w.afterWrite != nil {
		w.afterWrite()
	}
	if w.fail != nil {
		_ = resp.Body.Close()
		return nil, w.fail
	}
	if err != nil || w.edit == nil {
		return resp, err
	}
	html, err := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	edited := w.edit(r.Method, string(html))
	resp.Body, resp.ContentLength = io.NopCloser(strings.NewReader(edited)), int64(len(edited))
	resp.Header.Del("Content-Length")
	return resp, err
}

func xeVlanWriter(t *testing.T) (*virtual.State, *webui.Writer, *xeVlanWire) {
	t.Helper()
	return vlanPageWriter(t, "gsm7252ps", virtual.SeedGSM7252PS())
}

// vlanPageWriter is a writer for a fake of a model with the page xeVlanPath.
func vlanPageWriter(t *testing.T, key string, st *virtual.State) (*virtual.State, *webui.Writer, *xeVlanWire) {
	t.Helper()
	_, addr := startFace(t, key, st)
	wire := &xeVlanWire{path: xeVlanPath, left: map[string]time.Duration{}}
	client := webui.NewHTTPClient(addr, "password", webui.HTTPSpecs[key], webui.WithTransport(wire))
	m, err := model.GetModel(key)
	if err != nil {
		t.Fatal(err)
	}
	w, err := webui.NewWriter(client, m)
	if err != nil {
		t.Fatal(err)
	}
	return st, w, wire
}

func xeNames(st *virtual.State) map[int]string {
	out := map[int]string{}
	for vid, v := range st.Vlans {
		out[vid] = v.Name
	}
	return out
}

// xeVlanWrites are a create and a delete that work.
var xeVlanWrites = map[string]func(*webui.Writer) error{
	"create": func(w *webui.Writer) error { return w.CreateVlan(context.Background(), xeNewVLAN, "throwaway") },
	"delete": func(w *webui.Writer) error { return w.DeleteVlan(context.Background(), 141, false) },
}

// The writer sends what the real page sent in a browser, and what a real switch
// accepted, and nothing else changes.
func TestXEVlanWritesSendWhatThePageSends(t *testing.T) {
	var doc struct {
		Runs map[string]struct {
			Sent []struct{ Fields [][2]string }
		}
	}
	if err := json.Unmarshal([]byte(readFixture(t, "gsm7252ps_vlan_submitted_forms.json")), &doc); err != nil {
		t.Fatal(err)
	}
	for run, op := range map[string]func(*webui.Writer) error{
		"add":    xeVlanWrites["create"],
		"delete": xeVlanWrites["delete"],
		"add_blank_name": func(w *webui.Writer) error {
			return w.CreateVlan(context.Background(), xeNewVLAN, "")
		},
	} {
		st, w, wire := xeVlanWriter(t)
		want := xeNames(st)
		if run == "delete" {
			delete(want, 141)
		} else {
			want[xeNewVLAN] = map[string]string{"add": "throwaway"}[run]
		}
		if err := op(w); err != nil {
			t.Fatalf("%s: %v", run, err)
		}
		if got := xeNames(st); !maps.Equal(got, want) {
			t.Errorf("%s left %v, want %v", run, got, want)
		}
		// Read immediately before the write, and read back.
		if !slices.Equal(wire.log, []string{"GET", "POST", "GET"}) {
			t.Errorf("%s sent %v", run, wire.log)
		}
		sent := map[string]string{}
		for _, f := range doc.Runs[run].Sent[0].Fields {
			sent[f[0]] = f[1]
		}
		if !reflect.DeepEqual(wire.forms, []map[string]string{sent}) {
			t.Errorf("%s sent %v\nwant %v", run, wire.forms, sent)
		}
	}

	var live struct {
		Create, Delete struct{ Form map[string]string }
	}
	if err := json.Unmarshal([]byte(readFixture(t, "gsm7252ps_vlan_live_write.json")), &live); err != nil {
		t.Fatal(err)
	}
	st, w, wire := xeVlanWriter(t)
	before := xeNames(st)
	if err := w.CreateVlan(context.Background(), 4001, "ngsw-test"); err != nil {
		t.Fatal(err)
	}
	if err := w.DeleteVlan(context.Background(), 4001, false); err != nil {
		t.Fatal(err)
	}
	if got := xeNames(st); !maps.Equal(got, before) {
		t.Errorf("left %v, want %v", got, before)
	}
	// The real switch had 102 VLANs, and the row's number is in the names.
	del := map[string]string{}
	for name, value := range live.Delete.Form {
		del[strings.Replace(name, "1.102.103.", "1.14.15.", 1)] = value
	}
	if want := []map[string]string{live.Create.Form, del}; !reflect.DeepEqual(wire.forms, want) {
		t.Errorf("sent %v\nwant %v", wire.forms, want)
	}
}

func TestXEVlanWritesRefuse(t *testing.T) {
	ctx := context.Background()
	for _, c := range []struct {
		name string
		do   func(*webui.Writer) error
		is   error
		want string
		log  []string
	}{
		{"VLAN 0", func(w *webui.Writer) error { return w.CreateVlan(ctx, 0, "x") }, model.ErrHTTP, "", nil},
		{"VLAN 4094", func(w *webui.Writer) error { return w.CreateVlan(ctx, 4094, "x") }, model.ErrHTTP, "1 to 4093", nil},
		{"long name", func(w *webui.Writer) error { return w.CreateVlan(ctx, xeNewVLAN, strings.Repeat("a", 33)) }, model.ErrHTTP, "up to 32", nil},
		{"slash", func(w *webui.Writer) error { return w.CreateVlan(ctx, xeNewVLAN, "no/slash") }, model.ErrHTTP, "up to 32", nil},
		{"newline", func(w *webui.Writer) error { return w.CreateVlan(ctx, xeNewVLAN, "x\n") }, model.ErrHTTP, "up to 32", nil},
		{"existing", func(w *webui.Writer) error { return w.CreateVlan(ctx, 141, "x") }, model.ErrHTTPUnexpectedPage, "VLAN 141 already exists", []string{"GET"}},
		{"missing", func(w *webui.Writer) error { return w.DeleteVlan(ctx, xeNewVLAN, true) }, model.ErrHTTPUnexpectedPage, "VLAN 4007 not present to delete", []string{"GET"}},
		{"VLAN 1", func(w *webui.Writer) error { return w.DeleteVlan(ctx, 1, true) }, model.ErrUnsupportedCapability, `type "Default"`, []string{"GET"}},
	} {
		st, w, wire := xeVlanWriter(t)
		before := xeNames(st)
		if err := c.do(w); !errors.Is(err, c.is) || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v, want %v with %q", c.name, err, c.is, c.want)
		}
		if !slices.Equal(wire.log, c.log) || !maps.Equal(xeNames(st), before) {
			t.Errorf("%s: sent %v and left %v", c.name, wire.log, xeNames(st))
		}
	}
}

// Nothing is sent from a page that is not as captured, and above all never the
// reset, which would erase every VLAN.
func TestXEVlanWritesSendNothingFromAnotherPage(t *testing.T) {
	const (
		cell = `NAME=1.13.14.v_2_1_1 VALUE="141">`
		box  = `name="1.13.14.gecb302" xgc >`
	)
	for _, c := range []struct{ op, old, new, want string }{
		{"delete", box, `name="1.13.14.gecb302" xgc DISABLED>`, "cannot be selected"},
		{"delete", box, ">", "cannot be selected"},
		{"create", `VALUE="ADD"`, `VALUE="DELETE"`, "labels its button"},
		{"delete", `VALUE="DELETE"`, `VALUE="ADD"`, "labels its button"},
		{"create", `v_6_1_4 VALUE="APPLY"`, `v_6_1_4 VALUE="CANCEL"`, "labels its button"},
		{"delete", cell, cell + `<INPUT TYPE=hidden NAME=v_1_1_1 VALUE="Enable">`, "Reset Configuration 2 times"},
		{"delete", cell, cell + `<INPUT TYPE=hidden NAME=1.0.14.v_2_1_4 VALUE="Delete">`, ""},
		{"create", `NAME="clazz_information"`, "", "refusing to send"},
		{"delete", `NAME="clazz_information"`, "", "refusing to send"},
		{"create", `v_g_2_1_4 VALUE="Add"`, `v_g_2_1_4 VALUE="Active"`, "status cell"},
		{"create", "NAME=v_4_1_1", "NAME=v_7_1_1", "v_4_1_1"},
		{"create", "NAME=v_1_1_1", "NAME=v_7_1_1", "page-level fields"},
		{"delete", `v_2_1_1 VALUE="4"`, `v_2_1_1 VALUE="141"`, "shown twice"},
		{"create", `ACTION="/vlanConfiguration.html/a1"`, `ACTION="/other.html/a1"`, "not for itself"},
		{"delete", `ACTION="/vlanConfiguration.html/a1"`, `ACTION="http://192.0.2.1/vlanConfiguration.html/a1"`, "not for itself"},
		{"create", `NAME="submit_target" XC=hidden VALUE="vlanConfiguration.html"`, `NAME="submit_target" XC=hidden VALUE="other.html"`, "not for itself"},
	} {
		st, w, wire := xeVlanWriter(t)
		before := xeNames(st)
		wire.edit = func(_, html string) string {
			if strings.Count(html, c.old) != 1 {
				t.Errorf("%q is on the page %d times", c.old, strings.Count(html, c.old))
			}
			return strings.Replace(html, c.old, c.new, 1)
		}
		err := xeVlanWrites[c.op](w)
		if !errors.Is(err, model.ErrHTTPUnexpectedPage) || !strings.Contains(fmt.Sprint(err), c.want) {
			t.Errorf("%s with %q: %v, want %q", c.op, c.new, err, c.want)
		}
		if !slices.Equal(wire.log, []string{"GET"}) || !maps.Equal(xeNames(st), before) {
			t.Errorf("%s with %q: sent %v", c.op, c.new, wire.log)
		}
	}

	// A page that already shows the reset enabled is no reason to send it.
	for op, write := range xeVlanWrites {
		_, w, wire := xeVlanWriter(t)
		wire.edit = func(_, html string) string {
			return strings.Replace(html, `NAME=v_1_1_1 VALUE="Disable"`, `NAME=v_1_1_1 VALUE="Enable"`, 1)
		}
		if err := write(w); err != nil {
			t.Errorf("%s: %v", op, err)
		}
		for _, form := range wire.forms {
			if _, ok := form["v_1_1_1"]; ok || len(wire.forms) != 1 {
				t.Errorf("%s sent the reset: %v", op, wire.forms)
			}
		}
	}
}

// What the switch answers is not taken for success unless the whole table then
// reads back as it should.
func TestXEVlanWritesAreReadBack(t *testing.T) {
	refusal := virtual.RenderXEVlanConfig(virtual.SeedGSM7252PS(), xeVlanPath, "Error! no")
	for _, c := range []struct {
		name     string
		answer   string // to the write, which then does nothing
		old, new string // on the page as read back
		after    func(*virtual.State)
		want     string
		is       error // nil for a WriteVerificationError
		requests int
	}{
		{name: "refused", answer: refusal, want: "Error! no", is: model.ErrHTTP, requests: 2},
		{name: "login page", answer: readFixture(t, "gsm7252ps_login.html"), want: "login page", is: model.ErrHTTPAuth, requests: 2},
		{name: "ignored", answer: "/index.html ", want: `it answered "/index.html "`, requests: 3},
		{name: "ignored, then not the page", answer: "/index.html ", old: `ACTION="/vlanConfiguration.html/a1"`, new: "", want: "the change was sent, but it is not known", is: model.ErrHTTPUnexpectedPage, requests: 3},
		{name: "ignored in silence", answer: virtual.RenderXEVlanConfig(virtual.SeedGSM7252PS(), xeVlanPath, ""), want: "did not read back", requests: 3},
		{name: "another VLAN's name", old: `VALUE="wifi"`, new: `VALUE="renamed"`, want: "this was applied, but something else changed too, and the VLAN table did not read back as expected: VLAN 4 (before", requests: 3},
		{name: "another VLAN's type", old: `v_2_1_3 VALUE="Default"`, new: `v_2_1_3 VALUE="Static"`, want: "expected: VLAN 1 (before", requests: 3},
		{name: "allocation base", old: `v_4_1_1 VALUE="4093"`, new: `v_4_1_1 VALUE="1"`, want: "v_4_1_1", requests: 3},
		{name: "allocation policy", old: `VALUE="Descending"`, new: `VALUE="Ascending"`, want: "v_4_2_1", requests: 3},
		{name: "another VLAN is gone", after: func(st *virtual.State) { delete(st.Vlans, 121) }, want: "this was applied, but something else changed too, and the VLAN table did not read back as expected: VLAN 121 (before", requests: 3},
		{name: "not the page", old: `ACTION="/vlanConfiguration.html/a1"`, new: "", want: "the switch accepted the change, but it could not be read back", is: model.ErrHTTPUnexpectedPage, requests: 3},
	} {
		for op, write := range xeVlanWrites {
			st, w, wire := xeVlanWriter(t)
			wire.answer = c.answer
			wire.edit = func(method, html string) string {
				if method == http.MethodPost || len(wire.forms) == 0 || c.old == "" {
					return html
				}
				if strings.Count(html, c.old) != 1 {
					t.Errorf("%q is on the page %d times", c.old, strings.Count(html, c.old))
				}
				return strings.Replace(html, c.old, c.new, 1)
			}
			if c.after != nil {
				wire.afterWrite = func() { c.after(st) }
			}
			err := write(w)
			var unverified *model.WriteVerificationError
			if errors.As(err, &unverified) != (c.is == nil) || (c.is != nil && !errors.Is(err, c.is)) || !strings.Contains(fmt.Sprint(err), c.want) {
				t.Errorf("%s, %s: %v, want %q", op, c.name, err, c.want)
			}
			if c.answer != "" && strings.Contains(fmt.Sprint(err), "this was applied") {
				t.Errorf("%s, %s: %v, but the write was ignored", op, c.name, err)
			}
			if len(wire.log) != c.requests || len(wire.forms) != 1 {
				t.Errorf("%s, %s: sent %v", op, c.name, wire.log)
			}
		}
	}
}

// The switch ignores the write and the page read back is cut off. Without its last
// row it would look as if that VLAN had been deleted.
func TestXEVlanReadBackThatIsCutOff(t *testing.T) {
	t.Parallel()
	page := virtual.RenderXEVlanConfig(virtual.SeedGSM7252PS(), xeVlanPath, "")
	lastRow := strings.Index(page, `v_2_1_1 VALUE="141"`)
	if lastRow < 0 {
		t.Fatal("VLAN 141 is not on the page")
	}
	_, w, wire := xeVlanWriter(t)
	wire.answer = "/index.html "
	for cut := 0; cut < len(page); cut++ {
		if inLastRow := cut > lastRow-300 && cut < lastRow+700; cut%500 != 0 && (!inLastRow || cut%10 != 0) {
			continue
		}
		wire.forms = nil
		wire.edit = func(method, html string) string {
			if method == http.MethodPost || len(wire.forms) == 0 {
				return html
			}
			return html[:min(cut, len(html))]
		}
		if err := xeVlanWrites["delete"](w); err == nil || strings.Contains(err.Error(), "this was applied") {
			t.Fatalf("cut off at byte %d of %d, after %q: %v", cut, len(page), page[max(0, cut-60):cut], err)
		}
	}
}

// The table changes between the read and the write, and the switch goes by the
// row's place: the error names the VLAN that went instead.
func TestXEVlanDeleteOfTheWrongRowIsReported(t *testing.T) {
	st, w, wire := xeVlanWriter(t)
	wire.answer = "/index.html "
	wire.afterWrite = func() {
		st.Vlans[2] = &virtual.VlanSim{Name: "new"}
		delete(st.Vlans, 121)
	}
	err := w.DeleteVlan(context.Background(), 141, false)
	var unverified *model.WriteVerificationError
	if !errors.As(err, &unverified) || !strings.Contains(err.Error(), "expected: VLAN 121, VLAN 141, VLAN 2;") {
		t.Errorf("%v", err)
	}
}

// The live run took up to 17.3 s for one write, so this page may take longer than
// the others.
func TestXEVlanPageHasMoreTime(t *testing.T) {
	_, w, wire := xeVlanWriter(t)
	if err := xeVlanWrites["create"](w); err != nil {
		t.Fatal(err)
	}
	if len(wire.left) < 3 {
		t.Fatalf("requests with a time limit: %v", wire.left)
	}
	for request, left := range wire.left {
		_, path, _ := strings.Cut(request, " ")
		limit := 15 * time.Second
		if strings.HasPrefix(path, xeVlanPath) {
			limit = time.Minute
		}
		if left > limit || left < limit-10*time.Second {
			t.Errorf("%s has %v left, want about %v", request, left, limit)
		}
	}
}

// An answer that comes too late says nothing about the write, which was sent.
func TestXEVlanWriteThatTimesOut(t *testing.T) {
	st, w, wire := xeVlanWriter(t)
	wire.afterWrite = func() { wire.fail = context.DeadlineExceeded }
	err := xeVlanWrites["create"](w)
	if !errors.Is(err, model.ErrHTTP) || !errors.Is(err, context.DeadlineExceeded) || !strings.Contains(err.Error(), "it is not known whether the request was applied") {
		t.Errorf("%v", err)
	}
	if len(wire.forms) != 1 || st.Vlans[xeNewVLAN] == nil {
		t.Errorf("sent %v", wire.log)
	}
}
