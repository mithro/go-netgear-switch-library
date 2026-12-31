package webui_test

// Creating and deleting VLANs on the S3300's web page, against the fake. The fake is
// compared with the capture in virtual/web_gsm7228ps_vlan_test.go. The tests of the
// GSM7252PS's page, in fastpath_vlan_test.go, cover what both share.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/mithro/go-netgear-switch-library/model"
	"github.com/mithro/go-netgear-switch-library/virtual"
	"github.com/mithro/go-netgear-switch-library/webui"
)

// s3300VlanWriter is a writer for a fake with the 53 VLANs of the captured page.
func s3300VlanWriter(t *testing.T) (*virtual.State, *webui.Writer, *xeVlanWire) {
	t.Helper()
	page, err := webui.ParseXUIListPage(readFixture(t, "gsm7228ps_vlan_configuration_live.html"), "")
	if err != nil {
		t.Fatal(err)
	}
	st := virtual.SeedGSM7228PS()
	st.Vlans = map[int]*virtual.VlanSim{}
	for _, row := range page.Rows {
		var id int
		text, _ := row.Field("v_2_1_1")
		if _, err := fmt.Sscan(text, &id); err != nil {
			t.Fatal(err)
		}
		name, _ := row.Field("v_2_1_2")
		st.Vlans[id] = &virtual.VlanSim{Name: name, Member: map[int]bool{}, Untagged: map[int]bool{}}
	}
	if len(st.Vlans) != 53 {
		t.Fatalf("the capture has %d VLANs", len(st.Vlans))
	}
	return vlanPageWriter(t, "gsm7228ps", st)
}

// s3300VlanWrites are a create and a delete that work, by the name of the recorded form.
var s3300VlanWrites = map[string]func(*webui.Writer) error{
	"add":    func(w *webui.Writer) error { return w.CreateVlan(context.Background(), 4007, "throwaway") },
	"delete": func(w *webui.Writer) error { return w.DeleteVlan(context.Background(), 2203, false) },
}

// The writer sends the fields and values that the real page sent in a browser, and nothing
// else changes. Their order, and what the browser sends twice, are not compared.
func TestS3300VlanWritesSendWhatThePageSends(t *testing.T) {
	var doc struct {
		Runs map[string]struct {
			Sent []struct{ Fields [][2]string }
		}
	}
	if err := json.Unmarshal([]byte(readFixture(t, "gsm7228ps_vlan_submitted_forms.json")), &doc); err != nil {
		t.Fatal(err)
	}
	for run, write := range s3300VlanWrites {
		st, w, wire := s3300VlanWriter(t)
		want := xeNames(st)
		if run == "add" {
			want[4007] = "throwaway"
		} else {
			delete(want, 2203)
		}
		if err := write(w); err != nil {
			t.Fatalf("%s: %v", run, err)
		}
		if got := xeNames(st); !maps.Equal(got, want) {
			t.Errorf("%s left %v, want %v", run, got, want)
		}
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
		if left := wire.left["POST "+xeVlanPath+"/a1"]; left < 50*time.Second {
			t.Errorf("%s had %v for the write, want about a minute", run, left)
		}
	}
}

func TestS3300VlanWritesRefuse(t *testing.T) {
	ctx := context.Background()
	for _, c := range []struct {
		name string
		do   func(*webui.Writer) error
		is   error
		want string
		log  []string
	}{
		{"no name", func(w *webui.Writer) error { return w.CreateVlan(ctx, 7, "") }, model.ErrHTTP, "VLAN0007", nil},
		{"VLAN 4094", func(w *webui.Writer) error { return w.CreateVlan(ctx, 4094, "x") }, model.ErrHTTP, "1 to 4093", nil},
		{"long name", func(w *webui.Writer) error { return w.CreateVlan(ctx, 4007, strings.Repeat("a", 33)) }, model.ErrHTTP, "up to 32", nil},
		{"existing", func(w *webui.Writer) error { return w.CreateVlan(ctx, 121, "x") }, model.ErrHTTPUnexpectedPage, "VLAN 121 already exists", []string{"GET"}},
		{"missing", func(w *webui.Writer) error { return w.DeleteVlan(ctx, 4007, true) }, model.ErrHTTPUnexpectedPage, "VLAN 4007 not present to delete", []string{"GET"}},
		{"VLAN 1", func(w *webui.Writer) error { return w.DeleteVlan(ctx, 1, true) }, model.ErrUnsupportedCapability, `type "Default"`, []string{"GET"}},
		{"Auto-Video", func(w *webui.Writer) error { return w.DeleteVlan(ctx, 4089, true) }, model.ErrUnsupportedCapability, `type "Auto-Video"`, []string{"GET"}},
	} {
		st, w, wire := s3300VlanWriter(t)
		before := xeNames(st)
		if err := c.do(w); !errors.Is(err, c.is) || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v, want %v with %q", c.name, err, c.is, c.want)
		}
		if !slices.Equal(wire.log, c.log) || !maps.Equal(xeNames(st), before) {
			t.Errorf("%s: sent %v and left %d VLANs", c.name, wire.log, len(st.Vlans))
		}
	}
}

// ADD carries the page's Reset Configuration, which erases every VLAN. Nothing is sent
// from a page that shows it as anything but off, or that is not as captured.
func TestS3300VlanWritesSendNothingFromAnotherPage(t *testing.T) {
	t.Parallel()
	const reset = `NAME=v_1_1_1 VALUE="Disable">`
	both := []string{"add", "delete"}
	for _, c := range []struct {
		ops            []string
		old, new, want string
	}{
		{both, reset, `NAME=v_1_1_1 VALUE="Enable">`, `Reset Configuration as "Enable"`},
		{both, reset, `NAME=v_1_1_1 VALUE="disable">`, `Reset Configuration as "disable"`},
		{both, reset, `NAME=v_1_1_1 VALUE="">`, `Reset Configuration as ""`},
		{both, reset, `NAME=v_1_1_1 DISABLED VALUE="Disable">`, "page-level fields"},
		{both, reset, `NAME=v_1_1_2 VALUE="Disable">`, "page-level fields"},
		{both, reset, reset + `<INPUT TYPE=hidden NAME=v_1_1_1 VALUE="Enable">`, "Reset Configuration 2 times"},
		{both, reset, `NAME=v_1_1_1 VALUE="Enable"><INPUT TYPE=hidden ` + reset, "Reset Configuration 2 times"},
		{both, reset, reset + `<select name='v_1_1_1'></select>`, "Reset Configuration 2 times"},
		{both, reset, reset + `<INPUT TYPE=checkbox CHECKED>`, "more or something else"},
		{both, reset, reset + `<INPUT TYPE=checkbox NAME=box>`, "more or something else"},
		{both, "xid=1_1_1 TYPE=hidden", "xid=1_1_1 TYPE=text", "more or something else"},
		{both, `NAME="clazz_information"`, `NAME="v_1_1_1" VALUE="Enable"><INPUT NAME="clazz_information"`, "Reset Configuration 2 times"},
		{both, reset, reset + `<INPUT TYPE=hidden NAME=v_3_1_1 VALUE="Enable">`, "page-level fields"},
		{both, "NAME=v_2_2_1 DISABLED", "NAME=v_2_2_2 DISABLED", "disabled page-level fields"},
		{both, "NAME=v_2_2_1 DISABLED", "NAME=v_2_2_1", "page-level fields"},
		{both, `v_6_1_4 VALUE="APPLY"`, `v_6_1_4 VALUE="RESET"`, "labels its button"},
		{both, `NAME="clazz_information"`, "", "refusing to send"},
		{[]string{"add"}, `v_g_2_1_6 VALUE="Disable"`, `v_g_2_1_6 VALUE="Enable"`, "v_g_2_1_6"},
		{[]string{"add"}, `v_g_2_1_4 VALUE="Add"`, `v_g_2_1_4 VALUE="Active"`, "status cell"},
		{[]string{"delete"}, `NAME=1.6.53.v_2_1_1 VALUE="2203">`, `NAME=1.6.53.v_2_1_1 VALUE="2203"><INPUT TYPE=hidden NAME=v_6_1_5 VALUE="APPLY">`, "refusing to send"},
	} {
		for _, op := range c.ops {
			st, w, wire := s3300VlanWriter(t)
			before := xeNames(st)
			wire.edit = func(_, html string) string {
				if strings.Count(html, c.old) != 1 {
					t.Errorf("%q is on the page %d times", c.old, strings.Count(html, c.old))
				}
				return strings.Replace(html, c.old, c.new, 1)
			}
			err := s3300VlanWrites[op](w)
			if !errors.Is(err, model.ErrHTTPUnexpectedPage) || !strings.Contains(fmt.Sprint(err), c.want) {
				t.Errorf("%s with %q: %v, want %q", op, c.new, err, c.want)
			}
			if !slices.Equal(wire.log, []string{"GET"}) || !maps.Equal(xeNames(st), before) {
				t.Errorf("%s with %q: sent %v", op, c.new, wire.log)
			}
		}
	}
}

// A write is sent once, and is no success unless the page then reads back as it should.
func TestS3300VlanWritesAreReadBack(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		name, answer, old, new string
		fail                   error
		want                   string
		is                     error // nil for a WriteVerificationError
	}{
		{name: "refused", answer: virtual.RenderS3300VlanConfig(virtual.SeedGSM7228PS(), xeVlanPath, "Error! no"), want: "Error! no", is: model.ErrHTTP},
		{name: "ignored", answer: "/index.html ", want: `it answered "/index.html "`},
		{name: "another name", old: `VALUE="t-fpgas"`, new: `VALUE="renamed"`, want: "this was applied, but something else changed too, and the VLAN table did not read back as expected: VLAN 121 (before"},
		{name: "another type", old: `v_2_1_3 VALUE="Auto-Video"`, new: `v_2_1_3 VALUE="Static"`, want: "VLAN 4089"},
		{name: "the reset", old: `NAME=v_1_1_1 VALUE="Disable"`, new: `NAME=v_1_1_1 VALUE="Enable"`, want: "expected: Reset Configuration (before"},
		{name: "not the page", old: `ACTION="/vlanConfiguration.html/a1"`, want: "the switch accepted the change, but it could not be read back", is: model.ErrHTTPUnexpectedPage},
		{name: "too late", fail: context.DeadlineExceeded, want: "it is not known whether the request was applied", is: context.DeadlineExceeded},
	} {
		for op, write := range s3300VlanWrites {
			_, w, wire := s3300VlanWriter(t)
			wire.answer = c.answer
			wire.afterWrite = func() { wire.fail = c.fail }
			wire.edit = func(method, html string) string {
				if method == http.MethodPost || len(wire.forms) == 0 || c.old == "" {
					return html
				}
				if strings.Count(html, c.old) != 1 {
					t.Errorf("%q is on the page %d times", c.old, strings.Count(html, c.old))
				}
				return strings.Replace(html, c.old, c.new, 1)
			}
			err := write(w)
			var unverified *model.WriteVerificationError
			if errors.As(err, &unverified) != (c.is == nil) || c.is != nil && !errors.Is(err, c.is) || !strings.Contains(fmt.Sprint(err), c.want) {
				t.Errorf("%s, %s: %v, want %q", op, c.name, err, c.want)
			}
			if len(wire.forms) != 1 {
				t.Errorf("%s, %s: sent %v", op, c.name, wire.log)
			}
		}
	}
}
