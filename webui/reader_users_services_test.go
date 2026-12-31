package webui_test

// Tests for webui.Reader.GetUsers/GetServices (reader.go), driven against
// the SAME real captured fixtures parse_users_services_test.go's parser
// tests use -- this file exercises the READER'S wiring (right path
// fetched, right parser called, the all-or-nothing services gate, the
// UsersPath/*ServicePath refusal-by-name gate), not parser correctness a
// second time.

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/mithro/go-netgear-switch-library/model"
	"github.com/mithro/go-netgear-switch-library/webui"
)

func TestReaderGetUsersGSM7252PS(t *testing.T) {
	pages := map[string]any{
		"/userManagement.html": readFixture(t, "gsm7252ps_user_management.html"),
	}
	r := mustNewReader(t, newFakeSession(pages), "gsm7252ps")

	got, err := r.GetUsers(context.Background())
	if err != nil {
		t.Fatalf("GetUsers() error = %v", err)
	}
	if len(got) != 2 || got[0].Name != "admin" || got[0].AccessMode != "Super User" {
		t.Errorf("GetUsers() = %+v, want [admin/Super User, guest/Read Only]", got)
	}
}

func TestReaderGetUsersM4300(t *testing.T) {
	pages := map[string]any{
		"/v1/userManagement.html": readFixture(t, "m4300_24x_user_management.html"),
	}
	r := mustNewReader(t, newFakeSession(pages), "m4300-24x")

	got, err := r.GetUsers(context.Background())
	if err != nil {
		t.Fatalf("GetUsers() error = %v", err)
	}
	if len(got) != 2 || got[0].Name != "admin" || got[0].AccessMode != "Super User" {
		t.Errorf("GetUsers() = %+v, want [admin/Super User, guest/Read Only]", got)
	}
}

// TestReaderGetUsersUnsupportedOnGSM7228PS mirrors Python's
// test_a_model_whose_switch_404s_the_page_refuses_by_name: gsm7228ps really
// does answer 404 for /userManagement.html (measured 2026-08-03), so its
// spec has no UsersPath and the reader must refuse honestly -- BEFORE ever
// touching the session (an empty page map proves no GetPage call happens).
func TestReaderGetUsersUnsupportedOnGSM7228PS(t *testing.T) {
	r := mustNewReader(t, newFakeSession(map[string]any{}), "gsm7228ps")
	_, err := r.GetUsers(context.Background())
	wantUnsupported(t, err, "GetUsers")
}

func TestReaderGetServicesGSM7252PS(t *testing.T) {
	pages := map[string]any{
		"/httpConfiguration.html":  readFixture(t, "gsm7252ps_http_configuration.html"),
		"/httpsConfiguration.html": readFixture(t, "gsm7252ps_https_configuration.html"),
		"/sshConfiguration.html":   readFixture(t, "gsm7252ps_ssh_configuration.html"),
		"/telnet.html":             readFixture(t, "gsm7252ps_telnet.html"),
	}
	r := mustNewReader(t, newFakeSession(pages), "gsm7252ps")

	got, err := r.GetServices(context.Background())
	if err != nil {
		t.Fatalf("GetServices() error = %v", err)
	}
	want := []struct {
		name    string
		enabled bool
		port    *int
	}{
		{"http", true, nil},
		{"https", true, model.Ptr(443)},
		{"ssh", true, nil},
		{"telnet", false, nil},
	}
	if len(got) != len(want) {
		t.Fatalf("GetServices() returned %d entries, want %d", len(got), len(want))
	}
	for i, w := range want {
		if got[i].Name != w.name || got[i].Enabled != w.enabled {
			t.Errorf("GetServices()[%d] = %+v, want name=%s enabled=%v", i, got[i], w.name, w.enabled)
		}
		if (got[i].Port == nil) != (w.port == nil) || (got[i].Port != nil && *got[i].Port != *w.port) {
			t.Errorf("GetServices()[%d].Port = %v, want %v", i, got[i].Port, w.port)
		}
	}
}

func TestReaderGetServicesM4300(t *testing.T) {
	pages := map[string]any{
		"/v1/httpConfiguration.html":  readFixture(t, "m4300_24x_http_configuration.html"),
		"/v1/httpsConfiguration.html": readFixture(t, "m4300_24x_https_configuration.html"),
		"/v1/sshConfiguration.html":   readFixture(t, "m4300_24x_ssh_configuration.html"),
		"/v1/telnet.html":             readFixture(t, "m4300_24x_telnet.html"),
	}
	r := mustNewReader(t, newFakeSession(pages), "m4300-24x")

	got, err := r.GetServices(context.Background())
	if err != nil {
		t.Fatalf("GetServices() error = %v", err)
	}
	want := []struct {
		name    string
		enabled bool
		port    *int
	}{
		{"http", true, model.Ptr(80)},
		{"https", true, model.Ptr(443)},
		{"ssh", true, model.Ptr(22)},
		{"telnet", true, nil},
	}
	if len(got) != len(want) {
		t.Fatalf("GetServices() returned %d entries, want %d", len(got), len(want))
	}
	for i, w := range want {
		if got[i].Name != w.name || got[i].Enabled != w.enabled {
			t.Errorf("GetServices()[%d] = %+v, want name=%s enabled=%v", i, got[i], w.name, w.enabled)
		}
		if (got[i].Port == nil) != (w.port == nil) || (got[i].Port != nil && *got[i].Port != *w.port) {
			t.Errorf("GetServices()[%d].Port = %v, want %v", i, got[i].Port, w.port)
		}
	}
}

// TestReaderGetServicesUnsupportedOnGSM7228PS mirrors Python's
// test_a_model_missing_any_page_refuses_the_whole_op: gsm7228ps's spec has
// NO service paths at all (all-or-nothing: its httpConfiguration.html
// carries no admin control and its sshConfiguration.html 404s), so the
// reader must refuse the WHOLE op honestly -- before ever touching the
// session.
func TestReaderGetServicesUnsupportedOnGSM7228PS(t *testing.T) {
	r := mustNewReader(t, newFakeSession(map[string]any{}), "gsm7228ps")
	_, err := r.GetServices(context.Background())
	wantUnsupported(t, err, "GetServices")
}

func TestReaderGetSSHHostKeyStatus(t *testing.T) {
	const path = "/sshConfiguration.html"
	for key, fixture := range map[string]string{"m4300-24x": "m4300_24x_ssh_configuration.html", "gsm7252ps": "gsm7252ps_ssh_configuration.html"} {
		page := readFixture(t, fixture)
		at := path
		if key != "gsm7252ps" {
			at = "/v1" + path
		}
		got, err := mustNewReader(t, newFakeSession(map[string]any{at: page}), key).GetSSHHostKeyStatus(context.Background())
		if err != nil || !got.SSHEnabled || len(got.Present) != 2 || got.Generating != nil {
			t.Errorf("%s: %+v, %v", key, got, err)
		}
	}
	_, err := mustNewReader(t, newFakeSession(nil), "gsm7228ps").GetSSHHostKeyStatus(context.Background())
	wantUnsupported(t, err, "GetSSHHostKeyStatus")

	page := readFixture(t, "gsm7252ps_ssh_configuration.html")
	for _, tc := range []struct{ old, new, says string }{
		{"1_7_1", "1_7_9", "no field"},
		{"Both", "Ed25519", `"Ed25519"`},
	} {
		if !strings.Contains(page, tc.old) {
			t.Fatalf("the page has no %q", tc.old)
		}
		got, err := webui.ParseSSHHostKeyStatus(strings.ReplaceAll(page, tc.old, tc.new))
		if !errors.Is(err, model.ErrHTTPUnexpectedPage) || !strings.Contains(err.Error(), tc.says) || got.Present != nil {
			t.Errorf("%s: %+v, %v", tc.new, got, err)
		}
	}
	if got, err := webui.ParseSSHHostKeyStatus(strings.ReplaceAll(page, "Both", "")); err != nil || got.Present != nil || !got.SSHEnabled {
		t.Errorf("without a word: %+v, %v, want keys that are not known", got, err)
	}
	if _, err := webui.ParseSSHHostKeyStatus("<html></html>"); err == nil {
		t.Error("an empty page is no error")
	}
}
