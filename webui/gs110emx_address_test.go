package webui_test

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"strings"
	"testing"

	"github.com/mithro/go-netgear-switch-library/model"
	"github.com/mithro/go-netgear-switch-library/webui"
)

func TestGS110EMXSetMgmtIP(t *testing.T) {
	lost := fmt.Errorf("no answer: %w", model.ErrHTTP)
	for name, tc := range map[string]struct {
		prepare func(*gs110emxSysinfoFakeSession)
		posts   int
		is      error
		says    string // "" if it works
		not     string
	}{
		"static":  {nil, 1, nil, "", ""},
		"DHCP":    {func(s *gs110emxSysinfoFakeSession) { s.dhcpMode = "1" }, 1, nil, "", ""},
		"mask":    {func(s *gs110emxSysinfoFakeSession) { s.ip, s.mask = "10.1.5.99", "255.255.0.0" }, 1, nil, "", ""},
		"has it":  {func(s *gs110emxSysinfoFakeSession) { s.ip = "10.1.5.99" }, 0, nil, "", ""},
		"by DHCP": {func(s *gs110emxSysinfoFakeSession) { s.ip, s.dhcpMode = "10.1.5.99", "1" }, 1, nil, "", ""},
		"it moves before it answers": {func(s *gs110emxSysinfoFakeSession) { s.postErr = lost }, 1, model.ErrHTTP,
			"it is not known whether it was applied, because it could not be read back: the switch may have moved from 10.1.5.25 to 10.1.5.99, so look for it there first: no answer", ""},
		"it moves after its answer": {func(s *gs110emxSysinfoFakeSession) { s.afterErr = lost }, 1, model.ErrHTTP, "may have moved from 10.1.5.25 to 10.1.5.99", ""},
		"the same address, no answer": {func(s *gs110emxSysinfoFakeSession) { s.ip, s.mask, s.afterErr = "10.1.5.99", "255.255.0.0", lost }, 1, model.ErrHTTP,
			"not known whether it was applied", "may have moved"},
		"another switch has the old address": {func(s *gs110emxSysinfoFakeSession) {
			s.after = func(s *gs110emxSysinfoFakeSession) { s.mac, s.ip = "bc:a5:11:00:00:01", "10.1.5.25" }
		}, 1, model.ErrHTTP, "another switch, bc:a5:11:00:00:01, answers", ""},
		"no connection": {func(s *gs110emxSysinfoFakeSession) { s.postErr = webui.NotSent(lost) }, 1, model.ErrHTTP, "no answer", "not known"},
		"the session is gone": {func(s *gs110emxSysinfoFakeSession) { s.postErr = webui.PostBounced("/x") }, 1, model.ErrHTTPAuth,
			"NOT applied", "may have moved"},
		"a redirect to a login page": {func(s *gs110emxSysinfoFakeSession) { s.postErr = fmt.Errorf("elsewhere: %w", model.ErrHTTPAuth) }, 1, model.ErrHTTPAuth,
			"may have moved from 10.1.5.25 to 10.1.5.99, so look for it there first: elsewhere", ""},
		"another device has the old address": {func(s *gs110emxSysinfoFakeSession) { s.afterPage = "<html>a router</html>" }, 1, model.ErrHTTPUnexpectedPage,
			"it is not known whether it was applied, because it could not be read back: the switch may have moved from 10.1.5.25 to 10.1.5.99", ""},
		"a name with an apostrophe": {func(s *gs110emxSysinfoFakeSession) { s.switchName = "tim's switch" }, 1, nil, "", ""},
		"a name with a quote":       {func(s *gs110emxSysinfoFakeSession) { s.switchName = `tim"s switch` }, 0, model.ErrHTTPUnexpectedPage, "nothing was sent: the switch name on the system page cannot be read", ""},
		"refused":                   {func(s *gs110emxSysinfoFakeSession) { s.honourWrites, s.errMsg = false, "Bad address" }, 1, model.ErrHTTP, "it said: \"Bad address\"", ""},
		"the login page": {func(s *gs110emxSysinfoFakeSession) { s.reply = readFixture(t, "gs110emx_login.html") }, 1, model.ErrHTTPAuth,
			"the switch may have moved from 10.1.5.25 to 10.1.5.99, so look for it there first: management IP -> 10.1.5.99/255.255.255.0 via 10.1.5.1: the change was sent, but the switch answered with its login page", ""},
		"nothing happens": {func(s *gs110emxSysinfoFakeSession) { s.honourWrites = false }, 1, new(model.WriteVerificationError),
			"did not read back", ""},
		"the name changes too": {func(s *gs110emxSysinfoFakeSession) {
			s.after = func(s *gs110emxSysinfoFakeSession) { s.switchName = "" }
		}, 1,
			new(model.WriteVerificationError), "the rest as before", ""},
		"DHCP stays on": {func(s *gs110emxSysinfoFakeSession) {
			s.after = func(s *gs110emxSysinfoFakeSession) { s.dhcpMode = "1" }
		}, 1,
			new(model.WriteVerificationError), "did not read back", ""},
	} {
		t.Run(name, func(t *testing.T) {
			sess := newGS110EMXSysinfoFakeSession()
			if tc.prepare != nil {
				tc.prepare(sess)
			}
			name := sess.switchName
			err := mustNewWriter(t, sess, "gs110emx").SetMgmtIP(context.Background(), "10.1.5.99", "255.255.255.0", "10.1.5.1", true)
			if len(sess.posts) != tc.posts {
				t.Errorf("%d requests, want %d", len(sess.posts), tc.posts)
			}
			want := map[string]string{
				"switch_name": name, "dhcp_mode": "2", "refresh": "0", "IP_ADDRESS": "10.1.5.99", "SUBNET_MASK": "255.255.255.0",
				"GATEWAY_ADDRESS": "10.1.5.1", "refreshFlag": "0", "errMsg": "", "ACTION": "Apply",
			}
			if len(sess.posts) > 0 && !maps.Equal(sess.posts[0].data, want) {
				t.Errorf("sent %v, want %v", sess.posts[0].data, want)
			}
			if tc.says == "" {
				if err != nil {
					t.Error(err)
				}
				return
			}
			var failed *model.WriteVerificationError
			if verify := errors.As(tc.is, &failed); verify != errors.As(err, &failed) || !verify && !errors.Is(err, tc.is) {
				t.Errorf("error %T: %v", err, err)
			}
			if !strings.Contains(fmt.Sprint(err), tc.says) || tc.not != "" && strings.Contains(fmt.Sprint(err), tc.not) {
				t.Errorf("error %v\nwants %q and not %q", err, tc.says, tc.not)
			}
		})
	}
}

// What cannot be an address is refused before the switch is contacted: package mgmtip.
func TestSetMgmtIPRefusesBeforeItAsks(t *testing.T) {
	for _, key := range []string{"gs110emx", "gsm7252ps"} {
		for _, tc := range []struct {
			address, netmask, gateway string
			force                     bool
			is                        error
		}{
			{"10.1.5", "1.2.3.4", "", false, model.ErrProtectedPort},
			{"10.1.5", "255.255.255.0", "10.1.5.1", true, model.ErrConfig},
			{"10.1.5.99", "1.2.3.4", "10.1.5.1", true, model.ErrConfig},
			{"10.1.5.99", "255.255.255.0", "10.1.5.99", true, model.ErrConfig},
		} {
			sess := newGS110EMXSysinfoFakeSession()
			sess.path = "" // so that any request fails with another error
			err := mustNewWriter(t, sess, key).SetMgmtIP(context.Background(), tc.address, tc.netmask, tc.gateway, tc.force)
			if !errors.Is(err, tc.is) || len(sess.posts) != 0 {
				t.Errorf("%s: %s %s %s: %v, want %v", key, tc.address, tc.netmask, tc.gateway, err, tc.is)
			}
		}
	}
}

// Whether the switch escapes a quote in its name is not known. One that it does not must
// not change the name that is read, or be sent back shortened.
func TestNamesWithQuotes(t *testing.T) {
	ctx := context.Background()
	for shown, want := range map[string]string{
		"tim's switch": "tim's switch", "tim&#39;s": "tim's", "'x'": "'x'", "a&quot;b": `a"b`, "a > b": "a > b", "": "",
		`tim"s switch`: "", `x" y`: "", `x"`: "", `x" size="9`: "",
	} {
		unreadable := strings.Contains(shown, `"`)
		sess := newGS110EMXSysinfoFakeSession()
		sess.switchName = shown
		info, err := webui.ParseSysInfo(sess.render())
		if info.SwitchName != want || err != nil || info.NameUnreadable != unreadable {
			t.Errorf("GS110EMX %s: %q, %v", shown, info.SwitchName, err)
		}
		if err := mustNewWriter(t, sess, "gs110emx").SetHostname(ctx, "new", false); err != nil || len(sess.posts) != 1 {
			t.Errorf("GS110EMX %s: SetHostname: %v after %d requests", shown, err, len(sess.posts))
		}
		page := strings.Replace(readFixture(t, "gs105pe_switch_info.html"), "poe-micro3", shown, 1)
		info, err = webui.ParseGS105PESysInfo(page)
		if info.SwitchName != want || err != nil || info.NameUnreadable != unreadable {
			t.Errorf("GS105PE %s: %q, %v", shown, info.SwitchName, err)
		}
		// Only what needs the name fails.
		sess.switchName = shown
		for key, page := range map[string]string{"gs110emx": sess.render(), "gs105pe": page} {
			r, err := webui.NewReader(newXUIFakeSession(map[string]string{webui.MgmtIPPath(webui.HTTPSpecs[key]): page}), mustGetModel(t, key))
			if err != nil {
				t.Fatal(err)
			}
			if name, err := r.GetHostname(ctx); name != want || errors.Is(err, model.ErrHTTPUnexpectedPage) != unreadable || !unreadable && err != nil {
				t.Errorf("%s %s: GetHostname: %q, %v", key, shown, name, err)
			}
			if ip, err := r.GetMgmtIP(ctx); err != nil || ip.Address == nil || *ip.Address == "" {
				t.Errorf("%s %s: GetMgmtIP: %+v, %v", key, shown, ip, err)
			}
		}
	}
	sess := newGS110EMXSysinfoFakeSession()
	page := strings.Replace(sess.render(), `value="sw-netgear-gs110emx1"`, `value='a"b'`, 1)
	if info, err := webui.ParseSysInfo(page); err != nil || info.SwitchName != `a"b` {
		t.Errorf("in single quotes: %q, %v", info.SwitchName, err)
	}
	for _, quoted := range []string{"tim's switch", `tim"s`} { // the fake shows it as it is
		err := mustNewWriter(t, newGS110EMXSysinfoFakeSession(), "gs110emx").SetHostname(ctx, quoted, false)
		if strings.Contains(quoted, `"`) != (err != nil) || err != nil && !strings.Contains(err.Error(), "not known whether it was applied") {
			t.Errorf("SetHostname(%s): %v", quoted, err)
		}
	}
}
