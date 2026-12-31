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
		"the session is gone": {func(s *gs110emxSysinfoFakeSession) { s.postErr = fmt.Errorf("not applied: %w", model.ErrHTTPAuth) }, 1, model.ErrHTTPAuth,
			"not applied", "may have moved"},
		"refused": {func(s *gs110emxSysinfoFakeSession) { s.honourWrites, s.errMsg = false, "Bad address" }, 1, model.ErrHTTP, "it said: \"Bad address\"", ""},
		"the login page": {func(s *gs110emxSysinfoFakeSession) { s.reply = readFixture(t, "gs110emx_login.html") }, 1, model.ErrHTTPAuth,
			"it is not known whether the change was applied", ""},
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
			err := mustNewWriter(t, sess, "gs110emx").SetMgmtIP(context.Background(), "10.1.5.99", "255.255.255.0", "10.1.5.1", true)
			if len(sess.posts) != tc.posts {
				t.Errorf("%d requests, want %d", len(sess.posts), tc.posts)
			}
			want := map[string]string{
				"switch_name": "sw-netgear-gs110emx1", "dhcp_mode": "2", "refresh": "0", "IP_ADDRESS": "10.1.5.99", "SUBNET_MASK": "255.255.255.0",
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

// What cannot be an address is refused before the switch is contacted.
func TestGS110EMXSetMgmtIPRefuses(t *testing.T) {
	for _, tc := range []struct {
		address, netmask, gateway string
		force                     bool
		is                        error
	}{
		{"10.1.5.99", "255.255.255.0", "10.1.5.1", false, model.ErrProtectedPort},
		{"10.1.5.99", "255.255.255.0", "", true, model.ErrConfig},
		{"10.1.5", "255.255.255.0", "10.1.5.1", true, model.ErrConfig},
		{"10.1.5.099", "255.255.255.0", "10.1.5.1", true, model.ErrConfig},
		{"fe80::1", "255.255.255.0", "10.1.5.1", true, model.ErrConfig},
		{"10.1.5.99", "24", "10.1.5.1", true, model.ErrConfig},
		{"10.1.5.99", "0.0.0.0", "10.1.5.1", true, model.ErrConfig},
		{"10.1.5.99", "255.0.255.0", "10.1.5.1", true, model.ErrConfig},
		{"10.1.5.99", "0.0.0.255", "10.1.5.1", true, model.ErrConfig},
		{"10.1.5.0", "255.255.255.0", "10.1.5.1", true, model.ErrConfig},
		{"10.1.5.255", "255.255.255.0", "10.1.5.1", true, model.ErrConfig},
		{"0.0.0.0", "255.255.255.0", "10.1.5.1", true, model.ErrConfig},
		{"0.1.2.3", "255.255.255.0", "10.1.5.1", true, model.ErrConfig},
		{"127.0.0.1", "255.0.0.0", "10.1.5.1", true, model.ErrConfig},
		{"224.0.0.5", "255.255.255.0", "10.1.5.1", true, model.ErrConfig},
		{"250.0.0.5", "255.255.255.0", "10.1.5.1", true, model.ErrConfig},
	} {
		sess := newGS110EMXSysinfoFakeSession()
		sess.path = "" // so that any request fails with another error
		err := mustNewWriter(t, sess, "gs110emx").SetMgmtIP(context.Background(), tc.address, tc.netmask, tc.gateway, tc.force)
		if !errors.Is(err, tc.is) || len(sess.posts) != 0 {
			t.Errorf("%s %s %s: %v, want %v", tc.address, tc.netmask, tc.gateway, err, tc.is)
		}
	}
	for _, ok := range [][3]string{{"10.1.5.0", "255.255.0.0", "10.1.5.1"}, {"10.1.5.0", "255.255.255.254", "10.1.5.1"}, {"10.1.5.9", "255.255.255.255", "0.0.0.0"}} {
		if err := mustNewWriter(t, newGS110EMXSysinfoFakeSession(), "gs110emx").SetMgmtIP(context.Background(), ok[0], ok[1], ok[2], true); err != nil {
			t.Errorf("%v: %v", ok, err)
		}
	}
}
