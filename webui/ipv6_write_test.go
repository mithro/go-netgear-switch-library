package webui_test

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/mithro/go-netgear-switch-library/model"
	"github.com/mithro/go-netgear-switch-library/virtual"
	"github.com/mithro/go-netgear-switch-library/webui"
)

type ipv6Session struct {
	webui.Session
	local, remote string
	posted        []string
	post          func() error // instead of the switch
	change        func(body string) string
	page          func(page string) string // of those after the change
	gone          bool                     // the pages cannot be read after the change
}

func (s *ipv6Session) ConnectedTo() (local, remote netip.Addr) {
	if s.remote == "" {
		return local, remote
	}
	return netip.MustParseAddr(s.local), netip.MustParseAddr(s.remote)
}

func (s *ipv6Session) GetPage(ctx context.Context, path string) (string, error) {
	if s.gone && len(s.posted) > 0 {
		return "", errors.New("gone")
	}
	page, err := s.Session.GetPage(ctx, path)
	if s.page != nil && len(s.posted) > 0 {
		page = s.page(page)
	}
	return page, err
}

func (s *ipv6Session) PostXML(ctx context.Context, path, body string) (string, error) {
	s.posted = append(s.posted, body)
	if s.post != nil {
		return "", s.post()
	}
	if s.change != nil {
		body = s.change(body)
	}
	return s.Session.PostXML(ctx, path, body)
}

func newIPv6Session(t *testing.T, gateways ...string) (*ipv6Session, *virtual.State, *webui.Writer) {
	t.Helper()
	st := newState(t, "gs728tpp")
	st.MgmtIPv6.Addresses = append(st.MgmtIPv6.Addresses, virtual.IPv6AddressSim{Address: "2001:db8::7", PrefixLen: 64, Configured: true},
		virtual.IPv6AddressSim{Address: "fe80::77", PrefixLen: 64, Configured: true})
	if len(gateways) > 0 {
		st.MgmtIPv6.Gateway, st.MgmtIPv6.Gateways = gateways[0], gateways[1:]
	}
	_, addr := startFace(t, "gs728tpp", st)
	s := &ipv6Session{Session: webui.NewHTTPClient(addr, "password", webui.HTTPSpecs["gs728tpp"]), local: "192.0.2.9", remote: "192.0.2.1"}
	m, err := model.GetModel("gs728tpp")
	if err != nil {
		t.Fatal(err)
	}
	w, err := webui.NewWriter(s, m, webui.WithClock(nil, func(ctx context.Context, _ time.Duration) error { return ctx.Err() }))
	if err != nil {
		t.Fatal(err)
	}
	return s, st, w
}

// The fields are those of the page's script, quoted in issue #28 of the Python library.
func TestIPv6ChangeRequests(t *testing.T) {
	body := func(lists string) string {
		return "<?xml version='1.0' encoding='utf-8'?><DeviceConfiguration>" + lists + "</DeviceConfiguration>"
	}
	add := func(address, length, kind string) string {
		return body(`<IPv6AddressList action="set"><IPv6addressEntry><interfaceName>VLAN5</interfaceName><interfaceType>3</interfaceType><interfaceID>5</interfaceID><type>` + kind +
			`</type><IPv6Address>` + address + `</IPv6Address><prefixLength>` + length + `</prefixLength><EUI64Enable>2</EUI64Enable></IPv6addressEntry></IPv6AddressList>`)
	}
	gateway := func(action, address, kind string) string {
		return `<IPv6GatewayList action="` + action + `"><GatewayEntry><interfaceName>VLAN5</interfaceName><addrType>` + kind + `</addrType><IPv6Address>` + address + `</IPv6Address></GatewayEntry></IPv6GatewayList>`
	}
	for name, tc := range map[string]struct {
		gateway string
		call    func(*webui.Writer) (model.IPv6ChangeResult, error)
		want    string
	}{
		"add": {"", func(w *webui.Writer) (model.IPv6ChangeResult, error) {
			return w.SetIPv6Address(t.Context(), "2001:DB8:0::8", 48, false)
		}, add("2001:db8::8", "48", "2")},
		"add link-local": {"", func(w *webui.Writer) (model.IPv6ChangeResult, error) {
			return w.SetIPv6Address(t.Context(), "fe80::8", 64, false)
		}, add("fe80::8", "64", "1")},
		"add again": {"", func(w *webui.Writer) (model.IPv6ChangeResult, error) {
			return w.SetIPv6Address(t.Context(), "2001:db8::7", 64, false)
		}, ""},
		"remove": {"", func(w *webui.Writer) (model.IPv6ChangeResult, error) {
			return w.DeleteIPv6Address(t.Context(), "2001:db8::7", 64, false)
		}, body(`<IPv6AddressList action="delete"><IPv6addressEntry><interfaceName>VLAN5</interfaceName><IPv6Address>2001:db8::7</IPv6Address><prefixLength>64</prefixLength><type>2</type></IPv6addressEntry></IPv6AddressList>`)},
		"remove link-local": {"", func(w *webui.Writer) (model.IPv6ChangeResult, error) {
			return w.DeleteIPv6Address(t.Context(), "fe80::77", 64, false)
		}, body(`<IPv6AddressList action="delete"><IPv6addressEntry><interfaceName>VLAN5</interfaceName><IPv6Address>fe80::77</IPv6Address><prefixLength>64</prefixLength><type>1</type></IPv6addressEntry></IPv6AddressList>`)},
		"first gateway": {"", func(w *webui.Writer) (model.IPv6ChangeResult, error) {
			return w.SetIPv6Gateway(t.Context(), "2001:db8::1", false)
		}, body(gateway("set", "2001:db8::1", "2"))},
		"next gateway": {"2001:db8::1", func(w *webui.Writer) (model.IPv6ChangeResult, error) {
			return w.SetIPv6Gateway(t.Context(), "FE80::1", false)
		}, body(gateway("delete", "2001:db8::1", "2") + gateway("set", "fe80::1", "3"))},
		"no gateway": {"fe80::1", func(w *webui.Writer) (model.IPv6ChangeResult, error) {
			return w.DeleteIPv6Gateway(t.Context(), false)
		}, body(gateway("delete", "fe80::1", "3"))},
	} {
		s, _, w := newIPv6Session(t, strings.Fields(tc.gateway)...)
		r, err := tc.call(w)
		var want []string
		if tc.want != "" {
			want = []string{tc.want}
		}
		if err != nil || !slices.Equal(s.posted, want) || r.Changed != (want != nil) {
			t.Errorf("%s: %+v, %v\nsent %q\nwant %q", name, r, err, s.posted, want)
		}
		if strings.Contains(strings.Join(r.Warnings, " "), "seems to save this at once") != r.Changed {
			t.Errorf("%s: warnings %q", name, r.Warnings)
		}
	}
}

func TestIPv6ChangeRefused(t *testing.T) {
	linkLocal := virtual.SeedGS728TPP().MgmtIPv6.Addresses[0]
	del := func(address string) func(*webui.Writer, bool) (model.IPv6ChangeResult, error) {
		return func(w *webui.Writer, force bool) (model.IPv6ChangeResult, error) {
			return w.DeleteIPv6Address(t.Context(), address, 64, force)
		}
	}
	unset := func(w *webui.Writer, force bool) (model.IPv6ChangeResult, error) {
		return w.DeleteIPv6Gateway(t.Context(), force)
	}
	set := func(w *webui.Writer, force bool) (model.IPv6ChangeResult, error) {
		return w.SetIPv6Gateway(t.Context(), "fe80::9", force)
	}
	for name, tc := range map[string]struct {
		gateways string
		call     func(*webui.Writer, bool) (model.IPv6ChangeResult, error)
		want     error
	}{
		"own address":         {"", del("2001:db8::7"), model.ErrLockOut},
		"its link-local":      {"", del(linkLocal.Address), model.ErrNothingChanged},
		"gateway":             {"fe80::1", unset, model.ErrLockOut},
		"other gateway":       {"fe80::1", set, model.ErrLockOut},
		"one of several":      {"fe80::1 fe80::2", unset, model.ErrNothingChanged},
		"in place of several": {"fe80::1 fe80::2", set, model.ErrNothingChanged},
		"turning off": {"", func(w *webui.Writer, force bool) (model.IPv6ChangeResult, error) {
			return w.SetIPv6Enabled(t.Context(), false, force)
		}, model.ErrUnsupportedCapability},
	} {
		for _, force := range []bool{false, true} {
			s, _, w := newIPv6Session(t, strings.Fields(tc.gateways)...)
			needed := errors.Is(tc.want, model.ErrLockOut)
			if needed {
				s.local, s.remote = "2001:db8:5::1", "2001:db8::7"
			}
			r, err := tc.call(w, force)
			if force && needed {
				if err != nil || !r.Changed || len(s.posted) != 1 {
					t.Errorf("%s with force: %+v, %v", name, r, err)
				}
			} else if !errors.Is(err, tc.want) || len(s.posted) != 0 {
				t.Errorf("%s: %v, sent %q", name, err, s.posted)
			}
		}
	}
}

func TestIPv6ChangeThatCannotBeConfirmed(t *testing.T) {
	for name, tc := range map[string]struct {
		post      func() error
		gone      bool
		is, isNot error
	}{
		"not sent":     {func() error { return webui.NotSent(errors.New("gone")) }, false, model.ErrNothingChanged, model.ErrNotReadBack},
		"answer lost":  {func() error { return fmt.Errorf("gone") }, false, nil, model.ErrNothingChanged},
		"not readable": {nil, true, model.ErrNotReadBack, model.ErrNothingChanged},
	} {
		s, _, w := newIPv6Session(t)
		s.post, s.gone = tc.post, tc.gone
		r, err := w.SetIPv6Address(t.Context(), "2001:db8::8", 64, false)
		if err == nil || r.Changed || len(s.posted) != 1 || tc.is != nil && !errors.Is(err, tc.is) || errors.Is(err, tc.isNot) {
			t.Errorf("%s: %+v, %v, sent %d", name, r, err, len(s.posted))
		}
	}
}

// The client knows where its last connection went, unless the caller gave it a transport.
func TestConnectedTo(t *testing.T) {
	_, addr := startFace(t, "gs728tpp", newState(t, "gs728tpp"))
	for _, given := range []bool{false, true} {
		var opts []webui.ClientOption
		if given {
			opts = append(opts, webui.WithTransport(http.DefaultTransport))
		}
		c := webui.NewHTTPClient(addr, "password", webui.HTTPSpecs["gs728tpp"], opts...)
		if _, remote := webui.ConnectedTo(c); remote.IsValid() {
			t.Errorf("before the first connection: %s", remote)
		}
		if err := c.Login(t.Context()); err != nil {
			t.Fatal(err)
		}
		local, remote := webui.ConnectedTo(c)
		if remote.IsValid() == given || local.IsValid() == given || !given && remote.String() != "127.0.0.1" {
			t.Errorf("own transport %v: %s, %s", given, local, remote)
		}
	}
}

// The old gateway goes first, so if the switch refuses the rest, the error says what is left.
func TestIPv6GatewayRefusedInPart(t *testing.T) {
	for name, tc := range map[string]struct {
		change func(string) string
		gone   bool
		force  bool
		want   string
	}{
		"the new one": {func(body string) string {
			return strings.Replace(body, "<addrType>3</addrType><IPv6Address>fe80::9", "<addrType>9</addrType><IPv6Address>fe80::9", 1)
		}, false, false, "NO IPv6 gateway"},
		"both":        {func(body string) string { return strings.Replace(body, "<addrType>3", "<addrType>9", 1) }, false, false, "now lists the IPv6 gateway fe80::1"},
		"not read":    {func(body string) string { return strings.ReplaceAll(body, "<addrType>3", "<addrType>9") }, true, false, "fe80::1 first, so that may be gone, and the gateways could not be read"},
		"own gateway": {func(body string) string { return strings.ReplaceAll(body, "<addrType>3", "<addrType>9") }, false, true, "may be gone; look"},
	} {
		s, _, w := newIPv6Session(t, "fe80::1")
		s.change, s.gone = tc.change, tc.gone
		if tc.force {
			s.local, s.remote = "2001:db8:5::1", "2001:db8::7"
		}
		_, err := w.SetIPv6Gateway(t.Context(), "fe80::9", tc.force)
		if err == nil || !strings.Contains(err.Error(), "statusCode=") || !strings.Contains(err.Error(), tc.want) || errors.Is(err, model.ErrNothingChanged) || len(s.posted) != 1 {
			t.Errorf("%s: %v, sent %d", name, err, len(s.posted))
		}
	}
}

// An address that the switch does not use yet, or at all, is no plain success.
func TestIPv6AddressThatIsNotUsed(t *testing.T) {
	for state, want := range map[string]string{"1": "", "6": "tentative", "7": "duplicate", "4": "status 4"} {
		s, _, w := newIPv6Session(t)
		s.page = func(page string) string {
			i := strings.Index(page, "<IPv6Address>2001:db8::8")
			if i < 0 {
				return page
			}
			return page[:i] + strings.Replace(page[i:], "<status>1</status>", "<status>"+state+"</status>", 1)
		}
		r, err := w.SetIPv6Address(t.Context(), "2001:db8::8", 64, false)
		text := strings.Join(r.Warnings, " ")
		if err != nil || !r.Changed || !strings.Contains(text, want) || strings.Contains(text, "the switch lists") != (want != "") {
			t.Errorf("status %s: %q, %v", state, r.Warnings, err)
		}
	}
}

func TestIPv6ChangeNeedsAVLAN(t *testing.T) {
	s, st, w := newIPv6Session(t)
	st.LockState()
	st.MgmtIPv6.Interface = "g1"
	st.UnlockState()
	if _, err := w.SetIPv6Address(t.Context(), "2001:db8::8", 64, true); !errors.Is(err, model.ErrNothingChanged) || !strings.Contains(err.Error(), `"g1"`) || len(s.posted) != 0 {
		t.Errorf("%v, sent %q", err, s.posted)
	}
}
