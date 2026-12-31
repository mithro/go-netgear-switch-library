package ipv6

import (
	"errors"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"github.com/mithro/go-netgear-switch-library/model"
)

func config(on *bool, gateways string, addresses ...string) model.IPv6Config {
	c := model.IPv6Config{Enabled: on, Gateways: strings.Fields(gateways)}
	for _, text := range addresses {
		p := netip.MustParsePrefix(text)
		c.Addresses = append(c.Addresses, model.IPv6Address{Address: p.Addr().String(), PrefixLen: p.Bits()})
	}
	return c
}

func from(local, remote string) Connection {
	return Connection{Local: netip.MustParseAddr(local), Remote: netip.MustParseAddr(remote)}
}

// Force is asked for only if the connection itself needs what goes.
func TestPlanAsksForForce(t *testing.T) {
	on := true
	here := config(&on, "fe80::1", "fe80::7/64", "2001:db8::7/64", "2001:db8:1::7/48")
	near, far := from("2001:db8::99", "2001:db8::7"), from("2001:db8:9::99", "2001:db8::7")
	local, v4 := from("fe80::99", "fe80::7"), from("192.0.2.9", "192.0.2.1")
	off := Change{Kind: TurnOff}
	add := Change{Kind: AddAddress, Address: "2001:db8::8", PrefixLen: 64}
	del := Change{Kind: DeleteAddress, Address: "2001:db8::7", PrefixLen: 64}
	other := Change{Kind: DeleteAddress, Address: "2001:db8:1::7", PrefixLen: 48}
	set, unset := Change{Kind: SetGateway, Address: "fe80::2"}, Change{Kind: DeleteGateway}
	for name, tc := range map[string]struct {
		conn Connection
		cut  []Change // the rest is free
	}{
		"near":               {near, []Change{off, del}},
		"from elsewhere":     {far, []Change{off, del, set, unset}},
		"link-local":         {local, []Change{off}},
		"IPv4":               {v4, nil},
		"own end not known":  {Connection{Remote: near.Remote}, []Change{off, del, set, unset}},
		"in the longer /48":  {from("2001:db8:1:5::1", "2001:db8:1::7"), []Change{off, other}},
		"mapped is no IPv6":  {Connection{Local: v4.Local, Remote: v4.Remote}, nil},
		"unknown":            {Connection{}, nil},
		"console":            {Connection{Console: true}, nil},
		"tunnel":             {from("127.0.0.1", "127.0.0.1"), nil},
		"tunnel over IPv6":   {from("::1", "::1"), nil},
		"address not listed": {from("2001:db8:9::1", "2001:db8:9::7"), []Change{off, set, unset}},
	} {
		unknown := map[string]bool{"unknown": true, "console": true, "tunnel": true, "tunnel over IPv6": true}[name]
		for _, c := range []Change{off, add, del, other, set, unset} {
			p, err := c.Plan(here, tc.conn, false)
			if want := slices.Contains(tc.cut, c); errors.Is(err, model.ErrLockOut) != want || (err != nil) != want {
				t.Errorf("%s, %s: %v, want force %v", name, c, err, want)
			}
			if err == nil && (p.Cuts || p.Done || strings.Contains(strings.Join(p.Warnings, " "), "not known") != (unknown && c != add)) {
				t.Errorf("%s, %s: %+v", name, c, p)
			}
			p, err = c.Plan(here, tc.conn, true)
			if err != nil || p.Cuts != slices.Contains(tc.cut, c) || p.Cuts && len(p.Warnings) == 0 {
				t.Errorf("%s, %s with force: %+v, %v", name, c, p, err)
			}
		}
	}
	for _, conn := range []Connection{far, {}} { // the first gateway replaces nothing
		if p, err := set.Plan(config(&on, "", "2001:db8::7/64"), conn, false); err != nil || len(p.Warnings) > 0 {
			t.Errorf("the first gateway: %+v, %v", p, err)
		}
	}
}

func TestPlanRefusesAndFindsNothingToDo(t *testing.T) {
	on, off := true, false
	here := config(&on, "fe80::1", "fe80::7/64", "2001:db8::7/64")
	dhcp := "dhcp"
	here.Addresses[0].Origin = &dhcp
	add := Change{Kind: AddAddress, Address: "2001:db8::7", PrefixLen: 64}
	for name, tc := range map[string]struct {
		c      Change
		before model.IPv6Config
		want   string // of the refusal; empty for done
		warn   string
	}{
		"on already":       {Change{Kind: TurnOn}, here, "", ""},
		"off already":      {Change{Kind: TurnOff}, config(&off, ""), "", ""},
		"state not shown":  {Change{Kind: TurnOn}, config(nil, ""), "does not show whether IPv6 is on", ""},
		"add while off":    {add, config(&off, ""), "IPv6 is off", ""},
		"delete while off": {Change{Kind: DeleteGateway}, config(&off, ""), "IPv6 is off", ""},
		"there":            {add, here, "", "configured, or learnt"},
		"there from DHCP":  {Change{Kind: AddAddress, Address: "fe80::7", PrefixLen: 64}, here, "", "dhcp"},
		"other length":     {Change{Kind: AddAddress, Address: "2001:db8::7", PrefixLen: 48}, here, "prefix length 64, not 48", ""},
		"delete, length":   {Change{Kind: DeleteAddress, Address: "2001:db8::7", PrefixLen: 48}, here, "prefix length 64, not 48", ""},
		"gone":             {Change{Kind: DeleteAddress, Address: "2001:db8::9", PrefixLen: 64}, here, "", ""},
		"not configured":   {Change{Kind: DeleteAddress, Address: "fe80::7", PrefixLen: 64}, here, "by itself (dhcp)", ""},
		"gateway there":    {Change{Kind: SetGateway, Address: "fe80::1"}, here, "", "configured, or learnt"},
		"no gateway":       {Change{Kind: DeleteGateway}, config(&on, ""), "", ""},
	} {
		p, err := tc.c.Plan(tc.before, Connection{}, true) // force does not help
		if tc.want != "" {
			if !errors.Is(err, model.ErrNothingChanged) || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("%s: %v, want %q", name, err, tc.want)
			}
			continue
		}
		if text := strings.Join(p.Warnings, " "); err != nil || !p.Done || p.Warnings == nil || !strings.Contains(text, tc.warn) || (text == "") != (tc.warn == "") {
			t.Errorf("%s: %+v, %v", name, p, err)
		}
	}
}

func TestVerify(t *testing.T) {
	on, off := true, false
	before := config(&on, "fe80::1", "2001:db8::7/64")
	add := Change{Kind: AddAddress, Address: "2001:db8::8", PrefixLen: 64}
	del := Change{Kind: DeleteAddress, Address: "2001:db8::7", PrefixLen: 64}
	set, unset := Change{Kind: SetGateway, Address: "fe80::2"}, Change{Kind: DeleteGateway}
	for name, tc := range map[string]struct {
		c       Change
		after   model.IPv6Config
		good    bool
		warning string
	}{
		"on":                    {Change{Kind: TurnOn}, config(&on, ""), true, ""},
		"not on":                {Change{Kind: TurnOn}, config(&off, ""), false, ""},
		"not shown":             {Change{Kind: TurnOff}, config(nil, ""), false, ""},
		"added":                 {add, config(&on, "", "2001:db8::7/64", "2001:db8::8/64"), true, ""},
		"not added":             {add, before, false, ""},
		"added otherwise":       {add, config(&on, "", "2001:db8::8/128"), false, ""},
		"removed":               {del, config(&on, ""), true, ""},
		"not removed":           {del, before, false, ""},
		"gateway":               {set, config(&on, "fe80::2"), true, ""},
		"gateway beside others": {set, config(&on, "fe80::1 fe80::2"), true, "several gateways"},
		"gateway not there":     {set, before, false, ""},
		"no gateway":            {unset, config(&on, ""), true, ""},
		"gateway still there":   {unset, before, false, ""},
		"another came":          {unset, config(&on, "fe80::9"), true, "still lists"},
	} {
		warnings, err := tc.c.Verify(before, tc.after)
		var wrong *model.WriteVerificationError
		if errors.As(err, &wrong) == tc.good || (err == nil) != tc.good || (len(warnings) > 0) != (tc.warning != "") || !strings.Contains(strings.Join(warnings, " "), tc.warning) {
			t.Errorf("%s: %q, %v", name, warnings, err)
		}
	}
}

func TestCheck(t *testing.T) {
	for _, c := range []Change{{Kind: AddAddress, Address: "2001:DB8:0::7", PrefixLen: 64}, {Kind: SetGateway, Address: "2001:DB8:0::7"}} {
		if got, err := c.Check(); err != nil || got.Address != "2001:db8::7" {
			t.Errorf("%+v: %+v, %v", c, got, err)
		}
	}
	for _, c := range []Change{
		{Kind: AddAddress, Address: "::1", PrefixLen: 128}, {Kind: AddAddress, Address: "2001:db8::7"}, {Kind: DeleteAddress, Address: "2001:db8::7", PrefixLen: 129},
		{Kind: SetGateway, Address: "::1"}, {Kind: SetGateway}, {Kind: SetGateway, Address: "ff02::2"}, {Kind: DeleteAddress},
	} {
		if _, err := c.Check(); !errors.Is(err, model.ErrConfig) {
			t.Errorf("%+v: %v", c, err)
		}
	}
}
