package ipv6

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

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
		"address not listed": {from("2001:db8:9::1", "2001:db8:9::7"), []Change{off}},
	} {
		unknown := map[string]bool{"unknown": true, "console": true, "tunnel": true, "tunnel over IPv6": true, "address not listed": true}[name]
		for _, c := range []Change{off, add, del, other, set, unset} {
			p, err := c.Plan(here, tc.conn, false)
			if want := slices.Contains(tc.cut, c); errors.Is(err, model.ErrLockOut) != want || (err != nil) != want {
				t.Errorf("%s, %s: %v, want force %v", name, c, err, want)
			}
			if err == nil && (p.Cuts || p.Done || strings.Contains(strings.Join(p.Warnings, " "), "not known") != unknown) {
				t.Errorf("%s, %s: %+v", name, c, p)
			}
			p, err = c.Plan(here, tc.conn, true)
			if err != nil || p.Cuts != slices.Contains(tc.cut, c) || p.Cuts && len(p.Warnings) != 1 {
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

// An address can cut a connection by what the switch then takes for its own network.
func TestPlanAsksForForceForAPrefix(t *testing.T) {
	on := true
	here := config(&on, "fe80::1", "fe80::7/64", "2001:db8::7/128", "2001:db8:1::7/64", "2001:db8:1::8/128")
	add := func(length int) Change {
		return Change{Kind: AddAddress, Address: "2001:db8:2::7", PrefixLen: length}
	}
	del := Change{Kind: DeleteAddress, Address: "2001:db8:1::7", PrefixLen: 64}
	far := from("2001:db8:5::99", "2001:db8::7")
	for name, tc := range map[string]struct {
		c    Change
		conn Connection
		cut  bool
	}{
		"a prefix too short":               {add(32), far, true},
		"the right one":                    {add(64), far, false},
		"our own address":                  {Change{Kind: AddAddress, Address: "2001:db8:5::99", PrefixLen: 128}, far, true},
		"already in its network":           {add(32), from("2001:db8:1::99", "2001:db8::7"), false},
		"the prefix of another address":    {del, from("2001:db8:1::99", "2001:db8::7"), true},
		"the same, to a /128 in it":        {del, from("2001:db8:1::99", "2001:db8:1::8"), true},
		"a prefix that is not in use":      {del, far, false},
		"over IPv4":                        {add(32), from("192.0.2.9", "192.0.2.1"), false},
		"link-local, which has its own":    {add(32), from("fe80::99", "fe80::7"), false},
		"link-local, the prefix of others": {del, from("fe80::99", "fe80::7"), false},
	} {
		if _, err := tc.c.Plan(here, tc.conn, false); errors.Is(err, model.ErrLockOut) != tc.cut || (err != nil) != tc.cut {
			t.Errorf("%s: %v, want force %v", name, err, tc.cut)
		}
		if p, err := tc.c.Plan(here, tc.conn, true); err != nil || p.Cuts != tc.cut {
			t.Errorf("%s with force: %+v, %v", name, p, err)
		}
	}
	here.Addresses = append(here.Addresses, config(&on, "", "2001:db8:1::6/48").Addresses...)
	if p, err := del.Plan(here, from("2001:db8:1::99", "2001:db8::7"), false); err != nil || p.Cuts {
		t.Errorf("another address has the network too: %+v, %v", p, err)
	}
}

type tcpConn struct {
	net.Conn
	local, remote string
}

func (c tcpConn) LocalAddr() net.Addr {
	return net.TCPAddrFromAddrPort(netip.MustParseAddrPort(c.local))
}
func (c tcpConn) RemoteAddr() net.Addr {
	return net.TCPAddrFromAddrPort(netip.MustParseAddrPort(c.remote))
}

// The system writes an IPv4 address of a socket for both as an IPv6 one, and a link-local one with its zone.
func TestEnds(t *testing.T) {
	for _, tc := range [][4]string{
		{"[fe80::99%eth0]:5000", "[fe80::7%eth0]:22", "fe80::99", "fe80::7"},
		{"[::ffff:192.0.2.9]:5000", "[::ffff:192.0.2.1]:22", "192.0.2.9", "192.0.2.1"},
		{"[2001:db8::9]:5000", "[2001:db8::7]:22", "2001:db8::9", "2001:db8::7"},
	} {
		if local, remote := Ends(tcpConn{local: tc[0], remote: tc[1]}); local.String() != tc[2] || remote.String() != tc[3] {
			t.Errorf("%s: %s, %s", tc[1], local, remote)
		}
	}
	if local, remote := Ends(nil); local.IsValid() || remote.IsValid() {
		t.Errorf("no connection: %s, %s", local, remote)
	}
	client, server := net.Pipe()
	defer client.Close() //nolint:errcheck // nothing to do about it
	defer server.Close() //nolint:errcheck // nothing to do about it
	if local, remote := Ends(client); local.IsValid() || remote.IsValid() {
		t.Errorf("no TCP: %s, %s", local, remote)
	}
}

func TestAwait(t *testing.T) {
	on := true
	before, there := config(&on, ""), config(&on, "", "2001:db8::7/64")
	add := Change{Kind: AddAddress, Address: "2001:db8::7", PrefixLen: 64}
	type look struct {
		cfg   model.IPv6Config
		doubt string
		err   error
	}
	gone := errors.New("gone")
	for name, tc := range map[string]struct {
		looks []look // the last one stays
		n     int
		doubt string
		err   error
		stop  int // the sleep that is cancelled
	}{
		"at once":           {[]look{{there, "", nil}}, 1, "", nil, 0},
		"after two seconds": {[]look{{before, "", nil}, {before, "", nil}, {there, "", nil}}, 3, "", nil, 0},
		"tentative first":   {[]look{{there, "TENT", nil}, {there, "", nil}}, 2, "", nil, 0},
		"stays tentative":   {[]look{{there, "TENT", nil}}, Looks, "TENT", nil, 0},
		"never":             {[]look{{before, "", nil}}, Looks, "", nil, 0},
		"cannot be read":    {[]look{{before, "", nil}, {before, "", gone}}, 2, "", gone, 0},
		"cancelled":         {[]look{{before, "", nil}}, 1, "", nil, 1},
		"cancelled later":   {[]look{{before, "", nil}}, 3, "", nil, 3},
	} {
		n := 0
		sleep := func(_ context.Context, d time.Duration) error {
			if d <= 0 {
				t.Errorf("%s: no pause", name)
			}
			if n == tc.stop {
				return context.Canceled
			}
			return nil
		}
		seen, err := add.Await(t.Context(), before, Looks, sleep, func(context.Context) (model.IPv6Config, string, error) {
			l := tc.looks[min(n, len(tc.looks)-1)]
			n++
			return l.cfg, l.doubt, l.err
		})
		if n != tc.n || seen.Looks != n || seen.Doubt != tc.doubt || !errors.Is(err, tc.err) || errors.Is(seen.Stopped, context.Canceled) != (tc.stop > 0) {
			t.Errorf("%s: %d looks, %+v, %v", name, n, seen, err)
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
		warnings, err := tc.c.Verify(before, Seen{After: tc.after, Looks: Looks})
		var wrong *model.WriteVerificationError
		if errors.As(err, &wrong) == tc.good || (err == nil) != tc.good || (len(warnings) > 0) != (tc.warning != "") || !strings.Contains(strings.Join(warnings, " "), tc.warning) {
			t.Errorf("%s: %q, %v", name, warnings, err)
		}
	}
}

// The error says what was done, and blames a router only if the change had its time.
func TestVerifySaysHowLongItLooked(t *testing.T) {
	on := true
	before := config(&on, "fe80::1", "2001:db8::7/64")
	add := Change{Kind: AddAddress, Address: "2001:db8::8", PrefixLen: 64}
	del, unset := Change{Kind: DeleteAddress, Address: "2001:db8::7", PrefixLen: 64}, Change{Kind: DeleteGateway}
	for _, tc := range []struct {
		c         Change
		looks     int
		stopped   error
		want, not string
	}{
		{add, 1, nil, "looked for once;", "times"},
		{add, 1, context.Canceled, "looked for once;", "times"},
		{add, 3, context.DeadlineExceeded, "looked for 3 times, a second apart;", "once"},
		{add, Looks, nil, "looked for 5 times, a second apart;", "once"},
		{del, 1, nil, "still lists 2001:db8::7/64 (", "router"},
		{del, 1, context.Canceled, "still lists 2001:db8::7/64 (", "router"},
		{del, Looks, nil, "router or DHCPv6", "stopped"},
		{unset, 2, context.Canceled, "still lists the gateway [fe80::1] (", "router"},
		{unset, Looks, nil, "from a router", "stopped"},
	} {
		_, err := tc.c.Verify(before, Seen{After: before, Looks: tc.looks, Stopped: tc.stopped})
		if !errors.As(err, new(*model.WriteVerificationError)) || tc.stopped != nil && !errors.Is(err, tc.stopped) {
			t.Errorf("%s: %v", tc.c, err)
			continue
		}
		if text := err.Error(); !strings.Contains(text, tc.want) || strings.Contains(text, tc.not) || strings.Contains(text, "stopped: ") != (tc.stopped != nil) {
			t.Errorf("%s: %q, want %q and not %q", tc.c, text, tc.want, tc.not)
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
