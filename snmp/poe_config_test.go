package snmp

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/mithro/go-netgear-switch-library/model"
)

func priorityTables(codes ...int64) map[string][]Row {
	rows := make([]Row, 0, len(codes))
	for i, code := range codes {
		rows = append(rows, Row{OID: fmt.Sprintf("%s.1.%d", PethPsePortPriority, i+1), Value: code})
	}
	return map[string][]Row{PethPsePortPriority: rows}
}

func TestSetPoEConfigPriority(t *testing.T) {
	for _, tc := range []struct {
		key, priority string
		code          int // 0: refused
	}{
		{"gsm7252ps", "critical", 1}, {"gsm7252ps", "High", 2}, {"gsm7252ps", "medium", 0}, {"gsm7252ps", "low", 4},
		{"gsm7228ps", "medium", 3}, {"m4300-16x", "medium", 3}, {"m4300-16x", "4", 0},
	} {
		client := newFakeWriteClient(priorityTables(4, 4, 4), true)
		w, err := NewWriter(client, mustModel(t, tc.key))
		if err != nil {
			t.Fatal(err)
		}
		err = w.SetPoEConfig(context.Background(), 2, model.PoEConfig{Priority: model.Ptr(model.PoEPriority(tc.priority))}, false)
		if tc.code == 0 {
			if !errors.Is(err, model.ErrUnsupportedCapability) || len(client.sets) != 0 {
				t.Errorf("%s, %s: %v after %d requests, want none", tc.key, tc.priority, err, len(client.sets))
			}
			continue
		}
		want, wantErr := NewSetVarbind(PethPsePortPriority+".1.2", int64(tc.code), "i")
		if wantErr != nil {
			t.Fatal(wantErr)
		}
		if tc.code == 4 { // which it has already
			if err != nil || len(client.sets) != 0 {
				t.Errorf("%s, %s: %v, sent %v, want nothing", tc.key, tc.priority, err, client.sets)
			}
			continue
		}
		if err != nil || len(client.sets) != 1 || client.sets[0] != want {
			t.Errorf("%s, %s: %v, sent %v, want %v", tc.key, tc.priority, err, client.sets, want)
		}
	}
}

func TestSetPoEConfigOverSNMPRefuses(t *testing.T) {
	high := model.PoEConfig{Priority: model.Ptr(model.PoEPriorityHigh)}
	for _, tc := range []struct {
		name, key string
		port      int
		config    model.PoEConfig
		kind      error
		want      string
	}{
		{"nothing", "gsm7252ps", 1, model.PoEConfig{}, model.ErrConfig, "names no setting"},
		{"limit, without the table", "gsm7252ps", 1, model.PoEConfig{PowerLimitMw: model.Ptr(5000)}, model.ErrUnsupportedCapability, "use the HTTP backend"},
		{"mode", "gsm7252ps", 1, model.PoEConfig{Priority: high.Priority, PowerMode: model.Ptr(model.PoEPowerModeDot3AT)}, model.ErrUnsupportedCapability, "use the HTTP backend"},
		{"GS728TPP", "gs728tpp", 1, high, model.ErrUnsupportedCapability, "use the HTTP backend"},
		{"no PoE", "m4300-24x", 1, high, model.ErrUnsupportedCapability, "no PoE"},
		{"port 0", "gsm7252ps", 0, high, model.ErrSNMP, "port 0"},
		{"protected", "gsm7252ps", 2, high, model.ErrProtectedPort, "force"},
		{"no PoE port", "gsm7252ps", 50, high, model.ErrSNMP, "no PoE port"},
	} {
		client := newFakeWriteClient(priorityTables(4, 4), true)
		w, err := NewWriter(client, mustModel(t, tc.key), WithProtectedPorts(2))
		if err != nil {
			t.Fatal(err)
		}
		err = w.SetPoEConfig(context.Background(), tc.port, tc.config, false)
		if !errors.Is(err, tc.kind) || !strings.Contains(err.Error(), tc.want) || len(client.sets) != 0 {
			t.Errorf("%s: %v after %d requests, want %q and none", tc.name, err, len(client.sets), tc.want)
		}
	}
	client := newFakeWriteClient(priorityTables(4, 4), false) // which takes a change and forgets it
	w, err := NewWriter(client, mustModel(t, "gsm7252ps"), WithProtectedPorts(2), noWaiting)
	if err != nil {
		t.Fatal(err)
	}
	var failed *model.WriteVerificationError
	if err := w.SetPoEConfig(context.Background(), 2, high, true); !errors.As(err, &failed) || len(client.sets) != 1 {
		t.Errorf("not applied: %v after %d requests", err, len(client.sets))
	}
}

// noWaiting makes the pauses between two reads take no time.
var noWaiting = WithClock(nil, func(ctx context.Context, _ time.Duration) error { return ctx.Err() })

// A request without an answer is not sent again. The port is read instead.
func TestSetPoEConfigWithoutAnAnswer(t *testing.T) {
	client := &unansweredSet{fakeWriteClient: newFakeWriteClient(priorityTables(4, 4), true)}
	client.silent, client.requests = silentAgent(t)
	w, err := NewWriter(client, mustModel(t, "gsm7252ps"), noWaiting)
	if err != nil {
		t.Fatal(err)
	}
	err = w.SetPoEConfig(context.Background(), 1, model.PoEConfig{Priority: model.Ptr(model.PoEPriorityHigh)}, false)
	if !errors.Is(err, model.ErrSNMP) || !strings.Contains(err.Error(), "port 1: a request failed, and the switch did not show the change within 5s. The port is as it was") {
		t.Errorf("err = %v", err)
	}
	if n := client.requests(); n != 1 {
		t.Errorf("the switch got %d requests, want 1", n)
	}
}

// unansweredSet reads from tables and writes to an agent that does not answer.
type unansweredSet struct {
	*fakeWriteClient
	silent   *GoSNMPClient
	requests func() int
}

func (c *unansweredSet) SetOnce(ctx context.Context, vb SetVarbind) error {
	return c.silent.SetOnce(ctx, vb)
}

func silentAgent(t *testing.T) (*GoSNMPClient, func() int) {
	t.Helper()
	conn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	return NewGoSNMPClient(conn.LocalAddr().String(), "public", WithTimeout(50*time.Millisecond)), func() int {
		n, buf := 0, make([]byte, 1500)
		for {
			_ = conn.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
			if _, _, err := conn.ReadFrom(buf); err != nil {
				return n
			}
			n++
		}
	}
}

// vendorPoETables is all of port 1: PoE on, 3500 mW delivered, and the codes given.
func vendorPoETables(v VendorOids, limitType, limit, detection, most, least int64) map[string][]Row {
	row := func(value int64) map[int]int64 { return map[int]int64{1: value} }
	tables := map[string][]Row{}
	for column, value := range map[string]int64{
		PethPsePortAdmin: 1, PethPsePortPriority: 4, v.PoEPowerMw: 3500, v.PoEHighPower: 1,
		v.PoELimitType: limitType, v.PoELimit: limit, v.PoEDetection: detection, v.PoELimitMax: most, v.PoELimitMin: least,
	} {
		tables[column] = nil
		if value != notShown {
			tables[column] = intRows(column+".1", row(value))
		}
	}
	return tables
}

// What the switch shows of a port decides whether a change is sent.
func TestSetPoEConfigLooksAtTheTable(t *testing.T) {
	v := vendorOidsFor("1.3.6.1.4.1.4526.10")
	limit := func(mw int) model.PoEConfig { return model.PoEConfig{PowerLimitMw: &mw} }
	user := model.PoEConfig{LimitType: model.Ptr(model.PoELimitTypeUser)}
	class := model.PoEConfig{LimitType: model.Ptr(model.PoELimitTypeClass)}
	legacy := model.PoEConfig{DetectionType: model.Ptr(model.PoEDetectionTypeLegacyOnly)}
	for name, tc := range map[string]struct {
		limitType, limit, detection, most, least int64
		change                                   model.PoEConfig
		is                                       error
		says                                     string // "" if it is sent
	}{
		"limit":                         {2, 15400, 2, 32000, 3000, limit(7000), nil, ""},
		"no least limit":                {2, 15400, 2, 32000, notShown, limit(7000), nil, ""},
		"below what is delivered":       {2, 15400, 2, 32000, 3000, limit(3400), model.ErrProtectedPort, "delivers 3500 mW now"},
		"the limit that it has":         {2, 3400, 2, 32000, 3000, limit(3400), nil, "nothing to send"},
		"below the least limit":         {2, 15400, 2, 32000, 5000, limit(4000), model.ErrConfig, "is below 5000 mW"},
		"above the highest limit":       {2, 15400, 2, 18000, 3000, limit(20000), model.ErrConfig, "outside 3000-18000 mW"},
		"below 3 W":                     {2, 15400, 2, 32000, 1, limit(2999), model.ErrConfig, "outside 3000-"},
		"no highest limit":              {2, 15400, 2, notShown, 3000, limit(7000), model.ErrUnsupportedCapability, "does not show the highest limit that the port takes. Its firmware may have an older PoE table"},
		"highest limit in W":            {2, 15400, 2, 32, 3, limit(7000), model.ErrUnsupportedCapability, "gives 32 as the highest limit that the port takes"},
		"highest limit in tenths of mW": {2, 15400, 2, 320000, 3000, limit(7000), model.ErrSNMP, "unit is in doubt"},
		"stored limit in W":             {2, 15, 2, 32000, 3000, limit(7000), model.ErrSNMP, "gives 15 as the stored limit"},
		"a stored 0":                    {1, 0, 2, 32000, 3000, model.PoEConfig{LimitType: user.LimitType, PowerLimitMw: model.Ptr(7000)}, nil, ""},
		"a stored 0 that would count":   {1, 0, 2, 32000, 3000, user, model.ErrConfig, "the limit that the switch has stored would now count"},
		"a stored limit, delivering":    {1, 3200, 2, 32000, 3000, user, model.ErrProtectedPort, "delivers 3500 mW now"},
		"the limit without the type":    {1, 15400, 2, 32000, 3000, limit(7000), model.ErrConfig, "counts only with the limit type"},
		"to class without a limit":      {2, 15400, 2, notShown, notShown, class, nil, ""},
		"unknown limit type":            {7, 15400, 2, 32000, 3000, class, model.ErrSNMP, "has the limit type 7"},
		"no limit type":                 {notShown, 15400, 2, 32000, 3000, class, model.ErrSNMP, "shows no limit type"},
		"unknown detection type":        {2, 15400, 6, 32000, 3000, legacy, model.ErrSNMP, "has the detection type 6"},
		"highest limit 0":               {1, 15400, 2, 0, 1, user, model.ErrUnsupportedCapability, "older PoE table"},
		"highest limit 1":               {2, 15400, 2, 1, 3, limit(7000), model.ErrUnsupportedCapability, "use the HTTP backend"},
		"an old table, no limit":        {2, 15400, 2, 1, 3, class, nil, ""},
		"unknown, but not changed":      {7, 15400, 2, 32000, 3000, legacy, model.ErrSNMP, "has the limit type 7"},
		"the other way round":           {2, 15400, 77, 32000, 3000, class, model.ErrSNMP, "has the detection type 77"},
		"no detection type":             {2, 15400, notShown, 32000, 3000, legacy, model.ErrSNMP, "shows no detection type"},
		"2-point detection now":         {2, 15400, 5, 32000, 3000, legacy, nil, ""},
	} {
		client := newFakeWriteClient(vendorPoETables(v, tc.limitType, tc.limit, tc.detection, tc.most, tc.least), true)
		w, err := NewWriter(client, mustModel(t, "gsm7252ps"), noWaiting)
		if err != nil {
			t.Fatal(err)
		}
		err = w.SetPoEConfig(context.Background(), 1, tc.change, false)
		if tc.is == nil {
			if sends := tc.says == ""; err != nil || sends != (len(client.sets) > 0) {
				t.Errorf("%s: %v, sent %v", name, err, client.sets)
			}
			continue
		}
		if !errors.Is(err, tc.is) || !strings.Contains(err.Error(), tc.says) || len(client.sets) != 0 {
			t.Errorf("%s: %v, sent %v; want %v with %q", name, err, client.sets, tc.is, tc.says)
		}
		if errors.Is(tc.is, model.ErrProtectedPort) {
			if err := w.SetPoEConfig(context.Background(), 1, tc.change, true); err != nil || len(client.sets) != 1 {
				t.Errorf("%s, with force: %v, sent %v", name, err, client.sets)
			}
		}
	}

	// An unknown code for high power stops every change but that of the priority.
	for change, sent := range map[model.PoEConfig]int{class: 0, legacy: 0, {Priority: model.Ptr(model.PoEPriorityHigh)}: 1} {
		tables := vendorPoETables(v, 2, 15400, 2, 32000, 3000)
		tables[v.PoEHighPower] = intRows(v.PoEHighPower+".1", map[int]int64{1: 9})
		client := newFakeWriteClient(tables, true)
		w, _ := NewWriter(client, mustModel(t, "gsm7252ps"), noWaiting)
		if err := w.SetPoEConfig(context.Background(), 1, change, false); len(client.sets) != sent || sent == 0 && !strings.Contains(fmt.Sprint(err), "the code for high power 9") {
			t.Errorf("high power 9: %v, sent %v", err, client.sets)
		}
	}
	if got := (poeCodes{1, 4, 7000, 2, 2, 9}).describe(); !strings.HasSuffix(got, "high power with the unknown code 9") {
		t.Errorf("describe: %s", got)
	}

	// What is wrong with the row of another port does not matter, and with its own does.
	for port, sent := range map[int]int{1: 1, 2: 0} {
		tables := vendorPoETables(v, 2, 15400, 2, 32000, 3000)
		for column := range tables {
			tables[column] = append(tables[column], NewStrRow(column+".1.2", "?"), NewStrRow(column+".x", "?"))
		}
		client := newFakeWriteClient(tables, true)
		w, _ := NewWriter(client, mustModel(t, "gsm7252ps"), noWaiting)
		if err := w.SetPoEConfig(context.Background(), port, legacy, false); (err == nil) != (sent == 1) || len(client.sets) != sent {
			t.Errorf("port 2 has text, change of port %d: %v, sent %v", port, err, client.sets)
		}
	}

	// Without the power it is not known whether the change takes some away, unless PoE is off.
	for admin, sent := range map[int64]int{1: 0, 2: 1} {
		tables := vendorPoETables(v, 2, 15400, 2, 32000, 3000)
		tables[v.PoEPowerMw], tables[PethPsePortAdmin] = nil, intRows(PethPsePortAdmin+".1", map[int]int64{1: admin})
		client := newFakeWriteClient(tables, true)
		w, _ := NewWriter(client, mustModel(t, "gsm7252ps"), noWaiting)
		if err := w.SetPoEConfig(context.Background(), 1, limit(7000), false); (err == nil) != (sent == 1) || len(client.sets) != sent {
			t.Errorf("no power, admin %d: %v, sent %v", admin, err, client.sets)
		}
	}
}

// Which values are refused without contacting the switch.
func TestCheckPoEConfig(t *testing.T) {
	class := model.Ptr(model.PoELimitTypeClass)
	for _, tc := range []struct {
		key    string
		config model.PoEConfig
		is     error
		named  bool
	}{
		{"gsm7252ps", model.PoEConfig{Priority: model.Ptr(model.PoEPriorityHigh)}, nil, false},
		{"gsm7228ps", model.PoEConfig{Priority: model.Ptr(model.PoEPriorityMedium), LimitType: model.Ptr(model.PoELimitTypeNone)}, nil, true},
		{"m4300-16x", model.PoEConfig{PowerLimitMw: model.Ptr(3000)}, nil, true},
		{"m4300-16x", model.PoEConfig{PowerLimitMw: model.Ptr(7000), LimitType: model.Ptr(model.PoELimitTypeUser)}, nil, true},
		{"m4300-16x", model.PoEConfig{PowerLimitMw: model.Ptr(7000), LimitType: class}, model.ErrConfig, true},
		{"m4300-16x", model.PoEConfig{PowerLimitMw: model.Ptr(7000), LimitType: model.Ptr(model.PoELimitTypeNone)}, model.ErrConfig, true},
		{"m4300-16x", model.PoEConfig{PowerLimitMw: model.Ptr(2999)}, model.ErrConfig, true},
		{"m4300-16x", model.PoEConfig{PowerLimitMw: model.Ptr(100_001)}, model.ErrConfig, true},
		{"m4300-16x", model.PoEConfig{DetectionType: model.Ptr(model.PoEDetectionTypeDot3AF4PointLegacy)}, nil, true},
		{"m4300-16x", model.PoEConfig{DetectionType: model.Ptr(model.PoEDetectionTypeDot3AF2Point)}, model.ErrUnsupportedCapability, true},
		{"m4300-16x", model.PoEConfig{DetectionType: model.Ptr(model.PoEDetectionTypeNone)}, model.ErrUnsupportedCapability, true},
		{"m4300-16x", model.PoEConfig{LimitType: model.Ptr(model.PoELimitType("dot3af"))}, model.ErrUnsupportedCapability, true},
		{"m4300-16x", model.PoEConfig{PowerMode: model.Ptr(model.PoEPowerModeDot3AT)}, model.ErrUnsupportedCapability, true},
	} {
		m := mustModel(t, tc.key)
		if err := CheckPoEConfig(m, tc.config); !errors.Is(err, tc.is) || PoEConfigNeedsName(m, tc.config) != tc.named {
			t.Errorf("%s, %+v: %v, needs a name: %v", tc.key, tc.config, err, PoEConfigNeedsName(m, tc.config))
		}
	}
}
