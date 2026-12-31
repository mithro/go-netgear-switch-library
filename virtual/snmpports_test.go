package virtual

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/mithro/go-netgear-switch-library/model"
	"github.com/mithro/go-netgear-switch-library/snmp"
)

// portClient counts the SETs and can lose answers. before runs before each SET, by its
// number from 1, and says whether it goes out and whether its answer comes back.
type portClient struct {
	*snmp.GoSNMPClient
	sets           []string
	vbs            []snmp.SetVarbind
	before         func(n int) (send, answer bool)
	pauses         int
	failAfterPause bool          // no read is answered after the first pause
	loseFrom       int           // the SET from which on loseRead counts
	wait           time.Duration // how long a pause really takes
	hidePort3      int           // the number of reads without rows of port 3 once a SET went out, or -1 for all
	loseRead       int           // the number of reads to lose once a SET went out, or -1 for all
}

func (c *portClient) SetOnce(ctx context.Context, vb snmp.SetVarbind) error {
	c.sets, c.vbs = append(c.sets, fmt.Sprintf("%s=%v", vb.OID[strings.LastIndex(vb.OID, ".13.1.")+6:], vb.Value)), append(c.vbs, vb)
	send, answer := true, true
	if c.before != nil {
		send, answer = c.before(len(c.sets))
	}
	var err error
	if send {
		err = c.GoSNMPClient.SetOnce(ctx, vb)
	}
	if !answer {
		return fmt.Errorf("no answer: %w", model.ErrSNMP)
	}
	return err
}

func (c *portClient) Walk(ctx context.Context, oid string) ([]snmp.Row, error) {
	if len(c.sets) > max(0, c.loseFrom-1) && c.loseRead != 0 {
		c.loseRead--
		return nil, fmt.Errorf("no answer: %w", model.ErrSNMP)
	}
	rows, err := c.GoSNMPClient.Walk(ctx, oid)
	if len(c.sets) > 0 && c.hidePort3 != 0 {
		c.hidePort3--
		rows = slices.DeleteFunc(rows, func(row snmp.Row) bool { return strings.HasSuffix(row.OID, ".3") })
	}
	return rows, err
}

// WalkBulk is what the PoE operations use.
func (c *portClient) WalkBulk(ctx context.Context, oid string, _ uint32) ([]snmp.Row, error) {
	return c.Walk(ctx, oid)
}

// pause is the time between two reads. After ten the time for the change is over.
func (c *portClient) pause(ctx context.Context) error {
	time.Sleep(c.wait)
	if c.failAfterPause {
		c.loseRead = -1
	}
	if c.pauses++; c.pauses > 10 {
		return context.DeadlineExceeded
	}
	return ctx.Err()
}

type portFake struct {
	*VirtualSwitch
	client *portClient
	writer *snmp.Writer
}

func newPortFake(t *testing.T, key string, prepare func(*State), opts ...snmp.WriterOption) *portFake {
	t.Helper()
	sw, err := NewVirtualSwitch(key, WithCommunity("test-rw"))
	if err != nil {
		t.Fatal(err)
	}
	if prepare != nil {
		prepare(sw.State)
	}
	if err := sw.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = sw.Stop() })
	client := &portClient{GoSNMPClient: snmp.NewGoSNMPClient(fmt.Sprintf("%s:%d", sw.Host, sw.SnmpPort), "test-rw",
		snmp.WithTimeout(400*time.Millisecond), snmp.WithRetries(0))}
	opts = append(opts, snmp.WithClock(nil, func(ctx context.Context, _ time.Duration) error { return client.pause(ctx) }))
	writer, err := snmp.NewWriter(client, sw.modelInfo, opts...)
	if err != nil {
		t.Fatal(err)
	}
	return &portFake{VirtualSwitch: sw, client: client, writer: writer}
}

func (f *portFake) port(port int) PortSim {
	f.State.LockState()
	defer f.State.UnlockState()
	return *f.State.Ports[port]
}

// read is what the library says of the port over SNMP.
func (f *portFake) read(t *testing.T, port int) (speed, flow string) {
	t.Helper()
	reader, err := snmp.NewReader(f.client.GoSNMPClient, f.modelInfo)
	if err != nil {
		t.Fatal(err)
	}
	ports, err := reader.GetPorts(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range ports {
		if p.Port == port {
			speed, flow = "nil", "nil"
			if p.SpeedConfig != nil {
				speed = p.SpeedConfig.String()
			}
			if p.FlowControl != nil {
				flow = fmt.Sprint(*p.FlowControl)
			}
		}
	}
	return speed, flow
}

const (
	setHalf100 = "11.3=1.3.6.1.2.1.26.4.15"
	setFull100 = "11.3=1.3.6.1.2.1.26.4.16"
	negOn      = "13.3=1"
	negOff     = "13.3=2"
)

func TestSNMPPortSettingsOnEveryModel(t *testing.T) {
	for _, key := range accessModels {
		t.Run(key, func(t *testing.T) {
			f := newPortFake(t, key, func(st *State) {
				st.Ports[3].PhysicalMode, st.Ports[3].FlowControl = "", false
				st.LAGs = map[int][]int{700: {7}}
			})
			ctx := t.Context()
			flowOff := "14.3=3"
			if key == "gsm7228ps" {
				flowOff = "14.3=2"
			}
			ten := []string{"11.3=1.3.6.1.2.1.26.4.11"}
			speed := func(s model.PortSpeed) func() error {
				return func() error { return f.writer.SetPortSpeed(ctx, 3, s, false) }
			}
			flow := func(on bool) func() error {
				return func() error { return f.writer.SetFlowControl(ctx, 3, on, false) }
			}
			steps := []struct {
				do                      func() error
				sets                    []string
				mode, readSpeed, readFl string
			}{
				{speed(model.ForcedPortSpeed(100, true)), []string{setFull100, negOff}, "100 Full", "100M full-duplex", "false"},
				{speed(model.ForcedPortSpeed(100, true)), nil, "100 Full", "100M full-duplex", "false"},
				{speed(model.ForcedPortSpeed(100, false)), []string{setHalf100}, "100 Half", "100M half-duplex", "false"},
				{speed(model.AutoPortSpeed()), []string{negOn}, "Auto", model.AutoPortSpeed().String(), "false"},
				{speed(model.AutoPortSpeed()), []string{negOn}, "Auto", model.AutoPortSpeed().String(), "false"},
				// The type was kept.
				{speed(model.ForcedPortSpeed(100, false)), []string{negOff}, "100 Half", "100M half-duplex", "false"},
				{flow(true), []string{"14.3=1"}, "100 Half", "100M half-duplex", "true"},
				{flow(true), nil, "100 Half", "100M half-duplex", "true"},
				{flow(false), []string{flowOff}, "100 Half", "100M half-duplex", "false"},
				{flow(false), nil, "100 Half", "100M half-duplex", "false"},
				{speed(model.ForcedPortSpeed(10, true)), ten, "10 Full", "10M full-duplex", "false"},
			}
			if strings.HasPrefix(key, "m4300-") {
				if err := speed(model.ForcedPortSpeed(10, true))(); !errors.Is(err, model.ErrUnsupportedCapability) || len(f.client.sets) != 0 {
					t.Errorf("10 on an M4300: %v, sent %v", err, f.client.sets)
				}
				steps = steps[:len(steps)-1]
			}
			for i, s := range steps {
				f.client.sets = nil
				if err := s.do(); err != nil {
					t.Fatalf("step %d: %v", i, err)
				}
				if !slices.Equal(f.client.sets, s.sets) {
					t.Errorf("step %d: sent %q, want %q", i, f.client.sets, s.sets)
				}
				sim := f.port(3)
				speed, flow := f.read(t, 3)
				if sim.physicalMode() != s.mode || speed != s.readSpeed || flow != s.readFl {
					t.Errorf("step %d: the port has %q, and reads as %q and %q; want %q, %q and %q", i, sim.physicalMode(), speed, flow, s.mode, s.readSpeed, s.readFl)
				}
			}
		})
	}
}

func TestSNMPPortSettingsRefused(t *testing.T) {
	forced := func(mbps int, port int, force bool) func(*snmp.Writer) error {
		return func(w *snmp.Writer) error {
			return w.SetPortSpeed(context.Background(), port, model.ForcedPortSpeed(mbps, true), force)
		}
	}
	flow := func(port int, force bool) func(*snmp.Writer) error {
		return func(w *snmp.Writer) error { return w.SetFlowControl(context.Background(), port, true, force) }
	}
	protect := []snmp.WriterOption{snmp.WithProtectedPorts(3)}
	inLAG := func(st *State) { st.LAGs = map[int][]int{418: {3, 4, 15}} }
	noMembers := func(st *State) { st.HideLAGMembers = true }
	noTable := func(st *State) { st.NoPortTable = true }
	for name, tc := range map[string]struct {
		key     string
		prepare func(*State)
		opts    []snmp.WriterOption
		do      func(*snmp.Writer) error
		is      error
		says    string
	}{
		"1000":                     {"gsm7252ps", nil, nil, forced(1000, 3, true), model.ErrUnsupportedCapability, "needs auto-negotiation"},
		"2500":                     {"m4300-16x", nil, nil, forced(2500, 3, true), model.ErrUnsupportedCapability, "no type for it on a copper port"},
		"5000":                     {"m4300-16x", nil, nil, forced(5000, 3, true), model.ErrUnsupportedCapability, "no type for it on a copper port"},
		"10000":                    {"gsm7252ps", nil, nil, forced(10000, 3, true), model.ErrUnsupportedCapability, "no type for it on a copper port"},
		"20G":                      {"m4300-24x", nil, nil, forced(20000, 3, true), model.ErrUnsupportedCapability, "no type for it on a copper port"},
		"25G":                      {"m4300-24x", nil, nil, forced(25000, 3, true), model.ErrUnsupportedCapability, "no type for it on a copper port"},
		"40G":                      {"m4300-24x", nil, nil, forced(40000, 3, true), model.ErrUnsupportedCapability, "no type for it on a copper port"},
		"100G":                     {"m4300-24x", nil, nil, forced(100000, 3, true), model.ErrUnsupportedCapability, "no type for it on a copper port"},
		"no members":               {"gsm7252ps", noMembers, nil, forced(100, 3, false), model.ErrProtectedPort, "shows LAGs but no member of any"},
		"no members, flow":         {"gsm7252ps", noMembers, nil, flow(3, false), model.ErrProtectedPort, "shows LAGs but no member of any"},
		"another interface":        {"gsm7252ps", func(st *State) { st.BridgePorts = map[int]int{3: 4, 4: 3} }, nil, forced(100, 3, true), model.ErrSNMP, "the interface 4 for it"},
		"another, flow":            {"gsm7252ps", func(st *State) { st.BridgePorts = map[int]int{3: 4, 4: 3} }, nil, flow(3, true), model.ErrSNMP, "the interface 4 for it"},
		"S3300 without 1000BASE-T": {"gsm7228ps", func(st *State) { st.Ports[3].PhysicalMode, st.Ports[3].KeptType = "Auto", NoPortType }, nil, forced(100, 3, true), model.ErrUnsupportedCapability, "a type that is not known (0.0) kept"},
		"M4300-16X with 10GBASE-X": {"m4300-16x", func(st *State) { st.Ports[3].PhysicalMode, st.Ports[3].KeptType = "Auto", mau10GBaseX }, nil, forced(100, 3, true), model.ErrUnsupportedCapability, "10GBASE-X kept"},
		"40":                       {"gsm7252ps", nil, nil, forced(40, 3, true), model.ErrUnsupportedCapability, "has no type for it"},
		"no duplex":                {"gsm7252ps", nil, nil, func(w *snmp.Writer) error { return w.SetPortSpeed(context.Background(), 3, model.PortSpeed{}, true) }, model.ErrUnsupportedCapability, "a rate and a duplex"},
		"fibre, fixed":             {"gsm7252ps", nil, nil, forced(100, 49, true), model.ErrUnsupportedCapability, "port 49 has auto-negotiation off, fixed at 10GBASE-X"},
		"fibre, auto":              {"gsm7252ps", func(st *State) { st.Ports[49].PhysicalMode, st.Ports[49].KeptType = "Auto", mau10GBaseX }, nil, forced(100, 49, true), model.ErrUnsupportedCapability, "10GBASE-X kept"},
		"protected":                {"gsm7252ps", nil, protect, forced(100, 3, false), model.ErrProtectedPort, "is protected"},
		"protected, flow":          {"gsm7252ps", nil, protect, flow(3, false), model.ErrProtectedPort, "is protected"},
		"LAG":                      {"gsm7252ps", inLAG, nil, forced(100, 3, false), model.ErrProtectedPort, "port 3 is a member of a LAG"},
		"LAG, flow":                {"gsm7252ps", inLAG, nil, flow(4, false), model.ErrProtectedPort, "port 4 is a member of a LAG"},
		"LAGs not shown": {"m4300-16x", func(st *State) {
			for port, sim := range st.Ports {
				if sim.IfType == 161 {
					delete(st.Ports, port)
				}
			}
		}, nil, flow(3, false), model.ErrProtectedPort, "does not show its LAGs"},
		"no table":       {"gsm7228ps", noTable, nil, forced(100, 3, false), model.ErrUnsupportedCapability, "its firmware does not have it"},
		"no table, flow": {"gsm7228ps", noTable, nil, flow(3, false), model.ErrUnsupportedCapability, "its firmware does not have it"},
		"no such port":   {"m4300-24x", nil, nil, forced(100, 27, true), model.ErrSNMP, "has no port 27"},
		"port 0":         {"m4300-24x", nil, nil, flow(0, true), model.ErrSNMP, "outside"},
		"not this model": {"gs728tpp", nil, nil, forced(100, 3, true), model.ErrUnsupportedCapability, "no Netgear vendor OID subtree"},
		"not this, flow": {"gs728tpp", nil, nil, flow(3, true), model.ErrUnsupportedCapability, "no Netgear vendor OID subtree"},
	} {
		t.Run(name, func(t *testing.T) {
			f := newPortFake(t, tc.key, tc.prepare, tc.opts...)
			err := tc.do(f.writer)
			if !errors.Is(err, tc.is) || !strings.Contains(fmt.Sprint(err), tc.says) || len(f.client.sets) != 0 {
				t.Errorf("error %v, sent %v; want %v with %q and nothing sent", err, f.client.sets, tc.is, tc.says)
			}
		})
	}
	// With force, a member of a LAG and a protected port are changed.
	f := newPortFake(t, "gsm7252ps", inLAG, protect...)
	if err := forced(100, 3, true)(f.writer); err != nil || f.port(3).PhysicalMode != "100 Full" {
		t.Errorf("with force: %v, %q", err, f.port(3).PhysicalMode)
	}
	// Without members to see, too, and only auto is left where no copper type shows.
	f = newPortFake(t, "gsm7252ps", noMembers)
	if err := forced(100, 3, true)(f.writer); err != nil {
		t.Errorf("no members, with force: %v", err)
	}
	for key, kept := range map[string]int{"gsm7228ps": NoPortType, "m4300-16x": mau10GBaseX} {
		f := newPortFake(t, key, func(st *State) { st.Ports[3].PhysicalMode, st.Ports[3].KeptType = "Auto", kept })
		if err := f.writer.SetPortSpeed(t.Context(), 3, model.AutoPortSpeed(), true); err != nil || len(f.client.sets) != 1 {
			t.Errorf("auto on %s: %v, sent %v", key, err, f.client.sets)
		}
	}
	f = newPortFake(t, "gsm7252ps", inLAG, protect...)
	// Port 5 is no member, though 15 is.
	if err := forced(100, 5, false)(f.writer); err != nil {
		t.Errorf("a port beside the LAG: %v", err)
	}
}

// A switch without the table reads as before.
func TestSNMPPortsWithoutTheTable(t *testing.T) {
	for _, key := range accessModels {
		f := newPortFake(t, key, func(st *State) { st.NoPortTable = true })
		if speed, flow := f.read(t, 3); speed != "nil" || flow != "nil" {
			t.Errorf("%s: %q and %q, want nil", key, speed, flow)
		}
	}
}

// Whatever fails, no request is sent twice, and the error says what the port has.
func TestSNMPPortSpeedHalfDone(t *testing.T) {
	full100 := func(ctx context.Context, w *snmp.Writer) error {
		return w.SetPortSpeed(ctx, 3, model.ForcedPortSpeed(100, true), false)
	}
	lost := func(at int, send bool) func(int) (bool, bool) {
		return func(n int) (bool, bool) { return n != at || send, n != at }
	}
	silent := func(at int) func(int) (bool, bool) { // accepted, but nothing happens
		return func(n int) (bool, bool) { return n != at, true }
	}
	const asBefore = "auto-negotiation on, and 1000BASE-T full duplex kept for when it is turned off"
	const stored = "The port now has auto-negotiation on, and 100BASE-TX full duplex kept for when it is turned off"
	for name, tc := range map[string]struct {
		before   func(int) (bool, bool)
		loseRead int
		sets     int
		mode     string // "" is Auto
		says     []string
		verify   bool
	}{
		"the answer to the first is lost":    {lost(1, true), 0, 2, "100 Full", nil, false},
		"the answer to the second is lost":   {lost(2, true), 0, 2, "100 Full", nil, false},
		"the first is lost":                  {lost(1, false), 0, 1, "", []string{"did not show the change within 5s", "The port is as it was: " + asBefore, "no answer"}, false},
		"the second is lost":                 {lost(2, false), 0, 2, "", []string{"did not show the change within 5s", stored, "It had " + asBefore, "no answer"}, false},
		"the first does nothing":             {silent(1), 0, 1, "", []string{"a request was accepted, but the switch did not show the change within 5s", "The port is as it was"}, true},
		"the second does nothing":            {silent(2), 0, 2, "", []string{"a request was accepted, but the switch did not show the change within 5s", stored}, true},
		"the link takes time to come back":   {nil, 5, 2, "100 Full", nil, false},
		"it never comes back":                {nil, -1, 1, "", []string{"the switch accepted the change", "NOT KNOWN", "The port had " + asBefore}, false},
		"it never comes back, and no answer": {lost(1, true), -1, 1, "", []string{"may have been carried out", "NOT KNOWN", "the request itself"}, false},
	} {
		t.Run(name, func(t *testing.T) {
			f := newPortFake(t, "gsm7252ps", func(st *State) { st.Ports[3].PhysicalMode = "" })
			f.client.before, f.client.loseRead = tc.before, tc.loseRead
			err := full100(t.Context(), f.writer)
			if (err == nil) != (tc.says == nil) || len(f.client.sets) != tc.sets || f.port(3).PhysicalMode != tc.mode {
				t.Errorf("%v; sent %v, port %q", err, f.client.sets, f.port(3).PhysicalMode)
			}
			for _, want := range tc.says {
				if !strings.Contains(fmt.Sprint(err), want) {
					t.Errorf("error %v\nwants %q", err, want)
				}
			}
			var verify *model.WriteVerificationError
			if errors.As(err, &verify) != tc.verify {
				t.Errorf("error %T, a verification error: %v", err, !tc.verify)
			}
		})
	}

	// The caller gives up after the first step: the second is made all the same.
	f := newPortFake(t, "gsm7252ps", func(st *State) { st.Ports[3].PhysicalMode = "" })
	ctx, cancel := context.WithCancel(t.Context())
	f.client.before = func(int) (bool, bool) { cancel(); return true, true }
	if err := full100(ctx, f.writer); err != nil || f.port(3).PhysicalMode != "100 Full" {
		t.Errorf("cancelled on the way: %v, %q", err, f.port(3).PhysicalMode)
	}
	f.client.sets = nil
	if err := f.writer.SetPortSpeed(ctx, 3, model.AutoPortSpeed(), false); !errors.Is(err, context.Canceled) || len(f.client.sets) != 0 {
		t.Errorf("cancelled before: %v, sent %v", err, f.client.sets)
	}
}

// The switch may change more than it was asked to.
func TestSNMPPortChangeWithSideEffects(t *testing.T) {
	f := newPortFake(t, "m4300-24x", func(st *State) { st.Ports[3].PhysicalMode, st.Ports[3].FlowControl = "", false })
	other := func(change func(*PortSim)) {
		f.client.before = func(int) (bool, bool) {
			f.State.LockState()
			defer f.State.UnlockState()
			change(f.State.Ports[3])
			f.State.generation++
			return true, true
		}
	}
	n := 0
	other(func(p *PortSim) {
		if n++; n == 2 {
			p.KeptType = 15 // after it was read back
		}
	})
	if err := f.writer.SetPortSpeed(t.Context(), 3, model.ForcedPortSpeed(100, true), false); err == nil || !strings.Contains(err.Error(), "The port now has auto-negotiation off, fixed at 100BASE-TX half duplex") {
		t.Errorf("another type: %v", err)
	}
	other(func(p *PortSim) { p.FlowControl = true })
	if err := f.writer.SetPortSpeed(t.Context(), 3, model.AutoPortSpeed(), false); err == nil || !strings.Contains(err.Error(), "was made, but the port's flow control changed too") {
		t.Errorf("speed: %v", err)
	}
	other(func(p *PortSim) { p.PhysicalMode = "100 Full" })
	if err := f.writer.SetFlowControl(t.Context(), 3, false, false); err == nil || !strings.Contains(err.Error(), "was made, but the port's speed setting changed too") {
		t.Errorf("flow control: %v", err)
	}
}

// The agent refuses what the port cannot do, and leaves it alone.
func TestSNMPPortTableRefusesValues(t *testing.T) {
	f := newPortFake(t, "m4300-24x", nil)
	v, err := snmp.GetVendorOids(f.modelInfo)
	if err != nil {
		t.Fatal(err)
	}
	set := func(column string, port int, value any, letter string) error {
		vb, err := snmp.NewSetVarbind(fmt.Sprintf("%s.%d", column, port), value, letter)
		if err != nil {
			t.Fatal(err)
		}
		return f.client.Set(t.Context(), vb)
	}
	before3, before21 := f.port(3), f.port(21)
	for name, err := range map[string]error{
		"10 on an M4300":     set(v.PortDefaultType, 3, mauTypeRoot+"11", "o"),
		"copper on fibre":    set(v.PortDefaultType, 21, mauTypeRoot+"16", "o"),
		"unknown type":       set(v.PortDefaultType, 3, "1.3.6.1.4.1.4526.10.1.2.8.30.4", "o"),
		"1000 without auto":  set(v.PortAutoNeg, 3, 2, "i"),
		"auto-negotiation 3": set(v.PortAutoNeg, 3, 3, "i"),
		"flow control 2":     set(v.PortFlowControl, 3, 2, "i"),
		"a LAG":              set(v.PortAutoNeg, 770, 1, "i"),
		"no port":            set(v.PortAutoNeg, 99, 1, "i"),
	} {
		if err == nil || !strings.Contains(err.Error(), "error-status") {
			t.Errorf("%s: %v, want a refusal by the agent", name, err)
		}
	}
	for port, before := range map[int]PortSim{3: before3, 21: before21} {
		after := f.port(port)
		if after.PhysicalMode != before.PhysicalMode || after.KeptType != before.KeptType || after.FlowControl != before.FlowControl {
			t.Errorf("port %d changed: %+v", port, after)
		}
	}
}

// What is set over the command line shows over SNMP.
func TestSNMPPortTableFollowsTheMode(t *testing.T) {
	f := newPortFake(t, "m4300-16x", nil)
	for mode, want := range map[string]string{"Auto": model.AutoPortSpeed().String(), "10G Full": "10000M full-duplex", "2.5G Full": "2500M full-duplex", "100 Half": "100M half-duplex"} {
		f.State.LockState()
		f.State.Ports[3].PhysicalMode = mode
		f.State.UnlockState()
		if speed, _ := f.read(t, 3); speed != want {
			t.Errorf("%s reads as %q, want %q", mode, speed, want)
		}
	}
}

// An agent may carry a change out a moment after it answered, or when its answer was lost.
func TestSNMPPortChangeThatTakesAMoment(t *testing.T) {
	for _, answer := range []bool{true, false} {
		f := newPortFake(t, "gsm7252ps", func(st *State) {
			st.Ports[3].PhysicalMode, st.Ports[3].FlowControl, st.PortTableDelay = "", false, 100*time.Millisecond
		})
		f.client.wait = 60 * time.Millisecond
		f.client.before = func(int) (bool, bool) { return true, answer }
		if err := f.writer.SetPortSpeed(t.Context(), 3, model.ForcedPortSpeed(100, true), false); err != nil || !slices.Equal(f.client.sets, []string{setFull100, negOff}) {
			t.Errorf("speed, answered %v: %v, sent %v", answer, err, f.client.sets)
		}
		f.client.pauses, f.client.sets = 0, nil
		if err := f.writer.SetFlowControl(t.Context(), 3, true, false); err != nil || len(f.client.sets) != 1 {
			t.Errorf("flow control, answered %v: %v, sent %v", answer, err, f.client.sets)
		}
	}
}

// A refusal is an answer, so nothing is waited for.
func TestSNMPPortChangeRefusedByTheAgent(t *testing.T) {
	f := newPortFake(t, "m4300-24x", func(st *State) { st.Ports[3].PhysicalMode = "" })
	f.client.before = func(int) (bool, bool) {
		f.State.LockState()
		defer f.State.UnlockState()
		f.State.Ports[3].KeptType = mau10GBaseX // no longer a copper one
		return true, true
	}
	err := f.writer.SetPortSpeed(t.Context(), 3, model.ForcedPortSpeed(100, true), false)
	if err == nil || !strings.Contains(err.Error(), "does not show the change") || !strings.Contains(err.Error(), "error-status") || f.client.pauses != 0 {
		t.Errorf("%v, after %d pauses", err, f.client.pauses)
	}
}

// If the second step cannot be read back, the error says what the first one did.
func TestSNMPPortSpeedNotKnownAtTheSecondStep(t *testing.T) {
	f := newPortFake(t, "gsm7252ps", func(st *State) { st.Ports[3].PhysicalMode = "" })
	f.client.loseFrom, f.client.loseRead = 2, -1
	err := f.writer.SetPortSpeed(t.Context(), 3, model.ForcedPortSpeed(100, true), false)
	for _, want := range []string{"NOT KNOWN", "left the port with auto-negotiation on, and 100BASE-TX full duplex kept", "Before that it had auto-negotiation on, and 1000BASE-T"} {
		if !strings.Contains(fmt.Sprint(err), want) {
			t.Errorf("error %v\nwants %q", err, want)
		}
	}
}

// If reads succeed first and then fail, the error says what the last good one showed.
func TestSNMPPortSpeedLastRead(t *testing.T) {
	const kept = "auto-negotiation on, and 100BASE-TX full duplex kept"
	for step, want := range map[int]string{
		1: "When last read, after the request, it had auto-negotiation on, and 1000BASE-T",
		2: "When last read, after the request, it had " + kept,
	} {
		f := newPortFake(t, "gsm7252ps", func(st *State) { st.Ports[3].PhysicalMode = "" })
		f.client.before = func(n int) (bool, bool) { return n != step, true } // accepted, and nothing happens
		f.client.failAfterPause = true
		err := f.writer.SetPortSpeed(t.Context(), 3, model.ForcedPortSpeed(100, true), false)
		if !strings.Contains(fmt.Sprint(err), "NOT KNOWN") || !strings.Contains(fmt.Sprint(err), want) || len(f.client.sets) != step {
			t.Errorf("step %d: %v, sent %v", step, err, f.client.sets)
		}
	}
}

// Giving up before the request stops the change, and after it does not stop the check.
func TestSNMPFlowControlCancelled(t *testing.T) {
	f := newPortFake(t, "gsm7252ps", func(st *State) { st.Ports[3].FlowControl = false })
	ctx, cancel := context.WithCancel(t.Context())
	f.client.before = func(int) (bool, bool) { cancel(); return true, true }
	if err := f.writer.SetFlowControl(ctx, 3, true, false); err != nil || !f.port(3).FlowControl {
		t.Errorf("cancelled after the request: %v, %v", err, f.port(3).FlowControl)
	}
	// The caller gives up while the port is read for the first time.
	f.client.sets, f.client.before = nil, nil
	ctx, cancel = context.WithCancel(t.Context())
	client := &cancelAfterReads{portClient: f.client, cancel: cancel, column: "1.3.6.1.4.1.4526.10.1.2.2.3.1.2"}
	w, err := snmp.NewWriter(client, f.modelInfo)
	if err != nil {
		t.Fatal(err)
	}
	if err := w.SetFlowControl(ctx, 3, false, false); !errors.Is(err, context.Canceled) || !strings.Contains(err.Error(), "nothing was sent") || len(f.client.sets) != 0 {
		t.Errorf("cancelled before the request: %v, sent %v", err, f.client.sets)
	}
}

// cancelAfterReads ends the caller's context after the walk of column, the last before a change.
type cancelAfterReads struct {
	*portClient
	cancel context.CancelFunc
	column string
}

func (c *cancelAfterReads) Walk(ctx context.Context, oid string) ([]snmp.Row, error) {
	rows, err := c.portClient.Walk(ctx, oid)
	if oid == c.column {
		c.cancel()
	}
	return rows, err
}

// The rows of the table are bridge ports, which the switch may count in another way.
func TestSNMPPortTableOfBridgePorts(t *testing.T) {
	f := newPortFake(t, "gsm7252ps", func(st *State) {
		st.BridgePorts = map[int]int{3: 4, 4: 3}
		st.Ports[3].PhysicalMode, st.Ports[4].PhysicalMode = "100 Full", "Auto"
	})
	if speed, flow := f.read(t, 3); speed != "nil" || flow != "nil" {
		t.Errorf("port 3 reads as %q and %q, from the row of port 4", speed, flow)
	}
	v, _ := snmp.GetVendorOids(f.modelInfo)
	if err := f.client.Set(t.Context(), snmp.SetVarbind{OID: v.PortAutoNeg + ".4", Value: 1, TypeLetter: "i"}); err != nil || f.port(3).PhysicalMode != "Auto" {
		t.Errorf("row 4 is port 3: %v, %q", err, f.port(3).PhysicalMode)
	}
}
