package snmp

import (
	"context"
	"errors"
	"fmt"
	"net"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/mithro/go-netgear-switch-library/model"
)

// portSettingTables is NETGEAR's table for port 5, and one LAG without members.
func portSettingTables(t *testing.T, key, fixedType string, autoNeg, flow int64) map[string][]Row {
	t.Helper()
	v, err := GetVendorOids(mustModel(t, key))
	if err != nil {
		t.Fatal(err)
	}
	tables := map[string][]Row{
		IfAdminStatus: intRows(IfAdminStatus, map[int]int64{5: 1}),
		v.LagIndex:    intRows(v.LagIndex, map[int]int64{700: 700}),
	}
	if fixedType != "" {
		tables[v.PortDefaultType] = strRows(v.PortDefaultType, map[int]string{5: fixedType})
	}
	if autoNeg != 0 {
		tables[v.PortAutoNeg] = intRows(v.PortAutoNeg, map[int]int64{5: autoNeg})
	}
	if flow != 0 {
		tables[v.PortFlowControl] = intRows(v.PortFlowControl, map[int]int64{5: flow})
	}
	return tables
}

func TestPortSettingsReading(t *testing.T) {
	fixed := func(mbps int, full bool) string { return model.ForcedPortSpeed(mbps, full).String() }
	auto := model.AutoPortSpeed().String()
	const mau, own = "1.3.6.1.2.1.26.4.", "1.3.6.1.4.1.4526.10.1.2.8.30."
	for _, tc := range []struct {
		key, fixedType string
		autoNeg, flow  int64
		speed          string
		on             string
	}{
		{"m4300-24x", mau + "16", 1, 1, auto, "true"},
		{"m4300-24x", mau + "16", 2, 2, fixed(100, true), "true"}, // asymmetric
		{"m4300-24x", mau + "15", 2, 3, fixed(100, false), "false"},
		{"gsm7228ps", mau + "10", 2, 1, fixed(10, false), "true"},
		{"gsm7228ps", mau + "11", 2, 2, fixed(10, true), "false"}, // off in the MIB of the S3300
		{"gsm7228ps", mau + "31", 2, 3, fixed(10000, true), "nil"},
		{"gsm7252ps", mau + "36", 2, 2, fixed(10000, true), "nil"}, // asymmetric or off
		{"gsm7252ps", mau + "26", 2, 3, fixed(1000, true), "false"},
		{"gsm7252ps", mau + "25", 2, 4, fixed(1000, false), "nil"},
		{"m4300-16x", mau + "103", 2, 0, fixed(2500, true), "nil"},
		{"m4300-16x", own + "4", 2, 0, fixed(2500, true), "nil"},
		{"gsm7228ps", own + "4", 2, 0, "nil", "nil"}, // of the other family
		{"m4300-16x", mau + "5", 2, 0, "nil", "nil"}, // 10BASE-T, and no duplex
		{"m4300-16x", mau + "16.0", 2, 0, "nil", "nil"},
		{"m4300-16x", "0.0", 2, 0, "nil", "nil"},
		{"m4300-16x", "0.0", 1, 0, auto, "nil"},
		{"m4300-16x", mau + "16", 3, 0, "nil", "nil"},
		{"m4300-16x", "", 0, 0, "nil", "nil"},
	} {
		r, err := NewReader(newFakeReaderClient(portSettingTables(t, tc.key, tc.fixedType, tc.autoNeg, tc.flow)), mustModel(t, tc.key))
		if err != nil {
			t.Fatal(err)
		}
		ports, err := r.GetPorts(t.Context())
		if err != nil || len(ports) != 1 {
			t.Fatalf("%+v: %v, %v", tc, ports, err)
		}
		speed, on := "nil", "nil"
		if ports[0].SpeedConfig != nil {
			speed = ports[0].SpeedConfig.String()
		}
		if ports[0].FlowControl != nil {
			on = fmt.Sprint(*ports[0].FlowControl)
		}
		if speed != tc.speed || on != tc.on {
			t.Errorf("%s, type %s, auto-negotiation %d, flow control %d: %s and %s, want %s and %s", tc.key, tc.fixedType, tc.autoNeg, tc.flow, speed, on, tc.speed, tc.on)
		}
	}
}

// NETGEAR's column counts if it is there, and otherwise the standard one.
func TestPortFlowControlHasTwoSources(t *testing.T) {
	for flow, want := range map[int64]bool{0: true, 3: false} {
		tables := portSettingTables(t, "m4300-24x", "", 1, flow)
		tables[Dot3PauseAdminMode] = intRows(Dot3PauseAdminMode, map[int]int64{5: 4})
		r, _ := NewReader(newFakeReaderClient(tables), mustModel(t, "m4300-24x"))
		ports, err := r.GetPorts(t.Context())
		if err != nil || ports[0].FlowControl == nil || *ports[0].FlowControl != want {
			t.Errorf("flow control %d: %+v, %v, want %v", flow, ports, err, want)
		}
	}
}

// A table that does not fit the MIB is an error at once, without waiting.
func TestPortSettingsThatDoNotFit(t *testing.T) {
	v := vendorOidsFor("1.3.6.1.4.1.4526.10")
	for _, column := range []string{v.PortDefaultType, v.PortAutoNeg, v.PortFlowControl} {
		tables := portSettingTables(t, "gsm7252ps", "", 1, 3)
		tables[column] = []Row{NewIntRow(column+".x", 1)}
		w, err := NewWriter(newFakeWriteClient(tables, false), mustModel(t, "gsm7252ps"))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.reader.GetPorts(t.Context()); !errors.Is(err, model.ErrSNMP) {
			t.Errorf("%s: %v", column, err)
		}
		if _, err := w.portSettingsAgain(t.Context(), 5); !errors.As(err, new(misfitError)) {
			t.Errorf("%s: %v", column, err)
		}
	}
}

func TestPortWritesOfWhatIsNotShown(t *testing.T) {
	const copper = "1.3.6.1.2.1.26.4.30"
	for name, tc := range map[string]struct {
		key           string
		fixedType     string
		autoNeg, flow int64
		do            func(*Writer) error
		is            error
		says          string
		sets          int
	}{
		"auto-negotiation": {"m4300-24x", copper, 0, 3, func(w *Writer) error { return w.SetPortSpeed(context.Background(), 5, model.AutoPortSpeed(), false) }, model.ErrSNMP, "does not say whether port 5 negotiates", 0},
		"type": {"m4300-24x", "", 1, 3, func(w *Writer) error {
			return w.SetPortSpeed(context.Background(), 5, model.ForcedPortSpeed(100, true), false)
		}, model.ErrUnsupportedCapability, "and no type kept", 0},
		"flow control":     {"m4300-24x", copper, 1, 0, func(w *Writer) error { return w.SetFlowControl(context.Background(), 5, true, false) }, model.ErrUnsupportedCapability, "shows no flow control for port 5", 0},
		"asymmetric is on": {"m4300-24x", copper, 1, 2, func(w *Writer) error { return w.SetFlowControl(context.Background(), 5, true, false) }, nil, "", 0},
		"2 on a GSM7252PS": {"gsm7252ps", copper, 1, 2, func(w *Writer) error { return w.SetFlowControl(context.Background(), 5, true, false) }, nil, "", 1},
	} {
		t.Run(name, func(t *testing.T) {
			client := newFakeWriteClient(portSettingTables(t, tc.key, tc.fixedType, tc.autoNeg, tc.flow), true)
			w, err := NewWriter(client, mustModel(t, tc.key))
			if err != nil {
				t.Fatal(err)
			}
			err = tc.do(w)
			if !errors.Is(err, tc.is) || !strings.Contains(fmt.Sprint(err), tc.says) || len(client.sets) != tc.sets {
				t.Errorf("%v, sent %v", err, client.sets)
			}
		})
	}
}

// SetOnce sends one request when no answer comes, and Set two.
func TestSetOnceIsNotSentAgain(t *testing.T) {
	conn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	c := NewGoSNMPClient(conn.LocalAddr().String(), "public", WithTimeout(100*time.Millisecond))
	vb := SetVarbind{OID: "1.3.6.1.4.1.99999.1.0", Value: "1.3.6.1.2.1.26.4.16", TypeLetter: "o"}
	for want, set := range map[int]func(context.Context, SetVarbind) error{1: c.SetOnce, 2: c.Set} {
		if err := set(t.Context(), vb); !errors.Is(err, model.ErrSNMP) {
			t.Errorf("no answer: %v", err)
		}
		got := 0
		for buf := make([]byte, 1500); ; got++ {
			_ = conn.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
			if _, _, err := conn.ReadFrom(buf); err != nil {
				break
			}
		}
		if got != want {
			t.Errorf("%d requests, want %d", got, want)
		}
	}
}

// A speed is only fixed on a twisted-pair port, so no other type may count as one.
func TestCopperTypes(t *testing.T) {
	var got []int
	for number, kind := range mauTypeOf {
		if kind.copper {
			got = append(got, number)
		}
	}
	slices.Sort(got)
	if want := []int{10, 11, 15, 16, 29, 30, 54, 103, 104}; !slices.Equal(got, want) {
		t.Errorf("copper types %v, want %v", got, want)
	}
}
