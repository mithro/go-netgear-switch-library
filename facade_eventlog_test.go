package netgearswitch_test

import (
	"context"
	"errors"
	"testing"

	netgearswitch "github.com/mithro/go-netgear-switch-library"
	"github.com/mithro/go-netgear-switch-library/model"
)

func TestFacadeGetEventLogAgainstVirtualSwitch(t *testing.T) {
	tests := []struct {
		model  string
		total  int64
		hasAge bool
	}{{"gsm7252ps", 12137, true}, {"gsm7228ps", 3773, false}}
	for _, tt := range tests {
		t.Run(tt.model, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), facadeTestTimeout)
			defer cancel()
			vsw := startVirtualSwitch(t, tt.model)
			sw := facadeFor(t, vsw, tt.model)
			log, err := sw.GetEventLog(ctx)
			if err != nil {
				t.Fatal(err)
			}
			if log.Total != tt.total || len(log.Events) != 256 {
				t.Fatalf("total %d with %d events, want %d with 256", log.Total, len(log.Events), tt.total)
			}
			rows := vsw.State.EventLog.Rows
			if want := rows[(tt.total-1)%256]; log.Events[0].Message != want.Message || log.Events[0].TimeText != want.TimeText {
				t.Errorf("newest = %+v, want %+v", log.Events[0], want)
			}
			for _, e := range log.Events {
				if (e.AgeSeconds != nil) != tt.hasAge {
					t.Fatalf("event %+v: has age = %v, want %v", e, e.AgeSeconds != nil, tt.hasAge)
				}
			}

			name, err := sw.EventLogPortName(ctx, 12)
			if err != nil {
				t.Fatal(err)
			}
			if want := vsw.State.Ports[12].Name; name != want {
				t.Errorf("port 12 is named %q, want %q", name, want)
			}
			if _, err := sw.EventLogPortName(ctx, 999); !errors.Is(err, model.ErrConfig) {
				t.Errorf("port 999 error = %v, want ErrConfig", err)
			}

			// The switch logs one more event: the next read must see it.
			if err := vsw.LogEvent(rows[(tt.total-1)%256].TimeText, "Link Up: test"); err != nil {
				t.Fatal(err)
			}
			log, err = sw.GetEventLog(ctx)
			if err != nil || log.Total != tt.total+1 || log.Events[0].Message != "Link Up: test" {
				t.Errorf("after one more event: total %d, newest %+v, err %v", log.Total, log.Events[0], err)
			}
		})
	}
}

// Every backend that cannot serve the log refuses before it needs a client or
// a credential: none is configured here.
func TestFacadeGetEventLogRefusesOtherBackends(t *testing.T) {
	for _, m := range netgearswitch.Models() {
		sw, err := netgearswitch.New(m, "192.0.2.1")
		if err != nil {
			t.Fatal(err)
		}
		for _, b := range m.Backends {
			if b == model.BackendSNMP {
				continue // needs a client; covered in package snmp
			}
			if _, err := sw.GetEventLog(context.Background(), netgearswitch.WithReadBackend(b)); !errors.Is(err, model.ErrUnsupportedCapability) {
				t.Errorf("%s over %s: error = %v, want ErrUnsupportedCapability", m.Key, b, err)
			}
			if _, err := sw.EventLogPortName(context.Background(), 1, netgearswitch.WithReadBackend(b)); !errors.Is(err, model.ErrUnsupportedCapability) {
				t.Errorf("%s port name over %s: error = %v, want ErrUnsupportedCapability", m.Key, b, err)
			}
		}
	}
}
