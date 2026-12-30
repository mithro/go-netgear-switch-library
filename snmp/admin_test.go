package snmp

import (
	"context"
	"errors"
	"testing"

	"github.com/mithro/go-netgear-switch-library/model"
)

// The rule for whether a port is on is in package adminmode.
func TestPortsOnOrOff(t *testing.T) {
	oper := intRows(IfOperStatus, map[int]int64{1: 1, 2: 2, 3: 2, 4: 2})
	parse := func(admin map[int]int64) ([]model.PortStatus, error) {
		return ParsePortStatus(intRows(IfAdminStatus, admin), oper, nil, nil, nil, nil, nil, nil)
	}
	ports, err := parse(map[int]int64{1: 1, 2: 2, 3: 3})
	if err != nil {
		t.Fatal(err)
	}
	for i, want := range []struct{ on, unknown bool }{{true, false}, {false, false}, {false, false}, {true, true}} {
		if p := ports[i]; p.AdminEnabled != want.on || p.AdminUnknown != want.unknown {
			t.Errorf("port %d: on %v, unknown %v, want %v", p.Port, p.AdminEnabled, p.AdminUnknown, want)
		}
	}
	for name, admin := range map[string]map[int]int64{"no port has it": {}, "0": {1: 0, 2: 1}, "4": {1: 4, 2: 1}} {
		if _, err := parse(admin); !errors.Is(err, model.ErrSNMP) {
			t.Errorf("%s: err = %v, want ErrSNMP", name, err)
		}
	}
}

// 6 is what port 6 of a GSM7252PS answered, and 5 is a test in RFC 3621.
func TestOtherFaultIsAFault(t *testing.T) {
	for code, want := range map[int64]model.PoEDetect{4: model.PoEDetectFault, 5: model.PoEDetectUnknown, 6: model.PoEDetectFault} {
		ports, err := ParsePoe([]Row{NewIntRow(PethPsePortAdmin+".1.1", 1), NewIntRow(PethPsePortDetect+".1.1", code)}, nil)
		if err != nil || ports[0].Detect != want {
			t.Errorf("detection status %d = %+v, %v, want %s", code, ports, err, want)
		}
	}
}

// A port that says nothing after the write has not been seen to be on.
func TestSetPortEnabledNeedsAnAnswer(t *testing.T) {
	client := &silentPort{newFakeWriteClient(portTables(2, 2), true)}
	w, err := NewWriter(client, mustModel(t, "gsm7252ps"))
	if err != nil {
		t.Fatal(err)
	}
	var mismatch *model.WriteVerificationError
	if err := w.SetPortEnabled(context.Background(), 5, true, false); !errors.As(err, &mismatch) {
		t.Errorf("err = %v, want a WriteVerificationError", err)
	}
}

// silentPort has no ifAdminStatus for port 5 once something was written.
type silentPort struct{ *fakeWriteClient }

func (s *silentPort) Walk(ctx context.Context, base string) ([]Row, error) {
	if base == IfAdminStatus && len(s.sets) > 0 {
		return []Row{NewIntRow(IfAdminStatus+".6", 1)}, nil
	}
	return s.fakeWriteClient.Walk(ctx, base)
}
