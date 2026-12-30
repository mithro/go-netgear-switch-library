package nsdp

import (
	"testing"

	"github.com/mithro/go-netgear-switch-library/model"
)

// A code that is not known, such as one for 2.5 Gbit/s, is a link all the same.
func TestPortsWithUnknownSpeed(t *testing.T) {
	status, err := ParsePortStatus([]byte{3, 0x07, 1})
	if err != nil || status.Speed != 7 {
		t.Fatalf("ParsePortStatus = %+v, %v, want speed code 7", status, err)
	}
	ports := mapPorts(model.NsdpDevice{PortStatus: []model.NsdpPortStatus{status, {PortID: 4}}})
	if p := ports[0]; !p.LinkUp || p.SpeedMbps != nil {
		t.Errorf("speed code 7: link %v, speed %v, want a link of unknown speed", p.LinkUp, p.SpeedMbps)
	}
	if p := ports[1]; p.LinkUp || p.SpeedMbps != nil {
		t.Errorf("speed code 0: link %v, speed %v, want no link", p.LinkUp, p.SpeedMbps)
	}
	for _, p := range ports {
		if !p.AdminUnknown {
			t.Errorf("port %d claims to know whether it is on", p.Port)
		}
	}
}

// Only the codes for 10 and 100 Mbit/s tell half from full duplex.
func TestPortDuplex(t *testing.T) {
	for code, want := range []*bool{nil, model.Ptr(false), model.Ptr(true), model.Ptr(false), model.Ptr(true), nil, nil} {
		status, err := ParsePortStatus([]byte{1, byte(code), 1})
		if err != nil {
			t.Fatal(err)
		}
		got := mapPorts(model.NsdpDevice{PortStatus: []model.NsdpPortStatus{status}})[0].FullDuplex
		if (got == nil) != (want == nil) || got != nil && *got != *want {
			t.Errorf("speed code %d: full duplex %v, want %v", code, got, want)
		}
	}
}
