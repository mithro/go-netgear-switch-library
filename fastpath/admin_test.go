package fastpath

import (
	"context"
	"errors"
	"regexp"
	"strings"
	"testing"

	"github.com/mithro/go-netgear-switch-library/model"
)

// The rule for whether a port is on is in package adminmode.
func TestPortsOnOrOff(t *testing.T) {
	text := readCLIFixture(t, "gsm7252ps_show_port_all.txt")
	const row = "1/0/2            Enable    Auto       1000 Full  Up     Enable  Enable Disable"
	if !strings.Contains(text, row) {
		t.Fatal("the capture does not have the row of port 2")
	}
	with := func(row2 string) string { return strings.Replace(text, row, row2, 1) }
	for name, tt := range map[string]struct {
		row               string
		on, unknown, flow bool
	}{
		"as captured":  {row, true, false, false},
		"off":          {"1/0/2            Disable   Auto                  Down   Enable  Enable Enable", false, false, true},
		"by itself":    {"1/0/2            D-Disable Auto                  Down   Enable  Enable Disable", false, false, false},
		"not reported": {"1/0/2                      Auto       1000 Full  Up     Enable  Enable Disable", true, true, false},
	} {
		ports, err := parsePortStatus(with(tt.row))
		if err != nil || len(ports) != 52 {
			t.Errorf("%s: %d ports, %v", name, len(ports), err)
			continue
		}
		p := ports[1]
		if p.AdminEnabled != tt.on || p.AdminUnknown != tt.unknown || p.FlowControl == nil || *p.FlowControl != tt.flow {
			t.Errorf("%s: port 2 = %+v", name, p)
		}
	}
	for name, changed := range map[string]string{
		"admin mode":     with(strings.Replace(row, "Enable ", "Maybe  ", 1)),
		"link status":    with(strings.Replace(row, "Up   ", "Maybe", 1)),
		"no port has it": regexp.MustCompile(`(?m)^(1/0/\d+ .*?)Enable `).ReplaceAllString(text, "$1       "),
	} {
		if ports, err := parsePortStatus(changed); !errors.Is(err, ErrCliCommandRejected) {
			t.Errorf("%s: %d ports, err = %v, want ErrCliCommandRejected", name, len(ports), err)
		}
	}
	r, err := NewReader(newQueuedSession(ok(with(strings.Replace(row, "Enable ", "Maybe  ", 1)))), mustGetModel(t, "gsm7252ps"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := r.GetPorts(context.Background()); err == nil || !strings.Contains(err.Error(), `port 2: the admin mode "Maybe"`) {
		t.Errorf("GetPorts: %v, want the port and the word", err)
	}
	// A word for flow control that no capture has says nothing.
	ports, err := parsePortStatus(with(strings.Replace(row, "Enable Disable", "Enable Symm   ", 1)))
	if err != nil || ports[1].FlowControl != nil {
		t.Errorf("flow mode Symm: %v, %v, want nil", ports[1].FlowControl, err)
	}
}

// A port that says nothing after the write has not been seen to be on.
func TestSetPortEnabledNeedsAnAnswer(t *testing.T) {
	_, other, _ := strings.Cut(portStatusFixture(6, "Enable", "Up"), portAllRuler+"\n")
	sess := newQueuedSession(
		ok(portStatusFixture(5, "Disable", "Down")+other),
		ok(""), ok(""), ok(""), ok(""), ok(""),
		ok(portStatusFixture(5, "", "Down")+other),
	)
	w := mustNewWriter(t, sess, mustGetModel(t, "gsm7252ps"))
	var mismatch *model.WriteVerificationError
	if err := w.SetPortEnabled(context.Background(), 5, true, false); !errors.As(err, &mismatch) {
		t.Errorf("err = %v, want a WriteVerificationError", err)
	}
}
