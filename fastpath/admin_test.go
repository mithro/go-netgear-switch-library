package fastpath

import (
	"context"
	"errors"
	"regexp"
	"slices"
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
		said              string
	}{
		"as captured":  {row, true, false, false, ""},
		"off":          {"1/0/2            Disable   Auto                  Down   Enable  Enable Enable", false, false, true, ""},
		"by itself":    {"1/0/2            D-Disable Auto                  Down   Enable  Enable Disable", false, false, false, "D-Disable"},
		"not reported": {"1/0/2                      Auto       1000 Full  Up     Enable  Enable Disable", true, true, false, ""},
		"an odd word":  {"1/0/2            NA        Auto       1000 Full  Up     Enable  Enable Disable", true, true, false, "NA"},
	} {
		ports, err := parsePortStatus(with(tt.row))
		if err != nil || len(ports) != 52 {
			t.Errorf("%s: %d ports, %v", name, len(ports), err)
			continue
		}
		p := ports[1]
		if p.AdminEnabled != tt.on || p.AdminUnknown != tt.unknown || p.AdminText != tt.said || p.FlowControl == nil || *p.FlowControl != tt.flow {
			t.Errorf("%s: port 2 = %+v", name, p)
		}
	}
	for name, changed := range map[string]string{
		"link status":    with(strings.Replace(row, "Up   ", "Maybe", 1)),
		"no port has it": regexp.MustCompile(`(?m)^(1/0/\d+ .*?)Enable `).ReplaceAllString(text, "$1       "),
		"only odd words": regexp.MustCompile(`(?m)^(1/0/\d+ .*?)Enable `).ReplaceAllString(text, "${1}Maybe  "),
	} {
		if ports, err := parsePortStatus(changed); !errors.Is(err, ErrCliCommandRejected) {
			t.Errorf("%s: %d ports, err = %v, want ErrCliCommandRejected", name, len(ports), err)
		}
	}
	// The caller is told which port has an odd link, not that this is no port table.
	odd := with(strings.Replace(row, "Up   ", "Maybe", 1))
	r, err := NewReader(newQueuedSession(ok(odd)), mustGetModel(t, "gsm7252ps"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := r.GetPorts(context.Background()); err == nil || !strings.Contains(err.Error(), `port 2 has the link status "Maybe"`) {
		t.Errorf("GetPorts: %v, want the port and the word", err)
	}
	only := strings.Join(slices.DeleteFunc(strings.Split(odd, "\n"), func(line string) bool {
		return strings.HasPrefix(line, "1/0/") && !strings.HasPrefix(line, "1/0/2 ") && !strings.HasPrefix(line, "1/0/3 ")
	}), "\n")
	// The counters are read all the same: they need the numbers of the ports only.
	counters := "Total Packets Received (Octets)................. 1\n"
	r, err = NewReader(newQueuedSession(ok(only), ok(counters), ok(counters)), mustGetModel(t, "gsm7252ps"))
	if err != nil {
		t.Fatal(err)
	}
	if stats, err := r.GetStats(context.Background()); err != nil || len(stats) != 2 {
		t.Errorf("GetStats with an odd link: %v, %v", stats, err)
	}
	// The two words that the M4300's web page has for flow control being on.
	for _, word := range []string{"Symmetric ", "Asymmetric"} {
		ports, err := parsePortStatus(with(strings.Replace(row, "Enable Disable", "Enable "+word, 1)))
		if err != nil || ports[1].FlowControl == nil || !*ports[1].FlowControl {
			t.Errorf("flow mode %s: %v, %v, want on", word, ports[1].FlowControl, err)
		}
	}
	// A word for flow control that no capture has says nothing.
	ports, err := parsePortStatus(with(strings.Replace(row, "Enable Disable", "Enable Symm   ", 1)))
	if err != nil || ports[1].FlowControl != nil {
		t.Errorf("flow mode Symm: %v, %v, want nil", ports[1].FlowControl, err)
	}
}

// Only the plain word confirms the write, and an odd link of another port does not
// matter.
func TestSetPortEnabledNeedsAnAnswer(t *testing.T) {
	_, other, _ := strings.Cut(portStatusFixture(6, "NA", "Maybe"), portAllRuler+"\n")
	known := "1/0/7            Enable    Auto                  Down   Enable  Enable Disable\n"
	for _, tt := range []struct {
		word string
		on   bool
		want string // "" if the write is confirmed
	}{
		{"Enable", true, ""}, {"Disable", false, ""}, {"", true, "did not read back"},
		{"NA", true, `the switch says "NA"`}, {"NA", false, `the switch says "NA"`}, {"D-Disable", false, `the switch says "D-Disable"`},
	} {
		sess := newQueuedSession(
			ok(portStatusFixture(5, "Disable", "Down")+other+known),
			ok(""), ok(""), ok(""), ok(""), ok(""),
			ok(portStatusFixture(5, tt.word, "Down")+other+known),
		)
		w := mustNewWriter(t, sess, mustGetModel(t, "gsm7252ps"))
		err := w.SetPortEnabled(context.Background(), 5, tt.on, true)
		var mismatch *model.WriteVerificationError
		if tt.want == "" && err != nil || tt.want != "" && (!errors.As(err, &mismatch) || !strings.Contains(err.Error(), tt.want)) {
			t.Errorf("%q after turning it on = %v: err = %v, want %q", tt.word, tt.on, err, tt.want)
		}
		if mismatch != nil && tt.word != "" && (mismatch.Before != false || mismatch.After != tt.word) {
			t.Errorf("%q: before %v and after %v, want off and the word", tt.word, mismatch.Before, mismatch.After)
		}
	}
}

// The command line refuses, before it sends anything, if the port itself has a link
// status that is not known.
func TestSetPortEnabledRefusesAnUnknownLink(t *testing.T) {
	sess := newQueuedSession(ok(portStatusFixture(5, "Enable", "Maybe") +
		"1/0/7            Enable    Auto                  Down   Enable  Enable Disable\n"))
	w := mustNewWriter(t, sess, mustGetModel(t, "gsm7252ps"))
	err := w.SetPortEnabled(context.Background(), 5, false, true)
	if err == nil || !strings.Contains(err.Error(), `port 5 has the link status "Maybe"`) {
		t.Errorf("err = %v, want the port and the word", err)
	}
}
