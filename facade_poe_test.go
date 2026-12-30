package netgearswitch_test

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"

	netgearswitch "github.com/mithro/go-netgear-switch-library"
	"github.com/mithro/go-netgear-switch-library/capabilities"
	"github.com/mithro/go-netgear-switch-library/model"
	"github.com/mithro/go-netgear-switch-library/virtual"
	"github.com/mithro/go-netgear-switch-library/webui"
)

// facadeOver returns a Switch that reaches vsw over one backend.
func facadeOver(t *testing.T, vsw *virtual.VirtualSwitch, m *netgearswitch.SwitchModel, b netgearswitch.Backend) *netgearswitch.Switch {
	t.Helper()
	switch b {
	case netgearswitch.BackendSNMP:
		return facadeFor(t, vsw, m.Key)
	case netgearswitch.BackendHTTP:
		spec, err := webui.HTTPSpec(m)
		if err != nil {
			t.Fatal(err)
		}
		plain := *spec
		plain.Secure = false // the fake M4300-16X serves plain HTTP
		client := webui.NewHTTPClient(fmt.Sprintf("%s:%d", vsw.Host, vsw.HTTPPort), "password", &plain)
		return httpFacadeFor(t, vsw, m.Key, netgearswitch.WithHTTPClient(client))
	default:
		return cliFacadeInProcess(t, vsw, m, b)
	}
}

// poeWords is one port as a line of text, with "-" for a value that is nil.
func poeWords(p netgearswitch.PoEStatus) string {
	words := []string{fmt.Sprint(p.Port)}
	number := func(v *int) {
		if v == nil {
			words = append(words, "-")
			return
		}
		words = append(words, fmt.Sprint(*v))
	}
	number(p.PowerMw)
	for _, w := range []*string{(*string)(p.PowerMode), (*string)(p.Priority), (*string)(p.LimitType), (*string)(p.DetectionType), (*string)(p.PdClass)} {
		if w == nil {
			w = model.Ptr("-")
		}
		words = append(words, *w)
	}
	number(p.PowerLimitMw)
	number(p.MaxPowerMw)
	return strings.Join(words, "|")
}

// Port, power, mode, priority, limit type, detection, class, limit, maximum. A
// port of each kind, for every model and backend that reads PoE.
func TestFacadeGetPoEReadsTheConfiguration(t *testing.T) {
	want := map[string][]string{
		"gsm7252ps/snmp":   {"2|2700|-|low|-|-|3|-|-", "10|0|-|low|-|-|unknown|-|-"},
		"gsm7252ps/http":   {"2|2700|Disable|low|user|802.3af 4point only|3|15400|32000", "10|0|Disable|low|user|802.3af 4point only|unknown|15400|18000"},
		"gsm7252ps/ssh":    {"2|2700|-|-|-|-|3|-|32000", "10|0|-|-|-|-|unknown|-|18000"},
		"gsm7252ps/telnet": {"2|2700|-|-|-|-|3|-|32000", "10|0|-|-|-|-|unknown|-|18000"},
		"gsm7228ps/snmp":   {"47|0|-|low|-|-|unknown|-|-"},
		"gsm7228ps/http":   {"1|0|802.3at|low|user|802.3af 4point only|unknown|30000|30000", "47|0|802.3af|low|user|802.3af 4point and legacy|unknown|30000|30000"},
		"gsm7228ps/telnet": {"47|0|-|-|-|-|unknown|-|30000"},
		"m4300-16x/snmp":   {"1|0|-|low|-|-|unknown|-|-", "12|2100|-|low|-|-|4|-|-"},
		"m4300-16x/http":   {"1|0|802.3at|low|class|802.3af 4point only|unknown|30000|30000", "12|2100|802.3at|low|class|802.3af 4point only|4|30000|30000"},
		"m4300-16x/ssh":    {"12|2100|-|-|-|-|4|-|30000"},
		"m4300-16x/telnet": {"12|2100|-|-|-|-|4|-|30000"},
		"gs728tpp/snmp":    {"1|-|-|low|-|-|0|-|-"},
		"gs728tpp/http":    {"1|0|-|low|-|-|0|30000|-"},
		"gs305ep/http":     {"1|12800|-|-|-|-|-|-|-"},
	}
	for _, m := range netgearswitch.Models() {
		if m.PoEPortCount == 0 {
			continue
		}
		vsw := startVirtualSwitch(t, m.Key)
		for _, b := range capabilities.BackendsFor(m) {
			if c, err := capabilities.ForKey(m.Key, b, "get_poe"); err != nil || !c.Supported() {
				continue
			}
			key := m.Key + "/" + string(b)
			lines, ok := want[key]
			if !ok {
				t.Errorf("%s: no expected values", key)
				continue
			}
			delete(want, key)
			poe, err := facadeOver(t, vsw, m, b).GetPoE(context.Background(), netgearswitch.WithReadBackend(b))
			if err != nil || len(poe) != m.PoEPortCount {
				t.Errorf("%s: %d ports, %v", key, len(poe), err)
				continue
			}
			for _, line := range lines {
				var port int
				if _, err := fmt.Sscanf(line, "%d|", &port); err != nil {
					t.Fatal(err)
				}
				if got := poeWords(poe[port-1]); got != line {
					t.Errorf("%s: got  %s\nwant %s", key, got, line)
				}
			}
		}
	}
	for key := range want {
		t.Errorf("%s was not read", key)
	}
}

func TestFacadeGetPoEBudget(t *testing.T) {
	for _, m := range netgearswitch.Models() {
		if m.PoEPortCount == 0 {
			continue
		}
		vsw, err := virtual.NewVirtualSwitch(m.Key)
		if err != nil {
			t.Fatal(err)
		}
		if vsw.State.PoeBudget != nil { // values that no seed has
			*vsw.State.PoeBudget = virtual.PoeBudgetSim{NominalMw: 720000, ConsumedMw: 51000, OperStatus: 3, ThresholdPercent: 80}
		}
		if err := vsw.Start(); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			if err := vsw.Stop(); err != nil {
				t.Error(err)
			}
		})
		for _, b := range capabilities.BackendsFor(m) {
			c, err := capabilities.ForKey(m.Key, b, "get_poe_budget")
			if err != nil {
				t.Fatal(err)
			}
			if !c.Supported() {
				continue
			}
			want := netgearswitch.PoEBudget{Group: 1, NominalMw: model.Ptr(720000), ConsumedMw: model.Ptr(51000),
				OperStatus: model.Ptr(netgearswitch.PoESupplyFaulty), ThresholdPercent: model.Ptr(80),
				PowerUnitConfirmed: c.Caveat == ""}
			if m.Key == "gsm7228ps" && b == netgearswitch.BackendSNMP {
				want.NominalMw = nil // its agent says 0
			}
			got, err := facadeOver(t, vsw, m, b).GetPoEBudget(context.Background(), netgearswitch.WithReadBackend(b))
			if err != nil {
				t.Errorf("%s over %s: %v", m.Key, b, err)
				continue
			}
			if diff := cmp.Diff([]netgearswitch.PoEBudget{want}, got); diff != "" {
				t.Errorf("%s over %s (-want +got):\n%s", m.Key, b, diff)
			}
		}
	}
}

// A backend that cannot read the budget refuses before it needs a credential:
// none is configured here.
func TestFacadeGetPoEBudgetRefusals(t *testing.T) {
	for _, m := range netgearswitch.Models() {
		sw, err := netgearswitch.New(m, "192.0.2.1")
		if err != nil {
			t.Fatal(err)
		}
		for _, b := range capabilities.BackendsFor(m) {
			c, err := capabilities.ForKey(m.Key, b, "get_poe_budget")
			if err != nil {
				t.Fatal(err)
			}
			if c.Supported() {
				continue
			}
			_, err = sw.GetPoEBudget(context.Background(), netgearswitch.WithReadBackend(b))
			if !errors.Is(err, netgearswitch.ErrUnsupportedCapability) || !strings.Contains(err.Error(), c.Reason) {
				t.Errorf("%s over %s: error = %v, want %q", m.Key, b, err, c.Reason)
			}
		}
	}
}
