package netgearswitch_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"

	netgearswitch "github.com/mithro/go-netgear-switch-library"
	"github.com/mithro/go-netgear-switch-library/internal/startfake"
	"github.com/mithro/go-netgear-switch-library/model"
	"github.com/mithro/go-netgear-switch-library/virtual"
)

// setCounters gives every counter of p another number above base.
func setCounters(p *virtual.PortSim, base uint64) {
	for i, counter := range []**uint64{
		&p.RxOctets, &p.TxOctets, &p.RxUcast, &p.TxUcast, &p.RxErrors, &p.TxErrors,
		&p.RxMcast, &p.RxBcast, &p.TxMcast, &p.TxBcast, &p.RxDiscards, &p.TxDiscards,
		&p.RxFCSErrors, &p.RxAlignmentErrors, &p.RxTooShort, &p.RxFragments, &p.RxJabbers,
		&p.SingleCollisions, &p.MultipleCollisions, &p.LinkDownEvents,
	} {
		*counter = model.Ptr(base + 1<<uint(i))
	}
}

// What each kind of backend shows of the counters that setCounters set. The table in
// docs/hardware-findings.md (STATS-1) says the same.
const (
	plusCounters = "rx_bytes=1 rx_fcs_errors=4096 tx_bytes=2"
	webCounters  = "collisions=393216 link_down_events=524288 rx_broadcast=128 rx_errors=16 rx_packets=196 tx_errors=32 tx_packets=776"
	snmpCounters = "collisions=393216 rx_alignment_errors=8192 rx_broadcast=128 rx_bytes=1 rx_discards=1024 rx_errors=16 " +
		"rx_fcs_errors=4096 rx_multicast=64 rx_packets=196 rx_unicast=4 " +
		"tx_broadcast=512 tx_bytes=2 tx_discards=2048 tx_errors=32 tx_multicast=256 tx_packets=776 tx_unicast=8"
	cliCounters = "collisions=393216 rx_alignment_errors=8192 rx_broadcast=128 rx_bytes=1 rx_discards=1024 rx_errors=16 " +
		"rx_fcs_errors=4096 rx_fragments=32768 rx_jabbers=65536 rx_multicast=64 rx_packets=196 rx_too_short=16384 rx_unicast=4 " +
		"tx_broadcast=512 tx_bytes=2 tx_discards=2048 tx_errors=32 tx_multicast=256 tx_packets=776 tx_unicast=8"
)

// TestCountersOfEveryBackend reads the same port through every backend. A counter that
// is not listed must be nil.
func TestCountersOfEveryBackend(t *testing.T) {
	for _, m := range model.Models() {
		t.Run(m.Key, func(t *testing.T) {
			vsw := startfake.New(t, m.Key)
			if len(vsw.State.Ports) == 0 { // the M7300 and the XS748T were never captured
				vsw.State.Ports = map[int]*virtual.PortSim{osPort: {Name: "1/0/1", IfType: 6}}
			}
			setCounters(vsw.State.Ports[osPort], 0)
			startfake.CheckLogins(t, vsw.State)
			if err := vsw.Start(); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = vsw.Stop() })
			for b, sw := range newOSClients(t, vsw, m) {
				want := map[model.Backend]string{model.BackendNSDP: plusCounters, model.BackendHTTP: webCounters, model.BackendSNMP: snmpCounters}[b]
				switch {
				case want == "":
					want = cliCounters
				case b == model.BackendHTTP && m.HasBackend(model.BackendNSDP):
					want = plusCounters
				case b == model.BackendHTTP && m.Key == "gsm7252ps":
					want = strings.Replace(want, "link_down_events=524288 ", "", 1)
				case b == model.BackendHTTP && m.Key == "gs728tpp":
					if _, err := sw.GetStats(context.Background()); !errors.Is(err, netgearswitch.ErrUnsupportedCapability) {
						t.Errorf("%s: %v, want a refusal", b, err)
					}
					continue
				}
				if got := countersShown(t, sw); got != want {
					t.Errorf("%s:\n got %s\nwant %s", b, got, want)
				}
			}
		})
	}
}

// countersShown is every counter of osPort that is not nil.
func countersShown(t *testing.T, sw *netgearswitch.Switch) string {
	t.Helper()
	stats, err := sw.GetStats(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	i := slices.IndexFunc(stats, func(s netgearswitch.PortStats) bool { return s.Port == osPort })
	if i < 0 {
		t.Fatalf("no port %d in %d rows", osPort, len(stats))
	}
	text, err := json.Marshal(stats[i])
	if err != nil {
		t.Fatal(err)
	}
	var row map[string]*uint64
	if err := json.Unmarshal(text, &row); err != nil {
		t.Fatal(err)
	}
	var out []string
	for name, value := range row {
		if name != "port" && value != nil {
			out = append(out, fmt.Sprintf("%s=%d", name, *value))
		}
	}
	slices.Sort(out)
	return strings.Join(out, " ")
}
