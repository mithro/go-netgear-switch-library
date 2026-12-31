package virtual

import (
	"os"
	"slices"
	"strings"
	"testing"
)

// What the fakes say about IPv6 is what the switches said, line by line. The DUID is the
// one line that they leave out.
func TestNetworkIPv6IsAsCaptured(t *testing.T) {
	for file, st := range map[string]*State{
		"gsm7252ps_show_network.txt": SeedGSM7252PS(), "gsm7228ps_network.txt": SeedGSM7228PS(),
		"m4300_16x_show_ip_management.txt": SeedM4300_16X(), "m4300_24x_show_ip_management.txt": SeedM4300_24X(),
	} {
		capture, err := os.ReadFile("../fastpath/testdata/cli/" + file)
		if err != nil {
			t.Fatal(err)
		}
		about := func(lines []string) []string {
			var out []string
			for _, line := range lines {
				line = strings.TrimRight(line, " \r")
				if strings.Contains(line, "IPv6") || strings.HasPrefix(line, "Address DHCP") || strings.HasPrefix(line, "     ") {
					out = append(out, line)
				}
			}
			return out
		}
		want := about(strings.Split(string(capture), "\n"))
		if got := about((&CliFace{state: st}).renderNetworkIPv6()); len(want) == 0 || !slices.Equal(got, want) {
			t.Errorf("%s:\n got %s\nwant %s", file, strings.Join(got, "\n     "), strings.Join(want, "\n     "))
		}
	}
}

func TestSnapshotKeepsIPv6(t *testing.T) {
	st := SeedGSM7252PS()
	snap := st.Snapshot()
	address, gateway := st.MgmtIPv6.Addresses[0].Address, st.MgmtIPv6.Gateways[0]
	st.MgmtIPv6.Addresses[0].Address, st.MgmtIPv6.Gateways[0] = "fe80::1", "fe80::2"
	st.Restore(snap)
	if st.MgmtIPv6.Addresses[0].Address != address || st.MgmtIPv6.Gateways[0] != gateway {
		t.Errorf("after Restore: %+v", st.MgmtIPv6)
	}
}
