package main

import (
	"fmt"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"

	netgearswitch "github.com/mithro/go-netgear-switch-library"
	"github.com/mithro/go-netgear-switch-library/cmd/internal/resolve"
	"github.com/mithro/go-netgear-switch-library/internal/startfake"
	"github.com/mithro/go-netgear-switch-library/virtual"
)

// The line breaks in the table of communities or in a change. Nothing that gngsw prints has
// a name or a part of one, the warning about the logout from a console included. Package
// fastpath has the test of every single place.
func TestNoCommunityIsPrintedWhenTheLineBreaks(t *testing.T) {
	const key = "gsm7252ps"
	m, err := netgearswitch.GetModel(key)
	if err != nil {
		t.Fatal(err)
	}
	for _, backend := range []netgearswitch.Backend{netgearswitch.BackendConsole, netgearswitch.BackendTelnet, netgearswitch.BackendSSH} {
		for word, args := range map[string][]string{
			"show snmpcommunity":    {"snmp-access"},
			"snmp-server community": {"snmp-community", "add", "--name-file", "-", "--allow-from", "192.0.2.7", "--yes"},
		} {
			t.Run(fmt.Sprintf("%s/%s", backend, args[0]), func(t *testing.T) {
				var breaks, loggedIn atomic.Int32
				place := func(t *testing.T, after int, silent bool) {
					t.Parallel()
					vsw := startfake.New(t, key, virtual.WithConsole())
					vsw.State.SNMPCommunities = append(vsw.State.SNMPCommunities,
						virtual.SNMPCommunitySim{Index: 2, Name: "Zzqx-one", Address: "0.0.0.0", Mask: "0.0.0.0", Access: 1, Status: 1})
					if err := vsw.Start(); err != nil {
						t.Fatal(err)
					}
					port := map[netgearswitch.Backend]int{netgearswitch.BackendConsole: vsw.ConsolePort, netgearswitch.BackendTelnet: vsw.TelnetPort, netgearswitch.BackendSSH: vsw.SSHPort}[backend]
					addr, cut := startfake.HangUp(t, fmt.Sprintf("127.0.0.1:%d", port), word, after, silent)
					if backend == netgearswitch.BackendSSH { // its bytes are encrypted, so count from the login
						addr, cut = startfake.HangUp(t, fmt.Sprintf("127.0.0.1:%d", port), "SSH-2.0", 6*after, false)
					}
					var ownPort int
					if _, err := fmt.Sscanf(addr, "127.0.0.1:%d", &ownPort); err != nil {
						t.Fatal(err)
					}
					_, out, errOut := runCLI(append([]string{"--verbose"}, args...), "Zzqx-new\n", func(resolve.Params) (*netgearswitch.Switch, error) {
						return netgearswitch.New(m, "127.0.0.1", netgearswitch.WithCLIPassword("password"), netgearswitch.WithBackend(backend),
							netgearswitch.WithConsole("tcp://"+addr, 0), netgearswitch.WithSSHPort(ownPort), netgearswitch.WithTelnetPort(ownPort))
					})
					if all := out + errOut; strings.Contains(all, "Zz") || strings.Contains(all, "qx") {
						t.Errorf("after %d bytes a name is in %s", after, all)
					}
					if strings.Contains(errOut, "may still be logged in") {
						loggedIn.Add(1)
					}
					_ = vsw.Stop()
					if cut() {
						breaks.Add(1)
					}
				}
				t.Run("places", func(t *testing.T) {
					for after := 0; after < 600; after += 23 {
						t.Run(strconv.Itoa(after), func(t *testing.T) { place(t, after, false) })
					}
					// Only silence makes the logout quote the screen. It takes 30 seconds.
					for after := 200; after < 320 && backend == netgearswitch.BackendConsole && args[0] == "snmp-access"; after += 17 {
						t.Run("silent/"+strconv.Itoa(after), func(t *testing.T) { place(t, after, true) })
					}
				})
				if breaks.Load() < 5 || backend == netgearswitch.BackendConsole && loggedIn.Load() == 0 {
					t.Errorf("the line broke %d times, with %d warnings about the logout", breaks.Load(), loggedIn.Load())
				}
			})
		}
	}
}
