package netgearswitch_test

import (
	"context"
	"fmt"
	"log"

	netgearswitch "github.com/mithro/go-netgear-switch-library"
)

// The addresses under which a switch can be reached over IPv6. The default backend, SNMP,
// does not serve this.
func ExampleSwitch_GetIPv6Config() {
	vsw, m := startVirtual("m4300-16x")
	defer vsw.Stop()                                     //nolint:errcheck // nothing to do about it
	sw := newCLISwitch(vsw, m, netgearswitch.BackendSSH) // New with WithCLIPassword and WithBackend
	defer sw.Close()                                     //nolint:errcheck // nothing was changed
	ctx, cancel := context.WithTimeout(context.Background(), exampleTimeout)
	defer cancel()

	config, err := sw.GetIPv6Config(ctx)
	if err != nil {
		log.Fatal(err)
	}
	if config.Enabled != nil { // nil: the switch does not say
		fmt.Println("IPv6 is on:", *config.Enabled)
	}
	for _, a := range config.Addresses {
		origin := "not known"
		if a.Origin != nil {
			origin = *a.Origin
		}
		fmt.Printf("%s/%d %s, origin %s\n", a.Address, a.PrefixLen, a.Scope, origin)
	}
	fmt.Println("gateways:", len(config.Gateways))
	// Output:
	// IPv6 is on: true
	// fe80::8e3b:adff:fe69:1c3b/64 link-local, origin not known
	// 2404:e80:a137:105::20/64 global, origin dhcp
	// gateways: 0
}
