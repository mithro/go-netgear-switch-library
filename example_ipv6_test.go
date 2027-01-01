package netgearswitch_test

import (
	"context"
	"errors"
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

// Another address for the management interface of a GSM7252PS, and then the old one away.
func ExampleSwitch_SetIPv6Address() {
	vsw, m := startVirtual("gsm7252ps")
	defer vsw.Stop()                                     //nolint:errcheck // nothing to do about it
	sw := newCLISwitch(vsw, m, netgearswitch.BackendSSH) // New with WithCLIPassword and WithBackend
	defer sw.Close()                                     //nolint:errcheck // the changes were read back
	ctx, cancel := context.WithTimeout(context.Background(), exampleTimeout)
	defer cancel()

	if _, err := sw.SetIPv6Address(ctx, "2001:db8::2", 64, netgearswitch.Write{}); err != nil {
		log.Fatal(err) // if it says NOT KNOWN, look with GetIPv6Config before trying again
	}
	result, err := sw.SetIPv6Address(ctx, "2001:db8::3", 64, netgearswitch.Write{})
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println("changed:", result.Changed, "addresses:", len(result.Before.Addresses), "to", len(result.After.Addresses))

	// Without Force this is refused if it is the address that sw is connected to.
	result, err = sw.DeleteIPv6Address(ctx, "2001:db8::2", 64, netgearswitch.Write{})
	if errors.Is(err, netgearswitch.ErrLockOut) {
		log.Fatal("connect to another address first: ", err)
	}
	if err != nil {
		log.Fatal(err)
	}
	for _, warning := range result.Warnings { // that it is not saved, for one
		_ = warning // show it to somebody
	}
	fmt.Println("changed:", result.Changed, "addresses:", len(result.Before.Addresses), "to", len(result.After.Addresses))
	// Output:
	// changed: true addresses: 3 to 4
	// changed: true addresses: 4 to 3
}
