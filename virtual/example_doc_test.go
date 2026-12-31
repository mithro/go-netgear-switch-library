package virtual_test

import (
	"context"
	"fmt"
	"time"

	netgearswitch "github.com/mithro/go-netgear-switch-library"
	"github.com/mithro/go-netgear-switch-library/model"
	"github.com/mithro/go-netgear-switch-library/snmp"
	"github.com/mithro/go-netgear-switch-library/virtual"
)

// freePorts is the code under test in the example below.
func freePorts(ctx context.Context, sw *netgearswitch.Switch) ([]int, error) {
	ports, err := sw.GetPorts(ctx)
	if err != nil {
		return nil, err
	}
	var free []int
	for _, p := range ports {
		if !p.LinkUp {
			free = append(free, p.Port)
		}
	}
	return free, nil
}

// Testing your own code, here freePorts, which takes a [netgearswitch.Switch]. In a test,
// call t.Fatal in place of panic, and t.Cleanup in place of defer.
func ExampleVirtualSwitch() {
	vsw, err := virtual.NewVirtualSwitch("gs110emx")
	if err != nil {
		panic(err)
	}
	for number, port := range vsw.State.Ports {
		port.Link = number > 2 // so ports 1 and 2 are free
	}
	if err := vsw.Start(); err != nil {
		panic(err)
	}
	defer func() { _ = vsw.Stop() }()

	m, err := netgearswitch.GetModel("gs110emx")
	if err != nil {
		panic(err)
	}
	sw, err := netgearswitch.New(m, fmt.Sprintf("%s:%d", vsw.Host, vsw.HTTPPort),
		netgearswitch.WithHTTPPassword("password"), // of every fake
		netgearswitch.WithBackend(netgearswitch.BackendHTTP))
	if err != nil {
		panic(err)
	}
	defer func() { _ = sw.Close() }()

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	fmt.Println(freePorts(ctx, sw))
	// Output:
	// [1 2] <nil>
}

// Set up the device a test needs by editing State before Start. No lock is
// needed until the switch is running.
func ExampleVirtualSwitch_state() {
	vsw, err := virtual.NewVirtualSwitch("m4300-24x")
	if err != nil {
		panic(err)
	}
	vsw.State.Ports[1].Link = false
	vsw.State.Ports[2].Link = true
	vsw.State.Ports[2].Speed = 10000

	if err := vsw.Start(); err != nil {
		panic(err)
	}
	defer func() { _ = vsw.Stop() }()

	m, err := netgearswitch.GetModel("m4300-24x")
	if err != nil {
		panic(err)
	}
	sw, err := netgearswitch.New(m, fmt.Sprintf("%s:%d", vsw.Host, vsw.SnmpPort),
		netgearswitch.WithSNMPCommunity("public"))
	if err != nil {
		panic(err)
	}
	defer func() { _ = sw.Close() }()

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	ports, err := sw.GetPorts(ctx, netgearswitch.WithReadBackend(model.BackendSNMP))
	if err != nil {
		panic(err)
	}
	for _, p := range ports[:2] {
		fmt.Printf("port %d link up: %t\n", p.Port, p.LinkUp)
	}
	// Output:
	// port 1 link up: false
	// port 2 link up: true
}

// A write made through the library changes State, so a test can check what
// reached the device. Hold the State lock while the switch is running.
func ExampleState_LockState() {
	vsw, err := virtual.NewVirtualSwitch("gsm7252ps")
	if err != nil {
		panic(err)
	}
	if err := vsw.Start(); err != nil {
		panic(err)
	}
	defer func() { _ = vsw.Stop() }()

	adminUp := func() bool {
		vsw.State.LockState()
		defer vsw.State.UnlockState()
		return vsw.State.Ports[3].Admin
	}

	m, err := netgearswitch.GetModel("gsm7252ps")
	if err != nil {
		panic(err)
	}
	client := snmp.NewGoSNMPClient(fmt.Sprintf("%s:%d", vsw.Host, vsw.SnmpPort), "public")
	sw, err := netgearswitch.New(m, vsw.Host,
		netgearswitch.WithSNMPClient(client),
		netgearswitch.WithSNMPWriteClient(client))
	if err != nil {
		panic(err)
	}
	defer func() { _ = sw.Close() }()

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	fmt.Println("enabled before:", adminUp())
	backend := model.BackendSNMP
	if err := sw.SetPortEnabled(ctx, 3, false, netgearswitch.Write{Backend: &backend}); err != nil {
		panic(err)
	}
	fmt.Println("enabled after:", adminUp())
	// Output:
	// enabled before: true
	// enabled after: false
}
