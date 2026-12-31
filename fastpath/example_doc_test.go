package fastpath_test

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/mithro/go-netgear-switch-library/fastpath"
	"github.com/mithro/go-netgear-switch-library/model"
	"github.com/mithro/go-netgear-switch-library/virtual"
)

// Read the VLAN table over telnet. The switch here is a fake on a loopback
// port; for a real one, use its address and spec.TelnetPort.
func ExampleReader_GetVLANs() {
	fake, err := virtual.NewVirtualSwitch("gsm7252ps")
	if err != nil {
		panic(err)
	}
	if err := fake.Start(); err != nil {
		panic(err)
	}
	defer func() { _ = fake.Stop() }()

	m, err := model.GetModel("gsm7252ps")
	if err != nil {
		panic(err)
	}
	spec, err := fastpath.CLISpec(m)
	if err != nil {
		panic(err)
	}
	transport, err := fastpath.NewTelnetTransport(fastpath.TelnetConfig{
		Host:     fake.Host,
		Port:     fake.TelnetPort,
		Username: "admin",
		Password: "password",
	})
	if err != nil {
		panic(err)
	}
	session := fastpath.NewShellDriver(transport, fastpath.ShellDriverConfig{
		EnableCmd:    spec.EnableCmd,
		PagingOffCmd: spec.PagingOffCmd,
	})
	defer func() { _ = session.Close() }()

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := session.Setup(ctx); err != nil {
		panic(err)
	}

	reader, err := fastpath.NewReader(session, m)
	if err != nil {
		panic(err)
	}
	vlans, err := reader.GetVLANs(ctx)
	if err != nil {
		panic(err)
	}
	for _, v := range vlans {
		if v.VlanID == 90 {
			fmt.Println("name:", *v.Name)
			fmt.Println("port 11 is a member:", slices.Contains(v.MemberPorts, 11))
		}
	}
	// Output:
	// name: iot
	// port 11 is a member: true
}

// transcript is a Session that answers every command with saved output.
type transcript string

func (t transcript) Run(context.Context, string) (string, error) { return string(t), nil }

func (t transcript) RunSCPCopy(context.Context, string, string) (string, error) {
	return string(t), nil
}

func (t transcript) RunWriteMemory(context.Context, string, bool) (string, error) {
	return string(t), nil
}

func (transcript) RunReload(context.Context, string) error {
	return fastpath.ErrCliCommandRejected
}

func (t transcript) Close() error { return nil }

// Parse command output that was saved earlier, by giving the Reader a Session
// that replays it. No switch or connection is involved.
func ExampleNewReader_savedOutput() {
	saved := transcript(`
Interface Configuration Status... Static
IP Address....................... 192.0.2.10
Subnet Mask...................... 255.255.255.0
Default Gateway.................. 192.0.2.1
Configured IPv4 Protocol......... None
`)

	m, err := model.GetModel("gsm7252ps")
	if err != nil {
		panic(err)
	}
	reader, err := fastpath.NewReader(saved, m)
	if err != nil {
		panic(err)
	}
	cfg, err := reader.GetMgmtIP(context.Background())
	if err != nil {
		panic(err)
	}
	fmt.Println(cfg.Mode, *cfg.Address, *cfg.Netmask, *cfg.Gateway)
	// Output:
	// static 192.0.2.10 255.255.255.0 192.0.2.1
}

// Interface names depend on the model, and on gsm7228ps also on the port.
func ExampleCliModelSpec_Iface() {
	for _, key := range []string{"m4300-24x", "gsm7228ps"} {
		m, err := model.GetModel(key)
		if err != nil {
			panic(err)
		}
		spec, err := fastpath.CLISpec(m)
		if err != nil {
			panic(err)
		}
		fmt.Println(key, spec.Iface(7))
	}
	fmt.Println(fastpath.CLISpecs["gsm7228ps"].Iface(49))
	// Output:
	// m4300-24x 1/0/7
	// gsm7228ps 1/g7
	// 1/xg49
}

// Name a port and read the name back, over telnet. A Writer checks every change itself.
func ExampleWriter_SetPortDescription() {
	vsw, err := virtual.NewVirtualSwitch("gsm7252ps")
	if err != nil {
		panic(err)
	}
	if err := vsw.Start(); err != nil {
		panic(err)
	}
	defer func() { _ = vsw.Stop() }()

	m, err := model.GetModel("gsm7252ps")
	if err != nil {
		panic(err)
	}
	spec, err := fastpath.CLISpec(m)
	if err != nil {
		panic(err)
	}
	transport, err := fastpath.NewTelnetTransport(fastpath.TelnetConfig{
		Host:     vsw.Host,
		Port:     vsw.TelnetPort,
		Username: "admin",
		Password: "password",
	})
	if err != nil {
		panic(err)
	}
	session := fastpath.NewShellDriver(transport, fastpath.ShellDriverConfig{
		EnableCmd:    spec.EnableCmd,
		PagingOffCmd: spec.PagingOffCmd,
	})
	defer func() { _ = session.Close() }()

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := session.Setup(ctx); err != nil {
		panic(err)
	}
	writer, err := fastpath.NewWriter(session, m, fastpath.WithProtectedPorts(49, 50))
	if err != nil {
		panic(err)
	}
	fmt.Println("port 7:", writer.SetPortDescription(ctx, 7, "printer", false))

	err = writer.SetPortEnabled(ctx, 49, false, false)
	fmt.Println("port 49 off, refused:", errors.Is(err, model.ErrProtectedPort))
	// Output:
	// port 7: <nil>
	// port 49 off, refused: true
}
