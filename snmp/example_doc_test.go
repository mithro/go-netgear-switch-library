package snmp_test

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/mithro/go-netgear-switch-library/model"
	"github.com/mithro/go-netgear-switch-library/snmp"
	"github.com/mithro/go-netgear-switch-library/virtual"
)

// Read the VLANs of a simulated GSM7252PS. For a real switch, only the address
// and community given to NewGoSNMPClient change.
func ExampleReader_GetVLANs() {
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
	client := snmp.NewGoSNMPClient(fmt.Sprintf("%s:%d", vsw.Host, vsw.SnmpPort), "public")
	reader, err := snmp.NewReader(client, m)
	if err != nil {
		panic(err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	vlans, err := reader.GetVLANs(ctx)
	if err != nil {
		panic(err)
	}
	for _, v := range vlans {
		if v.VlanID == 90 {
			fmt.Println("name:", *v.Name)
			fmt.Println("tagged ports:", v.TaggedPorts)
		}
	}
	// Output:
	// name: iot
	// tagged ports: [11 12 46 47 49 50 51]
}

// Read the event log. The year 1970 means that the switch has no clock set and
// counts from its start.
func ExampleReader_GetEventLog() {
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
	client := snmp.NewGoSNMPClient(fmt.Sprintf("%s:%d", vsw.Host, vsw.SnmpPort), "public")
	reader, err := snmp.NewReader(client, m)
	if err != nil {
		panic(err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	log, err := reader.GetEventLog(ctx)
	if err != nil {
		panic(err)
	}
	fmt.Println("events since the switch started:", log.Total)
	fmt.Println("events still held:", len(log.Events))
	fmt.Println("newest:", log.Events[0].TimeText, log.Events[0].Message)
	// Output:
	// events since the switch started: 12137
	// events still held: 256
	// newest: MAY 23 03:59:34 1970 Link Down: 1/0/16
}

// The first bit is port 1, so 0xC0 is ports 1 and 2.
func ExampleDecodePortBitmap() {
	fmt.Println(snmp.DecodePortBitmap([]byte{0xC0, 0x01}))
	// Output: [1 2 16]
}

// Name a port. The client's community must be one that may write. A Writer reads every
// change back.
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
	client := snmp.NewGoSNMPClient(fmt.Sprintf("%s:%d", vsw.Host, vsw.SnmpPort), "public")
	writer, err := snmp.NewWriter(client, m, snmp.WithProtectedPorts(49, 50))
	if err != nil {
		panic(err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	fmt.Println("port 7:", writer.SetPortDescription(ctx, 7, "printer", false))

	err = writer.SetPortEnabled(ctx, 49, false, false)
	fmt.Println("port 49 off, refused:", errors.Is(err, model.ErrProtectedPort))
	// Output:
	// port 7: <nil>
	// port 49 off, refused: true
}
