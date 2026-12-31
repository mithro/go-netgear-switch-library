package nsdp_test

import (
	"context"
	"fmt"
	"time"

	"github.com/mithro/go-netgear-switch-library/model"
	"github.com/mithro/go-netgear-switch-library/nsdp"
	"github.com/mithro/go-netgear-switch-library/virtual"
)

// Read everything a simulated GS110EMX reports. For a real switch, give
// NewUDPClient its address and leave out both port options.
func ExampleReader_GetDevice() {
	vsw, err := virtual.NewVirtualSwitch("gs110emx")
	if err != nil {
		panic(err)
	}
	if err := vsw.Start(); err != nil {
		panic(err)
	}
	defer func() { _ = vsw.Stop() }()

	m, err := model.GetModel("gs110emx")
	if err != nil {
		panic(err)
	}
	client, err := nsdp.NewUDPClient(vsw.Host,
		nsdp.WithServerPort(vsw.NsdpPort),
		nsdp.WithClientPort(0),
		nsdp.WithTimeout(10*time.Second),
	)
	if err != nil {
		panic(err)
	}
	reader, err := nsdp.NewReader(client, m)
	if err != nil {
		panic(err)
	}

	dev, err := reader.GetDevice(context.Background())
	if err != nil {
		panic(err)
	}
	fmt.Println("model:", dev.Model)
	fmt.Println("host name:", *dev.Hostname)
	for _, p := range dev.PortStatus {
		if mbps := p.Speed.SpeedMbps(); mbps != 0 {
			fmt.Printf("port %d: %d Mbit/s\n", p.PortID, mbps)
		}
	}
	// Output:
	// model: GS110EMX
	// host name: sw-netgear-gs110emx1
	// port 6: 100 Mbit/s
	// port 8: 1000 Mbit/s
	// port 9: 10000 Mbit/s
	// port 10: 10000 Mbit/s
}

// Encode a request for the model name and decode it again.
func ExamplePacket_Encode() {
	clientMAC := []byte{0x02, 0, 0, 0, 0, 0x01}
	req := nsdp.BuildReadRequest(clientMAC, nil, 1, []nsdp.Tag{nsdp.TagModel})
	data, err := req.Encode()
	if err != nil {
		panic(err)
	}
	fmt.Printf("entries: % x\n", data[nsdp.HeaderSize:])

	pkt, err := nsdp.DecodePacket(data)
	if err != nil {
		panic(err)
	}
	fmt.Println(pkt.Op, "number", pkt.Sequence)
	// Output:
	// entries: 00 01 00 00 ff ff 00 00
	// READ_REQUEST number 1
}

// The value holds the port, a speed code (5 is 1000 Mbit/s) and flow control.
func ExampleParsePortStatus() {
	st, err := nsdp.ParsePortStatus([]byte{8, 5, 1})
	if err != nil {
		panic(err)
	}
	fmt.Println(st.PortID, st.Speed.SpeedMbps(), *st.FlowControl)
	// Output: 8 1000 true
}

// Change the host name of a simulated GS110EMX. Writes need the switch's password.
func ExampleWriter_SetHostname() {
	vsw, err := virtual.NewVirtualSwitch("gs110emx")
	if err != nil {
		panic(err)
	}
	if err := vsw.Start(); err != nil {
		panic(err)
	}
	defer func() { _ = vsw.Stop() }()

	m, err := model.GetModel("gs110emx")
	if err != nil {
		panic(err)
	}
	client, err := nsdp.NewUDPClient(vsw.Host,
		nsdp.WithServerPort(vsw.NsdpPort),
		nsdp.WithClientPort(0),
	)
	if err != nil {
		panic(err)
	}
	writer, err := nsdp.NewWriter(client, m, "password")
	if err != nil {
		panic(err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := writer.SetHostname(ctx, "sw-lab", false); err != nil {
		panic(err)
	}
	reader, err := nsdp.NewReader(client, m)
	if err != nil {
		panic(err)
	}
	fmt.Println(reader.GetHostname(ctx))
	// Output:
	// sw-lab <nil>
}
