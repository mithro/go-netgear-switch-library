package model_test

import (
	"encoding/json"
	"errors"
	"fmt"

	"github.com/mithro/go-netgear-switch-library/model"
)

// What the registry knows about a model. Nothing is sent to a switch.
func ExampleGetModel() {
	m, err := model.GetModel("gsm7252ps")
	if err != nil {
		panic(err)
	}
	fmt.Println(m.DisplayName, m.PortCount, "ports,", m.PoEPortCount, "with PoE")
	fmt.Println("NSDP:", m.HasBackend(model.BackendNSDP), "command line:", m.HasCommandLine())

	_, err = model.GetModel("GSM7252PS") // keys are in lower case
	fmt.Println("unknown:", errors.Is(err, model.ErrUnknownModel))
	// Output:
	// GSM7252PS 52 ports, 48 with PoE
	// NSDP: false command line: true
	// unknown: true
}

// The models with a command line.
func ExampleModels() {
	for _, m := range model.Models() {
		if m.HasCommandLine() {
			fmt.Println(m.Key)
		}
	}
	// Output:
	// m4300-24x
	// m4300-16x
	// gsm7252ps
	// gsm7228ps
}

// A field is nil if the switch did not say. That is not the same as empty or zero.
func ExampleVLANInfo() {
	vlans := []model.VLANInfo{
		{VlanID: 10, Name: model.Ptr("office"), MemberPorts: []int{1, 2}, TaggedPorts: []int{2}, UntaggedPorts: []int{1}},
		{VlanID: 20, MemberPorts: []int{}, TaggedPorts: []int{}, UntaggedPorts: []int{}},
	}
	for _, v := range vlans {
		name := "name not known"
		if v.Name != nil {
			name = *v.Name
		}
		fmt.Println(v.VlanID, name)
	}
	text, err := json.Marshal(vlans[1])
	if err != nil {
		panic(err)
	}
	fmt.Println(string(text))
	// Output:
	// 10 office
	// 20 name not known
	// {"vlan_id":20,"name":null,"member_ports":[],"tagged_ports":[],"untagged_ports":[]}
}

// The newest events about one port.
func ExampleEventLog_ForPort() {
	log := model.EventLog{Total: 3, Events: []model.Event{
		{Message: "Link Down: 1/0/12"},
		{Message: "Link Up: 1/0/1"},
		{Message: "Link Up: 1/0/12"},
	}}
	newest, err := log.ForPort("1/0/12").Newest(1)
	if err != nil {
		panic(err)
	}
	for _, e := range newest.Events {
		fmt.Println(e.Message)
	}
	// Output:
	// Link Down: 1/0/12
}

// What a speed setting looks like as text.
func ExamplePortSpeed() {
	fmt.Println(model.AutoPortSpeed())
	fmt.Println(model.ForcedPortSpeed(100, true))
	// Output:
	// auto
	// 100M full-duplex
}

// The name of a community is a password, so printing it hides it.
func ExampleSNMPCommunityName() {
	name := model.NewSNMPCommunityName("example")
	fmt.Println(name, name.Len())
	fmt.Println(name.Is(model.NewSNMPCommunityName("Example")))
	// Output:
	// (hidden) 7
	// false
}

// The address and mask that a switch gets for an allowed network.
func ExampleParseSNMPAllowFrom() {
	for _, from := range []string{"192.0.2.0/24", "192.0.2.7", model.AnySNMPAddress} {
		address, mask, err := model.ParseSNMPAllowFrom(from)
		if err != nil {
			panic(err)
		}
		fmt.Println(address, mask)
	}
	// Output:
	// 192.0.2.0 255.255.255.0
	// 192.0.2.7 255.255.255.255
	// 0.0.0.0 0.0.0.0
}

// A write that was sent but does not read back. Before and After are for a person.
func ExampleWriteVerificationError() {
	var err error = fmt.Errorf("port 3: %w", &model.WriteVerificationError{Msg: "PoE is still on", Before: "on", After: "on"})
	var failed *model.WriteVerificationError
	if errors.As(err, &failed) {
		fmt.Println(failed.Msg, "- now:", failed.After)
	}
	// Output:
	// PoE is still on - now: on
}
