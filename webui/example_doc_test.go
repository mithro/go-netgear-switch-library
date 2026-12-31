package webui_test

import (
	"context"
	"fmt"
	"time"

	"github.com/mithro/go-netgear-switch-library/model"
	"github.com/mithro/go-netgear-switch-library/virtual"
	"github.com/mithro/go-netgear-switch-library/webui"
)

// Example reads the PoE status of a gs305ep. The switch here is a fake one
// from package virtual; for a real one, pass its address and password to
// NewHTTPClient.
func Example() {
	vsw, err := virtual.NewVirtualSwitch("gs305ep")
	if err != nil {
		panic(err)
	}
	if err := vsw.Start(); err != nil {
		panic(err)
	}
	defer func() { _ = vsw.Stop() }()

	m, err := model.GetModel("gs305ep")
	if err != nil {
		panic(err)
	}
	spec, err := webui.HTTPSpec(m)
	if err != nil {
		panic(err)
	}
	host := fmt.Sprintf("%s:%d", vsw.Host, vsw.HTTPPort)
	client := webui.NewHTTPClient(host, "password", spec)
	defer func() { _ = client.Close() }() // logs out
	reader, err := webui.NewReader(client, m)
	if err != nil {
		panic(err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	statuses, err := reader.GetPoE(ctx)
	if err != nil {
		panic(err)
	}
	for _, s := range statuses {
		fmt.Printf("port %d: enabled=%v state=%s\n", s.Port, s.AdminEnabled, s.Detect)
	}
	// Output:
	// port 1: enabled=true state=delivering
	// port 2: enabled=true state=searching
	// port 3: enabled=true state=searching
	// port 4: enabled=false state=disabled
}

// ExampleMergeHashMD5 computes the password field of a Plus switch login.
func ExampleMergeHashMD5() {
	loginPage := `<input type="hidden" id="rand" name="rand" value="12">`
	rand, ok := webui.ParseLoginRand(loginPage)
	fmt.Println(rand, ok)
	fmt.Println(webui.Merge("abc", rand))
	fmt.Println(webui.MergeHashMD5("abc", rand))
	// Output:
	// 12 true
	// a1b2c
	// 4e139ff700155ff7297c623482b6564c
}

// ExampleParseMembership decodes the membership field of a gs105pe
// VLAN page and encodes it again with one port changed.
func ExampleParseMembership() {
	page := `<input type="hidden" name="hiddenMem" id="hiddenMem" value="11233">`
	modes, err := webui.ParseMembership(page, 5)
	if err != nil {
		panic(err)
	}
	fmt.Println("port 3:", modes[3])
	fmt.Println("port 5:", modes[5])

	modes[5] = model.VlanTagged
	fmt.Println(webui.MembershipHiddenMem(modes, 5))
	// Output:
	// port 3: tagged
	// port 5: excluded
	// 11232
}

// ExampleWriter_SetPoE turns the power of a port off. A Writer reads every change back.
func ExampleWriter_SetPoE() {
	vsw, err := virtual.NewVirtualSwitch("gs305ep")
	if err != nil {
		panic(err)
	}
	if err := vsw.Start(); err != nil {
		panic(err)
	}
	defer func() { _ = vsw.Stop() }()

	m, err := model.GetModel("gs305ep")
	if err != nil {
		panic(err)
	}
	spec, err := webui.HTTPSpec(m)
	if err != nil {
		panic(err)
	}
	client := webui.NewHTTPClient(fmt.Sprintf("%s:%d", vsw.Host, vsw.HTTPPort), "password", spec)
	defer func() { _ = client.Close() }() // logs out
	writer, err := webui.NewWriter(client, m, webui.WithProtectedPorts(5))
	if err != nil {
		panic(err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := writer.SetPoE(ctx, 1, false, false); err != nil {
		panic(err)
	}
	fmt.Println("port 1 supplies no power now")
	// Output:
	// port 1 supplies no power now
}
