package netgearswitch_test

import (
	"context"
	"errors"
	"strconv"
	"strings"
	"testing"

	netgearswitch "github.com/mithro/go-netgear-switch-library"
	"github.com/mithro/go-netgear-switch-library/capabilities"
	"github.com/mithro/go-netgear-switch-library/model"
	"github.com/mithro/go-netgear-switch-library/virtual"
)

// A VLAN of a GSM7252PS made and deleted over the web UI, with the rule for
// protected ports, and seen the same over every protocol.
func TestWebVLANOnGSM7252PS(t *testing.T) {
	const vlan, protected = 4007, 7
	ctx := context.Background()
	m, err := model.GetModel("gsm7252ps")
	if err != nil {
		t.Fatal(err)
	}
	vsw, err := virtual.NewVirtualSwitch(m.Key)
	if err != nil {
		t.Fatal(err)
	}
	if err := vsw.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = vsw.Stop() })
	clients := newOSClients(t, vsw, m)
	shown := func(want bool) {
		t.Helper()
		for _, b := range capabilities.BackendsFor(m) {
			vlans, err := clients[b].GetVLANs(ctx)
			if err != nil {
				t.Fatalf("%s: %v", b, err)
			}
			found := false
			for _, v := range vlans {
				if v.VlanID == vlan {
					found = true
					if v.Name == nil || *v.Name != "web made" || len(v.MemberPorts) != 0 {
						t.Errorf("%s shows %+v", b, v)
					}
				}
			}
			if found != want {
				t.Errorf("%s shows VLAN %d: %v, want %v", b, vlan, found, want)
			}
		}
	}

	sw, err := netgearswitch.New(m, httpHostOf(vsw), netgearswitch.WithHTTPPassword("password"),
		netgearswitch.WithBackend(model.BackendHTTP), netgearswitch.WithProtectedPorts(protected))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = sw.Close() })
	if err := sw.CreateVlan(ctx, vlan, "web made", netgearswitch.Write{}); err != nil {
		t.Fatal(err)
	}
	shown(true)

	vsw.State.Vlans[vlan].Member[protected] = true
	err = sw.DeleteVlan(ctx, vlan, netgearswitch.Write{})
	if !errors.Is(err, model.ErrProtectedPort) || !strings.Contains(err.Error(), "[7]") || vsw.State.Vlans[vlan] == nil {
		t.Errorf("deleting a VLAN with a protected port: %v", err)
	}
	if err := sw.DeleteVlan(ctx, vlan, netgearswitch.Write{Force: true}); err != nil {
		t.Fatal(err)
	}
	shown(false)
}

func httpHostOf(vsw *virtual.VirtualSwitch) string {
	return vsw.Host + ":" + strconv.Itoa(vsw.HTTPPort)
}
