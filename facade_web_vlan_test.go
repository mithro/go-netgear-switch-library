package netgearswitch_test

import (
	"context"
	"errors"
	"reflect"
	"strconv"
	"strings"
	"testing"

	netgearswitch "github.com/mithro/go-netgear-switch-library"
	"github.com/mithro/go-netgear-switch-library/capabilities"
	"github.com/mithro/go-netgear-switch-library/fastpath"
	"github.com/mithro/go-netgear-switch-library/model"
	"github.com/mithro/go-netgear-switch-library/virtual"
	"github.com/mithro/go-netgear-switch-library/webui"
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

// Deleting a VLAN needs force on every backend if a protected port has it as its
// PVID, even if the port is not a member.
func TestDeleteVlanThatIsAProtectedPortsPVID(t *testing.T) {
	const vlan, protected = 77, 3
	ctx := context.Background()
	deleteVlan, err := capabilities.OperationByName("delete_vlan")
	if err != nil {
		t.Fatal(err)
	}
	tested := 0
	for _, m := range model.Models() {
		if !m.Verified {
			continue
		}
		vsw, err := virtual.NewVirtualSwitch(m.Key)
		if err != nil {
			t.Fatal(err)
		}
		if err := vsw.Start(); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = vsw.Stop() })
		for b, sw := range newOSClients(t, vsw, m, netgearswitch.WithProtectedPorts(protected)) {
			if !capabilities.For(m, b, deleteVlan).Supported() {
				continue
			}
			want, text := model.ErrProtectedPort, "is the PVID of protected port(s) [3]"
			if m.Key == "gs305ep" && b == model.BackendHTTP { // whose page does not show it
				want, text = model.ErrHTTPUnexpectedPage, "no PVID is marked for port 3"
			}
			vsw.State.LockState()
			vsw.State.Vlans[vlan] = &virtual.VlanSim{Name: "x", Member: map[int]bool{}, Untagged: map[int]bool{}}
			vsw.State.Pvids[protected] = vlan
			vsw.State.UnlockState()
			err := sw.DeleteVlan(ctx, vlan, netgearswitch.Write{})
			if !errors.Is(err, want) || !strings.Contains(err.Error(), text) || vsw.State.Vlans[vlan] == nil {
				t.Errorf("%s over %s: %v, want a refusal", m.Key, b, err)
			}
			tested++
		}
	}
	if tested < 19 {
		t.Errorf("only %d combinations of model and backend were tested", tested)
	}
}

// Reading one VLAN gives what reading all of them does.
func TestGetVLANIsOneOfGetVLANs(t *testing.T) {
	ctx := context.Background()
	for _, m := range model.Models() {
		if !m.Verified {
			continue
		}
		vsw, err := virtual.NewVirtualSwitch(m.Key)
		if err != nil {
			t.Fatal(err)
		}
		if err := vsw.Start(); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = vsw.Stop() })
		readers := map[string]interface {
			GetVLANs(context.Context) ([]model.VLANInfo, error)
			GetVLAN(context.Context, int) (*model.VLANInfo, error)
		}{}
		if spec, err := webui.HTTPSpec(m); err == nil {
			plain := *spec
			plain.Secure = false // the fake has no TLS
			if readers["web UI"], err = webui.NewReader(webui.NewHTTPClient(httpHostOf(vsw), "password", &plain), m); err != nil {
				t.Fatal(err)
			}
		}
		if _, err := fastpath.CLISpec(m); err == nil {
			face, err := vsw.CliSession()
			if err != nil {
				t.Fatal(err)
			}
			if readers["command line"], err = fastpath.NewReader(face, m); err != nil {
				t.Fatal(err)
			}
		}
		for name, r := range readers {
			all, err := r.GetVLANs(ctx)
			if err != nil || len(all) < 2 {
				t.Errorf("%s, %s: %d VLANs, %v", m.Key, name, len(all), err)
			}
			for _, want := range all {
				if got, err := r.GetVLAN(ctx, want.VlanID); err != nil || got == nil || !reflect.DeepEqual(*got, want) {
					t.Errorf("%s, %s: VLAN %d is %+v (%v), want %+v", m.Key, name, want.VlanID, got, err, want)
				}
			}
			if got, err := r.GetVLAN(ctx, 4007); got != nil || err != nil {
				t.Errorf("%s, %s: VLAN 4007 is %+v, %v", m.Key, name, got, err)
			}
		}
	}
}

// countedSession counts the requests.
type countedSession struct {
	webui.Session
	requests int
}

func (c *countedSession) GetPage(ctx context.Context, path string) (string, error) {
	c.requests++
	return c.Session.GetPage(ctx, path)
}

func (c *countedSession) PostForm(ctx context.Context, path string, form map[string]string) (string, error) {
	c.requests++
	return c.Session.PostForm(ctx, path, form)
}

// The check for protected ports reads one VLAN, not each of them: a real switch had
// 102.
func TestDeleteVlanReadsLittleOverTheWeb(t *testing.T) {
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
	for _, c := range []struct {
		vlan  int
		ports []int
		want  int
	}{
		{141, nil, 3},       // the page, the delete, the page
		{121, []int{52}, 7}, // and the list, the shown VLAN, this one, the PVIDs
	} {
		session := &countedSession{Session: webui.NewHTTPClient(httpHostOf(vsw), "password", webui.HTTPSpecs[m.Key])}
		sw, err := netgearswitch.New(m, vsw.Host, netgearswitch.WithHTTPClient(session),
			netgearswitch.WithBackend(model.BackendHTTP), netgearswitch.WithProtectedPorts(c.ports...))
		if err != nil {
			t.Fatal(err)
		}
		if err := sw.DeleteVlan(context.Background(), c.vlan, netgearswitch.Write{}); err != nil {
			t.Errorf("VLAN %d: %v", c.vlan, err)
		}
		if session.requests != c.want {
			t.Errorf("VLAN %d with protected ports %v took %d requests, want %d", c.vlan, c.ports, session.requests, c.want)
		}
	}
}

func httpHostOf(vsw *virtual.VirtualSwitch) string {
	return vsw.Host + ":" + strconv.Itoa(vsw.HTTPPort)
}

// On the GS110EMX the web write was never tried on a real switch, so it is refused
// before any request. Once that is done, VlanRowsVerified is all that it needs.
func TestWebVLANOnGS110EMX(t *testing.T) {
	ctx := context.Background()
	m, err := model.GetModel("gs110emx")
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
	session := &countedSession{Session: webui.NewHTTPClient(httpHostOf(vsw), "password", webui.HTTPSpecs[m.Key])}
	sw, err := netgearswitch.New(m, vsw.Host, netgearswitch.WithHTTPClient(session), netgearswitch.WithProtectedPorts(10))
	if err != nil {
		t.Fatal(err)
	}
	http := model.Ptr(model.BackendHTTP)
	for _, force := range []bool{false, true} {
		o := netgearswitch.Write{Backend: http, Force: force}
		for op, err := range map[string]error{"create_vlan": sw.CreateVlan(ctx, 4007, "", o), "delete_vlan": sw.DeleteVlan(ctx, 121, o)} {
			if !errors.Is(err, model.ErrUnsupportedCapability) || !strings.Contains(err.Error(), op+" was never run on a real switch") {
				t.Errorf("%s: %v", op, err)
			}
		}
	}
	if session.requests != 0 {
		t.Errorf("%d requests were sent", session.requests)
	}

	spec := webui.HTTPSpecs[m.Key]
	spec.VlanRowsVerified = true
	t.Cleanup(func() { spec.VlanRowsVerified = false })
	o := netgearswitch.Write{Backend: http}
	if err := sw.CreateVlan(ctx, 4007, "", o); err != nil || vsw.State.Vlans[4007] == nil {
		t.Errorf("create: %v", err)
	}
	if err := sw.DeleteVlan(ctx, 4007, o); err != nil || vsw.State.Vlans[4007] != nil {
		t.Errorf("delete: %v", err)
	}
	vsw.State.Vlans[4008] = &virtual.VlanSim{Member: map[int]bool{10: true}, Untagged: map[int]bool{}}
	if err := sw.DeleteVlan(ctx, 4008, o); !errors.Is(err, model.ErrProtectedPort) || vsw.State.Vlans[4008] == nil {
		t.Errorf("deleting a VLAN with a protected port: %v", err)
	}
}

// That the switch lacks the VLAN says nothing against the page, so the error does not
// say that the gs305ep's page is assumed.
func TestMissingVLANIsNoHintAboutThePage(t *testing.T) {
	ctx := context.Background()
	m, err := model.GetModel("gs305ep")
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
	sw, err := netgearswitch.New(m, httpHostOf(vsw), netgearswitch.WithHTTPPassword("password"), netgearswitch.WithBackend(model.BackendHTTP))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = sw.Close() })
	for name, err := range map[string]error{
		"set_pvid":            sw.SetPVID(ctx, 1, 99, netgearswitch.Write{}),
		"set_vlan_membership": sw.SetVlanMembership(ctx, 99, 1, model.VlanTagged, netgearswitch.Write{}),
		"delete_vlan":         sw.DeleteVlan(ctx, 99, netgearswitch.Write{}),
	} {
		if !errors.Is(err, model.ErrHTTPUnexpectedPage) || !strings.Contains(err.Error(), "VLAN 99") || strings.Contains(err.Error(), "nsdp") {
			t.Errorf("%s: %v", name, err)
		}
	}
	if err := sw.CreateVlan(ctx, 1, "again", netgearswitch.Write{}); !errors.Is(err, model.ErrConfig) || strings.Contains(err.Error(), "nsdp") {
		t.Errorf("create_vlan of one that exists: %v", err)
	}
}
