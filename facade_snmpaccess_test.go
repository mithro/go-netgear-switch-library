package netgearswitch_test

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"

	netgearswitch "github.com/mithro/go-netgear-switch-library"
	"github.com/mithro/go-netgear-switch-library/internal/startfake"
	"github.com/mithro/go-netgear-switch-library/model"
	"github.com/mithro/go-netgear-switch-library/snmp"
	"github.com/mithro/go-netgear-switch-library/virtual"
)

func accessSwitch(t *testing.T, key string, opts ...netgearswitch.SwitchOption) (*virtual.VirtualSwitch, *netgearswitch.Switch) {
	t.Helper()
	vsw := startfake.New(t, key, virtual.WithCommunity("test-rw"))
	vsw.State.SNMPCommunities = append(vsw.State.SNMPCommunities,
		virtual.SNMPCommunitySim{Index: 2, Name: "test-ro", Address: "0.0.0.0", Mask: "0.0.0.0", Access: 1, Status: 1})
	if err := vsw.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = vsw.Stop() })
	m, err := netgearswitch.GetModel(key)
	if err != nil {
		t.Fatal(err)
	}
	sw, err := netgearswitch.New(m, fmt.Sprintf("%s:%d", vsw.Host, vsw.SnmpPort), append([]netgearswitch.SwitchOption{
		netgearswitch.WithSNMPCommunity("test-ro"),
		netgearswitch.WithSNMPWriteCommunityResolver(func() (*string, error) { return model.Ptr("test-rw"), nil }),
	}, opts...)...)
	if err != nil {
		t.Fatal(err)
	}
	return vsw, sw
}

// The facade knows both of its communities, the one that it reads with and the one
// that it writes with.
func TestFacadeGuardsBothOfItsCommunities(t *testing.T) {
	ctx := context.Background()
	vsw, sw := accessSwitch(t, "gsm7252ps")
	access, err := sw.GetSNMPAccess(ctx)
	if err != nil || *access.Communities[0].ThisConnection || !*access.Communities[1].ThisConnection {
		t.Fatalf("%v, %v", access, err)
	}
	for position, says := range map[int]string{1: "this connection itself uses it", 2: "this program reads with it"} {
		_, err := sw.RemoveSNMPCommunity(ctx, netgearswitch.SNMPCommunityRef{Position: model.Ptr(position)}, netgearswitch.Write{})
		if !errors.Is(err, netgearswitch.ErrLockOut) || !strings.Contains(err.Error(), says) {
			t.Errorf("remove %d: %v", position, err)
		}
	}
	if _, err := sw.RemoveSNMPCommunity(ctx, netgearswitch.SNMPCommunityRef{Position: model.Ptr(2)}, netgearswitch.Write{Force: true}); err != nil {
		t.Errorf("with Force: %v", err)
	}
	vsw.State.LockState()
	defer vsw.State.UnlockState()
	if len(vsw.State.SNMPCommunities) != 1 {
		t.Errorf("left: %v", vsw.State.SNMPCommunities)
	}
}

// A Switch that was given no community to read with cannot say that it does not read with
// this one.
func TestFacadeWithoutAReadCommunity(t *testing.T) {
	ctx := context.Background()
	vsw, _ := accessSwitch(t, "gsm7252ps")
	sw, err := netgearswitch.New(mustModel(t, "gsm7252ps"), fmt.Sprintf("%s:%d", vsw.Host, vsw.SnmpPort),
		netgearswitch.WithSNMPWriteCommunityResolver(func() (*string, error) { return model.Ptr("test-rw"), nil }))
	if err != nil {
		t.Fatal(err)
	}
	ref := netgearswitch.SNMPCommunityRef{Position: model.Ptr(2)}
	if _, err := sw.RemoveSNMPCommunity(ctx, ref, netgearswitch.Write{}); !errors.Is(err, netgearswitch.ErrLockOut) || !strings.Contains(err.Error(), "not known whether this program reads with it") {
		t.Errorf("without Force: %v", err)
	}
	if _, err := sw.RemoveSNMPCommunity(ctx, ref, netgearswitch.Write{Force: true}); err != nil {
		t.Errorf("with Force: %v", err)
	}
}

func TestFacadeAsksAnInjectedReadClient(t *testing.T) {
	ctx := context.Background()
	remove := func(client func(host string) snmp.Client) error {
		vsw, _ := accessSwitch(t, "m4300-24x")
		host := fmt.Sprintf("%s:%d", vsw.Host, vsw.SnmpPort)
		sw, err := netgearswitch.New(mustModel(t, "m4300-24x"), host, netgearswitch.WithSNMPClient(client(host)),
			netgearswitch.WithSNMPWriteCommunityResolver(func() (*string, error) { return model.Ptr("test-rw"), nil }))
		if err != nil {
			t.Fatal(err)
		}
		_, err = sw.RemoveSNMPCommunity(ctx, netgearswitch.SNMPCommunityRef{Position: model.Ptr(2)}, netgearswitch.Write{})
		return err
	}
	if err := remove(func(host string) snmp.Client { return snmp.NewGoSNMPClient(host, "test-ro") }); err == nil || !strings.Contains(err.Error(), "this program reads with it") {
		t.Errorf("a client that tells: %v", err)
	}
	if err := remove(func(host string) snmp.Client {
		return struct{ snmp.Client }{snmp.NewGoSNMPClient(host, "test-ro")}
	}); err == nil || !strings.Contains(err.Error(), "not known whether this program") {
		t.Errorf("a client that does not: %v", err)
	}
}

func TestFacadeSNMPAccessElsewhere(t *testing.T) {
	ctx := context.Background()
	for _, tc := range []struct {
		model   string
		backend netgearswitch.Backend
		says    string
	}{
		{"gsm7252ps", netgearswitch.BackendHTTP, "over SNMP only"}, {"m4300-24x", netgearswitch.BackendSSH, "over SNMP only"},
		{"gs110emx", netgearswitch.BackendNSDP, "over SNMP only"}, {"gs728tpp", netgearswitch.BackendSNMP, "no Netgear vendor OID"},
		{"m7300", netgearswitch.BackendSNMP, "nobody has recorded"}, {"xs748t", netgearswitch.BackendSNMP, "nobody has recorded"},
	} {
		sw, err := netgearswitch.New(mustModel(t, tc.model), "192.0.2.1", netgearswitch.WithSNMPCommunity("test-ro"))
		if err != nil {
			t.Fatal(err)
		}
		w := netgearswitch.Write{Backend: &tc.backend}
		_, readErr := sw.GetSNMPAccess(ctx, netgearswitch.WithReadBackend(tc.backend))
		_, addErr := sw.AddSNMPCommunity(ctx, netgearswitch.NewSNMPCommunityName("test-new"), netgearswitch.SNMPCommunitySettings{Access: netgearswitch.SNMPReadOnly, AllowFrom: "any"}, w)
		_, changeErr := sw.ChangeSNMPCommunity(ctx, netgearswitch.SNMPCommunityRef{Position: model.Ptr(1)}, netgearswitch.SNMPCommunitySettings{AllowFrom: "any"}, w)
		_, removeErr := sw.RemoveSNMPCommunity(ctx, netgearswitch.SNMPCommunityRef{Position: model.Ptr(1)}, w)
		for _, err := range []error{readErr, addErr, changeErr, removeErr} {
			if !errors.Is(err, netgearswitch.ErrUnsupportedCapability) || !strings.Contains(err.Error(), tc.says) {
				t.Errorf("%s over %s: %v", tc.model, tc.backend, err)
			}
		}
	}
}
