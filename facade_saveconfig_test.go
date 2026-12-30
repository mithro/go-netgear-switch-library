package netgearswitch_test

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	netgearswitch "github.com/mithro/go-netgear-switch-library"
	"github.com/mithro/go-netgear-switch-library/virtual"
)

func saveRequests(vsw *virtual.VirtualSwitch) int {
	vsw.State.LockState()
	defer vsw.State.UnlockState()
	return vsw.State.SaveConfig.Requests
}

func TestFacadeSaveConfig(t *testing.T) {
	for _, key := range []string{"gsm7252ps", "gsm7228ps"} {
		t.Run(key, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), facadeTestTimeout)
			defer cancel()
			vsw := startVirtualSwitch(t, key)
			vsw.State.LockState()
			vsw.State.SaveConfig.InProcess = 2 * time.Second // long enough to be seen on a busy machine
			vsw.State.UnlockState()

			got, err := writableFacadeFor(t, vsw, key).SaveConfig(ctx, netgearswitch.Write{})
			if err != nil {
				t.Fatal(err)
			}
			if !got.Confirmed || got.ModelKey != key || got.WriteVerified {
				t.Errorf("result %+v, want confirmed and not verified on hardware", got)
			}
			if n := saveRequests(vsw); n != 1 {
				t.Errorf("%d save requests reached the switch, want 1", n)
			}
		})
	}
}

func TestFacadeSaveConfigTimeoutsOption(t *testing.T) {
	vsw := startVirtualSwitch(t, "gsm7252ps")
	vsw.State.LockState()
	vsw.State.SaveConfig.StatusOnSave = netgearswitch.SaveInProcess
	vsw.State.UnlockState()
	timeouts := netgearswitch.DefaultSaveConfigTimeouts()
	timeouts.Timeout = 100 * time.Millisecond

	got, err := writableFacadeFor(t, vsw, "gsm7252ps").SaveConfig(context.Background(), netgearswitch.Write{},
		netgearswitch.WithSaveConfigTimeouts(timeouts))
	var verr *netgearswitch.WriteVerificationError
	if !errors.As(err, &verr) || !strings.Contains(err.Error(), "within 0.1s") {
		t.Errorf("result %+v, error %v; want a timeout after 0.1s", got, err)
	}
}

// Another backend of a supported model refuses; it is never sent over SNMP.
func TestFacadeSaveConfigRefusesOtherBackends(t *testing.T) {
	vsw := startVirtualSwitch(t, "gsm7252ps")
	sw := writableFacadeFor(t, vsw, "gsm7252ps", netgearswitch.WithCLIPassword("unused"))
	for _, backend := range []netgearswitch.Backend{netgearswitch.BackendHTTP, netgearswitch.BackendSSH, netgearswitch.BackendTelnet} {
		_, err := sw.SaveConfig(context.Background(), netgearswitch.Write{Backend: &backend})
		if !errors.Is(err, netgearswitch.ErrUnsupportedCapability) || !strings.Contains(err.Error(), "SNMP only") {
			t.Errorf("%s: error = %v, want a refusal that says SNMP only", backend, err)
		}
	}
	if n := saveRequests(vsw); n != 0 {
		t.Errorf("%d save requests reached the switch, want none", n)
	}

	plus := startVirtualSwitch(t, "gs110emx")
	_, err := nsdpFacadeFor(t, plus, "gs110emx", withNSDPPassword("unused")).SaveConfig(context.Background(), netgearswitch.Write{})
	if !errors.Is(err, netgearswitch.ErrUnsupportedCapability) || !strings.Contains(err.Error(), "SNMP only") {
		t.Errorf("gs110emx: error = %v, want a refusal that says SNMP only", err)
	}
}
