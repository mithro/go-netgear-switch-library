package netgearswitch_test

import (
	"context"
	"errors"
	"strings"
	"testing"

	netgearswitch "github.com/mithro/go-netgear-switch-library"
	"github.com/mithro/go-netgear-switch-library/model"
)

const hostWithPassword = "admin:hunter2@192.0.2.1"

// wantHostRefused checks that hostWithPassword was refused without showing the
// password.
func wantHostRefused(t *testing.T, what string, err error) {
	t.Helper()
	if !errors.Is(err, model.ErrConfig) || strings.Contains(err.Error(), "hunter2") || !strings.Contains(err.Error(), "192.0.2.1") {
		t.Errorf("%s: err = %v, want ErrConfig naming the host without the password", what, err)
	}
}

// Everything a backend needs is configured, so only the host is left to refuse.
func TestAHostWithAPasswordIsRefused(t *testing.T) {
	for key, backends := range map[string][]model.Backend{
		"gsm7252ps": {model.BackendSNMP, model.BackendHTTP, model.BackendSSH, model.BackendTelnet},
		"gs305ep":   {model.BackendNSDP, model.BackendHTTP},
	} {
		m, err := model.GetModel(key)
		if err != nil {
			t.Fatal(err)
		}
		for _, backend := range backends {
			sw, err := netgearswitch.New(m, hostWithPassword, netgearswitch.WithBackend(backend), netgearswitch.WithSNMPCommunity("c"), netgearswitch.WithSNMPWriteCommunityResolver(func() (*string, error) { return model.Ptr("c"), nil }),
				netgearswitch.WithHTTPPassword("p"), netgearswitch.WithNSDPPassword("p"), netgearswitch.WithCLIPassword("p"))
			wantHostRefused(t, "New for "+string(backend), err)
			if sw != nil {
				t.Errorf("%s: New returned a Switch", backend)
			}
		}
		_, err = netgearswitch.FromConfig(netgearswitch.SwitchConfig{Model: m, Host: hostWithPassword})
		wantHostRefused(t, "FromConfig", err)
	}
	_, err := netgearswitch.DetectModel(context.Background(), hostWithPassword, netgearswitch.WithDetectCommunity("c"))
	wantHostRefused(t, "DetectModel", err)
	_, err = netgearswitch.DetectModel(context.Background(), hostWithPassword) // would name the host as lacking a community
	wantHostRefused(t, "DetectModel without a community", err)
	_, err = netgearswitch.LoadInventory(writeInventory(t, "[switches.a]\nmodel = \"gs305ep\"\nhost = \""+hostWithPassword+"\"\n", 0o600))
	wantHostRefused(t, "LoadInventory", err)
}
