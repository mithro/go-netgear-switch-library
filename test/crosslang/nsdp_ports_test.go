//go:build crosslang

package crosslang

import (
	"context"
	"os"
	"testing"

	"github.com/mithro/go-netgear-switch-library/model"
	"github.com/mithro/go-netgear-switch-library/virtual"
)

// TestNSDPClientsHaveTheirOwnPorts makes the system choose client ports from
// very few, where a client that may share one soon gets the port of Python's
// fake, and then never sees the reply. It must not run beside other tests.
func TestNSDPClientsHaveTheirOwnPorts(t *testing.T) {
	const setting = "/proc/sys/net/ipv4/ip_local_port_range" // of our namespace
	before, err := os.ReadFile(setting)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(setting, []byte("40000 40007"), 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := os.WriteFile(setting, before, 0); err != nil {
			t.Error(err)
		}
	})
	const requests = 60 // a client that shares misses them all once in 3000 runs
	m, err := model.GetModel("gs105pe")
	if err != nil {
		t.Fatal(err)
	}
	t.Run("Go library", func(t *testing.T) {
		provider := &PythonFakeProvider{}
		t.Cleanup(func() { _ = provider.CloseAll() })
		ep, err := provider.StartModel(context.Background(), m.Key)
		if err != nil {
			t.Fatal(err)
		}
		sw := buildSwitch(t, ep, m, model.BackendNSDP)
		defer func() { _ = sw.Close() }()
		ctx, cancel := context.WithTimeout(context.Background(), suiteTimeout)
		defer cancel()
		for i := range requests {
			if _, err := sw.GetPVIDs(ctx); err != nil {
				t.Fatalf("request %d: %v", i, err)
			}
		}
	})
	t.Run("Python library", func(t *testing.T) {
		provider := &virtual.GoFakeProvider{}
		t.Cleanup(func() { _ = provider.CloseAll() })
		ep, err := provider.StartModel(context.Background(), m.Key)
		if err != nil {
			t.Fatal(err)
		}
		payload := cc3Payload{Model: m.Key, Go: cc3GoEndpoints{Host: ep.Host, NsdpPort: ep.NsdpPort}}
		for range requests {
			payload.Triples = append(payload.Triples, cc3Triple{Backend: "nsdp", Op: "get_pvids"})
		}
		for i, r := range runCC3Driver(context.Background(), t, payload) {
			if !r.Equal {
				t.Fatalf("request %d: %+v", i, r)
			}
		}
	})
}
