package events

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"

	netgearswitch "github.com/mithro/go-netgear-switch-library"
	"github.com/mithro/go-netgear-switch-library/model"
	"github.com/mithro/go-netgear-switch-library/virtual"
)

func TestRead(t *testing.T) {
	vsw, err := virtual.NewVirtualSwitch("gsm7252ps")
	if err != nil {
		t.Fatal(err)
	}
	if err := vsw.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = vsw.Stop() })
	m, err := model.GetModel("gsm7252ps")
	if err != nil {
		t.Fatal(err)
	}
	sw, err := netgearswitch.New(m, fmt.Sprintf("%s:%d", vsw.Host, vsw.SnmpPort), netgearswitch.WithSNMPCommunity("public"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = sw.Close() })
	ctx := context.Background()

	log, err := Read(ctx, sw, nil, nil, 256)
	if err != nil || len(log.Events) != 256 {
		t.Fatalf("Read = %d events, %v; want 256", len(log.Events), err)
	}
	limited, err := Read(ctx, sw, nil, nil, 3)
	if err != nil || len(limited.Events) != 3 || limited.Total != log.Total || !reflect.DeepEqual(limited.Events, log.Events[:3]) {
		t.Errorf("limit 3 = %+v, %v; want the newest three", limited, err)
	}
	one, err := Read(ctx, sw, nil, model.Ptr(1), 256)
	if err != nil {
		t.Fatal(err)
	}
	name, err := sw.EventLogPortName(ctx, 1)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range one.Events {
		if !strings.Contains(e.Message, name) {
			t.Errorf("port 1 (%s) returned %q", name, e.Message)
		}
	}
	if _, err := Read(ctx, sw, nil, model.Ptr(9999), 256); !errors.Is(err, model.ErrConfig) {
		t.Errorf("port 9999 error = %v, want ErrConfig", err)
	}
	if _, err := Read(ctx, sw, model.Ptr(model.BackendHTTP), model.Ptr(1), 256); !errors.Is(err, model.ErrUnsupportedCapability) {
		t.Errorf("HTTP error = %v, want ErrUnsupportedCapability", err)
	}
}

func TestReadRefusesABadLimitFirst(t *testing.T) {
	// A nil switch proves nothing was asked of it.
	if _, err := Read(context.Background(), nil, nil, nil, 0); !errors.Is(err, model.ErrConfig) {
		t.Errorf("limit 0 error = %v, want ErrConfig", err)
	}
}
