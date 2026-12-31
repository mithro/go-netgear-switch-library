package netgearswitch_test

import (
	"net"
	"reflect"
	"strconv"
	"testing"

	netgearswitch "github.com/mithro/go-netgear-switch-library"
	"github.com/mithro/go-netgear-switch-library/capabilities"
	"github.com/mithro/go-netgear-switch-library/model"
	"github.com/mithro/go-netgear-switch-library/webui"
)

// Only the web login of the S3300 was seen to save the configuration.
func TestLoginWarning(t *testing.T) {
	for _, m := range model.Models() {
		sw, err := netgearswitch.New(m, "192.0.2.1")
		if err != nil {
			t.Fatal(err)
		}
		for _, b := range []model.Backend{model.BackendSNMP, model.BackendNSDP, model.BackendHTTP, model.BackendSSH, model.BackendTelnet} {
			if got, want := sw.LoginWarning(b) != "", m.Key == "gsm7228ps" && b == model.BackendHTTP; got != want {
				t.Errorf("%s over %s: %q", m.Key, b, sw.LoginWarning(b))
			}
		}
	}
}

// A read goes to the web UI of a model with SNMP only if the caller asks for that.
func TestNoReadPicksTheWebUI(t *testing.T) {
	const key = "gsm7228ps"
	vsw := startVirtualSwitch(t, key)
	m, err := model.GetModel(key)
	if err != nil {
		t.Fatal(err)
	}
	spec, err := webui.HTTPSpec(m)
	if err != nil {
		t.Fatal(err)
	}
	web := webui.NewHTTPClient(net.JoinHostPort(vsw.Host, strconv.Itoa(vsw.HTTPPort)), "password", spec)
	sw, err := netgearswitch.New(m, net.JoinHostPort(vsw.Host, strconv.Itoa(vsw.SnmpPort)), netgearswitch.WithSNMPCommunity("public"),
		netgearswitch.WithHTTPClient(web))
	if err != nil {
		t.Fatal(err)
	}
	answered := 0
	for _, op := range capabilities.ReadOperations {
		out := reflect.ValueOf(sw).MethodByName(operationFacadeMethod[op.Name]).Call([]reflect.Value{reflect.ValueOf(t.Context())})
		if out[len(out)-1].IsNil() {
			answered++
		}
	}
	if _, err := sw.Snapshot(t.Context()); err != nil {
		t.Error(err)
	}
	if n := vsw.Received().WebRequests; n != 0 || answered < 10 {
		t.Errorf("%d web requests, %d reads answered", n, answered)
	}
	if _, err := sw.GetPorts(t.Context(), netgearswitch.WithReadBackend(model.BackendHTTP)); err != nil || vsw.Received().WebRequests == 0 {
		t.Errorf("over the web UI, asked for: %v", err)
	}
}
