package netgearswitch_test

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"

	netgearswitch "github.com/mithro/go-netgear-switch-library"
	"github.com/mithro/go-netgear-switch-library/fastpath"
	"github.com/mithro/go-netgear-switch-library/model"
	"github.com/mithro/go-netgear-switch-library/nsdp"
	"github.com/mithro/go-netgear-switch-library/snmp"
	"github.com/mithro/go-netgear-switch-library/webui"
)

var errCounted = errors.New("counted")

// counter counts every request of every backend, and answers none.
type counter struct{ sent int }

func (c *counter) count() error { c.sent++; return errCounted }

type countSNMP struct{ *counter }

func (c countSNMP) Get(context.Context, []string) ([]snmp.Row, error) { return nil, c.count() }
func (c countSNMP) Walk(context.Context, string) ([]snmp.Row, error)  { return nil, c.count() }
func (c countSNMP) Set(context.Context, snmp.SetVarbind) error        { return c.count() }
func (c countSNMP) SetMany(context.Context, []snmp.SetVarbind) error  { return c.count() }

type countNSDP struct{ *counter }

func (c countNSDP) Read(context.Context, []nsdp.Tag) (*nsdp.Packet, error) { return nil, c.count() }
func (c countNSDP) Write(context.Context, []nsdp.TLVEntry, string) (*nsdp.Packet, error) {
	return nil, c.count()
}

type countWeb struct{ *counter }

func (c countWeb) Login(context.Context) error                     { return c.count() }
func (c countWeb) GetPage(context.Context, string) (string, error) { return "", c.count() }
func (c countWeb) PostForm(context.Context, string, map[string]string) (string, error) {
	return "", c.count()
}
func (c countWeb) PostMultipart(context.Context, string, map[string]string, webui.MultipartFile) (string, error) {
	return "", c.count()
}
func (c countWeb) PostXML(context.Context, string, string) (string, error) { return "", c.count() }

type countCLI struct{ *counter }

func (c countCLI) Run(context.Context, string) (string, error)                  { return "", c.count() }
func (c countCLI) RunSCPCopy(context.Context, string, string) (string, error)   { return "", c.count() }
func (c countCLI) RunWriteMemory(context.Context, string, bool) (string, error) { return "", c.count() }
func (c countCLI) RunReload(context.Context, string) error                      { return c.count() }
func (c countCLI) Close() error                                                 { return nil }

// Every operation that takes a VLAN id, on every model and backend, refuses one
// outside 1-4094 before it sends anything, and lets 1 and 4094 through. Only the
// GSM7252PS's web page, which stops at 4093, refuses to create 4094 too.
func TestVLANIDRangeOnEveryBackend(t *testing.T) {
	ctx := context.Background()
	kinds := map[model.Backend]error{
		model.BackendSNMP: model.ErrSNMP, model.BackendNSDP: model.ErrNSDP, model.BackendHTTP: model.ErrHTTP,
		model.BackendSSH: fastpath.ErrCliCommandRejected, model.BackendTelnet: fastpath.ErrCliCommandRejected,
	}
	ops := map[string]func(*netgearswitch.Switch, int) error{
		"create": func(sw *netgearswitch.Switch, vlan int) error {
			return sw.CreateVlan(ctx, vlan, "x", netgearswitch.Write{})
		},
		"delete": func(sw *netgearswitch.Switch, vlan int) error {
			return sw.DeleteVlan(ctx, vlan, netgearswitch.Write{})
		},
		"delete with force": func(sw *netgearswitch.Switch, vlan int) error {
			return sw.DeleteVlan(ctx, vlan, netgearswitch.Write{Force: true})
		},
		"membership": func(sw *netgearswitch.Switch, vlan int) error {
			return sw.SetVlanMembership(ctx, vlan, 1, netgearswitch.VlanTagged, netgearswitch.Write{Force: true})
		},
		"PVID": func(sw *netgearswitch.Switch, vlan int) error {
			return sw.SetPVID(ctx, 1, vlan, netgearswitch.Write{Force: true})
		},
	}
	tried := map[string]bool{}
	for _, m := range model.Models() {
		for backend, kind := range kinds {
			if !m.HasBackend(backend) {
				continue
			}
			for name, op := range ops {
				for _, vlan := range []int{0, -1, 4095, 4096, 65537, 1, 4094} {
					what := fmt.Sprintf("%s over %s: %s VLAN %d", m.Key, backend, name, vlan)
					c := &counter{}
					sw, err := netgearswitch.New(m, "192.0.2.1", netgearswitch.WithBackend(backend), netgearswitch.WithProtectedPorts(1),
						netgearswitch.WithSNMPClient(countSNMP{c}), netgearswitch.WithSNMPWriteClient(countSNMP{c}),
						netgearswitch.WithNSDPClient(countNSDP{c}), netgearswitch.WithNSDPPassword("p"),
						netgearswitch.WithHTTPClient(countWeb{c}), netgearswitch.WithCLIClient(countCLI{c}))
					if err != nil {
						t.Fatal(err)
					}
					err = op(sw, vlan)
					refused := err != nil && strings.Contains(err.Error(), fmt.Sprintf("VLAN id must be 1-4094, got %d", vlan))
					if m.Key == "gsm7252ps" && backend == model.BackendHTTP && name == "create" && vlan == 4094 {
						if err == nil || !strings.Contains(err.Error(), "takes 1 to 4093") || !errors.Is(err, kind) || c.sent != 0 {
							t.Errorf("%s: err = %v after %d requests, want it refused", what, err, c.sent)
						}
						continue
					}
					switch valid := vlan == 1 || vlan == 4094; {
					case errors.Is(err, model.ErrUnsupportedCapability):
						if c.sent != 0 && !strings.HasPrefix(name, "delete") { // delete reads the VLANs first
							t.Errorf("%s: unsupported, after %d requests", what, c.sent)
						}
						continue
					case valid && (refused || c.sent == 0 || !errors.Is(err, errCounted)):
						t.Errorf("%s: err = %v after %d requests, want it sent", what, err, c.sent)
					case !valid && (!refused || c.sent != 0 || !errors.Is(err, kind)):
						t.Errorf("%s: err = %v after %d requests, want it refused as %v", what, err, c.sent, kind)
					}
					tried[string(backend)+" "+name] = true
				}
			}
		}
	}
	for backend := range kinds {
		for name := range ops {
			if !tried[string(backend)+" "+name] {
				t.Errorf("no model tries %s over %s", name, backend)
			}
		}
	}
}
