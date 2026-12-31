package virtual_test

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"

	netgearswitch "github.com/mithro/go-netgear-switch-library"
	"github.com/mithro/go-netgear-switch-library/internal/startfake"
	"github.com/mithro/go-netgear-switch-library/model"
	"github.com/mithro/go-netgear-switch-library/nsdp"
	"github.com/mithro/go-netgear-switch-library/snmp"
	"github.com/mithro/go-netgear-switch-library/virtual"
	"github.com/mithro/go-netgear-switch-library/webui"
)

// ExampleState_fault loses the answer to the second change that a client asks for.
func ExampleState_fault() {
	vsw, err := virtual.NewVirtualSwitch("gsm7252ps")
	if err != nil {
		panic(err)
	}
	changes := 0
	vsw.State.Fault = func(r virtual.Request) virtual.Fault {
		if r.Over == "snmp" && r.Write {
			changes++
			if changes == 2 {
				return virtual.Fault{Kind: virtual.LoseAnswer}
			}
		}
		return virtual.Fault{}
	}
	if err := vsw.Start(); err != nil {
		panic(err)
	}
	defer func() { _ = vsw.Stop() }()

	client := snmp.NewGoSNMPClient(fmt.Sprintf("%s:%d", vsw.Host, vsw.SnmpPort), "public",
		snmp.WithTimeout(500*time.Millisecond), snmp.WithRetries(0))
	for _, name := range []string{"first", "second"} {
		err := client.Set(context.Background(), snmp.SetVarbind{OID: "1.3.6.1.2.1.1.5.0", Value: name, TypeLetter: "s"})
		fmt.Println(name, "answered:", err == nil)
	}
	vsw.State.LockState()
	defer vsw.State.UnlockState()
	fmt.Println("the switch is called", vsw.State.Hostname)
	// Output:
	// first answered: true
	// second answered: false
	// the switch is called second
}

// faultClient is a client that changes one thing over one interface.
type faultClient struct {
	model string
	port  func(*virtual.VirtualSwitch) int
	// change makes port 1 go off, or names the switch "changed".
	change func(ctx context.Context, sw *netgearswitch.Switch) error
	// refused is part of what the library says of the refusal.
	refused string
}

func portOff(ctx context.Context, sw *netgearswitch.Switch) error {
	return sw.SetPortEnabled(ctx, 1, false, netgearswitch.Write{Force: true})
}

var faultClients = map[model.Backend]faultClient{
	model.BackendSNMP:    {"gsm7252ps", func(v *virtual.VirtualSwitch) int { return v.SnmpPort }, portOff, "GenErr"},
	model.BackendHTTP:    {"gsm7252ps", func(v *virtual.VirtualSwitch) int { return v.HTTPPort }, portOff, "500"},
	model.BackendSSH:     {"gsm7252ps", func(v *virtual.VirtualSwitch) int { return v.SSHPort }, portOff, "Invalid input"},
	model.BackendTelnet:  {"gsm7252ps", func(v *virtual.VirtualSwitch) int { return v.TelnetPort }, portOff, "Invalid input"},
	model.BackendConsole: {"gsm7252ps", func(v *virtual.VirtualSwitch) int { return v.ConsolePort }, portOff, "Invalid input"},
	model.BackendNSDP: {"gs110emx", func(v *virtual.VirtualSwitch) int { return v.NsdpPort }, func(ctx context.Context, sw *netgearswitch.Switch) error {
		return sw.SetHostname(ctx, "changed", netgearswitch.Write{Force: true})
	}, "3"},
}

func faultSwitch(t *testing.T, vsw *virtual.VirtualSwitch, over model.Backend) *netgearswitch.Switch {
	t.Helper()
	m, err := model.GetModel(faultClients[over].model)
	if err != nil {
		t.Fatal(err)
	}
	address := net.JoinHostPort(vsw.Host, strconv.Itoa(faultClients[over].port(vsw)))
	opts := []netgearswitch.SwitchOption{netgearswitch.WithBackend(over)}
	switch over {
	case model.BackendSNMP:
		client := snmp.NewGoSNMPClient(address, "public", snmp.WithTimeout(time.Second), snmp.WithRetries(0))
		opts = append(opts, netgearswitch.WithSNMPClient(client), netgearswitch.WithSNMPWriteClient(client))
	case model.BackendNSDP:
		client, err := nsdp.NewUDPClient(vsw.Host, nsdp.WithServerPort(vsw.NsdpPort), nsdp.WithClientPort(0), nsdp.WithTimeout(time.Second))
		if err != nil {
			t.Fatal(err)
		}
		opts = append(opts, netgearswitch.WithNSDPClient(client), netgearswitch.WithNSDPPassword("password"))
	case model.BackendHTTP:
		spec, err := webui.HTTPSpec(m)
		if err != nil {
			t.Fatal(err)
		}
		opts = append(opts, netgearswitch.WithHTTPClient(webui.NewHTTPClient(address, "password", spec)))
	default:
		opts = append(opts, netgearswitch.WithCLIPassword("password"), netgearswitch.WithSSHPort(vsw.SSHPort),
			netgearswitch.WithTelnetPort(vsw.TelnetPort), netgearswitch.WithConsole("tcp://"+address, 0))
	}
	sw, err := netgearswitch.New(m, vsw.Host, opts...)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = sw.Close() })
	return sw
}

// Each fault, over each interface, does to the State and to the client what its comment
// says, once, and the switch goes on afterwards.
func TestFaults(t *testing.T) {
	const delay = 300 * time.Millisecond
	kinds := map[string]struct {
		fault       virtual.Fault
		acts, fails bool
	}{
		"none":        {virtual.Fault{}, true, false},
		"delay":       {virtual.Fault{Delay: delay}, true, false},
		"drop before": {virtual.Fault{Kind: virtual.DropBefore}, false, true},
		"drop after":  {virtual.Fault{Kind: virtual.DropAfter, Delay: delay}, true, true},
		"lose":        {virtual.Fault{Kind: virtual.LoseAnswer}, true, true},
		"cut":         {virtual.Fault{Kind: virtual.CutAnswer}, true, true},
		"refuse":      {virtual.Fault{Kind: virtual.Refuse}, false, true},
	}
	for over, client := range faultClients {
		for name, want := range kinds {
			t.Run(string(over)+"/"+name, func(t *testing.T) {
				t.Parallel()
				vsw := startfake.New(t, client.model, virtual.WithConsole())
				st := vsw.State
				st.Ports[1].Admin = true
				asked, last := 0, ""
				st.Fault = func(r virtual.Request) virtual.Fault {
					last = r.Text
					if r.Over != over {
						t.Errorf("asked about %+v", r)
					}
					if r.Write {
						if asked++; asked == 1 {
							return want.fault
						}
					}
					return virtual.Fault{}
				}
				if err := vsw.Start(); err != nil {
					t.Fatal(err)
				}
				defer func() { _ = vsw.Stop() }()
				sw := faultSwitch(t, vsw, over)
				ctx, cancel := context.WithTimeout(t.Context(), 4*time.Second)
				defer cancel()
				began := time.Now()
				err := client.change(ctx, sw)
				if took := time.Since(began); took < want.fault.Delay {
					t.Errorf("it took %v, less than the delay", took)
				}
				st.LockState()
				if asked == 0 || last == "" {
					t.Errorf("asked about %d changes, the last request was %q", asked, last)
				}
				if changed := !st.Ports[1].Admin || st.Hostname == "changed"; changed != want.acts {
					t.Errorf("changed: %v, want %v", changed, want.acts)
				}
				st.UnlockState()
				// Over SNMP and NSDP the library may find by reading that the change was made.
				if (err != nil) != want.fails && (err != nil || !want.acts) {
					t.Errorf("the client got %v", err)
				}
				if name == "refuse" && (err == nil || !strings.Contains(err.Error(), client.refused)) {
					t.Errorf("the client got %v, want %q in it", err, client.refused)
				}
				_, err = sw.GetHostname(t.Context())
				dropped := want.fault.Kind == virtual.DropBefore || want.fault.Kind == virtual.DropAfter || want.fault.Kind == virtual.CutAnswer
				if over == model.BackendConsole && dropped {
					// The login outlives the connection, in the mode it was in.
					if err == nil || !strings.Contains(err.Error(), "the console is in use") {
						t.Errorf("afterwards: %v", err)
					}
				} else if err != nil {
					t.Errorf("afterwards: %v", err)
				}
			})
		}
	}
}

// Another form of refusal than the usual one.
func TestFaultRefusalOfTheCallersChoice(t *testing.T) {
	for over, want := range map[model.Backend]struct {
		fault virtual.Fault
		text  string
	}{
		model.BackendSNMP:   {virtual.Fault{Kind: virtual.Refuse, Code: 17}, "NotWritable"},
		model.BackendNSDP:   {virtual.Fault{Kind: virtual.Refuse, Code: 0x0500}, "5"},
		model.BackendHTTP:   {virtual.Fault{Kind: virtual.Refuse, Code: 503, Text: "busy"}, "503"},
		model.BackendTelnet: {virtual.Fault{Kind: virtual.Refuse, Text: "ERROR: not today"}, "not today"},
	} {
		vsw := startfake.New(t, faultClients[over].model)
		vsw.State.Fault = func(r virtual.Request) virtual.Fault {
			if !r.Write {
				return virtual.Fault{}
			}
			return want.fault
		}
		if err := vsw.Start(); err != nil {
			t.Fatal(err)
		}
		err := faultClients[over].change(t.Context(), faultSwitch(t, vsw, over))
		if err == nil || !strings.Contains(err.Error(), want.text) {
			t.Errorf("%s: %v, want %q in it", over, err, want.text)
		}
		_ = vsw.Stop()
	}
}

// Half of a page arrives, and the client can see that it is not all.
func TestFaultCutPage(t *testing.T) {
	vsw := startfake.New(t, "gsm7252ps")
	if err := vsw.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = vsw.Stop() }()
	get := func() (string, error) {
		resp, err := http.Get(fmt.Sprintf("http://%s:%d/base/cheetah_login.html", vsw.Host, vsw.HTTPPort)) //nolint:noctx // a test
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = resp.Body.Close() }()
		body, err := io.ReadAll(resp.Body)
		return string(body), err
	}
	whole, err := get()
	if err != nil {
		t.Fatal(err)
	}
	vsw.State.LockState()
	vsw.State.Fault = func(virtual.Request) virtual.Fault { return virtual.Fault{Kind: virtual.CutAnswer} }
	vsw.State.UnlockState()
	if half, err := get(); err == nil || len(half) != len(whole)/2 || !strings.HasPrefix(whole, half) {
		t.Errorf("got %d of %d bytes, and %v", len(half), len(whole), err)
	}
}

// Neither an answer that is still to come nor a lost one holds up the other interfaces, or
// Stop.
func TestFaultsDoNotHoldUpTheRest(t *testing.T) {
	for over, client := range faultClients {
		for _, fault := range []virtual.Fault{{Delay: time.Hour}, {Kind: virtual.LoseAnswer}} {
			t.Run(fmt.Sprint(over, " ", fault.Kind), func(t *testing.T) {
				t.Parallel()
				vsw := startfake.New(t, client.model, virtual.WithConsole())
				asked := make(chan bool, 100)
				vsw.State.Fault = func(r virtual.Request) virtual.Fault {
					if r.Over != over || !r.Write {
						return virtual.Fault{}
					}
					asked <- true
					return fault
				}
				if err := vsw.Start(); err != nil {
					t.Fatal(err)
				}
				sw := faultSwitch(t, vsw, over)
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				done := make(chan error, 1)
				go func() { done <- client.change(ctx, sw) }()
				<-asked
				began := time.Now()
				for other := range faultClients {
					if other == over || faultClients[other].model != client.model {
						continue
					}
					if _, err := faultSwitch(t, vsw, other).GetHostname(t.Context()); err != nil {
						t.Errorf("%s: %v", other, err)
					}
				}
				if err := vsw.Stop(); err != nil {
					t.Error(err)
				}
				if took := time.Since(began); took > 30*time.Second {
					t.Errorf("reading and stopping took %v", took)
				}
				cancel()
				<-done
			})
		}
	}
}
