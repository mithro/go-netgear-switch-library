package netgearswitch_test

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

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
		{"gsm7252ps", netgearswitch.BackendHTTP, "on the command line only"}, {"gsm7228ps", netgearswitch.BackendTelnet, "no manual describes the command line"},
		{"gsm7228ps", netgearswitch.BackendConsole, "use the SNMP backend"}, {"gs110emx", netgearswitch.BackendNSDP, "on the command line only"}, {"gs728tpp", netgearswitch.BackendSNMP, "no Netgear vendor OID"},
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

const cliAccessPassword = "test-login"

// cliAccess starts a switch with test-rw and test-ro, and returns a Switch that knows no
// community, as before SNMP is set up.
func cliAccess(t *testing.T, key string, backend netgearswitch.Backend, opts ...netgearswitch.SwitchOption) (*virtual.VirtualSwitch, *netgearswitch.Switch) {
	t.Helper()
	fake := []virtual.Option{virtual.WithCommunity("test-rw"), virtual.WithCLIPassword(cliAccessPassword)}
	if backend == netgearswitch.BackendConsole {
		fake = append(fake, virtual.WithConsole())
	}
	vsw := startfake.New(t, key, fake...)
	vsw.State.SNMPCommunities = append(vsw.State.SNMPCommunities,
		virtual.SNMPCommunitySim{Index: 2, Name: "test-ro", Address: "0.0.0.0", Mask: "0.0.0.0", Access: 1, Status: 1})
	if err := vsw.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = vsw.Stop() })
	opts = append([]netgearswitch.SwitchOption{netgearswitch.WithCLIPassword(cliAccessPassword), netgearswitch.WithBackend(backend),
		netgearswitch.WithSSHPort(vsw.SSHPort), netgearswitch.WithTelnetPort(vsw.TelnetPort)}, opts...)
	if backend == netgearswitch.BackendConsole {
		opts = append(opts, netgearswitch.WithConsole(fmt.Sprintf("tcp://127.0.0.1:%d", vsw.ConsolePort), 0))
	}
	sw, err := netgearswitch.New(mustModel(t, key), vsw.Host, opts...)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = sw.Close() })
	return vsw, sw
}

// SNMP can be set up over the command line, and then works.
func TestFacadeSNMPAccessOverTheCommandLine(t *testing.T) {
	t.Parallel()
	for _, key := range []string{"gsm7252ps", "m4300-24x", "m4300-16x"} {
		for _, backend := range []netgearswitch.Backend{netgearswitch.BackendSSH, netgearswitch.BackendTelnet, netgearswitch.BackendConsole} {
			t.Run(key+"/"+string(backend), func(t *testing.T) {
				t.Parallel()
				ctx := t.Context()
				vsw, sw := cliAccess(t, key, backend)
				added, err := sw.AddSNMPCommunity(ctx, netgearswitch.NewSNMPCommunityName("test-new"),
					netgearswitch.SNMPCommunitySettings{Access: netgearswitch.SNMPReadWrite, AllowFrom: "127.0.0.0/8"}, netgearswitch.Write{})
				if err != nil || added.After == nil || added.After.Position != 3 {
					t.Fatalf("%v, %v", added, err)
				}
				list, err := sw.GetSNMPAccess(ctx)
				if err != nil || len(list.Communities) != 3 || list.Communities[2].Name.Reveal() != "test-new" || !list.UsersNotRead {
					t.Fatalf("%v, %v", list, err)
				}
				if strings.Contains(strings.Join(list.Warnings, "\n"), "telnet") != (backend == netgearswitch.BackendTelnet) {
					t.Errorf("warnings: %q", list.Warnings)
				}
				changed, err := sw.ChangeSNMPCommunity(ctx, netgearswitch.SNMPCommunityRef{Position: model.Ptr(3)}, netgearswitch.SNMPCommunitySettings{Access: netgearswitch.SNMPReadOnly}, netgearswitch.Write{})
				if err != nil || changed.After.Access != netgearswitch.SNMPReadOnly {
					t.Errorf("%v, %v", changed, err)
				}
				// Over SNMP it is the same list.
				over, err := netgearswitch.New(mustModel(t, key), fmt.Sprintf("%s:%d", vsw.Host, vsw.SnmpPort), netgearswitch.WithSNMPCommunity("test-rw"))
				if err != nil {
					t.Fatal(err)
				}
				list, err = over.GetSNMPAccess(ctx)
				if err != nil || len(list.Communities) != 3 || list.UsersNotRead || list.Communities[2].AllowFrom != "127.0.0.0/8" || list.Communities[2].Access != netgearswitch.SNMPReadOnly {
					t.Errorf("over SNMP: %v, %v", list, err)
				}
				if _, err = sw.RemoveSNMPCommunity(ctx, netgearswitch.SNMPCommunityRef{Position: model.Ptr(3)}, netgearswitch.Write{}); err != nil {
					t.Error(err)
				}
				if _, err = sw.RemoveSNMPCommunity(ctx, netgearswitch.SNMPCommunityRef{Position: model.Ptr(1)}, netgearswitch.Write{}); !errors.Is(err, netgearswitch.ErrLockOut) {
					t.Errorf("the last with write access: %v", err)
				}
			})
		}
	}
}

// What the program uses over SNMP needs Force on the command line, and no more.
func TestFacadeGuardsItsCommunitiesOnTheCommandLine(t *testing.T) {
	t.Parallel()
	rw := func(name string) netgearswitch.SwitchOption {
		return netgearswitch.WithSNMPWriteCommunityResolver(func() (*string, error) { return &name, nil })
	}
	unknown := netgearswitch.WithSNMPWriteCommunityResolver(func() (*string, error) { return nil, errors.New("no such file") })
	for name, tc := range map[string]struct {
		opts []netgearswitch.SwitchOption
		says string
	}{
		"none":                 {nil, ""},
		"another":              {[]netgearswitch.SwitchOption{netgearswitch.WithSNMPCommunity("test-x"), rw("test-rw")}, ""},
		"reads":                {[]netgearswitch.SwitchOption{netgearswitch.WithSNMPCommunity("test-ro"), rw("test-rw")}, "this program itself uses it"},
		"writes":               {[]netgearswitch.SwitchOption{netgearswitch.WithSNMPCommunity("test-x"), rw("test-ro")}, "this program itself uses it"},
		"cannot be found":      {[]netgearswitch.SwitchOption{unknown}, "not known whether"},
		"a client":             {[]netgearswitch.SwitchOption{netgearswitch.WithSNMPClient(snmp.NewGoSNMPClient("192.0.2.1", "test-ro"))}, "this program itself uses it"},
		"a client for writes":  {[]netgearswitch.SwitchOption{netgearswitch.WithSNMPWriteClient(snmp.NewGoSNMPClient("192.0.2.1", "test-ro"))}, "this program itself uses it"},
		"a silent client":      {[]netgearswitch.SwitchOption{netgearswitch.WithSNMPClient(struct{ snmp.Client }{})}, "not known whether"},
		"silent, but for both": {[]netgearswitch.SwitchOption{netgearswitch.WithSNMPWriteClient(struct{ snmp.WriteClient }{})}, "not known whether"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			_, sw := cliAccess(t, "m4300-24x", netgearswitch.BackendTelnet, tc.opts...)
			ref := netgearswitch.SNMPCommunityRef{Position: model.Ptr(2)}
			_, err := sw.RemoveSNMPCommunity(t.Context(), ref, netgearswitch.Write{})
			if tc.says == "" {
				if err != nil {
					t.Error(err)
				}
				return
			}
			if !errors.Is(err, netgearswitch.ErrLockOut) || !strings.Contains(err.Error(), tc.says) {
				t.Errorf("without Force: %v", err)
			}
			if _, err = sw.RemoveSNMPCommunity(t.Context(), ref, netgearswitch.Write{Force: true}); err != nil {
				t.Errorf("with Force: %v", err)
			}
		})
	}
}

// cutter passes on a connection until the client has sent word, and then ends it. It
// takes others afterwards if again is true. The answer to word still comes if answered is.
// typed returns all that clients have sent, once the switch has it.
func cutter(t *testing.T, to, word string, again, answered bool) (port int, typed func() string) {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	var mu sync.Mutex
	var all strings.Builder
	go func() {
		for cut := false; ; {
			client, err := l.Accept()
			if err != nil {
				return
			}
			server, err := net.Dial("tcp", to)
			if err != nil || cut && !again {
				_ = client.Close()
				continue
			}
			var deaf atomic.Bool
			go func() {
				chunk := make([]byte, 256)
				for {
					n, err := server.Read(chunk)
					if err != nil {
						return
					}
					if !deaf.Load() {
						_, _ = client.Write(chunk[:n])
					}
				}
			}()
			var sent []byte
			chunk := make([]byte, 256)
			for {
				n, err := client.Read(chunk)
				sent = append(sent, chunk[:n]...)
				mu.Lock()
				all.Write(chunk[:n])
				mu.Unlock()
				last := !cut && strings.Contains(string(sent), word+"\r")
				deaf.Store(last && !answered)
				if _, writeErr := server.Write(chunk[:n]); err != nil || writeErr != nil {
					break
				}
				if last {
					cut = true
					time.Sleep(200 * time.Millisecond) // for the switch to carry it out
					break
				}
			}
			_ = client.Close()
			_ = server.Close()
		}
	}()
	return l.Addr().(*net.TCPAddr).Port, func() string {
		mu.Lock()
		defer mu.Unlock()
		return all.String()
	}
}

// The connection ends with a command that has the name in it. No error shows it, and a new
// connection tells what is set.
func TestFacadeLosesTheCommandLineInAChange(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		word  string
		again bool
		says  string
		state int
		heard bool
	}{
		"created":         {"snmp-server community test-new", true, "which CAN BE USED. To remove it, use remove_snmp_community with position 3, backend \"telnet\"", 1, false},
		"out of service":  {"mode test-new", true, "cannot be used; to finish it, use change_snmp_community with position 3, inactive", 2, false},
		"no way to look":  {"snmp-server community test-new", false, "NOT KNOWN", 1, false},
		"the first table": {"show snmpcommunity", false, "nothing was copied or changed", 0, false},
		"between the two": {"snmp-server community test-new", true, "which CAN BE USED", 1, true},
		"after the visit": {"no snmp-server community mode test-new", true, "", 1, true},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			vsw, _ := cliAccess(t, "m4300-24x", netgearswitch.BackendTelnet)
			port, _ := cutter(t, fmt.Sprintf("%s:%d", vsw.Host, vsw.TelnetPort), tc.word, tc.again, tc.heard)
			sw, err := netgearswitch.New(mustModel(t, "m4300-24x"), "127.0.0.1", netgearswitch.WithCLIPassword(cliAccessPassword),
				netgearswitch.WithBackend(netgearswitch.BackendTelnet), netgearswitch.WithTelnetPort(port))
			if err != nil {
				t.Fatal(err)
			}
			_, err = sw.AddSNMPCommunity(t.Context(), netgearswitch.NewSNMPCommunityName("test-new"),
				netgearswitch.SNMPCommunitySettings{Access: netgearswitch.SNMPReadOnly, AllowFrom: "192.0.2.0/24"}, netgearswitch.Write{})
			if (err == nil) != (tc.says == "") || err != nil && !strings.Contains(err.Error(), tc.says) {
				t.Errorf("%v, want %q", err, tc.says)
			}
			_, readErr := sw.GetPorts(t.Context()) // and none of the next one
			for _, err := range []error{err, readErr, sw.Close()} {
				if text := fmt.Sprintf("%v %+v %#v", err, err, err); strings.Contains(text, "test-") {
					t.Errorf("a name is in %s", text)
				}
			}
			vsw.State.LockState()
			defer vsw.State.UnlockState()
			if n := len(vsw.State.SNMPCommunities); n != 2+min(tc.state, 1) || tc.state > 0 && vsw.State.SNMPCommunities[2].Status != tc.state {
				t.Errorf("the switch has %v", vsw.State.SNMPCommunities)
			}
		})
	}
}
