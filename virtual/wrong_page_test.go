package virtual

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/mithro/go-netgear-switch-library/fastpath"
	"github.com/mithro/go-netgear-switch-library/model"
)

// wrongPage is a session that answers some commands with the page of another item.
type wrongPage struct {
	*CliFace
	instead map[string]string // command -> the command whose answer it gets
	after   string            // the page is wrong only after this command
	sent    []string
}

func (s *wrongPage) Run(ctx context.Context, command string) (string, error) {
	s.sent = append(s.sent, command)
	if other, ok := s.instead[command]; ok && (s.after == "" || slices.Contains(s.sent, s.after)) {
		command = other
	}
	return s.CliFace.Run(ctx, command)
}

func TestAPageOfAnotherItemIsRefused(t *testing.T) {
	ctx := context.Background()
	for _, key := range cliModels {
		m, err := model.GetModel(key)
		if err != nil {
			t.Fatal(err)
		}
		spec := fastpath.CLISpecs[key]
		open := func() (*wrongPage, *fastpath.Reader, *fastpath.Writer) {
			sw, err := NewVirtualSwitch(key)
			if err != nil {
				t.Fatal(err)
			}
			sw.State.Vlans[76] = &VlanSim{Name: "VLAN ID: 77", Member: map[int]bool{}, Untagged: map[int]bool{}}
			sw.State.Vlans[77] = &VlanSim{Name: "other", Member: map[int]bool{}, Untagged: map[int]bool{}}
			s := &wrongPage{CliFace: NewCliFace(sw.State, spec), instead: map[string]string{}}
			r, err := fastpath.NewReader(s, m)
			if err != nil {
				t.Fatal(err)
			}
			w, err := fastpath.NewWriter(s, m)
			if err != nil {
				t.Fatal(err)
			}
			return s, r, w
		}
		for name, tt := range map[string]struct {
			asked, shown string
			call         func(*fastpath.Reader, *fastpath.Writer) error
			says         string
		}{
			"GetVLANs": {spec.VlanDetail(77), spec.VlanDetail(76), func(r *fastpath.Reader, _ *fastpath.Writer) error {
				_, err := r.GetVLANs(ctx)
				return err
			}, "asked for VLAN 77, but the switch showed VLAN 76"},
			"GetVLAN": {spec.VlanDetail(77), spec.VlanDetail(76), func(r *fastpath.Reader, _ *fastpath.Writer) error {
				_, err := r.GetVLAN(ctx, 77)
				return err
			}, "asked for VLAN 77, but the switch showed VLAN 76"},
			"SetPVID": {spec.VlanDetail(77), spec.VlanDetail(76), func(_ *fastpath.Reader, w *fastpath.Writer) error {
				return w.SetPVID(ctx, 1, 77, true)
			}, "asked for VLAN 77, but the switch showed VLAN 76"},
			"SetVLANMembership": {spec.VlanDetail(77), spec.VlanDetail(76), func(_ *fastpath.Reader, w *fastpath.Writer) error {
				return w.SetVLANMembership(ctx, 77, 1, model.VlanTagged, true)
			}, "asked for VLAN 77, but the switch showed VLAN 76"},
			"SetPortDescription": {spec.PortDescriptionShow(2), spec.PortDescriptionShow(1), func(_ *fastpath.Reader, w *fastpath.Writer) error {
				return w.SetPortDescription(ctx, 2, "text", true)
			}, `asked for the description of port ` + spec.Iface(2) + `, but the switch showed port "` + spec.Iface(1) + `"`},
		} {
			_, reader, writer := open()
			if err := tt.call(reader, writer); err != nil {
				t.Fatalf("%s: %s with the right pages: %v", key, name, err)
			}

			s, r, w := open()
			s.instead[tt.asked] = tt.shown
			err := tt.call(r, w)
			if !errors.Is(err, fastpath.ErrCliCommandRejected) || !errors.Is(err, fastpath.ErrCliWrongAnswer) || !strings.Contains(err.Error(), tt.says) {
				t.Errorf("%s: %s = %v, want %q", key, name, err, tt.says)
			}
			if i := slices.IndexFunc(s.sent, func(c string) bool { return !strings.HasPrefix(c, "show ") }); i >= 0 {
				t.Errorf("%s: %s sent %q after a wrong page", key, name, s.sent[i])
			}
		}
	}
}

// ErrCliCommandRejected alone would say that nothing was changed.
func TestAWrongPageAfterAWriteSaysThatItWasSent(t *testing.T) {
	ctx := context.Background()
	for _, key := range cliModels {
		m, err := model.GetModel(key)
		if err != nil {
			t.Fatal(err)
		}
		spec := fastpath.CLISpecs[key]
		network := spec.NetworkCmd
		for name, tt := range map[string]struct {
			asked, shown, what string
			write              func(*fastpath.Writer) error
		}{
			"SetPortDescription": {spec.PortDescriptionShow(2), spec.PortDescriptionShow(1), "the description of port 2",
				func(w *fastpath.Writer) error { return w.SetPortDescription(ctx, 2, "text", true) }},
			"SetPVID": {spec.PvidCmd, spec.PortStatusCmd, "the PVID of port 2",
				func(w *fastpath.Writer) error { return w.SetPVID(ctx, 2, 77, true) }},
			"SetVLANMembership": {spec.VlanDetail(77), spec.VlanDetail(1), "VLAN 77",
				func(w *fastpath.Writer) error { return w.SetVLANMembership(ctx, 77, 2, model.VlanTagged, true) }},
			"SetPortSpeed": {spec.PortStatusCmd, spec.PvidCmd, "the speed of port 2",
				func(w *fastpath.Writer) error { return w.SetPortSpeed(ctx, 2, model.ForcedPortSpeed(100, true), true) }},
			"SetFlowControl": {spec.PortStatusCmd, spec.PvidCmd, "the flow control of port 2",
				func(w *fastpath.Writer) error { return w.SetFlowControl(ctx, 2, true, true) }},
			"SetPortEnabled": {spec.PortStatusCmd, spec.PvidCmd, "the admin state of port 2",
				func(w *fastpath.Writer) error { return w.SetPortEnabled(ctx, 2, false, true) }},
			"SetHostname": {spec.HostsCmd, network, "the host name",
				func(w *fastpath.Writer) error { return w.SetHostname(ctx, "after", false) }},
			"SetSyslogEnabled": {spec.LoggingCmd, network, "the syslog settings",
				func(w *fastpath.Writer) error { return w.SetSyslogEnabled(ctx, true, false) }},
			"AddSyslogCollector": {spec.LoggingHostsCmd, network, "the syslog settings",
				func(w *fastpath.Writer) error { return w.AddSyslogCollector(ctx, "192.0.2.7", 514, 6, false) }},
			"SetMgmtIP": {network, spec.HostsCmd, "the management address",
				func(w *fastpath.Writer) error {
					return w.SetMgmtIP(ctx, "192.0.2.9", "255.255.255.0", "192.0.2.1", true)
				}},
			"SetPoE": {spec.PoeCmd, spec.PortStatusCmd, "PoE of port 2",
				func(w *fastpath.Writer) error { return w.SetPoE(ctx, 2, false, true) }},
			"SetPoEConfig": {spec.PoeConfigCmd, spec.PoeCmd, "the PoE configuration of port 2",
				func(w *fastpath.Writer) error {
					return w.SetPoEConfig(ctx, 2, model.PoEConfig{Priority: model.Ptr(model.PoEPriorityHigh)}, true)
				}},
			"CyclePoE": {spec.PoeCmd, spec.PortStatusCmd, "PoE of port 2",
				func(w *fastpath.Writer) error { return w.CyclePoE(ctx, 2, fastpath.DefaultPoeCycleTimeouts(), true) }},
			"ClearPoEFault": {spec.PoeCmd, spec.PortStatusCmd, "PoE of port 2",
				func(w *fastpath.Writer) error {
					return w.ClearPoEFault(ctx, 2, fastpath.DefaultPoeCycleTimeouts(), true)
				}},
			"RemoveSyslogCollector": {spec.LoggingHostsCmd, network, "the syslog settings",
				func(w *fastpath.Writer) error { return w.RemoveSyslogCollector(ctx, "192.0.2.8", false) }},
			"CreateVLAN": {spec.VlanBriefCmd, spec.PvidCmd, "VLAN 78",
				func(w *fastpath.Writer) error { return w.CreateVLAN(ctx, 78, "new") }},
			"DeleteVLAN": {spec.VlanBriefCmd, spec.PvidCmd, "VLAN 77",
				func(w *fastpath.Writer) error { return w.DeleteVLAN(ctx, 77, true) }},
		} {
			if strings.Contains(name, "PoE") && m.PoEPortCount == 0 || name == "SetPoEConfig" && spec.PoeConfigCmd == "" {
				continue
			}
			sw, err := NewVirtualSwitch(key)
			if err != nil {
				t.Fatal(err)
			}
			sw.State.Vlans[77] = &VlanSim{Name: "other", Member: map[int]bool{}, Untagged: map[int]bool{}}
			sw.State.Syslog.Collectors = append(sw.State.Syslog.Collectors, SyslogCollectorSim{Index: 7, Host: "192.0.2.8", Port: 514, Severity: 6})
			after := spec.ConfigureCmd
			if name == "CreateVLAN" || name == "DeleteVLAN" {
				after = spec.VlanDatabaseCmd
			}
			if name == "SetMgmtIP" { // some models change it in privileged mode
				exec, config := spec.MgmtIP("192.0.2.9", "255.255.255.0", "192.0.2.1")
				after = append(exec, config...)[0]
			}
			s := &wrongPage{CliFace: NewCliFace(sw.State, spec), instead: map[string]string{tt.asked: tt.shown}, after: after}
			w, err := fastpath.NewWriter(s, m)
			if err != nil {
				t.Fatal(err)
			}
			err = tt.write(w)
			if want := "the change to " + tt.what + " was sent, but could not be read back: "; !errors.Is(err, fastpath.ErrCliWrongAnswer) || !strings.HasPrefix(err.Error(), want) {
				t.Errorf("%s: %s = %v, want %q", key, name, err, want)
			}
			if !slices.Contains(s.sent, after) {
				t.Errorf("%s: %s sent only %q", key, name, s.sent)
			}
		}
	}
}

// Each read gets the page of every other one.
func TestAPageOfAnotherCommandIsRefused(t *testing.T) {
	ctx := context.Background()
	for _, key := range cliModels {
		m, err := model.GetModel(key)
		if err != nil {
			t.Fatal(err)
		}
		spec := fastpath.CLISpecs[key]
		reads := map[string]func(*fastpath.Reader) error{
			spec.PortStatusCmd:     func(r *fastpath.Reader) error { _, err := r.GetPorts(ctx); return err },
			spec.InterfaceStats(1): func(r *fastpath.Reader) error { _, err := r.GetStats(ctx); return err },
			spec.VlanBriefCmd:      func(r *fastpath.Reader) error { _, err := r.GetVLANs(ctx); return err },
			spec.VlanDetail(1):     func(r *fastpath.Reader) error { _, err := r.GetVLANs(ctx); return err },
			spec.PvidCmd:           func(r *fastpath.Reader) error { _, err := r.GetPVIDs(ctx); return err },
			spec.MacTableCmd:       func(r *fastpath.Reader) error { _, err := r.GetMACs(ctx); return err },
			spec.LldpCmd:           func(r *fastpath.Reader) error { _, err := r.GetLLDP(ctx); return err },
			spec.EnvironmentCmd:    func(r *fastpath.Reader) error { _, err := r.GetSensors(ctx); return err },
			spec.NetworkCmd:        func(r *fastpath.Reader) error { _, err := r.GetMgmtIP(ctx); return err },
			spec.UsersCmd:          func(r *fastpath.Reader) error { _, err := r.GetUsers(ctx); return err },
			spec.HTTPServiceCmd:    func(r *fastpath.Reader) error { _, err := r.GetServices(ctx); return err },
			spec.TelnetServiceCmd:  func(r *fastpath.Reader) error { _, err := r.GetServices(ctx); return err },
			spec.SSHServiceCmd:     func(r *fastpath.Reader) error { _, err := r.GetServices(ctx); return err },
			spec.HostsCmd:          func(r *fastpath.Reader) error { _, err := r.GetHostname(ctx); return err },
			spec.LoggingCmd:        func(r *fastpath.Reader) error { _, err := r.GetSyslog(ctx); return err },
			spec.LoggingHostsCmd:   func(r *fastpath.Reader) error { _, err := r.GetSyslog(ctx); return err },
			spec.VersionCmd:        func(r *fastpath.Reader) error { _, err := r.Identify(ctx); return err },
		}
		if m.PoEPortCount > 0 {
			reads[spec.PoeCmd] = func(r *fastpath.Reader) error { _, err := r.GetPoE(ctx); return err }
		}
		sw, err := NewVirtualSwitch(key)
		if err != nil {
			t.Fatal(err)
		}
		for asked, read := range reads {
			for shown := range reads {
				s := &wrongPage{CliFace: NewCliFace(sw.State, spec), instead: map[string]string{asked: shown}}
				r, err := fastpath.NewReader(s, m)
				if err != nil {
					t.Fatal(err)
				}
				if err := read(r); shown == asked && err != nil || shown != asked && !errors.Is(err, fastpath.ErrCliWrongAnswer) {
					t.Errorf("%s: %q answered with the page of %q: %v", key, asked, shown, err)
				}
			}
		}
	}
}
