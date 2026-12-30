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
	sent    []string
}

func (s *wrongPage) Run(ctx context.Context, command string) (string, error) {
	s.sent = append(s.sent, command)
	if other, ok := s.instead[command]; ok {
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
			if !errors.Is(err, fastpath.ErrCliCommandRejected) || !strings.Contains(err.Error(), tt.says) {
				t.Errorf("%s: %s = %v, want %q", key, name, err, tt.says)
			}
			if i := slices.IndexFunc(s.sent, func(c string) bool { return !strings.HasPrefix(c, "show ") }); i >= 0 {
				t.Errorf("%s: %s sent %q after a wrong page", key, name, s.sent[i])
			}
		}
	}
}
