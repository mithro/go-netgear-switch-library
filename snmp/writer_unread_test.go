package snmp

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/mithro/go-netgear-switch-library/model"
)

// vlanTable is a switch with VLANs, whose answer to a change may be lost.
type vlanTable struct {
	names  map[int]string
	sent   error  // what a change gives
	acts   bool   // whether the switch carries it out all the same
	unread bool   // whether nothing can be read after it
	named  string // what a new VLAN is called then, or "" for lab
	sets   int
	reads  int // after the change
}

func (s *vlanTable) Get(context.Context, []string) ([]Row, error) { return nil, nil }

func (s *vlanTable) Walk(_ context.Context, base string) ([]Row, error) {
	if s.sets > 0 && base == Dot1qVlanStaticName {
		s.reads++
	}
	if s.sets > 0 && s.unread {
		return nil, errSNMP("no answer to the read")
	}
	var rows []Row
	if base == Dot1qVlanStaticName {
		for id, name := range s.names {
			rows = append(rows, Row{OID: fmt.Sprintf("%s.%d", base, id), Value: []byte(name)})
		}
	}
	return rows, nil
}

func (s *vlanTable) Set(ctx context.Context, vb SetVarbind) error {
	return s.SetMany(ctx, []SetVarbind{vb})
}

func (s *vlanTable) SetMany(_ context.Context, vbs []SetVarbind) error {
	s.sets++
	if s.acts && len(vbs) == 1 {
		delete(s.names, 5)
	} else if s.acts {
		s.names[5] = cmp.Or(s.named, "lab")
	}
	return s.sent
}

// After a lost answer the VLANs are read once, and the error says what is there, or that
// there is none if the change is.
func TestVlanWhoseAnswerIsLostIsLookedFor(t *testing.T) {
	lost, refused := errSNMP("no usable answer"), refusedError{errSNMP("inconsistentValue")}
	for name, tt := range map[string]struct {
		remove bool
		there  string // the name of VLAN 5 before, or ""
		s      vlanTable
		want   string // "" for no error
		reads  int
	}{
		"create, done":             {false, "", vlanTable{sent: lost, acts: true}, "", 1},
		"create, not done":         {false, "", vlanTable{sent: lost}, "VLAN 5 was not there", 1},
		"create, was there before": {false, "lab", vlanTable{sent: lost}, `VLAN 5 was there, as before, with the name "lab"`, 1},
		"create, not renamed":      {false, "x", vlanTable{sent: lost}, `VLAN 5 was there, as before, with the name "x"`, 1},
		"create, renamed":          {false, "x", vlanTable{sent: lost, acts: true}, "", 1},
		"create, another name":     {false, "", vlanTable{sent: lost, acts: true, named: "y"}, `VLAN 5 was there, with the name "y"`, 1},
		"create, unread":           {false, "", vlanTable{sent: lost, acts: true, unread: true}, "whether VLAN 5 is there now could not be read either", 1},
		"create, refused":          {false, "", vlanTable{sent: refused}, "inconsistentValue", 0},
		"delete, done":             {true, "lab", vlanTable{sent: lost, acts: true}, "", 1},
		"delete, not done":         {true, "lab", vlanTable{sent: lost}, `VLAN 5 was there, as before, with the name "lab"`, 1},
		"delete, unread":           {true, "lab", vlanTable{sent: lost, acts: true, unread: true}, "whether VLAN 5 is there now could not be read either", 1},
		"delete, refused":          {true, "lab", vlanTable{sent: refused}, "inconsistentValue", 0},
	} {
		s := tt.s
		s.names = map[int]string{1: "default"}
		if tt.there != "" {
			s.names[5] = tt.there
		}
		m, err := model.GetModel("gsm7252ps")
		if err != nil {
			t.Fatal(err)
		}
		w, err := NewWriter(&s, m)
		if err != nil {
			t.Fatal(err)
		}
		if tt.remove {
			err = w.DeleteVlan(t.Context(), 5, true)
		} else {
			err = w.CreateVlan(t.Context(), 5, "lab")
		}
		if (err == nil) != (tt.want == "") || err != nil && (!strings.Contains(err.Error(), tt.want) || !errors.Is(err, tt.s.sent) || errors.Is(err, model.ErrNotReadBack)) {
			t.Errorf("%s: %v, want %q", name, err, tt.want)
		}
		if s.sets != 1 || (s.reads > 0) != (tt.reads > 0) {
			t.Errorf("%s: %d changes sent, and read %d times afterwards", name, s.sets, s.reads)
		}
	}
}

func TestAfterSteps(t *testing.T) {
	lost := errSNMP("no usable answer")
	if err := afterSteps("VLAN 5 of port 3", nil, lost); !errors.Is(err, lost) || err.Error() != lost.Error() {
		t.Errorf("before any step: %v", err)
	}
	err := afterSteps("VLAN 5 of port 3", []string{"the allowed VLANs", "the native VLAN"}, lost)
	if !errors.Is(err, lost) || !strings.HasPrefix(err.Error(), "VLAN 5 of port 3: the switch accepted the allowed VLANs and the native VLAN, but the change stopped after that") {
		t.Errorf("after two steps: %v", err)
	}
	// Each column that a plan can write has a name.
	for _, mode := range []model.VlanMode{model.VlanTagged, model.VlanUntagged} {
		plan, err := PlanSwitchportMembership(5, 3, mode, nil, nil, nil, []int{1}, []int{1, 5})
		if err != nil {
			t.Fatal(err)
		}
		for _, vb := range plan.Varbinds {
			if switchportColumns[strings.TrimSuffix(vb.OID, ".3")] == "" {
				t.Errorf("%s has no name", vb.OID)
			}
		}
	}
}

// failingClient fails the SET with the number set, or after a SET the walk of the table walk
// with the number at, counted from 1, and later ones.
type failingClient struct {
	*scriptedWriteClient
	set  int
	walk string
	at   int
	seen int
}

func (c *failingClient) Set(ctx context.Context, vb SetVarbind) error {
	return c.SetMany(ctx, []SetVarbind{vb})
}

func (c *failingClient) SetMany(ctx context.Context, vbs []SetVarbind) error {
	_ = c.scriptedWriteClient.SetMany(ctx, vbs)
	if len(c.calls) == c.set {
		return errSNMP("no usable answer")
	}
	return nil
}

func (c *failingClient) Walk(ctx context.Context, base string) ([]Row, error) {
	if len(c.calls) > 0 && base == c.walk {
		if c.seen++; c.seen >= c.at {
			return nil, errSNMP("no answer to the read")
		}
	}
	return c.scriptedWriteClient.Walk(ctx, base)
}

// A membership is written in several requests on some models, and checked with two reads.
func TestSetVlanMembershipThatStopsPartWay(t *testing.T) {
	for name, tt := range map[string]struct {
		model    string
		client   failingClient
		accepted string // the steps before the one that failed, or "" for none
		unread   bool
	}{
		"bitmaps, first":       {"gsm7228ps", failingClient{set: 1}, "", false},
		"bitmaps, second":      {"gsm7228ps", failingClient{set: 2}, "the list of its members", false},
		"bitmaps, interfaces":  {"gsm7252ps", failingClient{walk: IfType, at: 2}, "", true}, // the first is for the VLANs,
		"switchport, first":    {"m4300-24x", failingClient{set: 1}, "", false},
		"switchport, second":   {"m4300-24x", failingClient{set: 2}, "the allowed VLANs", false},
		"switchport, third":    {"m4300-24x", failingClient{set: 3}, "the allowed VLANs and the native VLAN", false},
		"switchport, readback": {"m4300-24x", failingClient{walk: Dot1qVlanStaticName}, "", true},
	} {
		m, err := model.GetModel(tt.model)
		if err != nil {
			t.Fatal(err)
		}
		tt.client.scriptedWriteClient = newScriptedWriteClient(vlanTables(5, []int{1}, []int{1}), applyVlanBitmaps)
		w, err := NewWriter(&tt.client, m)
		if err != nil {
			t.Fatal(err)
		}
		err = w.SetVlanMembership(t.Context(), 5, 3, model.VlanTagged, true)
		if !errors.Is(err, model.ErrSNMP) || errors.Is(err, model.ErrNotReadBack) != tt.unread {
			t.Errorf("%s: %v", name, err)
			continue
		}
		if says := strings.Contains(err.Error(), "the switch accepted "+tt.accepted+", but the change stopped after that"); says != (tt.accepted != "") {
			t.Errorf("%s: %v, want that %q was accepted", name, err, tt.accepted)
		}
	}
}
