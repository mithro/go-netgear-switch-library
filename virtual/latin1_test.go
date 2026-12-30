package virtual

import (
	"context"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/mithro/go-netgear-switch-library/fastpath"
	"github.com/mithro/go-netgear-switch-library/model"
)

// checkTextThatIsNotASCII stores names as a switch does, byte by byte, and reads
// them over the command line. Each byte is one character, also where two of them
// are the UTF-8 of one, and the columns after a name stay where they are.
func checkTextThatIsNotASCII(t *testing.T, key string, open func(t *testing.T, st *State, m *model.SwitchModel) fastpath.Session) {
	t.Helper()
	for stored, want := range map[string]string{"B\xfcro": "Büro", "B\xc3\xbcro": "BÃ¼ro", "\xfc\xe4\xf6\xdf\xe9": "üäößé"} {
		sw, err := NewVirtualSwitch(key)
		if err != nil {
			t.Fatal(err)
		}
		m, err := model.GetModel(key)
		if err != nil {
			t.Fatal(err)
		}
		sw.State.Hostname = stored
		sw.State.Vlans[77] = &VlanSim{Name: stored, Member: map[int]bool{1: true}, Untagged: map[int]bool{}}
		r, err := fastpath.NewReader(open(t, sw.State, m), m)
		if err != nil {
			t.Fatal(err)
		}
		ctx := context.Background()
		if got, err := r.GetHostname(ctx); err != nil || got != want || !utf8.ValidString(got) {
			t.Errorf("%q: GetHostname = %q, %v, want %q", stored, got, err, want)
		}
		vlans, err := r.GetVLANs(ctx)
		if err != nil {
			t.Fatalf("%q: GetVLANs: %v", stored, err)
		}
		found := false
		for _, vlan := range vlans {
			if vlan.VlanID == 77 {
				found = vlan.Name != nil && *vlan.Name == want
			}
		}
		if !found {
			t.Errorf("%q: GetVLANs = %+v, want VLAN 77 named %q", stored, vlans, want)
		}
	}
}

func TestNamesThatAreNotASCIIAreValidText(t *testing.T) {
	for _, key := range cliModels {
		for kind, open := range socketShells {
			t.Run(kind+"/"+key, func(t *testing.T) {
				t.Parallel()
				checkTextThatIsNotASCII(t, key, func(t *testing.T, st *State, m *model.SwitchModel) fastpath.Session {
					return open(t, st, m, 20*time.Second)
				})
			})
		}
		t.Run("in process/"+key, func(t *testing.T) {
			checkTextThatIsNotASCII(t, key, func(_ *testing.T, st *State, m *model.SwitchModel) fastpath.Session {
				return NewCliFace(st, fastpath.CLISpecs[m.Key])
			})
		})
	}
}
