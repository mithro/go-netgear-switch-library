package snmp_test

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/mithro/go-netgear-switch-library/model"
	"github.com/mithro/go-netgear-switch-library/snmp"
	"github.com/mithro/go-netgear-switch-library/virtual"
)

// lossyClient loses the answers to walks once a SET with the number from went out.
type lossyClient struct {
	*snmp.GoSNMPClient
	from, lost  int  // lost is how many, or -1 for all
	sets, walks int  // walks counts those that were lost
	unanswered  bool // the answer to that SET is lost too
}

func (c *lossyClient) SetMany(ctx context.Context, vbs []snmp.SetVarbind) error {
	c.sets++
	if err := c.GoSNMPClient.SetMany(ctx, vbs); err != nil || !c.unanswered || c.sets != c.from {
		return err
	}
	return fmt.Errorf("no answer to the SET: %w", model.ErrSNMP)
}

func (c *lossyClient) Walk(ctx context.Context, oid string) ([]snmp.Row, error) {
	if c.sets == c.from && (c.lost < 0 || c.walks < c.lost) {
		c.walks++
		return nil, fmt.Errorf("no answer: %w", model.ErrSNMP)
	}
	return c.GoSNMPClient.Walk(ctx, oid)
}

// A lost answer after a step is asked for again. If no answer comes at all, the error says
// what may be left and how to go on.
func TestSNMPCommunityReadBackThatFails(t *testing.T) {
	settings := model.SNMPCommunitySettings{Access: model.SNMPReadOnly, AllowFrom: "192.0.2.7"}
	const finish = `, inactive, access "read-only", allow_from "192.0.2.7"; to remove it, use remove_snmp_community with position `
	add := func(w *snmp.Writer) error {
		_, err := w.AddSNMPCommunity(t.Context(), model.NewSNMPCommunityName("test-new"), settings, false)
		return err
	}
	change := func(w *snmp.Writer) error {
		_, err := w.ChangeSNMPCommunity(t.Context(), model.SNMPCommunityRef{Position: model.Ptr(2)}, settings, false)
		return err
	}
	remove := func(w *snmp.Writer) error {
		_, err := w.RemoveSNMPCommunity(t.Context(), model.SNMPCommunityRef{Position: model.Ptr(2)}, false)
		return err
	}
	for _, tc := range []struct {
		name string
		do   func(*snmp.Writer) error
		step int
		says []string
	}{
		{"add, creating", add, 1, []string{"A community with this name may exist, unfinished", "change_snmp_community with position POSITION" + finish + "POSITION, inactive"}},
		{"add, settings", add, 2, []string{"The new community, at position 3, may be unfinished", "change_snmp_community with position 3" + finish + "3, inactive"}},
		{"change, taking out", change, 1, []string{"The community at position 2 may be OUT OF SERVICE", "change_snmp_community with position 2" + finish + "2, inactive"}},
		{"change, turning on", change, 3, []string{"The community at position 2 may be OUT OF SERVICE"}},
		{"remove", remove, 1, []string{"The community at position 2 may be gone or not"}},
	} {
		for i, lost := range []int{2, -1, -1} {
			key, later := "gsm7252ps", "Do not save the configuration before that:"
			if tc.step == 2 {
				key, later = "gsm7228ps", "do not log in to the web UI, which saves it"
			}
			vsw, err := virtual.NewVirtualSwitch(key, virtual.WithCommunity("test-rw"))
			if err != nil {
				t.Fatal(err)
			}
			vsw.State.SNMPCommunities = append(vsw.State.SNMPCommunities,
				virtual.SNMPCommunitySim{Index: 2, Name: "test-ro", Address: "0.0.0.0", Mask: "0.0.0.0", Access: 1, Status: 1})
			if err := vsw.Start(); err != nil {
				t.Fatal(err)
			}
			client := &lossyClient{GoSNMPClient: snmp.NewGoSNMPClient(fmt.Sprintf("%s:%d", vsw.Host, vsw.SnmpPort), "test-rw"), from: tc.step, lost: lost, unanswered: i == 2}
			m, err := model.GetModel(key)
			if err != nil {
				t.Fatal(err)
			}
			w, err := snmp.NewWriter(client, m)
			if err != nil {
				t.Fatal(err)
			}
			w.SetAccessTimes(20*time.Second, time.Millisecond)
			if lost < 0 {
				w.SetAccessTimes(500*time.Millisecond, 10*time.Millisecond)
			}
			err = tc.do(w)
			_ = vsw.Stop()
			if lost > 0 {
				if err != nil || client.walks != lost {
					t.Errorf("%s: %v after %d lost answers", tc.name, err, client.walks)
				}
				continue
			}
			if !errors.Is(err, model.ErrSNMP) || client.walks < 3 {
				t.Errorf("%s: %v after %d lost answers", tc.name, err, client.walks)
				continue
			}
			if errors.Is(err, model.ErrNotReadBack) == client.unanswered || strings.Contains(err.Error(), "no answer to the SET") != client.unanswered {
				t.Errorf("%s, SET unanswered: %v: %v", tc.name, client.unanswered, err)
			}
			for _, want := range append(tc.says, "NOT KNOWN", "Look with get_snmp_access", later) {
				if !strings.Contains(err.Error(), want) {
					t.Errorf("%s: no %q in %v", tc.name, want, err)
				}
			}
			if strings.Contains(err.Error(), "test-ro") || strings.Contains(err.Error(), "test-new") {
				t.Errorf("%s: the error shows a name: %v", tc.name, err)
			}
		}
	}
}

// misfitClient answers with a list that does not fit the MIB once a SET went out.
type misfitClient struct {
	*lossyClient
	misfits int
}

func (c *misfitClient) Walk(ctx context.Context, oid string) ([]snmp.Row, error) {
	rows, err := c.GoSNMPClient.Walk(ctx, oid)
	if c.sets > 0 && len(rows) > 0 {
		c.misfits++
		rows = rows[1:2] // a name without the rest of its entry
	}
	return rows, err
}

// Asking again does not help against an answer that does not fit the MIB.
func TestSNMPCommunityReadBackThatDoesNotFit(t *testing.T) {
	vsw, err := virtual.NewVirtualSwitch("gsm7252ps", virtual.WithCommunity("test-rw"))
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
	client := &misfitClient{lossyClient: &lossyClient{GoSNMPClient: snmp.NewGoSNMPClient(fmt.Sprintf("%s:%d", vsw.Host, vsw.SnmpPort), "test-rw")}}
	w, err := snmp.NewWriter(client, m)
	if err != nil {
		t.Fatal(err)
	}
	w.SetAccessTimes(5*time.Second, 10*time.Millisecond)
	_, err = w.AddSNMPCommunity(t.Context(), model.NewSNMPCommunityName("test-new"), model.SNMPCommunitySettings{Access: model.SNMPReadOnly, AllowFrom: "any"}, false)
	if err == nil || !strings.Contains(err.Error(), "NOT KNOWN") || !strings.Contains(err.Error(), "does not fit NETGEAR's MIB") || client.misfits != 1 {
		t.Errorf("%v after %d answers that do not fit, want one", err, client.misfits)
	}
}
