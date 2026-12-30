//go:build crosslang

package crosslang

import (
	"context"
	"slices"
	"testing"

	"github.com/mithro/go-netgear-switch-library/model"
	"github.com/mithro/go-netgear-switch-library/webui"
)

// Both facades hold back VLAN writes over the GS110EMX's web page, since nobody has
// run one on a real switch. So this uses the writers behind them, each against both
// fakes.
func TestGS110EMXVlanWritesOverTheWeb(t *testing.T) {
	m, err := model.GetModel("gs110emx")
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	w := workers.borrow(t)
	for _, lang := range []string{"Go", "Python"} {
		for _, lib := range []string{"Go", "Python"} {
			f := w.useFake(t, lang, m, model.BackendHTTP)
			client := webui.NewHTTPClient(f.host, fakePassword, webui.HTTPSpecs[m.Key])
			t.Cleanup(func() { _ = client.Close() })
			writer, err := webui.NewWriter(client, m)
			if err != nil {
				t.Fatal(err)
			}
			reader, err := webui.NewReader(client, m)
			if err != nil {
				t.Fatal(err)
			}
			vlans := func() (ids []int) {
				list, err := reader.GetVLANs(ctx)
				if err != nil {
					t.Fatalf("%s's fake: %v", lang, err)
				}
				for _, v := range list {
					ids = append(ids, v.VlanID)
				}
				slices.Sort(ids)
				return ids
			}
			seed := vlans()
			for _, c := range []struct {
				op         string
				vlan       int
				goClass    string
				pythonSays string
				there      bool // 4007, afterwards
			}{
				{"create_vlan", 4007, "", "", true},
				{"create_vlan", 4007, "HttpUnexpectedPageError", "HttpUnexpectedPageError", true},
				{"pvid", 4007, "", "", true}, // then port 2 has it as its PVID
				{"delete_vlan", 4007, "HttpError", "HttpError", true},
				{"pvid", 1, "", "", true},
				{"delete_vlan", 4007, "", "", false},
				{"delete_vlan", 4007, "HttpUnexpectedPageError", "HttpUnexpectedPageError", false},
				{"delete_vlan", 1, "HttpError", "ValueError", false},
				{"create_vlan", 4095, "HttpError", "ValueError", false},
			} {
				if c.op == "pvid" {
					if err := writer.SetVlanMembership(ctx, c.vlan, 2, model.VlanUntagged, false); err != nil {
						t.Fatal(err)
					}
					if err := writer.SetPVID(ctx, 2, c.vlan, false); err != nil {
						t.Fatal(err)
					}
					continue
				}
				want := c.goClass
				var got outcome
				if lib == "Python" {
					want = c.pythonSays
					args := map[string]any{"vlan": c.vlan}
					if c.op == "create_vlan" {
						args["name"] = ""
					}
					var reply struct{ Class, Text string }
					w.must(t, "lib", map[string]any{
						"model": m.Key, "host": f.host, "backend": f.backend, "community": fakeCommunity,
						"password": fakePassword, "op": c.op, "args": args, "writer": true,
					}, &reply)
					got = outcome{class: reply.Class, text: reply.Text}
				} else {
					if c.op == "create_vlan" {
						err = writer.CreateVlan(ctx, c.vlan, "")
					} else {
						err = writer.DeleteVlan(ctx, c.vlan, false)
					}
					if err != nil {
						got = goError(err)
					}
				}
				if got.class != want {
					t.Errorf("%s's library, %s's fake, %s %d: %v, want class %q", lib, lang, c.op, c.vlan, got, want)
				}
				ids := seed
				if c.there {
					ids = append(slices.Clone(seed), 4007)
				}
				if now := vlans(); !slices.Equal(now, ids) {
					t.Errorf("%s's library, %s's fake, after %s %d: VLANs %v, want %v", lib, lang, c.op, c.vlan, now, ids)
				}
			}
		}
	}
}
