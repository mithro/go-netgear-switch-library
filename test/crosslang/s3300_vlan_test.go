//go:build crosslang

package crosslang

import (
	"context"
	"strings"
	"testing"

	"github.com/mithro/go-netgear-switch-library/model"
	"github.com/mithro/go-netgear-switch-library/webui"
)

// PENDING: Python has the S3300's page for creating and deleting VLANs only on its
// branch s3300-http-vlan (0222c93). Once that is in PYTHON_COMMIT this fails: add the
// S3300 to TestGS110EMXVlanWritesOverTheWeb then, and remove this test.
func TestS3300VlanWritesOverTheWebArePending(t *testing.T) {
	m, err := model.GetModel("gsm7228ps")
	if err != nil {
		t.Fatal(err)
	}
	w := workers.borrow(t)
	for _, lang := range []string{"Go", "Python"} {
		f := w.useFake(t, lang, m, model.BackendHTTP)
		var reply struct{ Class, Text string }
		w.must(t, "lib", map[string]any{
			"model": m.Key, "host": f.host, "backend": f.backend, "community": fakeCommunity,
			"password": fakePassword, "op": "create_vlan", "args": map[string]any{"vlan": 4007, "name": "x"}, "writer": true,
		}, &reply)
		if reply.Class != unsupported {
			t.Errorf("Python's library, %s's fake: %+v, want class %s", lang, reply, unsupported)
		}
		client := webui.NewHTTPClient(f.host, fakePassword, webui.HTTPSpecs[m.Key])
		t.Cleanup(func() { _ = client.Close() })
		writer, err := webui.NewWriter(client, m)
		if err != nil {
			t.Fatal(err)
		}
		err = writer.CreateVlan(context.Background(), 4007, "x")
		if lang == "Go" && err != nil {
			t.Errorf("this library, its own fake: %v", err)
		}
		if lang == "Python" && (err == nil || !strings.Contains(err.Error(), "404")) {
			t.Errorf("this library, Python's fake: %v, want no such page", err)
		}
	}
}
