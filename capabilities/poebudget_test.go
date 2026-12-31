package capabilities

import (
	"strings"
	"testing"

	"github.com/mithro/go-netgear-switch-library/model"
)

func TestPoEBudgetSupport(t *testing.T) {
	op, err := OperationByName("get_poe_budget")
	if err != nil {
		t.Fatal(err)
	}
	type key struct {
		model   string
		backend model.Backend
	}
	supported := map[key]bool{
		{"m4300-16x", model.BackendSNMP}:   true,
		{"m4300-16x", model.BackendSSH}:    true,
		{"m4300-16x", model.BackendTelnet}: true,
		{"gs728tpp", model.BackendSNMP}:    true,
		{"gsm7252ps", model.BackendSNMP}:   true,
		{"gsm7252ps", model.BackendHTTP}:   true,
		{"gsm7252ps", model.BackendSSH}:    true,
		{"gsm7252ps", model.BackendTelnet}: true,
		{"gsm7228ps", model.BackendSNMP}:   true,
		{"gsm7228ps", model.BackendHTTP}:   true,
		{"gsm7228ps", model.BackendTelnet}: true,
	}
	for _, m := range model.Models() {
		for _, b := range BackendsFor(m) {
			c := For(m, b, op)
			want := SupportUnverified // every other gap is a missing capture
			if m.PoEPortCount == 0 {
				want = SupportUnsupported
			} else if supported[key{m.Key, b}] {
				want = SupportSupported
			}
			if c.Support != want || (c.Reason == "") != c.Supported() {
				t.Errorf("%s over %s = %s (%s), want %s", m.Key, b, c.Support, c.Reason, want)
			}
			if want == SupportUnverified && !strings.Contains(c.Reason, "needed: ") {
				t.Errorf("%s over %s does not say what to capture: %s", m.Key, b, c.Reason)
			}
			doubtful := m.Key == "gs728tpp" && b == model.BackendSNMP || m.Key == "m4300-16x" && (b == model.BackendSSH || b == model.BackendTelnet)
			if (c.Caveat != "") != doubtful {
				t.Errorf("%s over %s has the caveat %q", m.Key, b, c.Caveat)
			}
		}
	}
}
