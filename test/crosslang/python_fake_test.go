//go:build crosslang

package crosslang

// python_fake_test.go: Suite 2 -- the Go-library <-> Python-fake round trip
// (CC2's own deliverable, D-VIRT §5/slice 10). For every model in
// suite1Models (the same 8 hand-authored-seed models Suite 1 exercises --
// Python's own pinned virtual/server.py._SEEDS carries the identical set,
// modulo m7300/xs748t, which neither language's fake seeds at all), starts a
// REAL Python `ngsw serve` subprocess via PythonFakeProvider and runs the
// SAME shared suite (suite.go), opmap (opmap.go) and enumerator (triples.go)
// Suite 1 already used against virtual.GoFakeProvider -- completely
// unchanged. This is the harness's first genuine cross-LANGUAGE check: every
// assertion that passes here is Go's library reading real wire protocol
// bytes a Python process produced and getting back exactly the value Go's
// OWN fake would have given it, which is only possible if both languages'
// hand-authored seeds -- transcribed independently from the SAME real
// hardware captures (principle 5) -- genuinely agree.
//
// TestPythonFakeProvider_ExactBoundBackends asserts the exact set of backends that
// each model's Python fake binds, and the total number of read triples: a fake that
// lost one of its listeners would otherwise only shrink this suite, and it would
// still pass.

import (
	"context"
	"testing"

	"github.com/mithro/go-netgear-switch-library/capabilities"
	"github.com/mithro/go-netgear-switch-library/model"
)

// pythonBoundBackends are the backends that the pinned virtual/server.py's
// VirtualSwitch.start() binds, each if the model has it. SSH needs paramiko, which
// scripts/python-reference.sh installs.
var pythonBoundBackends = []model.Backend{model.BackendSNMP, model.BackendNSDP, model.BackendHTTP, model.BackendSSH, model.BackendTelnet}

// expectedPythonBoundBackends returns the exact set of backends
// PythonFakeProvider's Endpoints must report a nonzero port for, given m:
// m's OWN registry Backends intersected with pythonBoundBackends, grounded
// directly in model.Registry (never a hardcoded per-model list) so this can
// never drift out of step with a registry change.
//
// Deliberately INDEPENDENT of provider.go's servedBackends m4300-16x/HTTP
// exclusion: that exclusion is about the Go FACADE being unable to dial
// this fake's ephemeral plain-HTTP port for that one model (its
// webui.HTTPModelSpec forces the HTTPS scheme -- see
// servedBackends' own doc comment), not about whether Python's fake itself
// bound the face -- it does (VirtualSwitch.start() binds HTTP for any model
// with Backend.HTTP in its registry entry, m4300-16x included), so this
// function's expected set for m4300-16x still includes HTTP even though
// servedBackends() will never route a triple to it.
func expectedPythonBoundBackends(m *model.SwitchModel) map[model.Backend]bool {
	want := make(map[model.Backend]bool, len(pythonBoundBackends))
	for _, b := range pythonBoundBackends {
		if m.HasBackend(b) {
			want[b] = true
		}
	}
	return want
}

// wantPythonReadTripleCount is the total number of (model, backend, op)
// READ triples this suite exercises across all suite1Models entries and
// every backend PythonFakeProvider actually serves for each -- measured
// directly (232, of which 92 over SSH and telnet) and asserted below
// as a second, coarser net alongside the per-model exact-bound-backend
// check: a regression that silently dropped an entire model's or backend's
// worth of triples would shrink this total even if every triple that DID
// still run kept passing -- exactly the quietly-shrinking-coverage-with-a-
// green-result failure mode this harness exists to catch (see this file's
// own doc comment).
const wantPythonReadTripleCount = 232

// TestPythonFakeProvider_ExactBoundBackends is the POSITIVE, explicit
// per-model assertion that PythonFakeProvider's announced Endpoints bind
// EXACTLY the backend set the model's own registry entry says Python's fake
// should bind (expectedPythonBoundBackends): a nonzero port for each
// backend in that set, and a zero port for every other one.
//
// This is strictly stronger than checking "at least one triple ran"
// (runReadSuite's own len(trips)==0 guard): that guard only catches a model
// with ZERO triples, not a PARTIAL loss. Without this test, a regression
// that made `ngsw serve` bind SNMP for a multi-backend model but silently
// fail to bind its HTTP face would make that model's HTTP triples vanish
// via the ordinary port==0-means-unserved convention (servedBackends,
// provider.go) while its SNMP triples kept passing -- total exercised
// coverage would silently shrink below wantPythonReadTripleCount with an
// otherwise all-green result, exactly the vacuity this harness exists to
// prevent.
//
// The running total of read triples across all models is checked against
// wantPythonReadTripleCount once every subtest has completed, as the
// second, coarser net described in this file's own doc comment.
func TestPythonFakeProvider_ExactBoundBackends(t *testing.T) {
	provider := &PythonFakeProvider{}
	t.Cleanup(func() { _ = provider.CloseAll() })

	total := 0
	for _, modelKey := range suite1Models {
		t.Run(modelKey, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), suiteTimeout)
			defer cancel()
			ep, err := provider.StartModel(ctx, modelKey)
			if err != nil {
				t.Fatalf("StartModel(%q): %v", modelKey, err)
			}
			m, err := model.GetModel(modelKey)
			if err != nil {
				t.Fatalf("GetModel(%q): %v", modelKey, err)
			}

			want := expectedPythonBoundBackends(m)
			got := map[model.Backend]int{
				model.BackendSNMP:   ep.SnmpPort,
				model.BackendNSDP:   ep.NsdpPort,
				model.BackendHTTP:   ep.HTTPPort,
				model.BackendSSH:    ep.SSHPort,
				model.BackendTelnet: ep.TelnetPort,
			}
			for _, b := range pythonBoundBackends {
				bound := got[b] != 0
				switch {
				case want[b] && !bound:
					t.Errorf("%s port = 0, want nonzero -- %s's registry Backends includes %s, so Python's fake must bind it", b, modelKey, b)
				case !want[b] && bound:
					t.Errorf("%s port = %d, want 0 -- %s's registry Backends does not include %s", b, got[b], modelKey, b)
				}
			}
			served := servedBackends(modelKey, ep)
			trips, err := triples(modelKey, capabilities.ReadOperations, served)
			if err != nil {
				t.Fatalf("triples(%q): %v", modelKey, err)
			}
			total += len(trips)
		})
	}

	if total != wantPythonReadTripleCount {
		t.Errorf("total read triples across all %d models = %d, want %d -- see wantPythonReadTripleCount's own doc comment", len(suite1Models), total, wantPythonReadTripleCount)
	}
}

// TestGoLibVsPythonFake_AllBackends drives runReadSuite for every model in
// suite1Models against a live PythonFakeProvider, over every backend that the
// model's Python fake binds.
func TestGoLibVsPythonFake_AllBackends(t *testing.T) {
	provider := &PythonFakeProvider{}
	t.Cleanup(func() { _ = provider.CloseAll() })

	for _, modelKey := range suite1Models {
		t.Run(modelKey, func(t *testing.T) {
			runReadSuite(t, provider, modelKey)
		})
	}
}

// TestGoLibVsPythonFake_WriteRoundTripPerBackend proves a write op reaches
// Python's fake and verifies, for every backend this provider addresses, with
// the (model, backend) pairs of TestGoLibVsGoFake_WriteRoundTripPerBackend.
func TestGoLibVsPythonFake_WriteRoundTripPerBackend(t *testing.T) {
	provider := &PythonFakeProvider{}
	t.Cleanup(func() { _ = provider.CloseAll() })

	t.Run("nsdp", func(t *testing.T) {
		runSetPortDescriptionRoundTrip(t, provider, "gs110emx", model.BackendNSDP)
	})

	cases := []struct {
		modelKey string
		backend  model.Backend
	}{
		{"gsm7252ps", model.BackendSNMP},
		{"gs728tpp", model.BackendHTTP},
		{"gsm7252ps", model.BackendSSH},
		{"gsm7228ps", model.BackendTelnet},
	}
	for _, tc := range cases {
		t.Run(string(tc.backend), func(t *testing.T) {
			runSetPortEnabledRoundTrip(t, provider, tc.modelKey, tc.backend)
		})
	}
}
